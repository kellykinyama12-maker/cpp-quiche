// RFC 9002 loss detection, RTT estimation and NewReno (doc 24 phase Q6).

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>

#include "cq/recovery/recovery.h"

using namespace cq;
using namespace cq::recovery;
using namespace std::chrono_literals;

namespace {

constexpr uint64_t kMds = 1200;
const Instant t0 = Instant{} + 1h;

RangeSet ranges(std::initializer_list<std::pair<uint64_t, uint64_t>> rs) {
  RangeSet s;
  for (auto [a, b] : rs) s.insert(a, b);
  return s;
}

}  // namespace

TEST_CASE("RttStats follows RFC 9002 section 5.3", "[recovery]") {
  RttStats rtt(25ms);
  CHECK(rtt.smoothed() == kInitialRtt);
  CHECK(rtt.rttvar() == kInitialRtt / 2);
  CHECK_FALSE(rtt.min_rtt());

  rtt.update(100ms, 10ms, true);  // the first sample ignores ack delay
  CHECK(rtt.smoothed() == 100ms);
  CHECK(rtt.rttvar() == 50ms);
  CHECK(rtt.min_rtt() == 100ms);

  // 140 ms with 20 ms ack delay: adjusted to 120 ms since 140 >= 100 + 20.
  rtt.update(140ms, 20ms, true);
  CHECK(rtt.smoothed() == Duration{100ms} * 7 / 8 + Duration{120ms} / 8);
  CHECK(rtt.rttvar() == Duration{50ms} * 3 / 4 + Duration{20ms} / 4);
  // The ack delay is capped at max_ack_delay once the handshake is confirmed,
  // and not applied when it would take the sample below min_rtt.
  RttStats capped(25ms);
  capped.update(100ms, 0ms, true);
  capped.update(200ms, 80ms, true);
  CHECK(capped.smoothed() == Duration{100ms} * 7 / 8 + Duration{175ms} / 8);
  RttStats floor(25ms);
  floor.update(100ms, 0ms, true);
  floor.update(105ms, 10ms, true);
  CHECK(floor.smoothed() == Duration{100ms} * 7 / 8 + Duration{105ms} / 8);

  CHECK(rtt.loss_delay() == std::max(rtt.latest(), rtt.smoothed()) * 9 / 8);
  CHECK(rtt.pto_base() == rtt.smoothed() + rtt.rttvar() * 4);
}

TEST_CASE("Recovery declares losses by packet and time threshold", "[recovery]") {
  Recovery r(kMds);
  r.set_handshake_status(true, true);
  for (uint64_t pn = 0; pn < 6; ++pn) r.on_packet_sent(Space::Application, pn, 1000, true, t0);
  CHECK(r.bytes_in_flight() == 6000);

  // Packet 5 acknowledged: 0, 1 and 2 are three or more behind and lost;
  // 3 and 4 wait for the time threshold.
  auto out = r.on_ack_received(Space::Application, ranges({{5, 6}}), 0ms, t0 + 50ms);
  CHECK(out.acked == std::vector<uint64_t>{5});
  CHECK(out.lost == std::vector<uint64_t>{0, 1, 2});
  CHECK(r.bytes_in_flight() == 2000);
  REQUIRE(r.loss_detection_timer());
  CHECK(*r.loss_detection_timer() == t0 + Duration{50ms} * 9 / 8);

  CHECK_FALSE(r.on_timeout(t0 + 55ms));  // not due yet
  auto timeout = r.on_timeout(t0 + 57ms);
  REQUIRE(timeout);
  CHECK_FALSE(timeout->pto);
  CHECK(timeout->lost == std::vector<uint64_t>{3, 4});
  CHECK(r.bytes_in_flight() == 0);
  CHECK_FALSE(r.loss_detection_timer());

  // A late ACK for lost packets reports nothing new.
  auto late = r.on_ack_received(Space::Application, ranges({{0, 6}}), 0ms, t0 + 60ms);
  CHECK(late.acked.empty());
  CHECK(late.lost.empty());
}

TEST_CASE("Recovery arms PTO with backoff and owes probes", "[recovery]") {
  Recovery r(kMds, 25ms);
  r.set_handshake_status(true, true);
  r.on_packet_sent(Space::Application, 0, 1000, true, t0);
  r.on_packet_sent(Space::Application, 1, 500, false, t0);
  r.on_packet_sent(Space::Application, 2, 1000, true, t0);
  const Duration first_pto = kInitialRtt + kInitialRtt / 2 * 4 + 25ms;
  REQUIRE(r.loss_detection_timer());
  CHECK(*r.loss_detection_timer() == t0 + first_pto);

  auto pto = r.on_timeout(t0 + first_pto);
  REQUIRE(pto);
  CHECK(pto->pto);
  CHECK(pto->space == Space::Application);
  CHECK(pto->probes == std::vector<uint64_t>{0});  // one probe, oldest packet with data
  CHECK(r.cwnd_available() == UINT64_MAX);
  CHECK(r.pto_count() == 1);
  r.on_probe_sent(Space::Application);
  CHECK(r.cwnd_available() == r.cwnd() - r.bytes_in_flight());
  // Backoff: the next PTO is twice as long, from the last ack-eliciting send.
  CHECK(*r.loss_detection_timer() == t0 + first_pto * 2);
  auto second = r.on_timeout(t0 + first_pto * 2);
  REQUIRE(second);
  CHECK(second->probes == std::vector<uint64_t>{0, 2});
  // An acknowledgement resets the backoff.
  r.on_ack_received(Space::Application, ranges({{2, 3}}), 0ms, t0 + 3s);
  CHECK(r.pto_count() == 0);
}

TEST_CASE("Recovery defers application PTO until the handshake is confirmed", "[recovery]") {
  Recovery r(kMds);
  r.set_handshake_status(true, false);
  r.on_packet_sent(Space::Application, 0, 1000, true, t0);
  CHECK_FALSE(r.loss_detection_timer());
  r.set_handshake_status(true, true);
  r.on_packet_sent(Space::Application, 1, 1000, true, t0);
  CHECK(r.loss_detection_timer());

  r.discard_space(Space::Application, t0);
  CHECK(r.bytes_in_flight() == 0);
  CHECK(r.tracked(Space::Application) == 0);
  CHECK_FALSE(r.loss_detection_timer());
}

TEST_CASE("NewReno slow start, recovery and congestion avoidance", "[recovery]") {
  NewReno cc(kMds);
  CHECK(cc.cwnd() == 10 * kMds);
  CHECK(cc.in_slow_start());

  // App-limited: no growth.
  cc.on_packet_sent(0, kMds);
  cc.on_packet_acked(kMds, t0);
  CHECK(cc.cwnd() == 10 * kMds);
  // Window full: slow start adds the bytes acknowledged.
  cc.on_packet_sent(10 * kMds - 100, kMds);
  cc.on_packet_acked(kMds, t0);
  CHECK(cc.cwnd() == 11 * kMds);

  cc.on_congestion_event(t0, t0 + 10ms);
  CHECK(cc.cwnd() == 11 * kMds / 2);
  CHECK(cc.ssthresh() == cc.cwnd());
  CHECK_FALSE(cc.in_slow_start());
  // A second loss from before the recovery period does not reduce again, and
  // acks for packets sent before it do not grow the window.
  cc.on_congestion_event(t0 + 5ms, t0 + 20ms);
  CHECK(cc.cwnd() == 11 * kMds / 2);
  cc.on_packet_sent(cc.cwnd(), kMds);
  cc.on_packet_acked(kMds, t0 + 5ms);
  CHECK(cc.cwnd() == 11 * kMds / 2);

  // Congestion avoidance: one datagram per window of acknowledged bytes
  // (bytes_acked starts at half the window after a reduction).
  const uint64_t w = cc.cwnd();
  uint64_t acked = 0;
  while (cc.cwnd() == w) {
    cc.on_packet_sent(w, kMds);
    cc.on_packet_acked(kMds, t0 + 1s);
    acked += kMds;
    REQUIRE(acked <= w);
  }
  CHECK(cc.cwnd() == w + kMds);

  // The window never drops below two datagrams.
  for (int i = 0; i < 10; ++i) cc.on_congestion_event(t0 + 2s + std::chrono::seconds(i), t0 + 2s + std::chrono::seconds(i) + 1ms);
  CHECK(cc.cwnd() == 2 * kMds);
}
