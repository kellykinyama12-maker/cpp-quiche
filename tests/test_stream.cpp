// Stream buffers, flow control and the stream table (doc 24 phase Q5).

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstdint>
#include <deque>
#include <random>
#include <vector>

#include "cq/stream/flow_control.h"
#include "cq/stream/recv_buf.h"
#include "cq/stream/send_buf.h"
#include "cq/stream/stream_map.h"

using namespace cq;
using namespace cq::stream;

namespace {

std::vector<uint8_t> pattern(size_t n, uint64_t from = 0) {
  std::vector<uint8_t> v(n);
  for (size_t i = 0; i < n; ++i) v[i] = static_cast<uint8_t>((from + i) * 7 + 3);
  return v;
}

Bytes slice(const std::vector<uint8_t>& v, size_t off, size_t len) { return Bytes(v).subspan(off, len); }

std::vector<uint8_t> scratch(10);

std::vector<uint8_t> read_all(RecvBuf& r, bool* fin = nullptr) {
  std::vector<uint8_t> out;
  std::vector<uint8_t> tmp(97);
  for (;;) {
    auto res = r.read(tmp);
    if (!res) break;
    out.insert(out.end(), tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(res->len));
    if (fin && res->fin) *fin = true;
    if (res->len == 0) break;
  }
  return out;
}

}  // namespace

// ---- FlowControl ------------------------------------------------------------------

TEST_CASE("FlowControl asks for an update below half the window and autotunes", "[stream]") {
  FlowControl fc(100, 100, 400);
  fc.add_consumed(50);
  CHECK_FALSE(fc.should_update_max_data());
  fc.add_consumed(1);
  CHECK(fc.should_update_max_data());
  CHECK(fc.max_data_next() == 151);

  const Instant t0{};
  fc.update_max_data(t0);
  CHECK(fc.max_data() == 151);
  // A second update within two RTTs doubles the window, capped at max.
  fc.autotune_window(t0 + std::chrono::milliseconds(10), std::chrono::milliseconds(10));
  CHECK(fc.window() == 200);
  fc.autotune_window(t0 + std::chrono::milliseconds(10), std::chrono::milliseconds(10));
  fc.autotune_window(t0 + std::chrono::milliseconds(10), std::chrono::milliseconds(10));
  CHECK(fc.window() == 400);
  // Too late: unchanged.
  FlowControl slow(100, 100, 400);
  slow.update_max_data(t0);
  slow.autotune_window(t0 + std::chrono::milliseconds(50), std::chrono::milliseconds(10));
  CHECK(slow.window() == 100);
}

// ---- RecvBuf ----------------------------------------------------------------------

TEST_CASE("RecvBuf reassembles out-of-order, overlapping and duplicate data", "[stream]") {
  RecvBuf r(1000, 1000);
  const auto data = pattern(300);
  CHECK(*r.write(100, slice(data, 100, 100), false) == 200);  // growth of the highest offset
  CHECK_FALSE(r.ready());
  CHECK(r.read(scratch).error() == Error::Done);
  CHECK(*r.write(50, slice(data, 50, 100), false) == 0);
  CHECK(r.fragments() == 1);
  CHECK(*r.write(250, slice(data, 250, 50), true) == 100);
  CHECK(r.fragments() == 2);

  // A retransmission with different bytes only fills gaps: [30, 50) is new,
  // [50, 90) keeps what was received first.
  auto bogus = pattern(60, 999);
  REQUIRE(r.write(30, bogus, false));
  REQUIRE(r.write(0, slice(data, 0, 60), false));
  REQUIRE(r.write(200, slice(data, 200, 50), false));
  bool fin = false;
  const auto got = read_all(r, &fin);
  CHECK(fin);
  CHECK(got.size() == 300);
  CHECK(std::equal(got.begin(), got.begin() + 30, data.begin()));
  CHECK(std::equal(got.begin() + 30, got.begin() + 50, bogus.begin()));
  CHECK(std::equal(got.begin() + 50, got.end(), data.begin() + 50));
  CHECK(r.is_fin());
  CHECK(r.read(scratch).error() == Error::Done);
}

TEST_CASE("RecvBuf enforces flow control and final size", "[stream]") {
  RecvBuf r(100, 100);
  const auto data = pattern(10);
  CHECK(r.write(95, data, false).error() == Error::FlowControl);
  REQUIRE(r.write(0, data, false));
  REQUIRE(r.write(40, data, false));
  // A final size below the highest received offset.
  CHECK(r.write(20, data, true).error() == Error::FinalSize);
  REQUIRE(r.write(50, data, true));
  CHECK(r.fin_off() == 60);
  CHECK(r.write(60, data, false).error() == Error::FinalSize);   // data past the final size
  CHECK(r.write(45, data, true).error() == Error::FinalSize);    // a different final size
  CHECK(r.write(60, {}, true));                                  // repeated FIN is fine
  CHECK(r.reset(0, 61).error() == Error::FinalSize);
}

TEST_CASE("RecvBuf reports a zero-length FIN once", "[stream]") {
  RecvBuf r(100, 100);
  const auto data = pattern(5);
  REQUIRE(r.write(0, data, false));
  std::vector<uint8_t> out(10);
  CHECK(r.read(out)->len == 5);
  CHECK(*r.write(5, {}, true) == 0);
  CHECK(r.ready());
  auto res = r.read(out);
  REQUIRE(res);
  CHECK(res->len == 0);
  CHECK(res->fin);
  CHECK_FALSE(r.ready());
  CHECK(r.read(out).error() == Error::Done);
}

TEST_CASE("RecvBuf reset surfaces StreamReset once and returns flow-control credit", "[stream]") {
  RecvBuf r(1000, 1000);
  REQUIRE(r.write(0, pattern(100), false));
  std::vector<uint8_t> out(40);
  REQUIRE(r.read(out));
  auto res = r.reset(7, 300);
  REQUIRE(res);
  CHECK(res->max_data_delta == 200);
  CHECK(res->consumed_flowcontrol == 260);
  CHECK(r.error() == 7);
  CHECK(r.read(out).error() == Error::StreamReset);
  CHECK(r.read(out).error() == Error::Done);
  CHECK(r.is_fin());
  // A duplicate RESET_STREAM is a no-op; a different final size is an error.
  CHECK(r.reset(7, 300)->max_data_delta == 0);
  CHECK(r.reset(7, 301).error() == Error::FinalSize);
  CHECK(r.write(250, pattern(10), false));  // late data is dropped

  RecvBuf small(100, 100);
  CHECK(small.reset(0, 101).error() == Error::FlowControl);
}

TEST_CASE("RecvBuf shutdown discards data and keeps tracking the final size", "[stream]") {
  RecvBuf r(1000, 1000);
  REQUIRE(r.write(0, pattern(100), false));
  CHECK(*r.shutdown() == 100);
  CHECK(r.shutdown().error() == Error::Done);
  CHECK(*r.write(100, pattern(50), false) == 50);
  CHECK(r.off() == 150);
  CHECK_FALSE(r.ready());
  CHECK(*r.write(150, {}, true) == 0);
  CHECK(r.is_fin());
}

TEST_CASE("RecvBuf bounds the number of fragments", "[stream]") {
  RecvBuf r(1 << 20, 1 << 20);
  const auto byte = pattern(1);
  for (size_t i = 0; i < RecvBuf::kMaxFragments; ++i) REQUIRE(r.write(2 * i + 1, byte, false));
  CHECK(r.fragments() == RecvBuf::kMaxFragments);
  // Filling a gap merges fragments; a new disjoint one exceeds the limit.
  CHECK(r.write(2, byte, false));
  CHECK(r.write(1 << 19, byte, false));
  CHECK(r.write((1 << 19) + 2, byte, false).error() == Error::ExcessiveLoad);
}

TEST_CASE("RecvBuf signals when MAX_STREAM_DATA is due", "[stream]") {
  RecvBuf r(1000, 1000);  // window = min(max_data, 32 KiB)
  REQUIRE(r.write(0, pattern(600), false));
  std::vector<uint8_t> out(600);
  REQUIRE(r.read(std::span(out).first(500)));
  CHECK_FALSE(r.almost_full());
  REQUIRE(r.read(std::span(out).first(1)));
  CHECK(r.almost_full());
  CHECK(r.max_data_next() == 1501);
  r.update_max_data(Instant{});
  CHECK(r.max_data() == 1501);
  CHECK_FALSE(r.almost_full());
}

// ---- SendBuf ----------------------------------------------------------------------

TEST_CASE("SendBuf limits writes to the peer's credit", "[stream]") {
  SendBuf s(10);
  const auto data = pattern(16);
  CHECK(*s.write(data, true) == 10);
  CHECK_FALSE(s.fin_off());  // FIN dropped with the truncated tail
  CHECK(*s.cap() == 0);
  s.update_max_data(16);
  CHECK(*s.write(slice(data, 10, 6), true) == 6);
  CHECK(s.fin_off() == 16);
  CHECK(s.write(data, false).error() == Error::FinalSize);
  CHECK(s.write({}, false).error() == Error::FinalSize);
}

TEST_CASE("SendBuf emits, acknowledges and retransmits", "[stream]") {
  SendBuf s(1000);
  const auto data = pattern(100);
  REQUIRE(s.write(data, true));
  std::vector<uint8_t> out(40);

  auto a = s.emit(out);
  REQUIRE(a);
  CHECK((a->offset == 0 && a->len == 40 && !a->fin));
  auto b = s.emit(out);
  REQUIRE(b);
  CHECK((b->offset == 40 && b->len == 40));
  auto c = s.emit(out);
  REQUIRE(c);
  CHECK((c->offset == 80 && c->len == 20 && c->fin));
  CHECK(std::equal(out.begin(), out.begin() + 20, data.begin() + 80));
  CHECK_FALSE(s.emit(out));

  // [40, 80) is acknowledged out of order, then [0, 40) and the FIN frame are lost.
  s.ack(40, 40, false);
  CHECK(s.ack_off() == 0);
  s.retransmit(0, 40, false);
  s.retransmit(80, 20, true);
  CHECK(s.off_front() == 0);
  // A late ACK for part of the lost range removes it from the retransmission.
  s.ack(0, 10, false);
  CHECK(s.ack_off() == 10);
  auto r1 = s.emit(out);
  REQUIRE(r1);
  CHECK((r1->offset == 10 && r1->len == 30 && !r1->fin));
  CHECK(std::equal(out.begin(), out.begin() + 30, data.begin() + 10));
  auto r2 = s.emit(out);
  REQUIRE(r2);
  CHECK((r2->offset == 80 && r2->len == 20 && r2->fin));
  CHECK_FALSE(s.has_pending());

  s.ack(10, 30, false);
  CHECK(s.ack_off() == 80);
  CHECK(s.buffered() == 20);
  CHECK_FALSE(s.is_complete());
  s.ack(80, 20, true);
  CHECK(s.buffered() == 0);
  CHECK(s.is_complete());
}

TEST_CASE("SendBuf sends a FIN-only write on an idle stream (D12)", "[stream]") {
  std::vector<uint8_t> out(64);
  SECTION("fresh stream") {
    SendBuf s(100);
    CHECK(*s.write({}, true) == 0);
    CHECK(s.has_pending());
    auto c = s.emit(out);
    REQUIRE(c);
    CHECK((c->offset == 0 && c->len == 0 && c->fin));
    CHECK_FALSE(s.is_complete());
    s.ack(0, 0, true);
    CHECK(s.is_complete());
  }
  SECTION("after all data was acknowledged") {
    SendBuf s(100);
    REQUIRE(s.write(pattern(10), false));
    auto c = s.emit(out);
    REQUIRE(c);
    s.ack(c->offset, c->len, c->fin);
    CHECK(s.buffered() == 0);
    REQUIRE(s.write({}, true));
    auto f = s.emit(out);
    REQUIRE(f);
    CHECK((f->offset == 10 && f->len == 0 && f->fin));
    // The FIN frame is lost and sent again.
    s.retransmit(10, 0, true);
    auto again = s.emit(out);
    REQUIRE(again);
    CHECK(again->fin);
    s.ack(10, 0, true);
    CHECK(s.is_complete());
  }
}

TEST_CASE("SendBuf stop and reset", "[stream]") {
  SendBuf s(1000);
  REQUIRE(s.write(pattern(100), false));
  std::vector<uint8_t> out(30);
  REQUIRE(s.emit(out));
  auto r = s.stop(9);
  REQUIRE(r);
  CHECK(r->final_size == 30);
  CHECK(r->unsent == 70);
  CHECK(s.error() == 9);
  CHECK(s.stop(9).error() == Error::Done);
  CHECK(s.write(pattern(1), false).error() == Error::StreamStopped);
  CHECK(s.cap().error() == Error::StreamStopped);
  CHECK_FALSE(s.has_pending());
  CHECK(s.is_complete());
  s.retransmit(0, 30, false);  // losses after a reset are ignored
  CHECK_FALSE(s.emit(out));

  SendBuf t(1000);
  REQUIRE(t.write(pattern(10), false));
  CHECK(t.shutdown()->final_size == 0);
  CHECK(t.shutdown().error() == Error::Done);
}

TEST_CASE("SendBuf to RecvBuf over a lossy, reordering, duplicating path", "[stream]") {
  for (uint32_t seed : {1u, 2u, 3u, 42u, 1234u}) {
    std::mt19937 rng(seed);
    const auto data = pattern(50000, seed);
    SendBuf tx(8000);
    RecvBuf rx(8000, 1 << 20);
    std::vector<uint8_t> received;
    size_t written = 0;

    struct InFlight {
      SendChunk chunk;
      std::vector<uint8_t> bytes;
    };
    std::deque<InFlight> path;
    std::vector<uint8_t> frame(1200);
    std::vector<uint8_t> read_buf(3000);
    int rounds = 0;

    while (!(tx.is_complete() && rx.is_fin())) {
      REQUIRE(++rounds < 100000);
      if (written < data.size()) {
        const size_t want = std::min<size_t>(data.size() - written, 1 + rng() % 4000);
        auto n = tx.write(slice(data, written, want), written + want == data.size());
        REQUIRE(n);
        written += *n;
      }
      for (int i = 0; i < 4; ++i) {
        auto c = tx.emit(std::span(frame).first(1 + rng() % frame.size()));
        if (!c) break;
        path.push_back({*c, std::vector<uint8_t>(frame.begin(), frame.begin() + static_cast<std::ptrdiff_t>(c->len))});
      }
      if (path.empty()) continue;
      // Deliver one frame from a random position; drop 20%, duplicate 10%.
      const size_t pick = rng() % path.size();
      InFlight f = path[pick];
      path.erase(path.begin() + static_cast<std::ptrdiff_t>(pick));
      const uint32_t fate = rng() % 10;
      if (fate < 2) {
        tx.retransmit(f.chunk.offset, f.chunk.len, f.chunk.fin);
        continue;
      }
      if (fate == 2) path.push_back(f);
      REQUIRE(rx.write(f.chunk.offset, f.bytes, f.chunk.fin));
      tx.ack(f.chunk.offset, f.chunk.len, f.chunk.fin);

      for (;;) {
        auto r = rx.read(std::span(read_buf).first(1 + rng() % read_buf.size()));
        if (!r) break;
        received.insert(received.end(), read_buf.begin(), read_buf.begin() + static_cast<std::ptrdiff_t>(r->len));
        if (r->len == 0) break;
      }
      if (rx.almost_full()) {
        tx.update_max_data(rx.max_data_next());
        rx.update_max_data(Instant{});
      }
    }
    CHECK(received == data);
    CHECK(tx.buffered() == 0);
  }
}

// ---- StreamMap --------------------------------------------------------------------

namespace {

wire::TransportParams params(uint64_t bidi_local, uint64_t bidi_remote, uint64_t uni) {
  wire::TransportParams tp;
  tp.initial_max_stream_data_bidi_local = bidi_local;
  tp.initial_max_stream_data_bidi_remote = bidi_remote;
  tp.initial_max_stream_data_uni = uni;
  return tp;
}

}  // namespace

TEST_CASE("StreamMap derives stream credit from both sides' transport parameters", "[stream]") {
  StreamMap map(10, 10);
  map.update_peer_max_streams_bidi(10);
  map.update_peer_max_streams_uni(10);
  const auto local = params(100, 200, 300);
  const auto peer = params(1000, 2000, 3000);

  // Server: client-initiated bidi 0, server bidi 1, client uni 2, server uni 3.
  auto remote_bidi = map.get_or_create(0, local, peer, false, true);
  REQUIRE(remote_bidi);
  CHECK((*remote_bidi)->recv.max_data() == 200);
  CHECK((*remote_bidi)->send.max_off() == 1000);
  auto local_bidi = map.get_or_create(1, local, peer, true, true);
  REQUIRE(local_bidi);
  CHECK((*local_bidi)->recv.max_data() == 100);
  CHECK((*local_bidi)->send.max_off() == 2000);
  auto remote_uni = map.get_or_create(2, local, peer, false, true);
  REQUIRE(remote_uni);
  CHECK((*remote_uni)->recv.max_data() == 300);
  CHECK((*remote_uni)->send.max_off() == 0);
  auto local_uni = map.get_or_create(3, local, peer, true, true);
  REQUIRE(local_uni);
  CHECK((*local_uni)->send.max_off() == 3000);
  CHECK(map.get_or_create(0, local, peer, false, true).value() == *remote_bidi);

  // A peer frame for a server-initiated stream the server never opened.
  CHECK(map.get_or_create(5, local, peer, false, true).error() == Error::InvalidState);
}

TEST_CASE("StreamMap enforces stream limits and never recreates collected streams (D9)", "[stream]") {
  StreamMap map(2, 0);
  const auto tp = params(100, 100, 100);
  REQUIRE(map.get_or_create(0, tp, tp, false, true));
  REQUIRE(map.get_or_create(4, tp, tp, false, true));
  CHECK(map.get_or_create(8, tp, tp, false, true).error() == Error::StreamLimit);
  CHECK(map.get_or_create(2, tp, tp, false, true).error() == Error::StreamLimit);  // uni limit 0
  CHECK(map.get_or_create(1, tp, tp, true, true).error() == Error::StreamLimit);   // peer granted none
  // Opening stream 4 implicitly opened stream 0's type up to 2; ID 0 is open.
  CHECK(map.size() == 2);

  map.collect(0);
  CHECK(map.is_collected(0));
  CHECK(map.get_or_create(0, tp, tp, false, true).error() == Error::Done);
  CHECK(map.max_streams_bidi() == 2);
  CHECK(map.max_streams_bidi_next() == 3);
  CHECK(map.should_update_max_streams_bidi());
  map.update_max_streams_bidi();
  REQUIRE(map.get_or_create(8, tp, tp, false, true));
  CHECK(map.get_or_create(12, tp, tp, false, true).error() == Error::StreamLimit);

  // Collected IDs merge into ranges.
  map.collect(4);
  map.collect(8);
  CHECK(map.is_collected(4));
  CHECK(map.is_collected(8));
  CHECK_FALSE(map.is_collected(12));
  CHECK(map.size() == 0);
}

TEST_CASE("StreamMap schedules by urgency and round-robins incremental streams", "[stream]") {
  StreamMap map(100, 100);
  const auto tp = params(100, 100, 100);
  std::vector<Stream*> s;
  for (uint64_t id : {0, 4, 8, 12}) s.push_back(*map.get_or_create(id, tp, tp, false, true));
  for (Stream* x : s) map.set_flushable(*x, true);

  CHECK(map.peek_flushable() == 0);
  map.rotate_flushable(*s[0]);
  CHECK(map.peek_flushable() == 4);
  map.rotate_flushable(*s[1]);
  map.rotate_flushable(*s[2]);
  map.rotate_flushable(*s[3]);
  CHECK(map.peek_flushable() == 0);

  // A more urgent stream goes first; non-incremental streams precede
  // incremental ones of the same urgency.
  map.set_priority(*s[3], 3, true);
  CHECK(map.peek_flushable() == 12);
  map.set_priority(*s[2], 3, false);
  CHECK(map.peek_flushable() == 8);
  map.set_flushable(*s[2], false);
  map.set_flushable(*s[3], false);
  CHECK(map.peek_flushable() == 0);

  map.set_readable(*s[1], true);
  map.set_readable(*s[0], true);
  CHECK(map.readable() == std::vector<uint64_t>{0, 4});
  map.collect(0);
  CHECK(map.readable() == std::vector<uint64_t>{4});
  CHECK(map.peek_flushable() == 4);
}
