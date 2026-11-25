#include "cq/recovery/recovery.h"

#include <algorithm>

namespace cq::recovery {

namespace {

Duration abs_diff(Duration a, Duration b) noexcept { return a > b ? a - b : b - a; }

}  // namespace

// ---- RttStats -----------------------------------------------------------------------

void RttStats::update(Duration latest_rtt, Duration ack_delay, bool handshake_confirmed) noexcept {
  latest_ = latest_rtt;
  if (!has_sample_) {
    min_rtt_ = latest_rtt;
    smoothed_ = latest_rtt;
    rttvar_ = latest_rtt / 2;
    has_sample_ = true;
    return;
  }
  // min_rtt is the minimum over the connection (RFC 9002 section 5.2).
  min_rtt_ = std::min(min_rtt_, latest_rtt);
  if (handshake_confirmed) ack_delay = std::min(ack_delay, max_ack_delay_);
  Duration adjusted = latest_rtt;
  if (latest_rtt >= min_rtt_ + ack_delay) adjusted = latest_rtt - ack_delay;
  rttvar_ = rttvar_ * 3 / 4 + abs_diff(smoothed_, adjusted) / 4;
  smoothed_ = smoothed_ * 7 / 8 + adjusted / 8;
}

std::optional<Duration> RttStats::min_rtt() const noexcept {
  if (!has_sample_) return std::nullopt;
  return min_rtt_;
}

Duration RttStats::pto_base() const noexcept { return smoothed_ + std::max(rttvar_ * 4, kGranularity); }

Duration RttStats::loss_delay() const noexcept {
  return std::max(std::max(latest_, smoothed_) * 9 / 8, kGranularity);
}

// ---- NewReno --------------------------------------------------------------------------

void NewReno::on_packet_acked(uint64_t size, Instant time_sent) noexcept {
  // No growth for packets sent before recovery started, or while the sender
  // did not fill the window (RFC 9002 sections 7.3.2 and 7.8).
  if (in_recovery(time_sent) || app_limited_) return;
  if (in_slow_start()) {
    cwnd_ += size;
    return;
  }
  bytes_acked_ca_ += size;
  if (bytes_acked_ca_ >= cwnd_) {
    bytes_acked_ca_ -= cwnd_;
    cwnd_ += max_datagram_size_;
  }
}

void NewReno::on_congestion_event(Instant largest_lost_time_sent, Instant now) noexcept {
  // One reduction per round trip: losses of packets sent before the current
  // recovery period started do not reduce the window again.
  if (in_recovery(largest_lost_time_sent)) return;
  recovery_start_ = now;
  cwnd_ = std::max(cwnd_ / 2, max_datagram_size_ * kMinimumWindowPackets);
  ssthresh_ = cwnd_;
  bytes_acked_ca_ = cwnd_ / 2;
}

// ---- Recovery -------------------------------------------------------------------------

void Recovery::on_packet_sent(Space space, uint64_t pn, uint64_t size, bool has_data, Instant now, bool pmtu_probe) {
  SpaceState& s = spaces_[index(space)];
  cc_.on_packet_sent(bytes_in_flight_, size);
  s.sent.emplace(pn, Sent{now, size, has_data, pmtu_probe});
  s.last_ack_eliciting = now;
  bytes_in_flight_ += size;
  set_timer(now);
}

AckOutcome Recovery::on_ack_received(Space space, const RangeSet& acked, Duration ack_delay, Instant now) {
  SpaceState& s = spaces_[index(space)];
  AckOutcome out;
  struct Acked {
    uint64_t pn;
    Sent sent;
  };
  std::vector<Acked> newly;
  for (const Range& r : acked) {
    for (auto it = s.sent.lower_bound(r.start); it != s.sent.end() && it->first < r.end;) {
      newly.push_back({it->first, it->second});
      out.acked.push_back(it->first);
      it = s.sent.erase(it);
    }
  }
  if (newly.empty()) return out;

  const Acked& largest_new = newly.back();
  if (!s.largest_acked || largest_new.pn > *s.largest_acked) {
    s.largest_acked = largest_new.pn;
    // RTT sample only when the largest acknowledged packet is newly acked.
    rtt_.update(now > largest_new.sent.time_sent ? now - largest_new.sent.time_sent : Duration{0}, ack_delay,
                handshake_confirmed_);
  }

  // Losses first, so packets sent before a new recovery period do not grow
  // the window (dart_quiche order).
  detect_lost(space, now, out.lost);
  for (const Acked& a : newly) {
    cc_.on_packet_acked(a.sent.size, a.sent.time_sent);
    bytes_in_flight_ -= std::min(bytes_in_flight_, a.sent.size);
  }
  pto_count_ = 0;
  set_timer(now);
  return out;
}

void Recovery::detect_lost(Space space, Instant now, std::vector<uint64_t>& lost) {
  SpaceState& s = spaces_[index(space)];
  s.loss_time.reset();
  if (!s.largest_acked) return;
  const Duration delay = rtt_.loss_delay();
  const Instant lost_send_time = now - delay;
  std::optional<Instant> largest_lost_sent;
  for (auto it = s.sent.begin(); it != s.sent.end() && it->first <= *s.largest_acked;) {
    const bool by_time = it->second.time_sent <= lost_send_time;
    const bool by_count = *s.largest_acked >= it->first + kPacketThreshold;
    if (!by_time && !by_count) {
      s.loss_time = it->second.time_sent + delay;
      break;
    }
    lost.push_back(it->first);
    bytes_in_flight_ -= std::min(bytes_in_flight_, it->second.size);
    if (!it->second.pmtu_probe) largest_lost_sent = it->second.time_sent;
    it = s.sent.erase(it);
  }
  if (largest_lost_sent) cc_.on_congestion_event(*largest_lost_sent, now);
}

std::optional<std::pair<Instant, Space>> Recovery::earliest_loss_time() const noexcept {
  std::optional<std::pair<Instant, Space>> best;
  for (size_t i = 0; i < kSpaceCount; ++i) {
    const auto& t = spaces_[i].loss_time;
    if (t && (!best || *t < best->first)) best = std::pair{*t, static_cast<Space>(i)};
  }
  return best;
}

std::optional<std::pair<Instant, Space>> Recovery::pto_time_and_space(Instant now) const noexcept {
  Duration duration = rtt_.pto_base() * (uint64_t{1} << std::min(pto_count_, 30u));
  if (bytes_in_flight_ == 0) {
    return std::pair{now + duration, has_handshake_keys_ ? Space::Handshake : Space::Initial};
  }
  std::optional<std::pair<Instant, Space>> best;
  for (size_t i = 0; i < kSpaceCount; ++i) {
    const SpaceState& s = spaces_[i];
    if (s.sent.empty() || !s.last_ack_eliciting) continue;
    if (static_cast<Space>(i) == Space::Application) {
      // RFC 9002 section 6.2.1: no application PTO before confirmation.
      if (!handshake_confirmed_) return best;
      duration += rtt_.max_ack_delay() * (uint64_t{1} << std::min(pto_count_, 30u));
    }
    const Instant t = *s.last_ack_eliciting + duration;
    if (!best || t < best->first) best = std::pair{t, static_cast<Space>(i)};
  }
  return best;
}

void Recovery::set_timer(Instant now) {
  if (const auto loss = earliest_loss_time()) {
    timer_ = loss->first;
    return;
  }
  // A server's address is always validated by its peer, so there is no
  // anti-deadlock PTO with nothing in flight (RFC 9002 section 6.2.2.1).
  if (bytes_in_flight_ == 0) {
    timer_.reset();
    return;
  }
  const auto pto = pto_time_and_space(now);
  if (pto) {
    timer_ = pto->first;
  } else {
    timer_.reset();
  }
}

std::optional<TimeoutOutcome> Recovery::on_timeout(Instant now) {
  if (!timer_ || now < *timer_) return std::nullopt;
  TimeoutOutcome out;
  if (const auto loss = earliest_loss_time()) {
    out.space = loss->second;
    detect_lost(loss->second, now, out.lost);
    set_timer(now);
    return out;
  }
  const auto pto = pto_time_and_space(now);
  out.space = pto ? pto->second : (has_handshake_keys_ ? Space::Handshake : Space::Initial);
  out.pto = true;
  ++pto_count_;
  SpaceState& s = spaces_[index(out.space)];
  s.probes = std::min<size_t>(pto_count_, kMaxPtoProbes);
  for (const auto& [pn, sent] : s.sent) {
    if (out.probes.size() >= s.probes) break;
    if (sent.has_data) out.probes.push_back(pn);
  }
  set_timer(now);
  return out;
}

void Recovery::discard_space(Space space, Instant now) {
  SpaceState& s = spaces_[index(space)];
  for (const auto& [pn, sent] : s.sent) bytes_in_flight_ -= std::min(bytes_in_flight_, sent.size);
  s = SpaceState{};
  pto_count_ = 0;
  set_timer(now);
}

uint64_t Recovery::cwnd_available() const noexcept {
  for (const SpaceState& s : spaces_) {
    if (s.probes) return UINT64_MAX;
  }
  return cc_.cwnd() > bytes_in_flight_ ? cc_.cwnd() - bytes_in_flight_ : 0;
}

}  // namespace cq::recovery
