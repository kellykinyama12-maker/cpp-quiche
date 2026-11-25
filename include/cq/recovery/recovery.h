#pragma once

// Loss detection, RTT estimation and NewReno congestion control (RFC 9002).
// Port of dart_quiche `LegacyRecovery` (`legacy_recovery.dart`), `RttStats`
// (`rtt.dart`) and `RenoOps` (`reno.dart`). Recovery tracks packet numbers,
// sizes and times only; the connection keeps what each packet carried and
// requeues it when Recovery reports a packet lost or asks for a probe.

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <vector>

#include "cq/ranges.h"
#include "cq/time.h"

namespace cq::recovery {

using namespace std::chrono_literals;

inline constexpr Duration kGranularity = 1ms;
inline constexpr Duration kInitialRtt = 333ms;
inline constexpr uint64_t kPacketThreshold = 3;
inline constexpr size_t kMaxPtoProbes = 2;
inline constexpr uint64_t kInitialWindowPackets = 10;
inline constexpr uint64_t kMinimumWindowPackets = 2;

enum class Space : uint8_t { Initial = 0, Handshake = 1, Application = 2 };
inline constexpr size_t kSpaceCount = 3;

// RFC 9002 section 5.
class RttStats {
 public:
  explicit RttStats(Duration max_ack_delay = 25ms) noexcept : max_ack_delay_(max_ack_delay) {}

  void update(Duration latest_rtt, Duration ack_delay, bool handshake_confirmed) noexcept;

  Duration latest() const noexcept { return latest_; }
  Duration smoothed() const noexcept { return smoothed_; }
  Duration rttvar() const noexcept { return rttvar_; }
  std::optional<Duration> min_rtt() const noexcept;
  bool has_sample() const noexcept { return has_sample_; }
  Duration max_ack_delay() const noexcept { return max_ack_delay_; }
  void set_max_ack_delay(Duration d) noexcept { max_ack_delay_ = d; }
  // smoothed_rtt + max(4 * rttvar, granularity), without max_ack_delay.
  Duration pto_base() const noexcept;
  // max(latest_rtt, smoothed_rtt) * 9/8, at least kGranularity.
  Duration loss_delay() const noexcept;

 private:
  Duration latest_{0};
  Duration smoothed_ = kInitialRtt;
  Duration rttvar_ = kInitialRtt / 2;
  Duration min_rtt_{0};
  Duration max_ack_delay_;
  bool has_sample_ = false;
};

// RFC 9002 section 7 (NewReno).
class NewReno {
 public:
  explicit NewReno(uint64_t max_datagram_size) noexcept
      : max_datagram_size_(max_datagram_size), cwnd_(max_datagram_size * kInitialWindowPackets) {}

  uint64_t cwnd() const noexcept { return cwnd_; }
  uint64_t ssthresh() const noexcept { return ssthresh_; }
  bool in_slow_start() const noexcept { return cwnd_ < ssthresh_; }
  bool in_recovery(Instant time_sent) const noexcept {
    return recovery_start_ && time_sent <= *recovery_start_;
  }
  bool app_limited() const noexcept { return app_limited_; }

  // Called before a packet is added to bytes in flight. The sender is
  // app-limited when, after this packet, the window still had room for a full
  // datagram that was not used (RFC 9002 section 7.8).
  void on_packet_sent(uint64_t bytes_in_flight, uint64_t size) noexcept {
    app_limited_ = bytes_in_flight + size + max_datagram_size_ <= cwnd_;
  }
  void on_packet_acked(uint64_t size, Instant time_sent) noexcept;
  void on_congestion_event(Instant largest_lost_time_sent, Instant now) noexcept;
  // Path MTU discovery raised (or a black hole lowered) the datagram size.
  void set_max_datagram_size(uint64_t size) noexcept {
    max_datagram_size_ = size;
    cwnd_ = std::max(cwnd_, size * kMinimumWindowPackets);
  }
  uint64_t max_datagram_size() const noexcept { return max_datagram_size_; }

 private:
  uint64_t max_datagram_size_;
  uint64_t cwnd_;
  uint64_t ssthresh_ = UINT64_MAX;
  uint64_t bytes_acked_ca_ = 0;
  std::optional<Instant> recovery_start_;
  bool app_limited_ = false;
};

struct AckOutcome {
  std::vector<uint64_t> acked;  // newly acknowledged packet numbers
  std::vector<uint64_t> lost;   // packet numbers declared lost
};

struct TimeoutOutcome {
  Space space = Space::Initial;
  std::vector<uint64_t> lost;    // time-threshold losses
  std::vector<uint64_t> probes;  // PTO: oldest packets with data to resend
  bool pto = false;
};

class Recovery {
 public:
  explicit Recovery(uint64_t max_datagram_size, Duration max_ack_delay = 25ms) noexcept
      : rtt_(max_ack_delay), cc_(max_datagram_size) {}

  void set_handshake_status(bool has_handshake_keys, bool handshake_confirmed) noexcept {
    has_handshake_keys_ = has_handshake_keys;
    handshake_confirmed_ = handshake_confirmed;
  }
  void set_max_ack_delay(Duration d) noexcept { rtt_.set_max_ack_delay(d); }

  // Only ack-eliciting packets are tracked; they all count as in flight. A
  // lost PMTU probe is not a sign of congestion (RFC 9000 section 14.4).
  void on_packet_sent(Space space, uint64_t pn, uint64_t size, bool has_data, Instant now,
                      bool pmtu_probe = false);
  void set_max_datagram_size(uint64_t size) noexcept { cc_.set_max_datagram_size(size); }
  AckOutcome on_ack_received(Space space, const RangeSet& acked, Duration ack_delay, Instant now);
  // Error::Done-like: returns nullopt when the timer was not due.
  std::optional<TimeoutOutcome> on_timeout(Instant now);
  // Drops every packet of a space whose keys were discarded.
  void discard_space(Space space, Instant now);

  std::optional<Instant> loss_detection_timer() const noexcept { return timer_; }
  // Bytes the congestion window allows; unlimited while a probe is owed.
  uint64_t cwnd_available() const noexcept;
  size_t probes(Space space) const noexcept { return spaces_[index(space)].probes; }
  void on_probe_sent(Space space) noexcept {
    size_t& p = spaces_[index(space)].probes;
    if (p) --p;
  }

  uint64_t bytes_in_flight() const noexcept { return bytes_in_flight_; }
  uint64_t cwnd() const noexcept { return cc_.cwnd(); }
  uint32_t pto_count() const noexcept { return pto_count_; }
  Duration pto() const noexcept { return rtt_.pto_base(); }
  const RttStats& rtt() const noexcept { return rtt_; }
  const NewReno& congestion() const noexcept { return cc_; }
  size_t tracked(Space space) const noexcept { return spaces_[index(space)].sent.size(); }

 private:
  struct Sent {
    Instant time_sent;
    uint64_t size;
    bool has_data;
    bool pmtu_probe = false;
  };
  struct SpaceState {
    std::map<uint64_t, Sent> sent;  // unacknowledged and not lost
    std::optional<uint64_t> largest_acked;
    std::optional<Instant> loss_time;
    std::optional<Instant> last_ack_eliciting;
    size_t probes = 0;
  };

  static constexpr size_t index(Space s) noexcept { return static_cast<size_t>(s); }
  void detect_lost(Space space, Instant now, std::vector<uint64_t>& lost);
  std::optional<std::pair<Instant, Space>> earliest_loss_time() const noexcept;
  std::optional<std::pair<Instant, Space>> pto_time_and_space(Instant now) const noexcept;
  void set_timer(Instant now);

  RttStats rtt_;
  NewReno cc_;
  std::array<SpaceState, kSpaceCount> spaces_{};
  uint64_t bytes_in_flight_ = 0;
  uint32_t pto_count_ = 0;
  std::optional<Instant> timer_;
  bool has_handshake_keys_ = false;
  bool handshake_confirmed_ = false;
};

}  // namespace cq::recovery
