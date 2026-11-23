#pragma once

// Receiver-side flow control (RFC 9000 section 4). Port of dart_quiche
// `FlowControl` (`flowcontrol.dart`), used per stream and per connection.

#include <algorithm>
#include <cstdint>
#include <optional>

#include "cq/bytes.h"
#include "cq/time.h"

namespace cq::stream {

// Default and maximum per-stream receive windows (dart_quiche
// `stream_common.dart`).
inline constexpr uint64_t kDefaultStreamWindow = 32 * 1024;
inline constexpr uint64_t kMaxStreamWindow = 16 * 1024 * 1024;

class FlowControl {
 public:
  FlowControl(uint64_t max_data, uint64_t window, uint64_t max_window) noexcept
      : max_data_(max_data), window_(window), max_window_(max_window) {}

  uint64_t max_data() const noexcept { return max_data_; }
  uint64_t window() const noexcept { return window_; }
  uint64_t consumed() const noexcept { return consumed_; }

  void add_consumed(uint64_t n) noexcept { consumed_ += n; }

  // True once less than half the window remains, so a MAX_DATA or
  // MAX_STREAM_DATA update is due.
  bool should_update_max_data() const noexcept {
    const uint64_t available = max_data_ > consumed_ ? max_data_ - consumed_ : 0;
    return available < window_ / 2;
  }

  // The limit update_max_data() would commit; never lower than the current one.
  uint64_t max_data_next() const noexcept {
    return std::max(max_data_, std::min(consumed_ + window_, kMaxVarint));
  }

  void update_max_data(Instant now) noexcept {
    max_data_ = max_data_next();
    last_update_ = now;
  }

  // Doubles the window, up to the maximum, when updates come less than two
  // RTTs apart.
  void autotune_window(Instant now, Duration rtt) noexcept {
    if (!last_update_) return;
    if (now - *last_update_ < rtt * 2) window_ = std::min(window_ * 2, max_window_);
  }

  void ensure_window_lower_bound(uint64_t min_window) noexcept { window_ = std::max(window_, min_window); }

 private:
  uint64_t consumed_ = 0;
  uint64_t max_data_;
  uint64_t window_;
  uint64_t max_window_;
  std::optional<Instant> last_update_;
};

}  // namespace cq::stream
