#pragma once

// Receive half of a QUIC stream: STREAM frame reassembly, stream flow
// control and final-size rules (RFC 9000 sections 2.2, 3.2, 4.5). Port of
// dart_quiche `RecvBuf` (`recv_buf.dart`). Bytes are kept in one buffer that
// starts at the read offset instead of a tree of per-frame chunks, and the
// number of disjoint fragments is bounded; see PORTING.md.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "cq/bytes.h"
#include "cq/ranges.h"
#include "cq/stream/flow_control.h"

namespace cq::stream {

struct ReadResult {
  size_t len = 0;
  bool fin = false;
};

struct RecvResetResult {
  uint64_t max_data_delta = 0;        // growth of the highest received offset
  uint64_t consumed_flowcontrol = 0;  // unread bytes now counted as consumed
};

class RecvBuf {
 public:
  // Disjoint byte ranges kept past the read offset; more is ExcessiveLoad.
  static constexpr size_t kMaxFragments = 1024;
  // Largest span buffered past the read offset, whatever the flow-control
  // limit. Keeps a misconfigured window from turning one byte into a huge
  // allocation.
  static constexpr uint64_t kMaxBufferedSpan = uint64_t{1} << 32;

  RecvBuf(uint64_t max_data, uint64_t max_window);

  // Adds STREAM data. Returns how far the highest received offset grew, which
  // the connection counts against its own flow-control limit. Errors:
  // FlowControl, FinalSize, ExcessiveLoad.
  Result<uint64_t> write(uint64_t offset, Bytes data, bool fin);

  // Copies contiguous data into `out`. Error::Done when nothing is readable.
  // After a peer reset, the next call fails once with Error::StreamReset (the
  // code is in error()) and later calls with Error::Done.
  Result<ReadResult> read(MutBytes out);

  // RESET_STREAM from the peer.
  Result<RecvResetResult> reset(uint64_t error_code, uint64_t final_size);

  // Stops receiving (after STOP_SENDING): buffered and later data is
  // discarded. Returns the unread bytes to release from connection flow
  // control. Error::Done if already shut down.
  Result<uint64_t> shutdown();

  bool ready() const noexcept;
  // All data up to the final size has been read.
  bool is_fin() const noexcept { return fin_off_ && *fin_off_ == off_; }
  // The application has seen the end of the stream (FIN or reset), or
  // stopped reading; the stream can be collected once its send side is done.
  bool is_complete() const noexcept { return is_fin() && (drain_ || (error_ ? reset_reported_ : fin_reported_)); }
  bool almost_full() const noexcept { return !fin_off_ && fc_.should_update_max_data(); }

  uint64_t off() const noexcept { return off_; }
  uint64_t max_off() const noexcept { return len_; }
  std::optional<uint64_t> fin_off() const noexcept { return fin_off_; }
  std::optional<uint64_t> error() const noexcept { return error_; }
  bool is_draining() const noexcept { return drain_; }
  size_t fragments() const noexcept { return received_.size(); }

  uint64_t max_data() const noexcept { return fc_.max_data(); }
  uint64_t max_data_next() const noexcept { return fc_.max_data_next(); }
  uint64_t window() const noexcept { return fc_.window(); }
  void update_max_data(Instant now) noexcept { fc_.update_max_data(now); }
  void autotune_window(Instant now, Duration rtt) noexcept { fc_.autotune_window(now, rtt); }

 private:
  uint64_t contiguous_end() const noexcept;
  void compact();

  FlowControl fc_;
  std::vector<uint8_t> buf_;  // buf_[head_] is the byte at offset off_
  size_t head_ = 0;
  RangeSet received_;  // received ranges at or above off_
  uint64_t off_ = 0;   // next byte the application reads
  uint64_t len_ = 0;   // highest received offset
  std::optional<uint64_t> fin_off_;
  std::optional<uint64_t> error_;
  bool drain_ = false;
  bool fin_reported_ = false;
  bool reset_reported_ = false;
};

}  // namespace cq::stream
