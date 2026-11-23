#pragma once

// Send half of a QUIC stream: application data waiting for transmission or
// acknowledgement, retransmission of lost ranges, FIN and reset handling
// (RFC 9000 sections 2.2, 3.1, 4.1). Port of dart_quiche `SendBuf`
// (`send_buf.dart`). Bytes are kept in one buffer from the acknowledged
// offset, and FIN delivery is tracked on its own; see PORTING.md.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "cq/bytes.h"
#include "cq/ranges.h"

namespace cq::stream {

// One STREAM frame's worth of data produced by SendBuf::emit().
struct SendChunk {
  uint64_t offset = 0;
  size_t len = 0;
  bool fin = false;
};

struct SendResetResult {
  uint64_t final_size = 0;  // highest offset sent; the RESET_STREAM final size
  uint64_t unsent = 0;      // written bytes that were never sent
};

class SendBuf {
 public:
  explicit SendBuf(uint64_t max_data = 0);

  // Appends application data, limited by the peer's MAX_STREAM_DATA. Returns
  // the bytes accepted; a FIN is kept only when all of `data` fits. Errors:
  // StreamStopped, FinalSize.
  Result<size_t> write(Bytes data, bool fin);

  // Copies the next chunk to send into `out`: lost ranges first, then new
  // data, then a FIN on its own. nullopt when nothing can be sent.
  std::optional<SendChunk> emit(MutBytes out);

  // A STREAM frame [offset, offset + len), with `fin` if it carried one, was
  // acknowledged or declared lost.
  void ack(uint64_t offset, size_t len, bool fin);
  void retransmit(uint64_t offset, size_t len, bool fin);

  // Abandons unsent and unacknowledged data (RESET_STREAM).
  SendResetResult reset();
  // The peer sent STOP_SENDING. Error::Done if already stopped.
  Result<SendResetResult> stop(uint64_t error_code);
  // The application reset the stream. Error::Done if already shut down.
  Result<SendResetResult> shutdown();

  // Bytes the application may still write. Error::StreamStopped after
  // STOP_SENDING.
  Result<uint64_t> cap() const noexcept;
  void update_max_data(uint64_t max) noexcept {
    if (max > max_data_) max_data_ = max;
  }
  void set_blocked_at(std::optional<uint64_t> off) noexcept { blocked_at_ = off; }
  std::optional<uint64_t> blocked_at() const noexcept { return blocked_at_; }

  bool has_pending() const noexcept;
  // The application has written its FIN.
  bool is_fin() const noexcept { return fin_off_ && *fin_off_ == off_; }
  // Every byte and the FIN have been acknowledged (or the stream was reset).
  bool is_complete() const noexcept { return fin_off_ && ack_off_ >= *fin_off_ && fin_acked_; }
  bool is_shutdown() const noexcept { return shutdown_; }
  bool is_stopped() const noexcept { return error_.has_value(); }
  std::optional<uint64_t> error() const noexcept { return error_; }
  std::optional<uint64_t> fin_off() const noexcept { return fin_off_; }

  uint64_t off_back() const noexcept { return off_; }
  // Offset of the next chunk emit() returns.
  uint64_t off_front() const noexcept;
  uint64_t emit_off() const noexcept { return emit_off_; }
  uint64_t ack_off() const noexcept { return ack_off_; }
  uint64_t max_off() const noexcept { return max_data_; }
  // Bytes held: written but not yet acknowledged.
  size_t buffered() const noexcept { return data_.size() - head_; }

 private:
  void copy_out(uint64_t offset, size_t len, MutBytes out) const noexcept;
  SendChunk chunk(uint64_t offset, size_t len) noexcept;
  void advance_ack();
  void compact();

  std::vector<uint8_t> data_;  // data_[head_] is the byte at ack_off_
  size_t head_ = 0;
  uint64_t ack_off_ = 0;   // everything below is acknowledged
  uint64_t emit_off_ = 0;  // highest offset ever sent
  uint64_t off_ = 0;       // highest offset written
  uint64_t max_data_;
  // Out-of-order acknowledgements and lost ranges, both in [ack_off_,
  // emit_off_). Their size is bounded by the frames this endpoint has sent, so
  // they never evict.
  RangeSet acked_;
  RangeSet lost_;
  std::optional<uint64_t> fin_off_;
  std::optional<uint64_t> error_;
  std::optional<uint64_t> blocked_at_;
  bool fin_sent_ = false;
  bool fin_acked_ = false;
  bool shutdown_ = false;
};

}  // namespace cq::stream
