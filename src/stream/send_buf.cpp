#include "cq/stream/send_buf.h"

#include <algorithm>
#include <cstdint>
#include <cstring>

namespace cq::stream {

namespace {

constexpr size_t kCompactThreshold = 4096;

}  // namespace

SendBuf::SendBuf(uint64_t max_data) : max_data_(max_data), acked_(SIZE_MAX), lost_(SIZE_MAX) {}

Result<uint64_t> SendBuf::cap() const noexcept {
  if (error_) return fail(Error::StreamStopped);
  return max_data_ > off_ ? max_data_ - off_ : 0;
}

Result<size_t> SendBuf::write(Bytes data, bool fin) {
  CQ_TRY(const uint64_t capacity, cap());
  size_t len = data.size();
  bool keep_fin = fin;
  const uint64_t wanted_end = off_ + data.size();
  if (len > capacity) {
    len = static_cast<size_t>(capacity);
    keep_fin = false;
  }
  if (fin_off_) {
    if (wanted_end > *fin_off_) return fail(Error::FinalSize);
    if (wanted_end == *fin_off_ && !keep_fin) return fail(Error::FinalSize);
  }
  // Unlike dart_quiche (defect D12), a FIN is recorded even when no data is
  // outstanding, so a FIN-only write on an idle stream is still sent.
  if (keep_fin) fin_off_ = wanted_end;
  if (len == 0) return size_t{0};

  compact();
  const size_t old = data_.size();
  data_.resize(old + len);
  std::memcpy(data_.data() + old, data.data(), len);
  off_ += len;
  return len;
}

uint64_t SendBuf::off_front() const noexcept {
  if (!lost_.empty()) return lost_.begin()->start;
  return emit_off_;
}

bool SendBuf::has_pending() const noexcept {
  if (!lost_.empty()) return true;
  if (emit_off_ < std::min(off_, max_data_)) return true;
  return fin_off_ && *fin_off_ == emit_off_ && !fin_sent_ && !fin_acked_;
}

void SendBuf::copy_out(uint64_t offset, size_t len, MutBytes out) const noexcept {
  std::memcpy(out.data(), data_.data() + head_ + (offset - ack_off_), len);
}

SendChunk SendBuf::chunk(uint64_t offset, size_t len) noexcept {
  const bool fin = fin_off_ && offset + len == *fin_off_;
  if (fin) fin_sent_ = true;
  return SendChunk{offset, len, fin};
}

std::optional<SendChunk> SendBuf::emit(MutBytes out) {
  if (!lost_.empty()) {
    if (out.empty()) return std::nullopt;
    const Range r = *lost_.begin();
    const size_t n = static_cast<size_t>(std::min<uint64_t>(r.size(), out.size()));
    copy_out(r.start, n, out);
    lost_.remove(r.start, r.start + n);
    return chunk(r.start, n);
  }
  const uint64_t limit = std::min(off_, max_data_);
  if (emit_off_ < limit) {
    if (out.empty()) return std::nullopt;
    const uint64_t start = emit_off_;
    const size_t n = static_cast<size_t>(std::min<uint64_t>(limit - start, out.size()));
    copy_out(start, n, out);
    emit_off_ += n;
    return chunk(start, n);
  }
  if (fin_off_ && *fin_off_ == emit_off_ && !fin_sent_ && !fin_acked_) {
    fin_sent_ = true;
    return SendChunk{emit_off_, 0, true};
  }
  return std::nullopt;
}

void SendBuf::ack(uint64_t offset, size_t len, bool fin) {
  const uint64_t frame_end = offset + len;
  if (fin && fin_off_ && frame_end == *fin_off_) fin_acked_ = true;
  const uint64_t end = std::min(frame_end, emit_off_);
  if (offset < end) {
    acked_.insert(offset, end);
    lost_.remove(offset, end);
  }
  advance_ack();
}

void SendBuf::advance_ack() {
  if (acked_.empty() || acked_.begin()->start > ack_off_) return;
  const uint64_t new_ack = std::max(ack_off_, acked_.begin()->end);
  acked_.remove_until(new_ack - 1);
  lost_.remove_until(new_ack - 1);
  head_ += static_cast<size_t>(new_ack - ack_off_);
  ack_off_ = new_ack;
  compact();
}

void SendBuf::retransmit(uint64_t offset, size_t len, bool fin) {
  const uint64_t frame_end = offset + len;
  if (fin && fin_off_ && frame_end == *fin_off_ && !fin_acked_) fin_sent_ = false;
  const uint64_t start = std::max(offset, ack_off_);
  const uint64_t end = std::min(frame_end, emit_off_);
  if (start >= end) return;
  // Mark only the parts not acknowledged since the frame was sent.
  uint64_t pos = start;
  auto it = std::lower_bound(acked_.begin(), acked_.end(), start,
                             [](const Range& r, uint64_t v) { return r.end <= v; });
  for (; pos < end && it != acked_.end() && it->start < end; ++it) {
    if (it->start > pos) lost_.insert(pos, it->start);
    pos = std::max(pos, it->end);
  }
  if (pos < end) lost_.insert(pos, end);
}

void SendBuf::compact() {
  if (head_ == data_.size()) {
    data_.clear();
    head_ = 0;
  } else if (head_ >= kCompactThreshold && head_ * 2 >= data_.size()) {
    const size_t keep = data_.size() - head_;
    std::memmove(data_.data(), data_.data() + head_, keep);
    data_.resize(keep);
    head_ = 0;
  }
}

SendResetResult SendBuf::reset() {
  const SendResetResult r{emit_off_, off_ - emit_off_};
  fin_off_ = emit_off_;
  off_ = emit_off_;
  ack_off_ = emit_off_;
  data_.clear();
  head_ = 0;
  acked_.clear();
  lost_.clear();
  fin_sent_ = true;
  fin_acked_ = true;
  return r;
}

Result<SendResetResult> SendBuf::stop(uint64_t error_code) {
  if (error_) return fail(Error::Done);
  const SendResetResult r = reset();
  error_ = error_code;
  return r;
}

Result<SendResetResult> SendBuf::shutdown() {
  if (shutdown_) return fail(Error::Done);
  shutdown_ = true;
  return reset();
}

}  // namespace cq::stream
