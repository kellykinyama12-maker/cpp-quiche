#include "cq/stream/recv_buf.h"

#include <algorithm>
#include <cstring>

namespace cq::stream {

namespace {

constexpr size_t kCompactThreshold = 4096;

}  // namespace

RecvBuf::RecvBuf(uint64_t max_data, uint64_t max_window)
    : fc_(max_data, std::min(max_data, kDefaultStreamWindow), max_window),
      // One spare slot so an over-limit insert is detected instead of evicting.
      received_(kMaxFragments + 1) {}

uint64_t RecvBuf::contiguous_end() const noexcept {
  if (received_.empty()) return off_;
  const Range& first = *received_.begin();
  return first.start <= off_ ? std::max(first.end, off_) : off_;
}

bool RecvBuf::ready() const noexcept {
  if (error_) return !reset_reported_;
  if (contiguous_end() > off_) return true;
  return is_fin() && !fin_reported_;
}

Result<uint64_t> RecvBuf::write(uint64_t offset, Bytes data, bool fin) {
  if (offset > kMaxVarint || data.size() > kMaxVarint - offset) return fail(Error::FlowControl);
  const uint64_t end = offset + data.size();
  if (end > fc_.max_data()) return fail(Error::FlowControl);
  if (fin_off_) {
    if (end > *fin_off_) return fail(Error::FinalSize);
    if (fin && *fin_off_ != end) return fail(Error::FinalSize);
  }
  if (fin && end < len_) return fail(Error::FinalSize);
  if (fin_off_ && data.empty()) return uint64_t{0};
  if (fin) fin_off_ = end;

  const uint64_t grown = end > len_ ? end - len_ : 0;
  len_ = std::max(len_, end);
  if (drain_) {
    off_ = len_;
    return grown;
  }
  if (data.empty()) return grown;
  if (end <= off_) return grown;

  const uint64_t start = std::max(offset, off_);
  if (end - off_ > kMaxBufferedSpan) return fail(Error::ExcessiveLoad);
  const size_t rel_end = head_ + static_cast<size_t>(end - off_);
  if (buf_.size() < rel_end) buf_.resize(rel_end);

  // Copy only the gaps: bytes already received stay as first written.
  auto copy = [&](uint64_t from, uint64_t to) {
    std::memcpy(buf_.data() + head_ + (from - off_), data.data() + (from - offset), static_cast<size_t>(to - from));
  };
  uint64_t pos = start;
  auto it = std::lower_bound(received_.begin(), received_.end(), start,
                             [](const Range& r, uint64_t v) { return r.end <= v; });
  for (; pos < end && it != received_.end() && it->start < end; ++it) {
    if (it->start > pos) copy(pos, it->start);
    pos = std::max(pos, it->end);
  }
  if (pos < end) copy(pos, end);

  received_.insert(start, end);
  if (received_.size() > kMaxFragments) return fail(Error::ExcessiveLoad);
  return grown;
}

Result<ReadResult> RecvBuf::read(MutBytes out) {
  if (!ready()) return fail(Error::Done);
  if (error_) {
    reset_reported_ = true;
    return fail(Error::StreamReset);
  }
  const uint64_t available = contiguous_end() - off_;
  const size_t n = static_cast<size_t>(std::min<uint64_t>(available, out.size()));
  if (n != 0) {
    std::memcpy(out.data(), buf_.data() + head_, n);
    head_ += n;
    off_ += n;
    fc_.add_consumed(n);
    received_.remove_until(off_ - 1);
    compact();
  }
  const bool fin = is_fin();
  if (fin) fin_reported_ = true;
  return ReadResult{n, fin};
}

void RecvBuf::compact() {
  if (head_ == buf_.size()) {
    buf_.clear();
    head_ = 0;
  } else if (head_ >= kCompactThreshold && head_ * 2 >= buf_.size()) {
    const size_t keep = buf_.size() - head_;
    std::memmove(buf_.data(), buf_.data() + head_, keep);
    buf_.resize(keep);
    head_ = 0;
  }
}

Result<RecvResetResult> RecvBuf::reset(uint64_t error_code, uint64_t final_size) {
  if (fin_off_ && *fin_off_ != final_size) return fail(Error::FinalSize);
  if (final_size < len_) return fail(Error::FinalSize);
  if (final_size > fc_.max_data()) return fail(Error::FlowControl);
  if (error_) return RecvResetResult{};

  const RecvResetResult r{final_size - len_, final_size - off_};
  error_ = error_code;
  off_ = final_size;
  len_ = final_size;
  fin_off_ = final_size;
  buf_.clear();
  head_ = 0;
  received_.clear();
  return r;
}

Result<uint64_t> RecvBuf::shutdown() {
  if (drain_) return fail(Error::Done);
  drain_ = true;
  buf_.clear();
  head_ = 0;
  received_.clear();
  const uint64_t unread = len_ - off_;
  off_ = len_;
  return unread;
}

}  // namespace cq::stream
