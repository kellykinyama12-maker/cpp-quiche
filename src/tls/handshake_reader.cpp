#include "cq/tls/handshake_reader.h"

#include <algorithm>
#include <cstring>

namespace cq::tls {

void HandshakeReader::compact() {
  if (read_ == 0) return;
  buf_.erase(buf_.begin(), buf_.begin() + static_cast<std::ptrdiff_t>(read_));
  base_ += read_;
  contiguous_ -= read_;
  read_ = 0;
}

Status HandshakeReader::add(uint64_t offset, Bytes data) {
  compact();
  if (data.empty()) return {};
  if (offset > kMaxVarint || data.size() > kMaxVarint - offset) return fail(Error::InvalidFrame);
  uint64_t start = offset;
  const uint64_t end = offset + data.size();
  const uint64_t have = base_ + contiguous_;
  if (end <= have) return {};  // entirely duplicate
  if (start < have) {
    data = data.subspan(static_cast<size_t>(have - start));
    start = have;
  }
  if (end - base_ > max_buffered_) return fail(Error::CryptoBufferExceeded);

  const size_t rel = static_cast<size_t>(start - base_);
  const size_t rel_end = static_cast<size_t>(end - base_);
  if (buf_.size() < rel_end) buf_.resize(rel_end);
  std::memcpy(buf_.data() + rel, data.data(), data.size());

  if (start == have) {
    contiguous_ = rel_end;
  } else {
    pending_.insert(start, end);
  }
  // Absorb buffered ranges that are now contiguous.
  while (!pending_.empty()) {
    const Range r = *pending_.begin();
    if (r.start > base_ + contiguous_) break;
    contiguous_ = std::max(contiguous_, static_cast<size_t>(r.end - base_));
    pending_.remove_until(r.end - 1);
  }
  return {};
}

Result<std::optional<HandshakeMessage>> HandshakeReader::next() {
  compact();
  const size_t avail = contiguous_ - read_;
  if (avail < kHeaderLen) return std::optional<HandshakeMessage>{};
  const uint8_t* p = buf_.data() + read_;
  const size_t len = (size_t{p[1]} << 16) | (size_t{p[2]} << 8) | p[3];
  if (len > max_message_) return fail(Error::CryptoBufferExceeded);
  if (avail < kHeaderLen + len) return std::optional<HandshakeMessage>{};
  HandshakeMessage m{static_cast<HandshakeType>(p[0]), Bytes(p + kHeaderLen, len), Bytes(p, kHeaderLen + len)};
  read_ += kHeaderLen + len;
  return std::optional<HandshakeMessage>(m);
}

}  // namespace cq::tls
