#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

#include "cq/error.h"

namespace cq {

using Bytes = std::span<const uint8_t>;
using MutBytes = std::span<uint8_t>;

inline constexpr uint64_t kMaxVarint = (uint64_t{1} << 62) - 1;

// Encoded size of a QUIC variable-length integer, or 0 if `v` is too large.
constexpr size_t varint_len(uint64_t v) noexcept {
  if (v <= 63) return 1;
  if (v <= 16383) return 2;
  if (v <= 1073741823) return 4;
  if (v <= kMaxVarint) return 8;
  return 0;
}

// Encoded size implied by the two high bits of the first varint byte.
constexpr size_t varint_parse_len(uint8_t first) noexcept { return size_t{1} << (first >> 6); }

// Non-owning big-endian cursor over input bytes (port of dart_quiche `Octets`
// in read mode). Never copies; returned spans alias the input.
class Reader {
 public:
  constexpr explicit Reader(Bytes buf) noexcept : buf_(buf) {}

  constexpr size_t offset() const noexcept { return off_; }
  constexpr size_t remaining() const noexcept { return buf_.size() - off_; }
  constexpr Bytes rest() const noexcept { return buf_.subspan(off_); }
  constexpr Bytes buffer() const noexcept { return buf_; }

  Result<uint8_t> peek_u8() const noexcept {
    if (remaining() < 1) return fail(Error::BufferTooShort);
    return buf_[off_];
  }
  Result<uint8_t> u8() noexcept {
    if (remaining() < 1) return fail(Error::BufferTooShort);
    return buf_[off_++];
  }
  Result<uint16_t> u16() noexcept { return uint_n<uint16_t>(2); }
  Result<uint32_t> u24() noexcept { return uint_n<uint32_t>(3); }
  Result<uint32_t> u32() noexcept { return uint_n<uint32_t>(4); }
  Result<uint64_t> u64() noexcept { return uint_n<uint64_t>(8); }

  Result<uint64_t> varint() noexcept {
    if (remaining() < 1) return fail(Error::BufferTooShort);
    const size_t len = varint_parse_len(buf_[off_]);
    if (remaining() < len) return fail(Error::BufferTooShort);
    uint64_t v = buf_[off_] & 0x3f;
    for (size_t i = 1; i < len; ++i) v = (v << 8) | buf_[off_ + i];
    off_ += len;
    return v;
  }

  Result<Bytes> bytes(size_t n) noexcept {
    if (remaining() < n) return fail(Error::BufferTooShort);
    Bytes out = buf_.subspan(off_, n);
    off_ += n;
    return out;
  }
  Result<Bytes> bytes_u8_len() noexcept {
    CQ_TRY(auto n, u8());
    return bytes(n);
  }
  Result<Bytes> bytes_varint_len() noexcept {
    CQ_TRY(auto n, varint());
    if (n > remaining()) return fail(Error::BufferTooShort);
    return bytes(static_cast<size_t>(n));
  }
  Status skip(size_t n) noexcept {
    if (remaining() < n) return fail(Error::BufferTooShort);
    off_ += n;
    return {};
  }

 private:
  template <class T>
  Result<T> uint_n(size_t n) noexcept {
    if (remaining() < n) return fail(Error::BufferTooShort);
    T v = 0;
    for (size_t i = 0; i < n; ++i) v = static_cast<T>((v << 8) | buf_[off_ + i]);
    off_ += n;
    return v;
  }

  Bytes buf_;
  size_t off_ = 0;
};

// Non-owning big-endian writer into caller-provided storage.
class Writer {
 public:
  constexpr explicit Writer(MutBytes buf) noexcept : buf_(buf) {}

  constexpr size_t offset() const noexcept { return off_; }
  constexpr size_t remaining() const noexcept { return buf_.size() - off_; }
  constexpr MutBytes written() const noexcept { return buf_.first(off_); }
  constexpr MutBytes buffer() const noexcept { return buf_; }

  Status u8(uint8_t v) noexcept {
    if (remaining() < 1) return fail(Error::BufferTooShort);
    buf_[off_++] = v;
    return {};
  }
  Status u16(uint16_t v) noexcept { return uint_n(v, 2); }
  Status u24(uint32_t v) noexcept { return uint_n(v, 3); }
  Status u32(uint32_t v) noexcept { return uint_n(v, 4); }
  Status u64(uint64_t v) noexcept { return uint_n(v, 8); }

  Status varint(uint64_t v) noexcept {
    const size_t len = varint_len(v);
    if (len == 0) return fail(Error::InvalidVarint);
    return varint_with_len(v, len);
  }

  // Encodes `v` using exactly `len` bytes (1, 2, 4 or 8).
  Status varint_with_len(uint64_t v, size_t len) noexcept {
    uint8_t prefix;
    switch (len) {
      case 1: prefix = 0x00; break;
      case 2: prefix = 0x40; break;
      case 4: prefix = 0x80; break;
      case 8: prefix = 0xc0; break;
      default: return fail(Error::InvalidVarint);
    }
    if (len < 8 && v >= (uint64_t{1} << (8 * len - 2))) return fail(Error::InvalidVarint);
    if (v > kMaxVarint) return fail(Error::InvalidVarint);
    CQ_CHECK(uint_n(v, len));
    buf_[off_ - len] |= prefix;
    return {};
  }

  Status bytes(Bytes v) noexcept {
    if (remaining() < v.size()) return fail(Error::BufferTooShort);
    if (!v.empty()) std::memcpy(buf_.data() + off_, v.data(), v.size());
    off_ += v.size();
    return {};
  }
  Status zeros(size_t n) noexcept {
    if (remaining() < n) return fail(Error::BufferTooShort);
    std::memset(buf_.data() + off_, 0, n);
    off_ += n;
    return {};
  }
  // Advances past `n` bytes the caller already filled through buffer().
  Status skip(size_t n) noexcept {
    if (remaining() < n) return fail(Error::BufferTooShort);
    off_ += n;
    return {};
  }

 private:
  Status uint_n(uint64_t v, size_t n) noexcept {
    if (remaining() < n) return fail(Error::BufferTooShort);
    for (size_t i = 0; i < n; ++i) buf_[off_ + i] = static_cast<uint8_t>(v >> (8 * (n - 1 - i)));
    off_ += n;
    return {};
  }

  MutBytes buf_;
  size_t off_ = 0;
};

}  // namespace cq
