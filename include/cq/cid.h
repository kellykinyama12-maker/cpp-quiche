#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>

#include "cq/bytes.h"

namespace cq {

inline constexpr size_t kMaxCidLen = 20;

inline constexpr uint32_t kVersion1 = 0x00000001;
inline constexpr uint32_t kVersion2 = 0x6b3343cf;  // RFC 9369

constexpr bool version_is_supported(uint32_t v) noexcept { return v == kVersion1 || v == kVersion2; }
// RFC 9000 section 15: versions of the form 0x?a?a?a?a are reserved for greasing.
constexpr bool version_is_grease(uint32_t v) noexcept { return (v & 0x0f0f0f0f) == 0x0a0a0a0a; }

// Connection ID stored inline (no allocation), at most 20 bytes.
class ConnectionId {
 public:
  constexpr ConnectionId() noexcept = default;

  static Result<ConnectionId> from(Bytes b) noexcept {
    if (b.size() > kMaxCidLen) return fail(Error::InvalidPacket);
    ConnectionId c;
    std::copy(b.begin(), b.end(), c.bytes_.begin());
    c.len_ = static_cast<uint8_t>(b.size());
    return c;
  }

  constexpr size_t size() const noexcept { return len_; }
  constexpr bool empty() const noexcept { return len_ == 0; }
  constexpr Bytes bytes() const noexcept { return Bytes(bytes_.data(), len_); }

  friend constexpr bool operator==(const ConnectionId& a, const ConnectionId& b) noexcept {
    return a.len_ == b.len_ && std::equal(a.bytes_.begin(), a.bytes_.begin() + a.len_, b.bytes_.begin());
  }

 private:
  std::array<uint8_t, kMaxCidLen> bytes_{};
  uint8_t len_ = 0;
};

}  // namespace cq
