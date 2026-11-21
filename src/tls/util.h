#pragma once

// Helpers shared by the TLS session implementations (not installed).

#include <algorithm>
#include <array>
#include <span>
#include <string_view>

#include "cq/crypto/signature.h"
#include "cq/tls/alert.h"

namespace cq::tls::detail {

inline Bytes as_bytes(std::string_view s) noexcept {
  return Bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

inline bool equal(Bytes a, std::string_view b) noexcept {
  return a.size() == b.size() && std::equal(a.begin(), a.end(), as_bytes(b).begin());
}

template <class C, class T>
bool contains(const C& c, const T& v) noexcept {
  return std::find(std::begin(c), std::end(c), v) != std::end(c);
}

// Signature schemes in preference order; also the client's offer.
inline constexpr std::array<uint16_t, 5> kSignatureSchemes{0x0403, 0x0804, 0x0503, 0x0805, 0x0806};

#define CQ_TLS_INTERNAL(expr) CQ_CHECK(::cq::tls::lift((expr), ::cq::tls::Alert::InternalError))

}  // namespace cq::tls::detail
