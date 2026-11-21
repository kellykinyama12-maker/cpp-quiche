#pragma once

#include <cstdint>
#include <expected>

#include "cq/error.h"

namespace cq::tls {

// TLS alert descriptions (RFC 8446 section 6). QUIC carries them as
// CRYPTO_ERROR 0x0100 + alert in CONNECTION_CLOSE (RFC 9001 section 4.8).
enum class Alert : uint8_t {
  UnexpectedMessage = 10,
  BadRecordMac = 20,
  HandshakeFailure = 40,
  BadCertificate = 42,
  UnsupportedCertificate = 43,
  CertificateExpired = 45,
  CertificateUnknown = 46,
  IllegalParameter = 47,
  DecodeError = 50,
  DecryptError = 51,
  ProtocolVersion = 70,
  InternalError = 80,
  MissingExtension = 109,
  UnsupportedExtension = 110,
  UnrecognizedName = 112,
  NoApplicationProtocol = 120,
};

const char* to_string(Alert a) noexcept;
constexpr uint64_t crypto_error_code(Alert a) noexcept { return 0x0100 + static_cast<uint8_t>(a); }

template <class T>
using TlsResult = std::expected<T, Alert>;
using TlsStatus = std::expected<void, Alert>;

inline std::unexpected<Alert> alert(Alert a) noexcept { return std::unexpected(a); }

// Converts a provider or codec Result into a TlsResult with the given alert.
template <class T>
TlsResult<T> lift(Result<T> r, Alert on_error) noexcept {
  if (!r) return std::unexpected(on_error);
  return std::move(*r);
}
inline TlsStatus lift(Status r, Alert on_error) noexcept {
  if (!r) return std::unexpected(on_error);
  return {};
}

}  // namespace cq::tls
