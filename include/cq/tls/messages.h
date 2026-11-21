#pragma once

// TLS 1.3 handshake message codecs (RFC 8446 section 4), restricted to what a
// QUIC endpoint uses (RFC 9001). Port of dart_quiche `_pdq/handshake/*`.
//
// Parsers take the message body (after the 4-byte handshake header) and
// return views that alias it. Writers append a complete message, header
// included, to a byte vector.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "cq/bytes.h"
#include "cq/crypto/crypto.h"
#include "cq/tls/alert.h"

namespace cq::tls {

enum class HandshakeType : uint8_t {
  ClientHello = 1,
  ServerHello = 2,
  NewSessionTicket = 4,
  EndOfEarlyData = 5,
  EncryptedExtensions = 8,
  Certificate = 11,
  CertificateRequest = 13,
  CertificateVerify = 15,
  Finished = 20,
  KeyUpdate = 24,
  MessageHash = 254,
};

namespace ext {
inline constexpr uint16_t kServerName = 0;
inline constexpr uint16_t kSupportedGroups = 10;
inline constexpr uint16_t kSignatureAlgorithms = 13;
inline constexpr uint16_t kAlpn = 16;
inline constexpr uint16_t kPreSharedKey = 41;
inline constexpr uint16_t kEarlyData = 42;
inline constexpr uint16_t kSupportedVersions = 43;
inline constexpr uint16_t kCookie = 44;
inline constexpr uint16_t kPskKeyExchangeModes = 45;
inline constexpr uint16_t kKeyShare = 51;
inline constexpr uint16_t kQuicTransportParameters = 57;
}  // namespace ext

namespace suite {
inline constexpr uint16_t kAes128GcmSha256 = 0x1301;
inline constexpr uint16_t kAes256GcmSha384 = 0x1302;
inline constexpr uint16_t kChaCha20Poly1305Sha256 = 0x1303;
}  // namespace suite

namespace group {
inline constexpr uint16_t kSecp256r1 = 0x0017;
inline constexpr uint16_t kX25519 = 0x001d;
}  // namespace group

inline constexpr uint16_t kLegacyVersion = 0x0303;
inline constexpr uint16_t kTls13 = 0x0304;
inline constexpr size_t kRandomLen = 32;
inline constexpr size_t kHeaderLen = 4;

// AEAD for a TLS 1.3 cipher suite, or nullopt if unsupported.
std::optional<crypto::Algorithm> suite_algorithm(uint16_t cipher_suite) noexcept;

// SHA-256("HelloRetryRequest"), the ServerHello.random of an HRR.
extern const std::array<uint8_t, kRandomLen> kHelloRetryRequestRandom;

struct KeyShareEntry {
  uint16_t group = 0;
  Bytes key_exchange;
};

struct PskIdentity {
  Bytes identity;
  uint32_t obfuscated_ticket_age = 0;
};

struct PreSharedKeyOffer {
  std::vector<PskIdentity> identities;
  std::vector<Bytes> binders;
  // Offset of the binders list length field within the ClientHello body; the
  // binder transcript covers the message up to this point.
  size_t binders_offset = 0;
};

struct ClientHello {
  uint16_t legacy_version = 0;
  Bytes random;
  Bytes legacy_session_id;
  std::vector<uint16_t> cipher_suites;
  std::vector<uint16_t> supported_versions;  // empty when the extension is absent
  std::vector<uint16_t> supported_groups;
  std::vector<uint16_t> signature_algorithms;
  std::vector<uint8_t> psk_key_exchange_modes;
  std::optional<std::vector<KeyShareEntry>> key_shares;
  std::optional<std::vector<Bytes>> alpn;
  std::optional<Bytes> server_name;  // first host_name entry
  std::optional<Bytes> quic_transport_parameters;
  std::optional<Bytes> cookie;
  std::optional<PreSharedKeyOffer> pre_shared_key;
  bool early_data = false;
};

struct ServerHello {
  Bytes random;
  Bytes legacy_session_id_echo;
  uint16_t cipher_suite = 0;
  uint16_t selected_version = 0;
  bool is_hello_retry_request = false;
  std::optional<KeyShareEntry> key_share;     // ServerHello
  std::optional<uint16_t> selected_group;     // HelloRetryRequest
  std::optional<uint16_t> selected_identity;  // pre_shared_key
  std::optional<Bytes> cookie;
};

struct EncryptedExtensions {
  std::optional<Bytes> alpn;
  std::optional<Bytes> quic_transport_parameters;
  bool early_data = false;
  bool server_name_acknowledged = false;
};

struct CertificateEntry {
  Bytes cert_data;
  Bytes extensions;
};

struct Certificate {
  Bytes request_context;
  std::vector<CertificateEntry> entries;
};

struct CertificateVerify {
  uint16_t scheme = 0;
  Bytes signature;
};

TlsResult<ClientHello> parse_client_hello(Bytes body);
TlsResult<ServerHello> parse_server_hello(Bytes body);
TlsResult<EncryptedExtensions> parse_encrypted_extensions(Bytes body);
TlsResult<Certificate> parse_certificate(Bytes body);
TlsResult<CertificateVerify> parse_certificate_verify(Bytes body);

struct ClientHelloParams {
  Bytes random;
  std::span<const uint16_t> cipher_suites;
  std::span<const uint16_t> supported_groups;
  std::span<const uint16_t> signature_algorithms;
  std::span<const KeyShareEntry> key_shares;
  std::span<const Bytes> alpn;
  std::optional<Bytes> server_name;
  std::optional<Bytes> quic_transport_parameters;
};

struct ServerHelloParams {
  Bytes random;
  Bytes legacy_session_id_echo;
  uint16_t cipher_suite = 0;
  KeyShareEntry key_share;
};

struct EncryptedExtensionsParams {
  std::optional<Bytes> alpn;
  std::optional<Bytes> quic_transport_parameters;
  bool early_data = false;
  bool server_name_acknowledged = false;
};

void write_client_hello(std::vector<uint8_t>& out, const ClientHelloParams& p);
void write_server_hello(std::vector<uint8_t>& out, const ServerHelloParams& p);
void write_encrypted_extensions(std::vector<uint8_t>& out, const EncryptedExtensionsParams& p);
void write_certificate(std::vector<uint8_t>& out, std::span<const std::vector<uint8_t>> chain);
void write_certificate_verify(std::vector<uint8_t>& out, uint16_t scheme, Bytes signature);
void write_finished(std::vector<uint8_t>& out, Bytes verify_data);

// Content signed in CertificateVerify (RFC 8446 section 4.4.3).
std::vector<uint8_t> certificate_verify_input(bool server, Bytes transcript_hash);

}  // namespace cq::tls
