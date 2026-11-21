#pragma once

// TLS 1.3 client handshake for QUIC (full 1-RTT handshake, X25519). Port of
// the dart_quiche client driver (`tls_driver.dart`).

#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "cq/crypto/signature.h"
#include "cq/tls/key_schedule.h"
#include "cq/tls/session.h"

namespace cq::tls {

// Validates the server certificate chain (DER, leaf first) for
// `server_name`. Called before CertificateVerify is checked; return an alert
// such as BadCertificate to reject. There is deliberately no default: a
// client must choose its trust policy.
using CertificateVerifier =
    std::function<TlsStatus(std::span<const std::vector<uint8_t>> chain, std::string_view server_name)>;

struct ClientConfig {
  std::string server_name;
  std::vector<std::string> alpn;  // preference order; at least one
  std::vector<uint16_t> cipher_suites{suite::kAes128GcmSha256, suite::kAes256GcmSha384,
                                      suite::kChaCha20Poly1305Sha256};
  CertificateVerifier verifier;
};

class TlsClient final : public Session {
 public:
  // `config` must outlive the session.
  TlsClient(const ClientConfig& config, std::vector<uint8_t> local_tp, RandomSource rng = {}) noexcept
      : Session(rng, std::move(local_tp)), config_(config) {}

  // Queues the ClientHello at the Initial level. Fails with InternalError if
  // the configuration has no verifier or no ALPN.
  TlsStatus start();

  const std::vector<std::vector<uint8_t>>& peer_certificates() const noexcept { return peer_chain_; }

 private:
  enum class State : uint8_t {
    Idle,
    WaitServerHello,
    WaitEncryptedExtensions,
    WaitCertificate,
    WaitCertificateVerify,
    WaitFinished,
    Done,
  };

  TlsStatus handle(Level level, const HandshakeMessage& msg) override;
  TlsStatus on_server_hello(const HandshakeMessage& msg);
  TlsStatus on_encrypted_extensions(const HandshakeMessage& msg);
  TlsStatus on_certificate(const HandshakeMessage& msg);
  TlsStatus on_certificate_verify(const HandshakeMessage& msg);
  TlsStatus on_finished(const HandshakeMessage& msg);
  Bytes transcript(std::array<uint8_t, crypto::kMaxSecretLen>& buf) const noexcept;

  const ClientConfig& config_;
  State state_ = State::Idle;
  crypto::Secret x25519_private_;
  std::vector<uint8_t> client_hello_;  // hashed once the suite is known
  std::optional<crypto::TranscriptHash> transcript_;
  std::optional<KeySchedule> schedule_;
  crypto::Secret client_hs_;
  crypto::Secret server_hs_;
  std::vector<std::vector<uint8_t>> peer_chain_;
};

}  // namespace cq::tls
