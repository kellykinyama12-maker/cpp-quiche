#pragma once

// TLS 1.3 server handshake for QUIC (full 1-RTT handshake, X25519). Port of
// the dart_quiche server driver (`tls_driver.dart`), fixing defects D1, D6,
// D7 and D8 (docs/dart-quiche-defects.md).

#include <memory>
#include <string>
#include <vector>

#include "cq/crypto/signature.h"
#include "cq/tls/key_schedule.h"
#include "cq/tls/session.h"

namespace cq::tls {

struct ServerConfig {
  std::shared_ptr<const crypto::SigningKey> key;
  std::vector<std::vector<uint8_t>> certificate_chain;  // DER, leaf first
  std::vector<std::string> alpn;                        // server preference order
  std::vector<uint16_t> cipher_suites{suite::kAes128GcmSha256, suite::kAes256GcmSha384,
                                      suite::kChaCha20Poly1305Sha256};
};

class TlsServer final : public Session {
 public:
  // `config` must outlive the session. `local_tp` is the encoded
  // quic_transport_parameters extension body.
  TlsServer(const ServerConfig& config, std::vector<uint8_t> local_tp, RandomSource rng = {}) noexcept
      : Session(rng, std::move(local_tp)), config_(config) {}

  const std::string& server_name() const noexcept { return server_name_; }

 private:
  enum class State : uint8_t { WaitClientHello, WaitFinished, Done };

  TlsStatus handle(Level level, const HandshakeMessage& msg) override;
  TlsStatus on_client_hello(const HandshakeMessage& msg);
  TlsStatus on_finished(const HandshakeMessage& msg);
  Bytes transcript(std::array<uint8_t, crypto::kMaxSecretLen>& buf) const noexcept;

  const ServerConfig& config_;
  State state_ = State::WaitClientHello;
  std::optional<crypto::TranscriptHash> transcript_;
  std::optional<KeySchedule> schedule_;
  crypto::Secret client_hs_;
  std::string server_name_;
};

}  // namespace cq::tls
