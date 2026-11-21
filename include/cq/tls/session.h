#pragma once

// Sans-I/O TLS 1.3 session for QUIC (RFC 9001 section 4). The connection
// feeds CRYPTO frame data per encryption level and drains, in order:
// traffic secrets to install (take_secrets) and CRYPTO data to send
// (take_crypto). Port of dart_quiche `tls_driver.dart`/`tls_handshake.dart`.

#include <array>
#include <deque>
#include <optional>
#include <string>
#include <vector>

#include "cq/crypto/crypto.h"
#include "cq/tls/alert.h"
#include "cq/tls/handshake_reader.h"
#include "cq/tls/messages.h"

namespace cq::tls {

enum class Level : uint8_t { Initial = 0, Handshake = 1, OneRtt = 2 };
inline constexpr size_t kLevelCount = 3;

struct TrafficSecrets {
  Level level = Level::Initial;
  crypto::Algorithm algorithm = crypto::Algorithm::Aes128Gcm;
  crypto::Secret client;
  crypto::Secret server;
};

// Randomness source; null means the provider CSPRNG. Tests inject a
// deterministic source to reproduce RFC traces.
using RandomFn = void (*)(void* ctx, MutBytes out);
struct RandomSource {
  RandomFn fn = nullptr;
  void* ctx = nullptr;
};

class Session {
 public:
  virtual ~Session() = default;
  Session(const Session&) = delete;
  Session& operator=(const Session&) = delete;

  // CRYPTO frame data received at `level`. Returns Error::TlsAlert (see
  // alert()) or a transport error such as CryptoBufferExceeded.
  Status on_crypto(Level level, uint64_t offset, Bytes data);

  // Pending CRYPTO data to send at `level`; the internal buffer is cleared.
  std::vector<uint8_t> take_crypto(Level level);
  bool has_crypto(Level level) const noexcept { return !out_[index(level)].empty(); }
  // Next traffic secrets to install, oldest first.
  std::optional<TrafficSecrets> take_secrets();

  bool handshake_complete() const noexcept { return complete_; }
  std::optional<Alert> alert() const noexcept { return alert_; }
  uint16_t cipher_suite() const noexcept { return cipher_suite_; }
  const std::string& alpn() const noexcept { return alpn_; }
  // Peer quic_transport_parameters extension body, once received.
  const std::optional<std::vector<uint8_t>>& peer_transport_params() const noexcept { return peer_tp_; }
  // Exporter and resumption master secrets, once derived.
  const crypto::Secret& exporter_master_secret() const noexcept { return exporter_master_; }
  const crypto::Secret& resumption_master_secret() const noexcept { return resumption_master_; }

 protected:
  Session(RandomSource rng, std::vector<uint8_t> local_tp) noexcept
      : rng_(rng), local_tp_(std::move(local_tp)) {}

  virtual TlsStatus handle(Level level, const HandshakeMessage& msg) = 0;

  static constexpr size_t index(Level l) noexcept { return static_cast<size_t>(l); }
  void random(MutBytes out) const;
  // The reader at `level` must have no buffered data: handshake messages
  // may not span a key change (RFC 8446 section 5.1).
  TlsStatus require_key_change_boundary(Level level) const;
  void push_secrets(Level level, const crypto::Secret& client, const crypto::Secret& server);
  std::vector<uint8_t>& out(Level l) noexcept { return out_[index(l)]; }

  RandomSource rng_;
  std::vector<uint8_t> local_tp_;
  std::array<HandshakeReader, kLevelCount> readers_{};
  std::array<std::vector<uint8_t>, kLevelCount> out_{};
  std::deque<TrafficSecrets> secrets_;
  std::optional<Alert> alert_;
  bool complete_ = false;
  uint16_t cipher_suite_ = 0;
  crypto::Algorithm algorithm_ = crypto::Algorithm::Aes128Gcm;
  std::string alpn_;
  std::optional<std::vector<uint8_t>> peer_tp_;
  crypto::Secret exporter_master_;
  crypto::Secret resumption_master_;
};

}  // namespace cq::tls
