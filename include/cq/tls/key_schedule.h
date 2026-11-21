#pragma once

// TLS 1.3 key schedule (RFC 8446 section 7.1). Port of the secret derivation
// in dart_quiche `handshake_keys.dart`.

#include <string_view>

#include "cq/bytes.h"
#include "cq/crypto/crypto.h"

namespace cq::tls {

using crypto::Secret;

// Derive-Secret(secret, label, transcript_hash).
Status derive_secret(crypto::Hash h, Bytes secret, std::string_view label, Bytes transcript_hash,
                     Secret& out) noexcept;

// Walks early -> handshake -> master secret. Each stage's secret is kept only
// until the next stage is entered.
class KeySchedule {
 public:
  explicit KeySchedule(crypto::Hash h) noexcept : hash_(h) {}

  crypto::Hash hash() const noexcept { return hash_; }
  const Secret& secret() const noexcept { return current_; }

  // Early secret = HKDF-Extract(0, PSK), with PSK = zeros when empty.
  Status start(Bytes psk = {}) noexcept;
  // Handshake secret = HKDF-Extract(Derive-Secret(early, "derived", ""), ECDHE).
  Status enter_handshake(Bytes shared_secret) noexcept;
  // Master secret = HKDF-Extract(Derive-Secret(handshake, "derived", ""), 0).
  Status enter_master() noexcept;

  // Derive-Secret on the current stage secret.
  Status derive(std::string_view label, Bytes transcript_hash, Secret& out) const noexcept;

 private:
  Status advance(Bytes ikm) noexcept;

  crypto::Hash hash_;
  Secret current_;
};

// verify_data = HMAC(Expand-Label(base_key, "finished", "", Hash.length),
//                    transcript_hash). `out.size()` must be hash_len(h).
Status finished_verify_data(crypto::Hash h, Bytes base_key, Bytes transcript_hash, MutBytes out) noexcept;

// PSK for a ticket: Expand-Label(resumption_master, "resumption", nonce).
Status resumption_psk(crypto::Hash h, Bytes resumption_master, Bytes ticket_nonce, Secret& out) noexcept;

}  // namespace cq::tls
