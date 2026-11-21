#pragma once

// Narrow cryptographic provider interface. Every primitive is implemented by
// the vetted backend (AWS-LC) in src/crypto/awslc_provider.cpp; nothing in
// cpp-quiche implements cryptographic arithmetic itself.

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string_view>

#include "cq/bytes.h"

namespace cq::crypto {

enum class Algorithm : uint8_t { Aes128Gcm, Aes256Gcm, ChaCha20Poly1305 };
enum class Hash : uint8_t { Sha256, Sha384 };

inline constexpr size_t kTagLen = 16;
inline constexpr size_t kNonceLen = 12;
inline constexpr size_t kMaxKeyLen = 32;
inline constexpr size_t kMaxSecretLen = 48;
inline constexpr size_t kHpMaskLen = 5;

constexpr size_t key_len(Algorithm a) noexcept { return a == Algorithm::Aes128Gcm ? 16 : 32; }
constexpr Hash hash_of(Algorithm a) noexcept { return a == Algorithm::Aes256Gcm ? Hash::Sha384 : Hash::Sha256; }
constexpr size_t hash_len(Hash h) noexcept { return h == Hash::Sha384 ? 48 : 32; }

// Fixed-capacity secret that is zeroized on destruction.
class Secret {
 public:
  Secret() noexcept = default;
  Secret(const Secret& o) noexcept;
  Secret& operator=(const Secret& o) noexcept;
  ~Secret();

  static Result<Secret> from(Bytes b) noexcept;
  Bytes bytes() const noexcept { return Bytes(buf_.data(), len_); }
  MutBytes resize(size_t n) noexcept;  // n <= kMaxSecretLen
  size_t size() const noexcept { return len_; }

 private:
  std::array<uint8_t, kMaxSecretLen> buf_{};
  uint8_t len_ = 0;
};

const char* provider_name() noexcept;

Status hkdf_extract(Hash h, Bytes salt, Bytes ikm, Secret& out) noexcept;
// TLS 1.3 HKDF-Expand-Label (RFC 8446 section 7.1); "tls13 " is prepended.
Status hkdf_expand_label(Hash h, Bytes secret, std::string_view label, Bytes context, MutBytes out) noexcept;

// AEAD packet key with its static IV (RFC 9001 section 5.3). The cipher key
// schedule is computed once at construction.
class PacketKey {
 public:
  static Result<PacketKey> create(Algorithm a, Bytes key, Bytes iv) noexcept;
  PacketKey(PacketKey&&) noexcept;
  PacketKey& operator=(PacketKey&&) noexcept;
  ~PacketKey();

  Algorithm algorithm() const noexcept;
  // Encrypts `payload` in place and writes the 16-byte tag to `tag`.
  Status seal_in_place(uint64_t pn, Bytes aad, MutBytes payload, MutBytes tag) const noexcept;
  // Authenticates and decrypts `ciphertext_and_tag` in place; returns the
  // plaintext prefix. Error::CryptoFail on authentication failure.
  Result<MutBytes> open_in_place(uint64_t pn, Bytes aad, MutBytes ciphertext_and_tag) const noexcept;

 private:
  struct Impl;
  explicit PacketKey(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

// Header-protection key (RFC 9001 section 5.4).
class HeaderProtectionKey {
 public:
  static Result<HeaderProtectionKey> create(Algorithm a, Bytes key) noexcept;
  HeaderProtectionKey(HeaderProtectionKey&&) noexcept;
  HeaderProtectionKey& operator=(HeaderProtectionKey&&) noexcept;
  ~HeaderProtectionKey();

  // `sample` must be 16 bytes.
  Result<std::array<uint8_t, kHpMaskLen>> mask(Bytes sample) const noexcept;

 private:
  struct Impl;
  explicit HeaderProtectionKey(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

Status random_bytes(MutBytes out) noexcept;
bool constant_time_equal(Bytes a, Bytes b) noexcept;
void secure_zero(MutBytes b) noexcept;

// ---- Hashing ------------------------------------------------------------------

// `out.size()` must equal hash_len(h).
Status digest(Hash h, Bytes in, MutBytes out) noexcept;
Status hmac(Hash h, Bytes key, Bytes data, MutBytes out) noexcept;

// Running TLS transcript hash. Trivially copyable (the provider state lives in
// inline storage), so snapshots are cheap and cannot fail.
class TranscriptHash {
 public:
  explicit TranscriptHash(Hash h) noexcept;
  Hash hash() const noexcept { return hash_; }
  size_t size() const noexcept { return hash_len(hash_); }
  void update(Bytes b) noexcept;
  // Digest of everything added so far; the running state is unchanged.
  // `out.size()` must be at least size(); returns the digest prefix.
  MutBytes current(MutBytes out) const noexcept;

 private:
  Hash hash_;
  alignas(8) std::array<uint8_t, 256> state_{};
};

// ---- X25519 (RFC 7748) ----------------------------------------------------------

inline constexpr size_t kX25519Len = 32;
using X25519Public = std::array<uint8_t, kX25519Len>;

Status x25519_keygen(Secret& private_key, X25519Public& public_key) noexcept;
// Public key for an existing private key (deterministic tests).
Status x25519_public(Bytes private_key, X25519Public& public_key) noexcept;
// Fails with CryptoFail for a low-order peer key (all-zero shared secret).
Status x25519(Bytes private_key, Bytes peer_public, Secret& shared) noexcept;

}  // namespace cq::crypto
