// AWS-LC backed implementation of cq/crypto/crypto.h. This is the only
// translation unit that includes OpenSSL-style headers.

#include <openssl/aead.h>
#include <openssl/aes.h>
#include <openssl/chacha.h>
#include <openssl/crypto.h>
#include <openssl/digest.h>
#include <openssl/hkdf.h>
#include <openssl/mem.h>
#include <openssl/rand.h>

#include <cstring>

#include "cq/crypto/crypto.h"

namespace cq::crypto {

namespace {

const EVP_MD* md(Hash h) noexcept { return h == Hash::Sha384 ? EVP_sha384() : EVP_sha256(); }

const EVP_AEAD* aead(Algorithm a) noexcept {
  switch (a) {
    case Algorithm::Aes128Gcm: return EVP_aead_aes_128_gcm();
    case Algorithm::Aes256Gcm: return EVP_aead_aes_256_gcm();
    case Algorithm::ChaCha20Poly1305: return EVP_aead_chacha20_poly1305();
  }
  return nullptr;
}

void make_nonce(const std::array<uint8_t, kNonceLen>& iv, uint64_t pn, uint8_t out[kNonceLen]) noexcept {
  std::memcpy(out, iv.data(), kNonceLen);
  for (size_t i = 0; i < 8; ++i) out[kNonceLen - 1 - i] ^= static_cast<uint8_t>(pn >> (8 * i));
}

}  // namespace

// ---- Secret -----------------------------------------------------------------

Secret::Secret(const Secret& o) noexcept : buf_(o.buf_), len_(o.len_) {}
Secret& Secret::operator=(const Secret& o) noexcept {
  if (this != &o) {
    buf_ = o.buf_;
    len_ = o.len_;
  }
  return *this;
}
Secret::~Secret() { OPENSSL_cleanse(buf_.data(), buf_.size()); }

Result<Secret> Secret::from(Bytes b) noexcept {
  if (b.size() > kMaxSecretLen) return fail(Error::CryptoFail);
  Secret s;
  std::memcpy(s.buf_.data(), b.data(), b.size());
  s.len_ = static_cast<uint8_t>(b.size());
  return s;
}

MutBytes Secret::resize(size_t n) noexcept {
  if (n > kMaxSecretLen) n = kMaxSecretLen;
  len_ = static_cast<uint8_t>(n);
  return MutBytes(buf_.data(), n);
}

const char* provider_name() noexcept { return "aws-lc " AWSLC_VERSION_NUMBER_STRING; }

// ---- HKDF -------------------------------------------------------------------

Status hkdf_extract(Hash h, Bytes salt, Bytes ikm, Secret& out) noexcept {
  MutBytes dst = out.resize(hash_len(h));
  size_t len = 0;
  if (!HKDF_extract(dst.data(), &len, md(h), ikm.data(), ikm.size(), salt.data(), salt.size()) ||
      len != dst.size())
    return fail(Error::CryptoFail);
  return {};
}

Status hkdf_expand_label(Hash h, Bytes secret, std::string_view label, Bytes context, MutBytes out) noexcept {
  // struct { uint16 length; opaque label<7..255>; opaque context<0..255>; }
  static constexpr std::string_view kPrefix = "tls13 ";
  const size_t label_len = kPrefix.size() + label.size();
  if (label_len > 255 || context.size() > 255 || out.size() > 0xffff) return fail(Error::CryptoFail);
  uint8_t info[2 + 1 + 255 + 1 + 255];
  size_t n = 0;
  info[n++] = static_cast<uint8_t>(out.size() >> 8);
  info[n++] = static_cast<uint8_t>(out.size());
  info[n++] = static_cast<uint8_t>(label_len);
  std::memcpy(info + n, kPrefix.data(), kPrefix.size());
  n += kPrefix.size();
  std::memcpy(info + n, label.data(), label.size());
  n += label.size();
  info[n++] = static_cast<uint8_t>(context.size());
  if (!context.empty()) std::memcpy(info + n, context.data(), context.size());
  n += context.size();
  if (!HKDF_expand(out.data(), out.size(), md(h), secret.data(), secret.size(), info, n))
    return fail(Error::CryptoFail);
  return {};
}

// ---- PacketKey --------------------------------------------------------------

struct PacketKey::Impl {
  Algorithm alg;
  EVP_AEAD_CTX ctx;
  std::array<uint8_t, kNonceLen> iv;
  ~Impl() {
    EVP_AEAD_CTX_cleanup(&ctx);
    OPENSSL_cleanse(iv.data(), iv.size());
  }
};

PacketKey::PacketKey(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
PacketKey::PacketKey(PacketKey&&) noexcept = default;
PacketKey& PacketKey::operator=(PacketKey&&) noexcept = default;
PacketKey::~PacketKey() = default;

Result<PacketKey> PacketKey::create(Algorithm a, Bytes key, Bytes iv) noexcept {
  if (key.size() != key_len(a) || iv.size() != kNonceLen) return fail(Error::CryptoFail);
  auto impl = std::unique_ptr<Impl>(new (std::nothrow) Impl);
  if (!impl) return fail(Error::CryptoFail);
  EVP_AEAD_CTX_zero(&impl->ctx);
  impl->alg = a;
  std::memcpy(impl->iv.data(), iv.data(), kNonceLen);
  if (!EVP_AEAD_CTX_init(&impl->ctx, aead(a), key.data(), key.size(), kTagLen, nullptr))
    return fail(Error::CryptoFail);
  return PacketKey(std::move(impl));
}

Algorithm PacketKey::algorithm() const noexcept { return impl_->alg; }

Status PacketKey::seal_in_place(uint64_t pn, Bytes aad, MutBytes payload, MutBytes tag) const noexcept {
  if (tag.size() < kTagLen) return fail(Error::BufferTooShort);
  uint8_t nonce[kNonceLen];
  make_nonce(impl_->iv, pn, nonce);
  size_t tag_len = 0;
  if (!EVP_AEAD_CTX_seal_scatter(&impl_->ctx, payload.data(), tag.data(), &tag_len, kTagLen, nonce, kNonceLen,
                                 payload.data(), payload.size(), nullptr, 0, aad.data(), aad.size()) ||
      tag_len != kTagLen)
    return fail(Error::CryptoFail);
  return {};
}

Result<MutBytes> PacketKey::open_in_place(uint64_t pn, Bytes aad, MutBytes ct) const noexcept {
  if (ct.size() < kTagLen) return fail(Error::CryptoFail);
  uint8_t nonce[kNonceLen];
  make_nonce(impl_->iv, pn, nonce);
  const size_t len = ct.size() - kTagLen;
  if (!EVP_AEAD_CTX_open_gather(&impl_->ctx, ct.data(), nonce, kNonceLen, ct.data(), len, ct.data() + len,
                                kTagLen, aad.data(), aad.size()))
    return fail(Error::CryptoFail);
  return ct.first(len);
}

// ---- HeaderProtectionKey ----------------------------------------------------

struct HeaderProtectionKey::Impl {
  Algorithm alg;
  AES_KEY aes;
  std::array<uint8_t, 32> chacha_key;
  ~Impl() {
    OPENSSL_cleanse(&aes, sizeof(aes));
    OPENSSL_cleanse(chacha_key.data(), chacha_key.size());
  }
};

HeaderProtectionKey::HeaderProtectionKey(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
HeaderProtectionKey::HeaderProtectionKey(HeaderProtectionKey&&) noexcept = default;
HeaderProtectionKey& HeaderProtectionKey::operator=(HeaderProtectionKey&&) noexcept = default;
HeaderProtectionKey::~HeaderProtectionKey() = default;

Result<HeaderProtectionKey> HeaderProtectionKey::create(Algorithm a, Bytes key) noexcept {
  if (key.size() != key_len(a)) return fail(Error::CryptoFail);
  auto impl = std::unique_ptr<Impl>(new (std::nothrow) Impl{});
  if (!impl) return fail(Error::CryptoFail);
  impl->alg = a;
  if (a == Algorithm::ChaCha20Poly1305) {
    std::memcpy(impl->chacha_key.data(), key.data(), 32);
  } else if (AES_set_encrypt_key(key.data(), static_cast<unsigned>(key.size() * 8), &impl->aes) != 0) {
    return fail(Error::CryptoFail);
  }
  return HeaderProtectionKey(std::move(impl));
}

Result<std::array<uint8_t, kHpMaskLen>> HeaderProtectionKey::mask(Bytes sample) const noexcept {
  if (sample.size() != 16) return fail(Error::BufferTooShort);
  std::array<uint8_t, kHpMaskLen> out{};
  if (impl_->alg == Algorithm::ChaCha20Poly1305) {
    // RFC 9001 section 5.4.4: counter = sample[0..4] (little endian),
    // nonce = sample[4..16], mask = ChaCha20(zeros[5]).
    const uint32_t counter = static_cast<uint32_t>(sample[0]) | (static_cast<uint32_t>(sample[1]) << 8) |
                             (static_cast<uint32_t>(sample[2]) << 16) | (static_cast<uint32_t>(sample[3]) << 24);
    static constexpr uint8_t kZeros[kHpMaskLen] = {};
    CRYPTO_chacha_20(out.data(), kZeros, kHpMaskLen, impl_->chacha_key.data(), sample.data() + 4, counter);
  } else {
    uint8_t block[16];
    AES_encrypt(sample.data(), block, &impl_->aes);
    std::memcpy(out.data(), block, kHpMaskLen);
  }
  return out;
}

// ---- Misc -------------------------------------------------------------------

Status random_bytes(MutBytes out) noexcept {
  if (!RAND_bytes(out.data(), out.size())) return fail(Error::CryptoFail);
  return {};
}

bool constant_time_equal(Bytes a, Bytes b) noexcept {
  return a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

void secure_zero(MutBytes b) noexcept { OPENSSL_cleanse(b.data(), b.size()); }

}  // namespace cq::crypto
