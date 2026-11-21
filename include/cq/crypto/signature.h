#pragma once

// TLS 1.3 signatures (RFC 8446 section 4.2.3) and the minimal X.509 support
// the handshake needs. Implemented over the provider in
// src/crypto/awslc_signature.cpp.

#include <cstdint>
#include <memory>
#include <string_view>
#include <vector>

#include "cq/bytes.h"

namespace cq::crypto {

enum class SignatureScheme : uint16_t {
  EcdsaSecp256r1Sha256 = 0x0403,
  EcdsaSecp384r1Sha384 = 0x0503,
  RsaPssRsaeSha256 = 0x0804,
  RsaPssRsaeSha384 = 0x0805,
  RsaPssRsaeSha512 = 0x0806,
};

// True for the schemes above; other code points are not used by cpp-quiche.
bool is_supported_scheme(uint16_t scheme) noexcept;

class SigningKey {
 public:
  // PKCS#8, or a traditional RSA/EC private key, DER encoded.
  static Result<SigningKey> from_der(Bytes der) noexcept;
  static Result<SigningKey> generate_ecdsa_p256() noexcept;

  SigningKey(SigningKey&&) noexcept;
  SigningKey& operator=(SigningKey&&) noexcept;
  ~SigningKey();

  bool supports(SignatureScheme s) const noexcept;
  Status sign(SignatureScheme s, Bytes message, std::vector<uint8_t>& signature) const;

  // Self-signed certificate (DER) for `common_name`, also listed as a DNS
  // subjectAltName. For tests and development servers only.
  Result<std::vector<uint8_t>> self_signed_certificate(std::string_view common_name, uint32_t valid_days) const;

 private:
  struct Impl;
  explicit SigningKey(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

class VerifyKey {
 public:
  // Public key from the subjectPublicKeyInfo of a DER X.509 certificate. The
  // certificate itself is not validated here.
  static Result<VerifyKey> from_certificate(Bytes cert_der) noexcept;

  VerifyKey(VerifyKey&&) noexcept;
  VerifyKey& operator=(VerifyKey&&) noexcept;
  ~VerifyKey();

  bool supports(SignatureScheme s) const noexcept;
  // CryptoFail if the signature does not verify.
  Status verify(SignatureScheme s, Bytes message, Bytes signature) const noexcept;

 private:
  struct Impl;
  explicit VerifyKey(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace cq::crypto
