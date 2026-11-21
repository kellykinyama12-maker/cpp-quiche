// AWS-LC backed signatures and certificate helpers (cq/crypto/signature.h).

#include <openssl/bytestring.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <climits>
#include <string>

#include "cq/crypto/signature.h"

namespace cq::crypto {

namespace {

struct PkeyDeleter {
  void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDeleter>;

struct MdCtx {
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  ~MdCtx() { EVP_MD_CTX_free(ctx); }
};

const EVP_MD* scheme_md(SignatureScheme s) noexcept {
  switch (s) {
    case SignatureScheme::EcdsaSecp256r1Sha256:
    case SignatureScheme::RsaPssRsaeSha256: return EVP_sha256();
    case SignatureScheme::EcdsaSecp384r1Sha384:
    case SignatureScheme::RsaPssRsaeSha384: return EVP_sha384();
    case SignatureScheme::RsaPssRsaeSha512: return EVP_sha512();
  }
  return nullptr;
}

bool is_pss(SignatureScheme s) noexcept {
  return s == SignatureScheme::RsaPssRsaeSha256 || s == SignatureScheme::RsaPssRsaeSha384 ||
         s == SignatureScheme::RsaPssRsaeSha512;
}

int ec_curve(const EVP_PKEY* pkey) noexcept {
  const EC_KEY* ec = EVP_PKEY_get0_EC_KEY(pkey);
  return ec ? EC_GROUP_get_curve_name(EC_KEY_get0_group(ec)) : NID_undef;
}

// TLS 1.3 binds ECDSA schemes to a curve (RFC 8446 section 4.2.3) and RSA
// keys to the rsae PSS schemes.
bool key_supports(const EVP_PKEY* pkey, SignatureScheme s) noexcept {
  switch (EVP_PKEY_id(pkey)) {
    case EVP_PKEY_EC:
      if (s == SignatureScheme::EcdsaSecp256r1Sha256) return ec_curve(pkey) == NID_X9_62_prime256v1;
      if (s == SignatureScheme::EcdsaSecp384r1Sha384) return ec_curve(pkey) == NID_secp384r1;
      return false;
    case EVP_PKEY_RSA: return is_pss(s);
    default: return false;
  }
}

// Configures RSA-PSS with salt length equal to the digest length, as TLS 1.3
// requires (RFC 8446 section 4.2.3).
bool configure_pss(EVP_PKEY_CTX* pctx, SignatureScheme s) noexcept {
  if (!is_pss(s)) return true;
  return EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) == 1 &&
         EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, -1) == 1 && EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, scheme_md(s)) == 1;
}

}  // namespace

bool is_supported_scheme(uint16_t scheme) noexcept {
  switch (static_cast<SignatureScheme>(scheme)) {
    case SignatureScheme::EcdsaSecp256r1Sha256:
    case SignatureScheme::EcdsaSecp384r1Sha384:
    case SignatureScheme::RsaPssRsaeSha256:
    case SignatureScheme::RsaPssRsaeSha384:
    case SignatureScheme::RsaPssRsaeSha512: return true;
  }
  return false;
}

// ---- SigningKey -----------------------------------------------------------------

struct SigningKey::Impl {
  PkeyPtr pkey;
};

SigningKey::SigningKey(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
SigningKey::SigningKey(SigningKey&&) noexcept = default;
SigningKey& SigningKey::operator=(SigningKey&&) noexcept = default;
SigningKey::~SigningKey() = default;

Result<SigningKey> SigningKey::from_der(Bytes der) noexcept {
  if (der.size() > LONG_MAX) return fail(Error::CryptoFail);
  const uint8_t* p = der.data();
  PkeyPtr pkey(d2i_AutoPrivateKey(nullptr, &p, static_cast<long>(der.size())));
  if (!pkey || p != der.data() + der.size()) return fail(Error::CryptoFail);
  const int type = EVP_PKEY_id(pkey.get());
  if (type != EVP_PKEY_EC && type != EVP_PKEY_RSA) return fail(Error::CryptoFail);
  auto impl = std::unique_ptr<Impl>(new (std::nothrow) Impl{std::move(pkey)});
  if (!impl) return fail(Error::CryptoFail);
  return SigningKey(std::move(impl));
}

Result<SigningKey> SigningKey::generate_ecdsa_p256() noexcept {
  EC_KEY* ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
  if (!ec || !EC_KEY_generate_key(ec)) {
    EC_KEY_free(ec);
    return fail(Error::CryptoFail);
  }
  PkeyPtr pkey(EVP_PKEY_new());
  if (!pkey || !EVP_PKEY_assign_EC_KEY(pkey.get(), ec)) {
    EC_KEY_free(ec);
    return fail(Error::CryptoFail);
  }
  auto impl = std::unique_ptr<Impl>(new (std::nothrow) Impl{std::move(pkey)});
  if (!impl) return fail(Error::CryptoFail);
  return SigningKey(std::move(impl));
}

bool SigningKey::supports(SignatureScheme s) const noexcept { return key_supports(impl_->pkey.get(), s); }

Status SigningKey::sign(SignatureScheme s, Bytes message, std::vector<uint8_t>& signature) const {
  if (!supports(s)) return fail(Error::CryptoFail);
  MdCtx md;
  EVP_PKEY_CTX* pctx = nullptr;
  if (!md.ctx || !EVP_DigestSignInit(md.ctx, &pctx, scheme_md(s), nullptr, impl_->pkey.get()) ||
      !configure_pss(pctx, s))
    return fail(Error::CryptoFail);
  size_t len = 0;
  if (!EVP_DigestSign(md.ctx, nullptr, &len, message.data(), message.size())) return fail(Error::CryptoFail);
  signature.resize(len);
  if (!EVP_DigestSign(md.ctx, signature.data(), &len, message.data(), message.size()))
    return fail(Error::CryptoFail);
  signature.resize(len);
  return {};
}

Result<std::vector<uint8_t>> SigningKey::self_signed_certificate(std::string_view common_name,
                                                                 uint32_t valid_days) const {
  struct X509Deleter {
    void operator()(X509* x) const noexcept { X509_free(x); }
  };
  std::unique_ptr<X509, X509Deleter> x(X509_new());
  if (!x || !X509_set_version(x.get(), X509_VERSION_3)) return fail(Error::CryptoFail);

  uint64_t serial = 0;
  if (!RAND_bytes(reinterpret_cast<uint8_t*>(&serial), sizeof(serial))) return fail(Error::CryptoFail);
  serial &= 0x7fffffffffffffffULL;
  if (!ASN1_INTEGER_set_uint64(X509_get_serialNumber(x.get()), serial | 1)) return fail(Error::CryptoFail);

  if (!X509_gmtime_adj(X509_getm_notBefore(x.get()), -3600) ||
      !X509_gmtime_adj(X509_getm_notAfter(x.get()), static_cast<long>(valid_days) * 86400))
    return fail(Error::CryptoFail);

  const std::string cn(common_name);
  X509_NAME* name = X509_get_subject_name(x.get());
  if (!X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8, reinterpret_cast<const uint8_t*>(cn.data()),
                                  static_cast<ossl_ssize_t>(cn.size()), -1, 0) ||
      !X509_set_issuer_name(x.get(), name) || !X509_set_pubkey(x.get(), impl_->pkey.get()))
    return fail(Error::CryptoFail);

  GENERAL_NAMES* sans = sk_GENERAL_NAME_new_null();
  GENERAL_NAME* gen = GENERAL_NAME_new();
  ASN1_IA5STRING* dns = ASN1_IA5STRING_new();
  bool ok = sans && gen && dns && ASN1_STRING_set(dns, cn.data(), static_cast<ossl_ssize_t>(cn.size()));
  if (ok) {
    GENERAL_NAME_set0_value(gen, GEN_DNS, dns);
    dns = nullptr;
    ok = sk_GENERAL_NAME_push(sans, gen) != 0;
    if (ok) gen = nullptr;
  }
  ok = ok && X509_add1_ext_i2d(x.get(), NID_subject_alt_name, sans, 0, X509V3_ADD_DEFAULT) == 1;
  ASN1_IA5STRING_free(dns);
  GENERAL_NAME_free(gen);
  GENERAL_NAMES_free(sans);
  if (!ok) return fail(Error::CryptoFail);

  if (!X509_sign(x.get(), impl_->pkey.get(), EVP_sha256())) return fail(Error::CryptoFail);
  uint8_t* der = nullptr;
  const int len = i2d_X509(x.get(), &der);
  if (len <= 0) return fail(Error::CryptoFail);
  std::vector<uint8_t> out(der, der + len);
  OPENSSL_free(der);
  return out;
}

// ---- VerifyKey ------------------------------------------------------------------

struct VerifyKey::Impl {
  PkeyPtr pkey;
};

VerifyKey::VerifyKey(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
VerifyKey::VerifyKey(VerifyKey&&) noexcept = default;
VerifyKey& VerifyKey::operator=(VerifyKey&&) noexcept = default;
VerifyKey::~VerifyKey() = default;

Result<VerifyKey> VerifyKey::from_certificate(Bytes cert_der) noexcept {
  if (cert_der.size() > LONG_MAX) return fail(Error::CryptoFail);
  const uint8_t* p = cert_der.data();
  X509* x = d2i_X509(nullptr, &p, static_cast<long>(cert_der.size()));
  if (!x) return fail(Error::CryptoFail);
  const bool consumed = p == cert_der.data() + cert_der.size();
  PkeyPtr pkey(X509_get_pubkey(x));
  X509_free(x);
  if (!consumed || !pkey) return fail(Error::CryptoFail);
  auto impl = std::unique_ptr<Impl>(new (std::nothrow) Impl{std::move(pkey)});
  if (!impl) return fail(Error::CryptoFail);
  return VerifyKey(std::move(impl));
}

bool VerifyKey::supports(SignatureScheme s) const noexcept { return key_supports(impl_->pkey.get(), s); }

Status VerifyKey::verify(SignatureScheme s, Bytes message, Bytes signature) const noexcept {
  if (!supports(s)) return fail(Error::CryptoFail);
  MdCtx md;
  EVP_PKEY_CTX* pctx = nullptr;
  if (!md.ctx || !EVP_DigestVerifyInit(md.ctx, &pctx, scheme_md(s), nullptr, impl_->pkey.get()) ||
      !configure_pss(pctx, s))
    return fail(Error::CryptoFail);
  if (EVP_DigestVerify(md.ctx, signature.data(), signature.size(), message.data(), message.size()) != 1)
    return fail(Error::CryptoFail);
  return {};
}

}  // namespace cq::crypto
