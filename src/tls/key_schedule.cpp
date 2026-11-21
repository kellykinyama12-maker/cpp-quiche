#include "cq/tls/key_schedule.h"

#include <array>

namespace cq::tls {

namespace {

// Hash of the empty string, used as the context for the "derived" step.
Status empty_hash(crypto::Hash h, std::array<uint8_t, crypto::kMaxSecretLen>& buf, Bytes& out) noexcept {
  const size_t n = crypto::hash_len(h);
  CQ_CHECK(crypto::digest(h, {}, MutBytes(buf.data(), n)));
  out = Bytes(buf.data(), n);
  return {};
}

}  // namespace

Status derive_secret(crypto::Hash h, Bytes secret, std::string_view label, Bytes transcript_hash,
                     Secret& out) noexcept {
  return crypto::hkdf_expand_label(h, secret, label, transcript_hash, out.resize(crypto::hash_len(h)));
}

Status KeySchedule::start(Bytes psk) noexcept {
  const std::array<uint8_t, crypto::kMaxSecretLen> zeros{};
  const Bytes ikm = psk.empty() ? Bytes(zeros.data(), crypto::hash_len(hash_)) : psk;
  return crypto::hkdf_extract(hash_, Bytes(zeros.data(), crypto::hash_len(hash_)), ikm, current_);
}

Status KeySchedule::advance(Bytes ikm) noexcept {
  std::array<uint8_t, crypto::kMaxSecretLen> eh{};
  Bytes empty;
  CQ_CHECK(empty_hash(hash_, eh, empty));
  Secret salt;
  CQ_CHECK(derive_secret(hash_, current_.bytes(), "derived", empty, salt));
  return crypto::hkdf_extract(hash_, salt.bytes(), ikm, current_);
}

Status KeySchedule::enter_handshake(Bytes shared_secret) noexcept { return advance(shared_secret); }

Status KeySchedule::enter_master() noexcept {
  const std::array<uint8_t, crypto::kMaxSecretLen> zeros{};
  return advance(Bytes(zeros.data(), crypto::hash_len(hash_)));
}

Status KeySchedule::derive(std::string_view label, Bytes transcript_hash, Secret& out) const noexcept {
  return derive_secret(hash_, current_.bytes(), label, transcript_hash, out);
}

Status finished_verify_data(crypto::Hash h, Bytes base_key, Bytes transcript_hash, MutBytes out) noexcept {
  Secret finished_key;
  CQ_CHECK(crypto::hkdf_expand_label(h, base_key, "finished", {}, finished_key.resize(crypto::hash_len(h))));
  return crypto::hmac(h, finished_key.bytes(), transcript_hash, out);
}

Status resumption_psk(crypto::Hash h, Bytes resumption_master, Bytes ticket_nonce, Secret& out) noexcept {
  return crypto::hkdf_expand_label(h, resumption_master, "resumption", ticket_nonce,
                                   out.resize(crypto::hash_len(h)));
}

}  // namespace cq::tls
