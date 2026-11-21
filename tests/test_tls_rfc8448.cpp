// RFC 8448 section 3 (Simple 1-RTT Handshake): the TLS 1.3 codecs, key
// schedule, Finished and CertificateVerify, checked byte for byte against the
// published trace.

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>

#include "cq/crypto/crypto.h"
#include "cq/crypto/signature.h"
#include "cq/tls/key_schedule.h"
#include "cq/tls/messages.h"
#include "test_util.h"
#include "vectors/rfc8448_vectors.inc"

using namespace cq;
using namespace cq::tls;
namespace v = cq::test::rfc8448;
using cq::test::hex;
using cq::test::to_hex;

namespace {

Bytes body_of(const std::vector<uint8_t>& msg) { return Bytes(msg).subspan(kHeaderLen); }

std::string transcript_hex(std::initializer_list<const std::vector<uint8_t>*> msgs) {
  crypto::TranscriptHash t(crypto::Hash::Sha256);
  for (const auto* m : msgs) t.update(*m);
  std::array<uint8_t, crypto::kMaxSecretLen> buf{};
  return to_hex(t.current(buf));
}

std::vector<uint8_t> transcript(std::initializer_list<const std::vector<uint8_t>*> msgs) {
  return hex(transcript_hex(msgs));
}

struct Trace {
  std::vector<uint8_t> ch = hex(v::client_hello);
  std::vector<uint8_t> sh = hex(v::server_hello);
  std::vector<uint8_t> ee = hex(v::encrypted_extensions);
  std::vector<uint8_t> cert = hex(v::certificate);
  std::vector<uint8_t> cv = hex(v::certificate_verify);
  std::vector<uint8_t> sfin = hex(v::server_finished);
  std::vector<uint8_t> cfin = hex(v::client_finished);
};

}  // namespace

TEST_CASE("RFC 8448: X25519 key pairs and shared secret") {
  crypto::X25519Public pub{};
  REQUIRE(crypto::x25519_public(hex(v::client_x25519_private), pub));
  CHECK(to_hex(pub) == v::client_x25519_public);
  REQUIRE(crypto::x25519_public(hex(v::server_x25519_private), pub));
  CHECK(to_hex(pub) == v::server_x25519_public);

  crypto::Secret a, b;
  REQUIRE(crypto::x25519(hex(v::client_x25519_private), hex(v::server_x25519_public), a));
  REQUIRE(crypto::x25519(hex(v::server_x25519_private), hex(v::client_x25519_public), b));
  CHECK(to_hex(a.bytes()) == to_hex(b.bytes()));

  // A low-order point gives an all-zero secret and must be rejected.
  const std::vector<uint8_t> zero(32, 0);
  CHECK_FALSE(crypto::x25519(hex(v::server_x25519_private), zero, a));
}

TEST_CASE("RFC 8448: ClientHello parses") {
  const Trace t;
  const auto ch = parse_client_hello(body_of(t.ch));
  REQUIRE(ch);
  CHECK(ch->legacy_version == kLegacyVersion);
  CHECK(ch->legacy_session_id.empty());
  CHECK(ch->cipher_suites == std::vector<uint16_t>{0x1301, 0x1303, 0x1302});
  CHECK(ch->supported_versions == std::vector<uint16_t>{kTls13});
  CHECK(ch->supported_groups.front() == group::kX25519);
  REQUIRE(ch->key_shares);
  REQUIRE(ch->key_shares->size() == 1);
  CHECK((*ch->key_shares)[0].group == group::kX25519);
  CHECK(to_hex((*ch->key_shares)[0].key_exchange) == v::client_x25519_public);
  REQUIRE(ch->server_name);
  CHECK(std::string(ch->server_name->begin(), ch->server_name->end()) == "server");
  CHECK(ch->psk_key_exchange_modes == std::vector<uint8_t>{1});
  CHECK(ch->signature_algorithms.size() == 15);
  CHECK_FALSE(ch->alpn);
  CHECK_FALSE(ch->quic_transport_parameters);
  CHECK_FALSE(ch->pre_shared_key);
}

TEST_CASE("RFC 8448: ServerHello is reproduced byte for byte") {
  const Trace t;
  const auto parsed = parse_server_hello(body_of(t.sh));
  REQUIRE(parsed);
  CHECK(parsed->cipher_suite == suite::kAes128GcmSha256);
  CHECK(parsed->selected_version == kTls13);
  CHECK_FALSE(parsed->is_hello_retry_request);
  REQUIRE(parsed->key_share);
  CHECK(to_hex(parsed->key_share->key_exchange) == v::server_x25519_public);

  const auto pub = hex(v::server_x25519_public);
  std::vector<uint8_t> out;
  write_server_hello(out, ServerHelloParams{parsed->random, {}, suite::kAes128GcmSha256,
                                            KeyShareEntry{group::kX25519, pub}});
  CHECK(to_hex(out) == v::server_hello);
}

TEST_CASE("RFC 8448: server handshake messages parse") {
  const Trace t;
  const auto ee = parse_encrypted_extensions(body_of(t.ee));
  REQUIRE(ee);
  CHECK(ee->server_name_acknowledged);
  CHECK_FALSE(ee->alpn);
  CHECK_FALSE(ee->early_data);

  const auto cert = parse_certificate(body_of(t.cert));
  REQUIRE(cert);
  CHECK(cert->request_context.empty());
  REQUIRE(cert->entries.size() == 1);
  CHECK(cert->entries[0].cert_data.size() == 432);

  const auto cv = parse_certificate_verify(body_of(t.cv));
  REQUIRE(cv);
  CHECK(cv->scheme == 0x0804);
  CHECK(cv->signature.size() == 128);
}

TEST_CASE("RFC 8448: key schedule") {
  const Trace t;
  KeySchedule ks(crypto::Hash::Sha256);
  REQUIRE(ks.start());
  CHECK(to_hex(ks.secret().bytes()) == v::early_secret);

  crypto::Secret shared;
  REQUIRE(crypto::x25519(hex(v::server_x25519_private), hex(v::client_x25519_public), shared));
  REQUIRE(ks.enter_handshake(shared.bytes()));
  CHECK(to_hex(ks.secret().bytes()) == v::handshake_secret);

  const auto th_sh = transcript({&t.ch, &t.sh});
  crypto::Secret c_hs, s_hs;
  REQUIRE(ks.derive("c hs traffic", th_sh, c_hs));
  REQUIRE(ks.derive("s hs traffic", th_sh, s_hs));
  CHECK(to_hex(c_hs.bytes()) == v::c_hs_traffic);
  CHECK(to_hex(s_hs.bytes()) == v::s_hs_traffic);

  // TLS record keys use the same HKDF-Expand-Label as QUIC's "quic key".
  std::array<uint8_t, 16> key{};
  std::array<uint8_t, 12> iv{};
  REQUIRE(crypto::hkdf_expand_label(crypto::Hash::Sha256, s_hs.bytes(), "key", {}, key));
  REQUIRE(crypto::hkdf_expand_label(crypto::Hash::Sha256, s_hs.bytes(), "iv", {}, iv));
  CHECK(to_hex(key) == v::server_hs_write_key);
  CHECK(to_hex(iv) == v::server_hs_write_iv);

  // Server Finished covers ClientHello..CertificateVerify.
  std::array<uint8_t, 32> vd{};
  REQUIRE(finished_verify_data(crypto::Hash::Sha256, s_hs.bytes(), transcript({&t.ch, &t.sh, &t.ee, &t.cert, &t.cv}),
                               vd));
  CHECK(to_hex(vd) == v::server_finished_verify_data);
  std::vector<uint8_t> fin;
  write_finished(fin, vd);
  CHECK(to_hex(fin) == v::server_finished);

  REQUIRE(ks.enter_master());
  CHECK(to_hex(ks.secret().bytes()) == v::master_secret);
  const auto th_sfin = transcript({&t.ch, &t.sh, &t.ee, &t.cert, &t.cv, &t.sfin});
  crypto::Secret c_ap, s_ap, exp;
  REQUIRE(ks.derive("c ap traffic", th_sfin, c_ap));
  REQUIRE(ks.derive("s ap traffic", th_sfin, s_ap));
  REQUIRE(ks.derive("exp master", th_sfin, exp));
  CHECK(to_hex(c_ap.bytes()) == v::c_ap_traffic);
  CHECK(to_hex(s_ap.bytes()) == v::s_ap_traffic);
  CHECK(to_hex(exp.bytes()) == v::exp_master);

  // Client Finished covers ClientHello..server Finished.
  REQUIRE(finished_verify_data(crypto::Hash::Sha256, c_hs.bytes(), th_sfin, vd));
  CHECK(to_hex(vd) == v::client_finished_verify_data);
  fin.clear();
  write_finished(fin, vd);
  CHECK(to_hex(fin) == v::client_finished);

  crypto::Secret res;
  REQUIRE(ks.derive("res master", transcript({&t.ch, &t.sh, &t.ee, &t.cert, &t.cv, &t.sfin, &t.cfin}), res));
  CHECK(to_hex(res.bytes()) == v::res_master);

  crypto::Secret psk;
  REQUIRE(resumption_psk(crypto::Hash::Sha256, res.bytes(), hex(v::ticket_nonce), psk));
  CHECK(to_hex(psk.bytes()) == v::resumption_psk);
}

TEST_CASE("RFC 8448: transcript snapshots do not disturb the running hash") {
  const Trace t;
  crypto::TranscriptHash h(crypto::Hash::Sha256);
  h.update(t.ch);
  std::array<uint8_t, crypto::kMaxSecretLen> a{}, b{};
  const std::string first = to_hex(h.current(a));
  CHECK(to_hex(h.current(b)) == first);
  const crypto::TranscriptHash copy = h;
  h.update(t.sh);
  CHECK(to_hex(copy.current(a)) == first);
  CHECK(to_hex(h.current(a)) == transcript_hex({&t.ch, &t.sh}));
}

TEST_CASE("RFC 8448: server CertificateVerify (RSA-PSS) verifies") {
  const Trace t;
  const auto cert = parse_certificate(body_of(t.cert));
  REQUIRE(cert);
  const auto key = crypto::VerifyKey::from_certificate(cert->entries[0].cert_data);
  REQUIRE(key);
  CHECK(key->supports(crypto::SignatureScheme::RsaPssRsaeSha256));
  CHECK_FALSE(key->supports(crypto::SignatureScheme::EcdsaSecp256r1Sha256));

  const auto cv = parse_certificate_verify(body_of(t.cv));
  REQUIRE(cv);
  const auto content = certificate_verify_input(true, transcript({&t.ch, &t.sh, &t.ee, &t.cert}));
  CHECK(key->verify(crypto::SignatureScheme::RsaPssRsaeSha256, content, cv->signature));

  // Client context string, wrong transcript, or a flipped bit must fail.
  const auto client_content = certificate_verify_input(false, transcript({&t.ch, &t.sh, &t.ee, &t.cert}));
  CHECK_FALSE(key->verify(crypto::SignatureScheme::RsaPssRsaeSha256, client_content, cv->signature));
  const auto wrong = certificate_verify_input(true, transcript({&t.ch, &t.sh, &t.ee}));
  CHECK_FALSE(key->verify(crypto::SignatureScheme::RsaPssRsaeSha256, wrong, cv->signature));
  std::vector<uint8_t> sig(cv->signature.begin(), cv->signature.end());
  sig[10] ^= 1;
  CHECK_FALSE(key->verify(crypto::SignatureScheme::RsaPssRsaeSha256, content, sig));
}
