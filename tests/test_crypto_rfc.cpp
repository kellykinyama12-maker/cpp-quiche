#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>

#include "cq/crypto/packet_protection.h"
#include "test_util.h"
#include "vectors/rfc_packet_vectors.inc"

using namespace cq;
using namespace cq::crypto;
using cq::test::hex;
using cq::test::to_hex;

namespace {

const auto kDcid = hex("8394c8f03e515708");

struct VersionVectors {
  uint32_t version;
  std::string_view client_key, client_iv, client_hp;
  std::string_view server_key, server_iv, server_hp;
  std::string_view client_crypto_frame, client_header, client_protected;
  std::string_view server_payload, server_header, server_protected;
  std::string_view retry;
};

const VersionVectors kV1{
    kVersion1,
    "1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2",
    "cf3a5331653c364c88f0f379b6067e37", "0ac1493ca1905853b0bba03e", "c206b8d9b9f0f37644430b490eeaa314",
    test::rfc::v1_client_crypto_frame, test::rfc::v1_client_header, test::rfc::v1_client_protected,
    test::rfc::v1_server_payload, test::rfc::v1_server_header, test::rfc::v1_server_protected,
    test::rfc::v1_retry,
};

const VersionVectors kV2{
    kVersion2,
    "8b1a0bc121284290a29e0971b5cd045d", "91f73e2351d8fa91660e909f", "45b95e15235d6f45a6b19cbcb0294ba9",
    "82db637861d55e1d011f19ea71d5d2a7", "dd13c276499c0249d3310652", "edf6d05c83121201b436e16877593c3a",
    test::rfc::v2_client_crypto_frame, test::rfc::v2_client_header, test::rfc::v2_client_protected,
    test::rfc::v2_server_payload, test::rfc::v2_server_header, test::rfc::v2_server_protected,
    test::rfc::v2_retry,
};

std::string key_hex(const KeyMaterial& m) { return to_hex(Bytes(m.key.data(), m.key_size())); }
std::string hp_hex(const KeyMaterial& m) { return to_hex(Bytes(m.hp.data(), m.key_size())); }

// Protects header||payload with `keys` and compares against `expected`, then
// removes protection again and checks the plaintext.
void check_protect_and_open(const VersionVectors& v, std::string_view header_hex, std::vector<uint8_t> payload,
                            std::string_view expected_hex, uint64_t pn, bool from_server) {
  const auto header = hex(header_hex);
  const auto expected = hex(expected_hex);
  const size_t pn_len = (header[0] & 0x03) + 1;

  auto sender = derive_initial_keys(v.version, kDcid, from_server);
  auto receiver = derive_initial_keys(v.version, kDcid, !from_server);
  REQUIRE(sender);
  REQUIRE(receiver);

  std::vector<uint8_t> buf(header);
  buf.insert(buf.end(), payload.begin(), payload.end());
  buf.resize(buf.size() + kTagLen);
  auto n = protect_packet(buf, header.size(), pn_len, pn, payload.size(), sender->seal.packet, sender->seal.hp);
  REQUIRE(n);
  REQUIRE(*n == expected.size());
  CHECK(to_hex(buf) == to_hex(expected));

  auto hdr = wire::parse_header(buf, 0);
  REQUIRE(hdr);
  REQUIRE(unprotect_header(buf, *hdr, receiver->open.hp, pn == 0 ? 0 : pn - 1));
  CHECK(hdr->pkt_num == pn);
  CHECK(hdr->pkt_num_len == pn_len);
  CHECK(to_hex(Bytes(buf.data(), header.size())) == to_hex(header));
  auto plain = open_payload(buf, *hdr, receiver->open.packet);
  REQUIRE(plain);
  CHECK(to_hex(*plain) == to_hex(payload));
}

void check_version(const VersionVectors& v) {
  SECTION("initial key material") {
    auto s = initial_secrets(v.version, kDcid);
    REQUIRE(s);
    auto c = derive_key_material(Algorithm::Aes128Gcm, v.version, s->client.bytes());
    auto sv = derive_key_material(Algorithm::Aes128Gcm, v.version, s->server.bytes());
    REQUIRE(c);
    REQUIRE(sv);
    CHECK(key_hex(*c) == v.client_key);
    CHECK(to_hex(c->iv) == v.client_iv);
    CHECK(hp_hex(*c) == v.client_hp);
    CHECK(key_hex(*sv) == v.server_key);
    CHECK(to_hex(sv->iv) == v.server_iv);
    CHECK(hp_hex(*sv) == v.server_hp);
  }

  SECTION("client Initial (appendix A.2)") {
    auto payload = hex(v.client_crypto_frame);
    payload.resize(1162, 0x00);  // PADDING to a 1200-byte datagram
    check_protect_and_open(v, v.client_header, payload, v.client_protected, 2, /*from_server=*/false);
  }

  SECTION("server Initial (appendix A.3)") {
    check_protect_and_open(v, v.server_header, hex(v.server_payload), v.server_protected, 1, /*from_server=*/true);
  }

  SECTION("Retry (appendix A.4)") {
    const auto retry = hex(v.retry);
    CHECK(verify_retry(v.version, kDcid, retry));

    auto tampered = retry;
    tampered[tampered.size() - 1] ^= 0x01;
    CHECK(verify_retry(v.version, kDcid, tampered).error() == Error::CryptoFail);
    CHECK(verify_retry(v.version, hex("0102030405060708"), retry).error() == Error::CryptoFail);

    auto hdr = wire::parse_header(retry, 0);
    REQUIRE(hdr);
    std::vector<uint8_t> out(128);
    auto n = write_retry(v.version, hdr->dcid.bytes(), hdr->scid.bytes(), kDcid, hdr->token, out);
    REQUIRE(n);
    out.resize(*n);
    CHECK(verify_retry(v.version, kDcid, out));
    // The RFC sample sets the four unused first-byte bits; we write zeros.
    CHECK((out[0] & 0xf0) == (retry[0] & 0xf0));
    CHECK(to_hex(Bytes(out).subspan(1, out.size() - 17)) == to_hex(Bytes(retry).subspan(1, retry.size() - 17)));
  }

  SECTION("tampered packets fail authentication") {
    auto pkt = hex(v.client_protected);
    pkt[pkt.size() - 20] ^= 0x80;
    auto keys = derive_initial_keys(v.version, kDcid, /*is_server=*/true);
    REQUIRE(keys);
    auto hdr = wire::parse_header(pkt, 0);
    REQUIRE(hdr);
    REQUIRE(unprotect_header(pkt, *hdr, keys->open.hp, 0));
    CHECK(open_payload(pkt, *hdr, keys->open.packet).error() == Error::CryptoFail);
  }
}

}  // namespace

TEST_CASE("RFC 9001 appendix A: QUIC v1 Initial and Retry", "[crypto][rfc9001]") {
  SECTION("initial secrets (appendix A.1)") {
    auto s = initial_secrets(kVersion1, kDcid);
    REQUIRE(s);
    CHECK(to_hex(s->client.bytes()) == "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea");
    CHECK(to_hex(s->server.bytes()) == "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b");
  }
  check_version(kV1);
}

TEST_CASE("RFC 9369 appendix A: QUIC v2 Initial and Retry", "[crypto][rfc9369]") {
  check_version(kV2);
}

TEST_CASE("HKDF extract produces the RFC 9369 v2 initial secret", "[crypto][rfc9369]") {
  static constexpr uint8_t kSaltV2[] = {0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
                                        0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9};
  Secret s;
  REQUIRE(hkdf_extract(Hash::Sha256, kSaltV2, kDcid, s));
  CHECK(to_hex(s.bytes()) == "2062e8b3cd8d52092614b8071d0aa1fb7c2e3ac193f78b280e72d8f5751f6aba");
}

TEST_CASE("ChaCha20-Poly1305 short header packet (appendix A.5)", "[crypto][rfc9001][rfc9369]") {
  const auto secret = hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
  const uint64_t pn = 654360564;

  struct Case {
    uint32_t version;
    std::string_view key, iv, hp, ku, packet;
  };
  const Case cases[] = {
      {kVersion1, "c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8", "e0459b3474bdd0e44a41c144",
       "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4",
       "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9",
       "4cfe4189655e5cd55c41f69080575d7999c25a5bfb"},
      {kVersion2, "3bfcddd72bcf02541d7fa0dd1f5f9eeea817e09a6963a0e6c7df0f9a1bab90f2", "a6b5bc6ab7dafce30ffff5dd",
       "d659760d2ba434a226fd37b35c69e2da8211d10c4f12538787d65645d5d1b8e2",
       "c69374c49e3d2a9466fa689e49d476db5d0dfbc87d32ceeaa6343fd0ae4c7d88",
       "5558b1c60ae7b6b932bc27d786f4bc2bb20f2162ba"},
  };

  for (const auto& c : cases) {
    CAPTURE(c.version);
    auto m = derive_key_material(Algorithm::ChaCha20Poly1305, c.version, secret);
    REQUIRE(m);
    CHECK(key_hex(*m) == c.key);
    CHECK(to_hex(m->iv) == c.iv);
    CHECK(hp_hex(*m) == c.hp);
    auto ku = next_secret(Algorithm::ChaCha20Poly1305, c.version, secret);
    REQUIRE(ku);
    CHECK(to_hex(ku->bytes()) == c.ku);

    auto keys = DirectionalKeys::from(*m);
    REQUIRE(keys);
    auto buf = hex("4200bff401");
    buf.resize(buf.size() + kTagLen);
    auto n = protect_packet(buf, 4, 3, pn, 1, keys->packet, keys->hp);
    REQUIRE(n);
    CHECK(to_hex(buf) == c.packet);

    auto hdr = wire::parse_header(buf, 0);
    REQUIRE(hdr);
    REQUIRE(unprotect_header(buf, *hdr, keys->hp, pn - 1));
    CHECK(hdr->pkt_num == pn);
    CHECK(hdr->pkt_num_len == 3);
    CHECK(!hdr->key_phase);
    auto plain = open_payload(buf, *hdr, keys->packet);
    REQUIRE(plain);
    CHECK(to_hex(*plain) == "01");
  }
}

TEST_CASE("unsupported versions have no Initial keys", "[crypto]") {
  CHECK(initial_secrets(0xff00001d, kDcid).error() == Error::InvalidVersion);
  CHECK(derive_initial_keys(0x0a0a0a0a, kDcid, true).error() == Error::InvalidVersion);
}

TEST_CASE("header protection needs a full sample", "[crypto]") {
  auto keys = derive_initial_keys(kVersion1, kDcid, true);
  REQUIRE(keys);
  auto pkt = hex("4000000001aabbcc");
  auto hdr = wire::parse_header(pkt, 0);
  REQUIRE(hdr);
  CHECK(unprotect_header(pkt, *hdr, keys->open.hp, 0).error() == Error::InvalidPacket);
}
