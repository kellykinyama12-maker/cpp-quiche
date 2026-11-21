#include <catch2/catch_test_macros.hpp>

#include <array>
#include <vector>

#include "cq/wire/packet.h"
#include "test_util.h"
#include "vectors/rfc_packet_vectors.inc"

using namespace cq;
using namespace cq::wire;
using cq::test::hex;

TEST_CASE("decode_pkt_num matches RFC 9000 appendix A.3", "[packet]") {
  CHECK(decode_pkt_num(0xa82f30ea, 0x9b32, 2) == 0xa82f9b32);
  // Wraparound in both directions.
  CHECK(decode_pkt_num(0xff, 0x01, 1) == 0x101);
  CHECK(decode_pkt_num(0x101, 0xff, 1) == 0xff);
  CHECK(decode_pkt_num(0, 0, 1) == 0);
}

TEST_CASE("pkt_num_len matches RFC 9000 appendix A.2", "[packet]") {
  CHECK(pkt_num_len(0xac5c02, 0xabe8b3) == 2);
  CHECK(pkt_num_len(0xace8fe, 0xabe8b3) == 3);
  CHECK(pkt_num_len(0, 0) == 1);
  CHECK(pkt_num_len(uint64_t{1} << 40, 0) == 4);
}

TEST_CASE("encode_pkt_num writes the truncated number", "[packet]") {
  uint8_t buf[4];
  Writer w(buf);
  REQUIRE(encode_pkt_num(w, 0x12345678, 3));
  CHECK(test::to_hex(w.written()) == "345678");
  CHECK(encode_pkt_num(w, 1, 5).error() == Error::InvalidPacket);
}

TEST_CASE("parse_header reads the RFC 9001 client Initial", "[packet]") {
  const auto pkt = hex(test::rfc::v1_client_protected);
  auto h = parse_header(pkt, 0);
  REQUIRE(h);
  CHECK(h->type == PacketType::Initial);
  CHECK(h->version == kVersion1);
  CHECK(test::to_hex(h->dcid.bytes()) == "8394c8f03e515708");
  CHECK(h->scid.empty());
  CHECK(h->token.empty());
  CHECK(h->length == 0x049e);
  CHECK(h->pn_offset == 18);
  CHECK(h->pn_offset + h->length == pkt.size());
}

TEST_CASE("parse_header maps RFC 9369 v2 long header types", "[packet]") {
  const auto client = hex(test::rfc::v2_client_protected);
  auto h = parse_header(client, 0);
  REQUIRE(h);
  CHECK(h->type == PacketType::Initial);
  CHECK(h->version == kVersion2);

  const auto retry = hex(test::rfc::v2_retry);
  auto r = parse_header(retry, 0);
  REQUIRE(r);
  CHECK(r->type == PacketType::Retry);
  CHECK(test::to_hex(r->scid.bytes()) == "f067a5502a4262b5");
  CHECK(test::to_hex(r->token) == "746f6b656e");
}

TEST_CASE("write_header round-trips long and short headers", "[packet]") {
  const auto dcid = hex("0102030405060708");
  const auto scid = hex("a1a2a3a4");
  const auto token = hex("deadbeef");
  for (uint32_t version : {kVersion1, kVersion2}) {
    for (PacketType type : {PacketType::Initial, PacketType::Handshake, PacketType::ZeroRtt}) {
      Header h;
      h.type = type;
      h.version = version;
      h.dcid = *ConnectionId::from(dcid);
      h.scid = *ConnectionId::from(scid);
      if (type == PacketType::Initial) h.token = token;
      h.pkt_num_len = 2;

      std::array<uint8_t, 128> buf{};
      Writer w(buf);
      REQUIRE(write_header(w, h));
      const size_t hdr_len = w.offset();
      REQUIRE(w.varint(2 + 20));
      REQUIRE(w.zeros(22));

      auto p = parse_header(Bytes(buf.data(), w.offset()), 0);
      REQUIRE(p);
      CHECK(p->type == type);
      CHECK(p->version == version);
      CHECK(p->dcid == h.dcid);
      CHECK(p->scid == h.scid);
      CHECK(std::equal(p->token.begin(), p->token.end(), h.token.begin(), h.token.end()));
      CHECK(p->length == 22);
      CHECK(p->pn_offset == hdr_len + 1);
      CHECK((buf[0] & kPktNumMask) == 1);
    }
  }

  Header s;
  s.type = PacketType::Short;
  s.dcid = *ConnectionId::from(dcid);
  s.key_phase = true;
  s.pkt_num_len = 4;
  std::array<uint8_t, 32> buf{};
  Writer w(buf);
  REQUIRE(write_header(w, s));
  CHECK(buf[0] == (kFixedBit | kKeyPhaseBit | 0x03));
  auto p = parse_header(w.written(), dcid.size());
  REQUIRE(p);
  CHECK(p->type == PacketType::Short);
  CHECK(p->dcid == s.dcid);
  CHECK(p->pn_offset == 1 + dcid.size());
}

TEST_CASE("parse_header rejects malformed long headers", "[packet]") {
  // Supported version with a 21-byte DCID.
  std::vector<uint8_t> big = {0xc0, 0, 0, 0, 1, 21};
  big.resize(big.size() + 21 + 1 + 1 + 1, 0);
  CHECK(parse_header(big, 0).error() == Error::InvalidPacket);

  // Length field larger than the remaining datagram.
  const auto truncated = hex("c00000000100000044a0");
  CHECK(parse_header(truncated, 0).error() == Error::InvalidPacket);

  // Retry shorter than its integrity tag.
  const auto short_retry = hex("f000000001000000010203");
  CHECK(parse_header(short_retry, 0).error() == Error::InvalidPacket);

  // Truncated version field.
  CHECK(parse_header(hex("c00000"), 0).error() == Error::BufferTooShort);

  // Short header longer than the datagram.
  CHECK(parse_header(hex("40aabb"), 8).error() == Error::BufferTooShort);
}

TEST_CASE("parse_header keeps only invariant fields for unknown versions", "[packet]") {
  const auto pkt = hex("c0abcdef1204a1a2a3a40201021234");
  auto h = parse_header(pkt, 0);
  REQUIRE(h);
  CHECK(h->version == 0xabcdef12);
  CHECK(h->dcid.size() == 4);
  CHECK(h->scid.size() == 2);
  CHECK(h->length == 0);
}

TEST_CASE("Version Negotiation round-trip", "[packet]") {
  const auto client_scid = hex("c1c2c3");
  const auto client_dcid = hex("d1d2d3d4d5d6d7d8");
  const uint32_t versions[] = {kVersion2, kVersion1};
  std::array<uint8_t, 64> buf{};
  auto n = write_version_negotiation(client_scid, client_dcid, versions, 0x2a, buf);
  REQUIRE(n);
  auto h = parse_header(Bytes(buf.data(), *n), 0);
  REQUIRE(h);
  CHECK(h->type == PacketType::VersionNegotiation);
  CHECK(test::to_hex(h->dcid.bytes()) == "c1c2c3");
  CHECK(test::to_hex(h->scid.bytes()) == "d1d2d3d4d5d6d7d8");
  CHECK(test::to_hex(h->versions) == "6b3343cf00000001");
  CHECK((buf[0] & kFormBit) != 0);

  // Version list not a multiple of four bytes.
  const auto bad = hex("80000000000000aabbcc");
  CHECK(parse_header(bad, 0).error() == Error::InvalidPacket);
}
