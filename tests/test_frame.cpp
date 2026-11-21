#include <catch2/catch_test_macros.hpp>

#include <array>
#include <vector>

#include "cq/wire/frame.h"
#include "test_util.h"

using namespace cq;
using namespace cq::wire;
using cq::test::hex;

namespace {

// Encodes, checks wire_len, parses back in a 1-RTT packet and returns the frame.
Frame round_trip(const Frame& f, std::vector<uint8_t>& storage) {
  storage.assign(wire_len(f) + 8, 0xee);
  Writer w(storage);
  REQUIRE(encode_frame(w, f));
  REQUIRE(w.offset() == wire_len(f));
  Reader r(Bytes(storage.data(), w.offset()));
  auto parsed = parse_frame(r, PacketType::Short);
  REQUIRE(parsed);
  CHECK(r.remaining() == 0);
  return *parsed;
}

std::vector<uint8_t> enc(const Frame& f) {
  std::vector<uint8_t> out(wire_len(f));
  Writer w(out);
  REQUIRE(encode_frame(w, f));
  return out;
}

Result<Frame> parse_hex(std::string_view h, PacketType pkt = PacketType::Short) {
  static std::vector<uint8_t> keep;
  keep = hex(h);
  Reader r(keep);
  return parse_frame(r, pkt);
}

}  // namespace

TEST_CASE("simple frames round-trip", "[frame]") {
  std::vector<uint8_t> s;
  const auto data = hex("0102030405");
  const auto reason = hex("6f6f7073");

  {
    auto f = std::get<ResetStream>(round_trip(ResetStream{4, 0x101, 1000}, s));
    CHECK((f.stream_id == 4 && f.error_code == 0x101 && f.final_size == 1000));
  }
  {
    auto f = std::get<StopSending>(round_trip(StopSending{8, 7}, s));
    CHECK((f.stream_id == 8 && f.error_code == 7));
  }
  {
    auto f = std::get<Crypto>(round_trip(Crypto{1234, data}, s));
    CHECK(f.offset == 1234);
    CHECK(test::to_hex(f.data) == "0102030405");
  }
  {
    auto f = std::get<NewToken>(round_trip(NewToken{data}, s));
    CHECK(test::to_hex(f.token) == "0102030405");
  }
  {
    auto f = std::get<Stream>(round_trip(Stream{3, 99, data, true}, s));
    CHECK((f.stream_id == 3 && f.offset == 99 && f.fin));
    CHECK(f.data.size() == 5);
  }
  CHECK(std::get<MaxData>(round_trip(MaxData{1 << 20}, s)).max == (1 << 20));
  {
    auto f = std::get<MaxStreamData>(round_trip(MaxStreamData{0, 65536}, s));
    CHECK((f.stream_id == 0 && f.max == 65536));
  }
  for (bool bidi : {true, false}) {
    auto ms = std::get<MaxStreams>(round_trip(MaxStreams{bidi, 100}, s));
    CHECK((ms.bidi == bidi && ms.max == 100));
    auto sb = std::get<StreamsBlocked>(round_trip(StreamsBlocked{bidi, 7}, s));
    CHECK((sb.bidi == bidi && sb.limit == 7));
  }
  CHECK(std::get<DataBlocked>(round_trip(DataBlocked{77}, s)).limit == 77);
  {
    auto f = std::get<StreamDataBlocked>(round_trip(StreamDataBlocked{5, 6}, s));
    CHECK((f.stream_id == 5 && f.limit == 6));
  }
  {
    NewConnectionId n;
    n.seq = 3;
    n.retire_prior_to = 1;
    n.cid = *ConnectionId::from(hex("a1a2a3a4a5a6a7a8"));
    n.reset_token.fill(0x5a);
    auto f = std::get<NewConnectionId>(round_trip(n, s));
    CHECK((f.seq == 3 && f.retire_prior_to == 1 && f.cid == n.cid && f.reset_token == n.reset_token));
  }
  CHECK(std::get<RetireConnectionId>(round_trip(RetireConnectionId{9}, s)).seq == 9);
  {
    PathChallenge c;
    c.data = {1, 2, 3, 4, 5, 6, 7, 8};
    CHECK(std::get<PathChallenge>(round_trip(c, s)).data == c.data);
    PathResponse p;
    p.data = c.data;
    CHECK(std::get<PathResponse>(round_trip(p, s)).data == c.data);
  }
  {
    auto f = std::get<ConnectionClose>(round_trip(ConnectionClose{0x0a, 0x08, reason}, s));
    CHECK((f.error_code == 0x0a && f.frame_type == 0x08));
    CHECK(test::to_hex(f.reason) == "6f6f7073");
  }
  {
    auto f = std::get<ApplicationClose>(round_trip(ApplicationClose{0x100, reason}, s));
    CHECK(f.error_code == 0x100);
    CHECK(f.reason.size() == 4);
  }
  CHECK(std::holds_alternative<HandshakeDone>(round_trip(HandshakeDone{}, s)));
  CHECK(std::holds_alternative<Ping>(round_trip(Ping{}, s)));
  CHECK(test::to_hex(std::get<Datagram>(round_trip(Datagram{data}, s)).data) == "0102030405");
  CHECK(std::get<Padding>(round_trip(Padding{7}, s)).len == 7);
}

TEST_CASE("length-prefixed frames use a two-byte length like dart_quiche", "[frame]") {
  const auto data = hex("aa");
  CHECK(test::to_hex(enc(Crypto{0, data})) == "06004001aa");
  CHECK(test::to_hex(enc(Stream{4, 0, data, false})) == "0e04004001aa");
  CHECK(test::to_hex(enc(Stream{4, 0, data, true})) == "0f04004001aa");
  CHECK(test::to_hex(enc(Datagram{data})) == "314001aa");
}

TEST_CASE("ACK frames encode from and decode to RangeSets", "[frame]") {
  RangeSet ranges;
  ranges.insert(0, 3);    // 0..2
  ranges.insert(5, 6);    // 5
  ranges.insert(10, 20);  // 10..19

  for (bool with_ecn : {false, true}) {
    std::optional<EcnCounts> ecn;
    if (with_ecn) ecn = EcnCounts{1, 2, 3};
    std::vector<uint8_t> buf(ack_wire_len(ranges, 25, ecn));
    Writer w(buf);
    REQUIRE(encode_ack(w, ranges, 25, ecn));
    REQUIRE(w.offset() == buf.size());

    Reader r(buf);
    auto f = parse_frame(r, PacketType::Initial);
    REQUIRE(f);
    const auto& a = std::get<Ack>(*f);
    CHECK(a.largest == 19);
    CHECK(a.ack_delay == 25);
    CHECK(a.first_range == 9);
    CHECK(a.range_count == 2);
    CHECK(a.ecn == ecn);
    RangeSet decoded;
    REQUIRE(a.ranges(decoded));
    CHECK(decoded == ranges);

    // Re-encoding the parsed frame is byte-identical.
    CHECK(enc(*f) == buf);
  }
}

TEST_CASE("ACK frame validation", "[frame]") {
  // first_range larger than largest.
  CHECK(parse_hex("0205000006").error() == Error::InvalidFrame);
  // Gap underflows below zero: largest 5, first 0 -> smallest 5, gap 4 (needs smallest >= 6).
  CHECK(parse_hex("02050001000400").error() == Error::InvalidFrame);
  // Block larger than block_largest: smallest 5, gap 0 -> block_largest 3, block 4.
  CHECK(parse_hex("02050001000004").error() == Error::InvalidFrame);
  // Absurd range count is rejected without looping.
  CHECK(parse_hex("020500bfffffff00").error() == Error::BufferTooShort);
  // Truncated ECN counts.
  CHECK(parse_hex("0305000000").error() == Error::BufferTooShort);
}

TEST_CASE("frame field validation", "[frame]") {
  CHECK(parse_hex("0700").error() == Error::InvalidFrame);                 // empty NEW_TOKEN
  CHECK(parse_hex("1800001500").error() == Error::InvalidFrame);           // CID length 21
  CHECK(parse_hex("1800000000").error() == Error::InvalidFrame);           // CID length 0
  CHECK(parse_hex("18010200").error() == Error::InvalidFrame);             // retire_prior_to > seq
  CHECK(parse_hex("12d000000000000001").error() == Error::InvalidFrame);   // MAX_STREAMS > 2^60
  CHECK(parse_hex("17d000000000000001").error() == Error::InvalidFrame);   // STREAMS_BLOCKED > 2^60
  CHECK(parse_hex("0c00ffffffffffffffffaa").error() == Error::InvalidFrame);  // STREAM end reaches 2^62
  CHECK(parse_hex("1f").error() == Error::InvalidFrame);                   // unknown type
  CHECK(parse_hex("1a01020304").error() == Error::BufferTooShort);         // short PATH_CHALLENGE
  CHECK(parse_hex("0a04050102").error() == Error::BufferTooShort);         // STREAM length past end
  CHECK(parse_hex("06004005aa").error() == Error::BufferTooShort);         // CRYPTO length past end
}

TEST_CASE("STREAM and DATAGRAM without a length take the rest of the packet", "[frame]") {
  auto s = parse_hex("0804aabbcc");
  REQUIRE(s);
  CHECK(std::get<Stream>(*s).data.size() == 3);
  CHECK(std::get<Stream>(*s).offset == 0);
  auto d = parse_hex("30aabb");
  REQUIRE(d);
  CHECK(std::get<Datagram>(*d).data.size() == 2);
}

TEST_CASE("padding run-length", "[frame]") {
  const auto b = hex("0000000001");
  Reader r(b);
  auto f = parse_frame(r, PacketType::Initial);
  REQUIRE(f);
  CHECK(std::get<Padding>(*f).len == 4);
  CHECK(std::holds_alternative<Ping>(*parse_frame(r, PacketType::Initial)));
}

TEST_CASE("frames are restricted by packet type (RFC 9000 table 3)", "[frame]") {
  CHECK(parse_hex("1e", PacketType::Initial).error() == Error::InvalidPacket);   // HANDSHAKE_DONE
  CHECK(parse_hex("1e", PacketType::Handshake).error() == Error::InvalidPacket);
  CHECK(parse_hex("1e", PacketType::ZeroRtt).error() == Error::InvalidPacket);
  CHECK(parse_hex("1e", PacketType::Short));
  CHECK(parse_hex("0804aa", PacketType::Initial).error() == Error::InvalidPacket);  // STREAM
  CHECK(parse_hex("0804aa", PacketType::ZeroRtt));
  CHECK(parse_hex("0200000000", PacketType::ZeroRtt).error() == Error::InvalidPacket);  // ACK
  CHECK(parse_hex("06000100", PacketType::ZeroRtt).error() == Error::InvalidPacket);  // CRYPTO
  CHECK(parse_hex("1c000000", PacketType::Initial));
  CHECK(parse_hex("1c000000", PacketType::ZeroRtt));  // RFC allows; dart_quiche rejects
  CHECK(parse_hex("1d0000", PacketType::Initial).error() == Error::InvalidPacket);
  CHECK(parse_hex("1d0000", PacketType::Handshake).error() == Error::InvalidPacket);
  CHECK(parse_hex("1d0000", PacketType::ZeroRtt));
  CHECK(parse_hex("01", PacketType::Handshake));
}

TEST_CASE("ack-eliciting classification", "[frame]") {
  CHECK(!is_ack_eliciting(Padding{}));
  CHECK(!is_ack_eliciting(Ack{}));
  CHECK(!is_ack_eliciting(ConnectionClose{}));
  CHECK(!is_ack_eliciting(ApplicationClose{}));
  CHECK(is_ack_eliciting(Ping{}));
  CHECK(is_ack_eliciting(Stream{}));
}
