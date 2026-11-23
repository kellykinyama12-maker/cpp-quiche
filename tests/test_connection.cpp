#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <vector>

#include "cq/connection.h"
#include "test_util.h"
#include "vectors/rfc_packet_vectors.inc"

using namespace cq;
using namespace cq::crypto;
using namespace cq::wire;
using cq::test::hex;

namespace {

std::vector<uint8_t> protected_handshake(uint32_t version, Bytes dcid, Bytes scid, uint64_t pn,
                                         Bytes plaintext, const DirectionalKeys& keys) {
  Header header;
  header.type = PacketType::Handshake;
  header.version = version;
  header.dcid = *ConnectionId::from(dcid);
  header.scid = *ConnectionId::from(scid);
  header.pkt_num = pn;
  header.pkt_num_len = 1;
  const size_t payload_len = std::max<size_t>(plaintext.size(), 3);
  const size_t length = 1 + payload_len + kTagLen;
  std::vector<uint8_t> packet(256, 0);
  Writer writer(packet);
  REQUIRE(write_header(writer, header));
  REQUIRE(writer.varint(length));
  REQUIRE(encode_pkt_num(writer, pn, 1));
  const size_t header_len = writer.offset();
  REQUIRE(writer.bytes(plaintext));
  REQUIRE(writer.zeros(payload_len - plaintext.size()));
  auto protected_len = protect_packet(packet, header_len, 1, pn, payload_len, keys.packet, keys.hp);
  REQUIRE(protected_len);
  packet.resize(*protected_len);
  return packet;
}

Result<Ack> read_ack(MutBytes packet, const DirectionalKeys& keys, uint64_t largest_received) {
  auto header = parse_header(Bytes(packet.data(), packet.size()), 0);
  if (!header) return std::unexpected(header.error());
  auto unprotected = unprotect_header(packet, *header, keys.hp, largest_received);
  if (!unprotected) return std::unexpected(unprotected.error());
  auto plaintext = open_payload(packet, *header, keys.packet);
  if (!plaintext) return std::unexpected(plaintext.error());
  Reader reader(Bytes(plaintext->data(), plaintext->size()));
  while (reader.remaining() != 0) {
    auto frame = parse_frame(reader, header->type);
    if (!frame) return std::unexpected(frame.error());
    if (auto* ack = std::get_if<Ack>(&*frame)) return *ack;
  }
  return fail(Error::InvalidFrame);
}

std::vector<uint8_t> protected_initial(Bytes dcid, Bytes scid, uint64_t pn, Bytes plaintext,
                                       const DirectionalKeys& keys, bool pad_datagram) {
  const size_t pn_len = 1;
  size_t payload_len = std::max<size_t>(plaintext.size(), 3);
  if (pad_datagram) {
    const size_t prefix_len = 8 + dcid.size() + scid.size();
    while (prefix_len + varint_len(pn_len + payload_len + kTagLen) + pn_len + payload_len + kTagLen <
           1200) {
      const size_t total = prefix_len + varint_len(pn_len + payload_len + kTagLen) + pn_len +
                           payload_len + kTagLen;
      payload_len += 1200 - total;
    }
  }

  Header header;
  header.type = PacketType::Initial;
  header.version = kVersion1;
  header.dcid = *ConnectionId::from(dcid);
  header.scid = *ConnectionId::from(scid);
  header.pkt_num = pn;
  header.pkt_num_len = pn_len;
  const size_t protected_len = pn_len + payload_len + kTagLen;
  std::vector<uint8_t> packet(1300, 0);
  Writer writer(packet);
  REQUIRE(write_header(writer, header));
  REQUIRE(writer.varint(protected_len));
  REQUIRE(encode_pkt_num(writer, pn, pn_len));
  const size_t header_len = writer.offset();
  REQUIRE(writer.bytes(plaintext));
  REQUIRE(writer.zeros(payload_len - plaintext.size()));
  auto packet_len = protect_packet(packet, header_len, pn_len, pn, payload_len, keys.packet, keys.hp);
  REQUIRE(packet_len);
  packet.resize(*packet_len);
  return packet;
}

}  // namespace

TEST_CASE("Connection splits coalesced Initial and Handshake packets and returns ACKs") {
  const auto odcid = hex("8394c8f03e515708");
  const auto local_scid = hex("a1a2a3a4");
  auto conn = Connection::server(kVersion1, odcid, local_scid);
  REQUIRE(conn);

  auto client_initial = hex(test::rfc::v1_client_protected);
  std::vector<uint8_t> small_initial_plaintext = {0x01, 0x00, 0x00};  // PING + PADDING
  auto initial_keys = derive_initial_keys(kVersion1, odcid, false);
  REQUIRE(initial_keys);
  Header initial_header;
  initial_header.type = PacketType::Initial;
  initial_header.version = kVersion1;
  initial_header.dcid = *ConnectionId::from(odcid);
  initial_header.pkt_num = 5;
  initial_header.pkt_num_len = 1;
  std::vector<uint8_t> second_initial(256, 0);
  Writer initial_writer(second_initial);
  REQUIRE(write_header(initial_writer, initial_header));
  REQUIRE(initial_writer.varint(1 + small_initial_plaintext.size() + kTagLen));
  REQUIRE(encode_pkt_num(initial_writer, 5, 1));
  const size_t initial_header_len = initial_writer.offset();
  REQUIRE(initial_writer.bytes(small_initial_plaintext));
  auto second_initial_len = protect_packet(second_initial, initial_header_len, 1, 5,
                                           small_initial_plaintext.size(), initial_keys->seal.packet,
                                           initial_keys->seal.hp);
  REQUIRE(second_initial_len);
  second_initial.resize(*second_initial_len);

  const auto client_secret = hex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
  const auto server_secret = hex("2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40");
  REQUIRE(conn->install_handshake_secrets(Algorithm::Aes128Gcm, client_secret, server_secret));
  auto client_hs_material = derive_key_material(Algorithm::Aes128Gcm, kVersion1, client_secret);
  REQUIRE(client_hs_material);
  auto client_hs_keys = DirectionalKeys::from(*client_hs_material);
  REQUIRE(client_hs_keys);
  const auto handshake_plaintext = hex("01000000");
  auto handshake = protected_handshake(kVersion1, local_scid, {}, 0, handshake_plaintext, *client_hs_keys);

  std::vector<uint8_t> datagram(client_initial);
  datagram.insert(datagram.end(), second_initial.begin(), second_initial.end());
  datagram.insert(datagram.end(), handshake.begin(), handshake.end());
  auto consumed = conn->recv(datagram, Instant{});
  REQUIRE(consumed);
  CHECK(*consumed == datagram.size());

  CHECK(conn->initial_space().received_packets.size() == 2);
  CHECK(conn->initial_space().received_packets.contains(2));
  CHECK(conn->initial_space().received_packets.contains(5));
  CHECK(conn->handshake_space().received_packets.contains(0));
  CHECK(conn->initial_space().ack_pending);
  CHECK(conn->handshake_space().ack_pending);

  auto crypto = conn->take_crypto();
  REQUIRE(crypto);
  CHECK(crypto->level == EncryptionLevel::Initial);
  CHECK(crypto->offset == 0);
  CHECK(!crypto->data.empty());

  std::array<uint8_t, 4096> ack_datagram{};
  auto ack_len = conn->send_acknowledgements(ack_datagram);
  REQUIRE(ack_len);
  CHECK_FALSE(conn->initial_space().ack_pending);
  CHECK_FALSE(conn->handshake_space().ack_pending);
  CHECK(conn->send_acknowledgements(ack_datagram).error() == Error::Done);

  auto client_keys = derive_initial_keys(kVersion1, odcid, false);
  REQUIRE(client_keys);
  size_t offset = 0;
  auto first_ack_header = parse_header(Bytes(ack_datagram.data(), *ack_len), 0);
  REQUIRE(first_ack_header);
  CHECK(first_ack_header->type == PacketType::Initial);
  const size_t first_ack_len = first_ack_header->pn_offset + first_ack_header->length;
  auto initial_ack = read_ack(MutBytes(ack_datagram.data(), first_ack_len), client_keys->open, 0);
  REQUIRE(initial_ack);
  CHECK(initial_ack->largest == 5);
  RangeSet initial_ranges;
  REQUIRE(initial_ack->ranges(initial_ranges));
  CHECK(initial_ranges.contains(2));
  CHECK(initial_ranges.contains(5));
  offset += first_ack_len;

  const auto client_hs_open_material = derive_key_material(Algorithm::Aes128Gcm, kVersion1, server_secret);
  REQUIRE(client_hs_open_material);
  auto client_hs_open = DirectionalKeys::from(*client_hs_open_material);
  REQUIRE(client_hs_open);
  auto second_ack_header = parse_header(Bytes(ack_datagram.data() + offset, *ack_len - offset), 0);
  REQUIRE(second_ack_header);
  CHECK(second_ack_header->type == PacketType::Handshake);
  auto handshake_ack = read_ack(MutBytes(ack_datagram.data() + offset, *ack_len - offset),
                                *client_hs_open, 0);
  REQUIRE(handshake_ack);
  CHECK(handshake_ack->largest == 0);
}

TEST_CASE("Connection stops before unavailable coalesced Handshake keys") {
  const auto odcid = hex("8394c8f03e515708");
  const auto local_scid = hex("a1a2a3a4");
  auto conn = Connection::server(kVersion1, odcid, local_scid);
  REQUIRE(conn);
  const auto client_initial = hex(test::rfc::v1_client_protected);
  const auto client_secret = hex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
  const auto server_secret = hex("2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40");
  auto client_material = derive_key_material(Algorithm::Aes128Gcm, kVersion1, client_secret);
  REQUIRE(client_material);
  auto client_keys = DirectionalKeys::from(*client_material);
  REQUIRE(client_keys);
  auto handshake = protected_handshake(kVersion1, local_scid, {}, 0, hex("01"), *client_keys);

  std::vector<uint8_t> datagram(client_initial);
  datagram.insert(datagram.end(), handshake.begin(), handshake.end());
  auto consumed = conn->recv(datagram, Instant{});
  REQUIRE(consumed);
  CHECK(*consumed == client_initial.size());
  CHECK(conn->initial_space().ack_pending);
  CHECK_FALSE(conn->handshake_space().ack_pending);

  REQUIRE(conn->install_handshake_secrets(Algorithm::Aes128Gcm, client_secret, server_secret));
  auto remainder = MutBytes(datagram.data() + *consumed, datagram.size() - *consumed);
  auto consumed_handshake = conn->recv(remainder, Instant{});
  REQUIRE(consumed_handshake);
  CHECK(*consumed_handshake == remainder.size());
  CHECK(conn->handshake_space().received_packets.contains(0));
}

TEST_CASE("Connection validates Initial datagram size and Handshake secret lengths") {
  const auto odcid = hex("8394c8f03e515708");
  const auto local_scid = hex("a1a2a3a4");
  auto conn = Connection::server(kVersion1, odcid, local_scid);
  REQUIRE(conn);

  auto keys = derive_initial_keys(kVersion1, odcid, false);
  REQUIRE(keys);
  const auto plaintext = hex("01000000");
  Header header;
  header.type = PacketType::Initial;
  header.version = kVersion1;
  header.dcid = *ConnectionId::from(odcid);
  header.pkt_num_len = 1;
  std::vector<uint8_t> packet(256, 0);
  Writer writer(packet);
  REQUIRE(write_header(writer, header));
  REQUIRE(writer.varint(1 + plaintext.size() + kTagLen));
  REQUIRE(encode_pkt_num(writer, 0, 1));
  const size_t header_len = writer.offset();
  REQUIRE(writer.bytes(plaintext));
  auto packet_len = protect_packet(packet, header_len, 1, 0, plaintext.size(), keys->seal.packet, keys->seal.hp);
  REQUIRE(packet_len);
  packet.resize(*packet_len);
  CHECK(conn->recv(packet, Instant{}).error() == Error::InvalidPacket);

  const std::array<uint8_t, 31> short_secret{};
  const std::array<uint8_t, 32> valid_secret{};
  CHECK(conn->install_handshake_secrets(Algorithm::Aes128Gcm, short_secret, valid_secret).error() ==
        Error::CryptoFail);
}

TEST_CASE("Connection records peer ACKs without scheduling an ACK in response") {
  const auto odcid = hex("8394c8f03e515708");
  const auto local_scid = hex("a1a2a3a4");
  auto conn = Connection::server(kVersion1, odcid, local_scid);
  REQUIRE(conn);
  auto client_initial = hex(test::rfc::v1_client_protected);
  auto client_keys = derive_initial_keys(kVersion1, odcid, false);
  REQUIRE(client_keys);
  REQUIRE(conn->recv(client_initial, Instant{}));

  std::array<uint8_t, 256> server_ack{};
  REQUIRE(conn->send_acknowledgements(server_ack));
  CHECK(conn->initial_space().next_send_packet_number == 1);

  RangeSet acknowledged;
  acknowledged.insert(0, 1);
  std::array<uint8_t, 32> ack_frame{};
  Writer ack_writer(ack_frame);
  REQUIRE(encode_ack(ack_writer, acknowledged, 0));
  auto peer_ack = protected_initial(odcid, {}, 7, ack_writer.written(), client_keys->seal, true);
  REQUIRE(conn->recv(peer_ack, Instant{}));
  CHECK(conn->initial_space().has_largest_acked);
  CHECK(conn->initial_space().largest_acked == 0);
  CHECK_FALSE(conn->initial_space().ack_pending);
  CHECK(conn->send_acknowledgements(server_ack).error() == Error::Done);
}

TEST_CASE("Connection ignores zero padding after the last packet in a datagram") {
  // aioquic pads Initial datagrams to 1200 bytes with zeros after the packet
  // rather than with PADDING frames. A fixed bit of 0 is not a packet
  // (RFC 9000 section 17.2) and the rest of the datagram is ignored.
  const auto odcid = hex("8394c8f03e515708");
  auto conn = Connection::server(kVersion1, odcid, hex("a1a2a3a4"));
  REQUIRE(conn);
  auto keys = derive_initial_keys(kVersion1, odcid, false);
  REQUIRE(keys);
  const auto plaintext = hex("01000000");
  Header header;
  header.type = PacketType::Initial;
  header.version = kVersion1;
  header.dcid = *ConnectionId::from(odcid);
  header.scid = *ConnectionId::from(hex("c1c2"));
  header.pkt_num_len = 1;
  std::vector<uint8_t> dgram(1200, 0);
  Writer writer(dgram);
  REQUIRE(write_header(writer, header));
  REQUIRE(writer.varint(1 + plaintext.size() + kTagLen));
  REQUIRE(encode_pkt_num(writer, 0, 1));
  const size_t header_len = writer.offset();
  REQUIRE(writer.bytes(plaintext));
  REQUIRE(protect_packet(dgram, header_len, 1, 0, plaintext.size(), keys->seal.packet, keys->seal.hp));

  auto consumed = conn->recv(dgram, Instant{});
  REQUIRE(consumed);
  CHECK(*consumed == dgram.size());
  CHECK(conn->initial_space().received_packets.contains(0));
  CHECK(conn->initial_space().ack_pending);
}
