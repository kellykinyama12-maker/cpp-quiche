#pragma once

// Test peer for cq::Connection without TLS: the server connection gets fixed
// 1-RTT secrets, and the peer builds protected short-header packets and
// decrypts the server's replies. Shared by the connection and HTTP/3 tests.

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <optional>
#include <string_view>
#include <vector>

#include "cq/connection.h"
#include "test_util.h"
#include "vectors/rfc_packet_vectors.inc"

namespace harness {

using namespace cq;
using namespace cq::crypto;
using namespace cq::wire;
using cq::test::hex;

const auto kOdcid = hex("8394c8f03e515708");
const auto kScid = hex("a1a2a3a4");
const auto kClientSecret = hex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
const auto kServerSecret = hex("2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40");

inline DirectionalKeys keys_for(const std::vector<uint8_t>& secret) {
  auto material = derive_key_material(Algorithm::Aes128Gcm, kVersion1, secret);
  REQUIRE(material);
  auto keys = DirectionalKeys::from(*material);
  REQUIRE(keys);
  return std::move(*keys);
}

inline std::vector<uint8_t> bytes(std::string_view s) { return {s.begin(), s.end()}; }

inline std::vector<uint8_t> pattern(size_t n) {
  std::vector<uint8_t> v(n);
  for (size_t i = 0; i < n; ++i) v[i] = static_cast<uint8_t>(i * 13 + 1);
  return v;
}

inline std::vector<uint8_t> encode(std::initializer_list<Frame> frames) {
  std::vector<uint8_t> out;
  for (const Frame& f : frames) {
    std::vector<uint8_t> b(wire_len(f));
    Writer w(b);
    REQUIRE(encode_frame(w, f));
    out.insert(out.end(), b.begin(), b.end());
  }
  return out;
}

inline std::vector<uint8_t> ack_frame(uint64_t from, uint64_t to) {
  RangeSet r;
  r.insert(from, to);
  std::vector<uint8_t> b(ack_wire_len(r, 0));
  Writer w(b);
  REQUIRE(encode_ack(w, r, 0));
  return b;
}

struct ServerPacket {
  std::vector<uint8_t> plain;
  uint64_t pn = 0;
  std::vector<Frame> frames;

  template <class T>
  std::vector<T> all() const {
    std::vector<T> out;
    for (const Frame& f : frames) {
      if (const T* t = std::get_if<T>(&f)) out.push_back(*t);
    }
    return out;
  }
};

// A server connection past the handshake, and the client's 1-RTT keys.
struct Peer {
  Connection conn;
  DirectionalKeys seal = keys_for(kClientSecret);
  DirectionalKeys open = keys_for(kServerSecret);
  uint64_t next_pn = 0;
  uint64_t largest_rx = 0;
  size_t last_size = 0;  // of the datagram pull() last returned
  Instant now{};

  // `first_byte_bits` is ORed into the unprotected first byte (reserved bits);
  // `pn_len` and `min_payload` allow an empty payload (4-byte packet numbers
  // leave enough for the header-protection sample).
  Result<size_t> deliver(const std::vector<uint8_t>& plaintext, uint8_t first_byte_bits = 0, size_t pn_len = 2,
                         size_t min_payload = 2) {
    Header header;
    header.type = PacketType::Short;
    header.dcid = *ConnectionId::from(kScid);
    header.pkt_num_len = static_cast<uint8_t>(pn_len);
    const uint64_t pn = next_pn++;
    std::vector<uint8_t> pkt(plaintext.size() + 64, 0);
    Writer w(pkt);
    REQUIRE(write_header(w, header));
    pkt[0] |= first_byte_bits;
    REQUIRE(encode_pkt_num(w, pn, pn_len));
    const size_t header_len = w.offset();
    REQUIRE(w.bytes(plaintext));
    const size_t payload_len = std::max(plaintext.size(), min_payload);
    REQUIRE(w.zeros(payload_len - plaintext.size()));
    auto len = protect_packet(pkt, header_len, pn_len, pn, payload_len, seal.packet, seal.hp);
    REQUIRE(len);
    pkt.resize(*len);
    return conn.recv(pkt, now);
  }

  // The 1-RTT packet of the next datagram, or nullopt when nothing is pending.
  // Datagrams over `max_datagram` fail the test; `last_size` is the size.
  std::optional<ServerPacket> pull(size_t max_datagram = 1200) {
    std::vector<uint8_t> buf(1500);
    auto n = conn.send(buf, now);
    if (!n) {
      REQUIRE(n.error() == Error::Done);
      return std::nullopt;
    }
    REQUIRE(*n <= max_datagram);
    last_size = *n;
    size_t off = 0;
    for (;;) {
      auto h = parse_header(Bytes(buf.data() + off, *n - off), 0);
      REQUIRE(h);
      if (h->type == PacketType::Short) break;
      off += h->pn_offset + h->length;
      REQUIRE(off < *n);
    }
    MutBytes pkt(buf.data() + off, *n - off);
    auto h = parse_header(Bytes(pkt.data(), pkt.size()), 0);
    REQUIRE(h);
    REQUIRE(unprotect_header(pkt, *h, open.hp, largest_rx));
    auto plain = open_payload(pkt, *h, open.packet);
    REQUIRE(plain);
    largest_rx = std::max(largest_rx, h->pkt_num);
    ServerPacket sp;
    sp.pn = h->pkt_num;
    sp.plain.assign(plain->begin(), plain->end());
    Reader r(sp.plain);
    while (r.remaining() != 0) {
      auto f = parse_frame(r, PacketType::Short);
      REQUIRE(f);
      if (!std::holds_alternative<Padding>(*f)) sp.frames.push_back(*f);
    }
    return sp;
  }

  void ack_all() {
    REQUIRE(deliver(ack_frame(0, conn.application_space().next_send_packet_number)));
  }
  void ack(uint64_t from, uint64_t to) { REQUIRE(deliver(ack_frame(from, to))); }
  // Fires the loss-detection timer.
  void expire() {
    const auto t = conn.next_timeout();
    REQUIRE(t);
    now = *t;
    conn.on_timeout(now);
  }
};

inline TransportParams local_params(uint64_t max_data, uint64_t stream_data, uint64_t max_streams) {
  TransportParams tp;
  tp.initial_max_data = max_data;
  tp.initial_max_stream_data_bidi_local = stream_data;
  tp.initial_max_stream_data_bidi_remote = stream_data;
  tp.initial_max_stream_data_uni = stream_data;
  tp.initial_max_streams_bidi = max_streams;
  tp.initial_max_streams_uni = max_streams;
  return tp;
}

inline Peer make_peer(const TransportParams& local, const TransportParams& peer, bool app_keys = true) {
  auto conn = Connection::server(kVersion1, kOdcid, kScid, local);
  REQUIRE(conn);
  auto initial = hex(test::rfc::v1_client_protected);
  REQUIRE(conn->recv(initial, Instant{}));
  std::vector<uint8_t> buf(1500);
  REQUIRE(conn->send_acknowledgements(buf));
  if (app_keys) REQUIRE(conn->install_application_secrets(Algorithm::Aes128Gcm, kClientSecret, kServerSecret));
  conn->set_peer_transport_params(peer);
  return Peer{std::move(*conn)};
}

inline std::vector<uint8_t> read_stream(Connection& c, uint64_t id, bool* fin) {
  std::vector<uint8_t> out(4096);
  auto r = c.stream_recv(id, out);
  REQUIRE(r);
  *fin = r->fin;
  out.resize(r->len);
  return out;
}

}  // namespace harness
