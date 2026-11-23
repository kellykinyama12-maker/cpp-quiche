// 1-RTT packets, streams and flow control in cq::Connection. A test client
// builds protected short-header packets and decrypts the server's replies.

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <optional>
#include <string_view>
#include <vector>

#include "cq/connection.h"
#include "test_util.h"
#include "vectors/rfc_packet_vectors.inc"

using namespace cq;
using namespace cq::crypto;
using namespace cq::wire;
using cq::test::hex;

namespace {

const auto kOdcid = hex("8394c8f03e515708");
const auto kScid = hex("a1a2a3a4");
const auto kClientSecret = hex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
const auto kServerSecret = hex("2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40");

DirectionalKeys keys_for(const std::vector<uint8_t>& secret) {
  auto material = derive_key_material(Algorithm::Aes128Gcm, kVersion1, secret);
  REQUIRE(material);
  auto keys = DirectionalKeys::from(*material);
  REQUIRE(keys);
  return std::move(*keys);
}

std::vector<uint8_t> bytes(std::string_view s) { return {s.begin(), s.end()}; }

std::vector<uint8_t> pattern(size_t n) {
  std::vector<uint8_t> v(n);
  for (size_t i = 0; i < n; ++i) v[i] = static_cast<uint8_t>(i * 13 + 1);
  return v;
}

std::vector<uint8_t> encode(std::initializer_list<Frame> frames) {
  std::vector<uint8_t> out;
  for (const Frame& f : frames) {
    std::vector<uint8_t> b(wire_len(f));
    Writer w(b);
    REQUIRE(encode_frame(w, f));
    out.insert(out.end(), b.begin(), b.end());
  }
  return out;
}

std::vector<uint8_t> ack_frame(uint64_t from, uint64_t to) {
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

  Result<size_t> deliver(const std::vector<uint8_t>& plaintext) {
    Header header;
    header.type = PacketType::Short;
    header.dcid = *ConnectionId::from(kScid);
    header.pkt_num_len = 2;
    const uint64_t pn = next_pn++;
    std::vector<uint8_t> pkt(plaintext.size() + 64, 0);
    Writer w(pkt);
    REQUIRE(write_header(w, header));
    REQUIRE(encode_pkt_num(w, pn, 2));
    const size_t header_len = w.offset();
    REQUIRE(w.bytes(plaintext));
    const size_t payload_len = std::max<size_t>(plaintext.size(), 2);
    REQUIRE(w.zeros(payload_len - plaintext.size()));
    auto len = protect_packet(pkt, header_len, 2, pn, payload_len, seal.packet, seal.hp);
    REQUIRE(len);
    pkt.resize(*len);
    return conn.recv(pkt);
  }

  // The 1-RTT packet of the next datagram, or nullopt when nothing is pending.
  std::optional<ServerPacket> pull(Instant now = {}) {
    std::vector<uint8_t> buf(1500);
    auto n = conn.send(buf, now);
    if (!n) {
      REQUIRE(n.error() == Error::Done);
      return std::nullopt;
    }
    REQUIRE(*n <= 1200);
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
};

TransportParams local_params(uint64_t max_data, uint64_t stream_data, uint64_t max_streams) {
  TransportParams tp;
  tp.initial_max_data = max_data;
  tp.initial_max_stream_data_bidi_local = stream_data;
  tp.initial_max_stream_data_bidi_remote = stream_data;
  tp.initial_max_stream_data_uni = stream_data;
  tp.initial_max_streams_bidi = max_streams;
  tp.initial_max_streams_uni = max_streams;
  return tp;
}

Peer make_peer(const TransportParams& local, const TransportParams& peer, bool app_keys = true) {
  auto conn = Connection::server(kVersion1, kOdcid, kScid, local);
  REQUIRE(conn);
  auto initial = hex(test::rfc::v1_client_protected);
  REQUIRE(conn->recv(initial));
  std::vector<uint8_t> buf(1500);
  REQUIRE(conn->send_acknowledgements(buf));
  if (app_keys) REQUIRE(conn->install_application_secrets(Algorithm::Aes128Gcm, kClientSecret, kServerSecret));
  conn->set_peer_transport_params(peer);
  return Peer{std::move(*conn)};
}

std::vector<uint8_t> read_stream(Connection& c, uint64_t id, bool* fin) {
  std::vector<uint8_t> out(4096);
  auto r = c.stream_recv(id, out);
  REQUIRE(r);
  *fin = r->fin;
  out.resize(r->len);
  return out;
}

}  // namespace

TEST_CASE("Connection delivers 1-RTT STREAM data, acknowledges it and collects the stream", "[connection]") {
  auto p = make_peer(local_params(10000, 1000, 10), local_params(10000, 1000, 0));
  const auto hello = bytes("hello");
  const auto world = bytes("world");

  REQUIRE(p.deliver(encode({Stream{0, 5, world, true}})));
  CHECK(p.conn.readable().empty());
  REQUIRE(p.deliver(encode({Stream{0, 0, hello, false}})));
  CHECK(p.conn.readable() == std::vector<uint64_t>{0});
  bool fin = false;
  CHECK(read_stream(p.conn, 0, &fin) == bytes("helloworld"));
  CHECK(fin);
  CHECK(p.conn.readable().empty());

  auto ack = p.pull();
  REQUIRE(ack);
  const auto acks = ack->all<Ack>();
  REQUIRE(acks.size() == 1);
  CHECK(acks[0].largest == 1);
  RangeSet ranges;
  REQUIRE(acks[0].ranges(ranges));
  CHECK((ranges.contains(0) && ranges.contains(1)));
  CHECK_FALSE(p.pull());

  const auto response = bytes("response");
  CHECK(*p.conn.stream_send(0, response, true) == response.size());
  auto data = p.pull();
  REQUIRE(data);
  const auto streams = data->all<Stream>();
  REQUIRE(streams.size() == 1);
  CHECK((streams[0].stream_id == 0 && streams[0].offset == 0 && streams[0].fin));
  CHECK(std::vector<uint8_t>(streams[0].data.begin(), streams[0].data.end()) == response);
  CHECK(p.conn.sent_packets_in_flight() == 1);

  // Once our FIN is acknowledged the stream is complete and collected; a late
  // retransmission from the peer does not recreate it (D9).
  p.ack_all();
  CHECK(p.conn.sent_packets_in_flight() == 0);
  std::vector<uint8_t> out(16);
  CHECK(p.conn.stream_recv(0, out).error() == Error::Done);
  REQUIRE(p.deliver(encode({Stream{0, 0, hello, false}})));
  CHECK(p.conn.readable().empty());
  CHECK(p.conn.stream_send(0, hello, false).error() == Error::Done);
}

TEST_CASE("Connection enforces the connection-level receive limit (D10)", "[connection]") {
  auto p = make_peer(local_params(100, 1000, 10), local_params(1000, 1000, 0));
  const auto chunk = pattern(60);
  REQUIRE(p.deliver(encode({Stream{0, 0, chunk, false}})));
  CHECK(p.conn.rx_data() == 60);
  // A retransmission of the same range is not charged again.
  REQUIRE(p.deliver(encode({Stream{0, 0, chunk, false}})));
  CHECK(p.conn.rx_data() == 60);
  CHECK(p.deliver(encode({Stream{4, 0, chunk, false}})).error() == Error::FlowControl);
}

TEST_CASE("Connection enforces stream limits and directions", "[connection]") {
  auto p = make_peer(local_params(10000, 1000, 1), local_params(10000, 1000, 1));
  const auto data = pattern(4);
  CHECK(p.deliver(encode({Stream{4, 0, data, false}})).error() == Error::StreamLimit);
  // Server-initiated bidi stream 1 was never opened; 3 is our uni stream; the
  // peer's uni stream 2 cannot receive STOP_SENDING.
  CHECK(p.deliver(encode({Stream{1, 0, data, false}})).error() == Error::InvalidState);
  CHECK(p.deliver(encode({Stream{3, 0, data, false}})).error() == Error::InvalidState);
  CHECK(p.deliver(encode({StopSending{2, 0}})).error() == Error::InvalidState);

  // Locally opened streams are limited by the peer's MAX_STREAMS.
  CHECK(p.conn.stream_send(1, data, false));
  CHECK(p.conn.stream_send(5, data, false).error() == Error::StreamLimit);
  REQUIRE(p.deliver(encode({MaxStreams{true, 2}})));
  CHECK(p.conn.stream_send(5, data, false));
  // The peer's uni stream has no send side.
  REQUIRE(p.deliver(encode({Stream{2, 0, data, false}})));
  CHECK(p.conn.stream_send(2, data, false).error() == Error::InvalidState);
}

TEST_CASE("Connection charges only new bytes against the peer's MAX_DATA (D11)", "[connection]") {
  auto p = make_peer(local_params(10000, 1000, 10), local_params(3000, 10000, 0));
  REQUIRE(p.deliver(encode({Stream{0, 0, bytes("x"), false}})));
  const auto body = pattern(5000);
  CHECK(*p.conn.stream_send(0, body, false) == 5000);

  size_t sent = 0;
  std::optional<uint64_t> first_pn;
  bool blocked = false;
  while (auto sp = p.pull()) {
    for (const Stream& s : sp->all<Stream>()) {
      CHECK(std::equal(s.data.begin(), s.data.end(), body.begin() + static_cast<std::ptrdiff_t>(s.offset)));
      sent += s.data.size();
      if (!first_pn) first_pn = sp->pn;
    }
    for (const DataBlocked& d : sp->all<DataBlocked>()) blocked = blocked || d.limit == 3000;
  }
  CHECK(sent == 3000);
  CHECK(p.conn.tx_data() == 3000);
  CHECK(blocked);

  // A lost packet is retransmitted although the connection credit is used up.
  REQUIRE(first_pn);
  p.conn.on_packet_lost(*first_pn);
  auto re = p.pull();
  REQUIRE(re);
  const auto re_streams = re->all<Stream>();
  REQUIRE(re_streams.size() == 1);
  CHECK(re_streams[0].offset == 0);
  CHECK(p.conn.tx_data() == 3000);
  CHECK_FALSE(p.pull());

  // More credit releases the rest.
  p.ack_all();
  REQUIRE(p.deliver(encode({MaxData{5000}})));
  size_t rest = 0;
  while (auto sp = p.pull()) {
    for (const Stream& s : sp->all<Stream>()) rest += s.data.size();
  }
  CHECK(rest == 2000);
  CHECK(p.conn.tx_data() == 5000);
}

TEST_CASE("Connection returns receive credit with MAX_STREAM_DATA and MAX_DATA", "[connection]") {
  auto p = make_peer(local_params(1000, 400, 10), local_params(1000, 1000, 0));
  const auto chunk = pattern(300);
  REQUIRE(p.deliver(encode({Stream{0, 0, chunk, false}})));
  bool fin = false;
  CHECK(read_stream(p.conn, 0, &fin).size() == 300);
  auto first = p.pull();
  REQUIRE(first);
  const auto msd = first->all<MaxStreamData>();
  REQUIRE(msd.size() == 1);
  CHECK((msd[0].stream_id == 0 && msd[0].max == 700));
  CHECK(first->all<MaxData>().empty());

  REQUIRE(p.deliver(encode({Stream{4, 0, chunk, false}})));
  CHECK(read_stream(p.conn, 4, &fin).size() == 300);
  auto second = p.pull();
  REQUIRE(second);
  const auto md = second->all<MaxData>();
  REQUIRE(md.size() == 1);
  CHECK(md[0].max == 1600);
  CHECK(second->all<MaxStreamData>().size() == 1);

  // A lost MAX_DATA is sent again with the current limit.
  p.conn.on_packet_lost(second->pn);
  auto again = p.pull();
  REQUIRE(again);
  REQUIRE(again->all<MaxData>().size() == 1);
  CHECK(again->all<MaxData>()[0].max == 1600);
}

TEST_CASE("Connection answers STOP_SENDING and surfaces RESET_STREAM once", "[connection]") {
  auto p = make_peer(local_params(10000, 1000, 10), local_params(10000, 1000, 0));
  REQUIRE(p.deliver(encode({Stream{0, 0, pattern(10), false}})));
  REQUIRE(p.conn.stream_send(0, pattern(100), false));
  REQUIRE(p.pull());

  REQUIRE(p.deliver(encode({StopSending{0, 9}})));
  CHECK(p.conn.stream_send(0, pattern(1), false).error() == Error::StreamStopped);
  auto rs = p.pull();
  REQUIRE(rs);
  const auto resets = rs->all<ResetStream>();
  REQUIRE(resets.size() == 1);
  CHECK((resets[0].stream_id == 0 && resets[0].error_code == 9 && resets[0].final_size == 100));

  REQUIRE(p.deliver(encode({ResetStream{0, 5, 50}})));
  CHECK(p.conn.readable() == std::vector<uint64_t>{0});
  std::vector<uint8_t> out(64);
  CHECK(p.conn.stream_recv(0, out).error() == Error::StreamReset);
  // Both halves are done and the RESET_STREAM was sent: collected.
  CHECK(p.conn.stream_recv(0, out).error() == Error::Done);
  CHECK(p.conn.rx_data() == 50);

  // A lost RESET_STREAM is still retransmitted after collection.
  p.conn.on_packet_lost(rs->pn);
  bool resent = false;
  while (auto sp = p.pull()) resent = resent || !sp->all<ResetStream>().empty();
  CHECK(resent);
}

TEST_CASE("Connection sends HANDSHAKE_DONE and PATH_RESPONSE, rejects early 1-RTT", "[connection]") {
  auto early = make_peer(local_params(1000, 1000, 1), local_params(1000, 1000, 0), /*app_keys=*/false);
  CHECK(early.deliver(encode({Ping{}})).error() == Error::InvalidState);

  auto p = make_peer(local_params(1000, 1000, 1), local_params(1000, 1000, 0));
  p.conn.confirm_handshake();
  p.conn.confirm_handshake();
  auto hd = p.pull();
  REQUIRE(hd);
  CHECK(hd->all<HandshakeDone>().size() == 1);
  CHECK_FALSE(p.pull());
  p.conn.on_packet_lost(hd->pn);
  auto again = p.pull();
  REQUIRE(again);
  CHECK(again->all<HandshakeDone>().size() == 1);

  PathChallenge challenge;
  challenge.data = {1, 2, 3, 4, 5, 6, 7, 8};
  REQUIRE(p.deliver(encode({challenge})));
  auto resp = p.pull();
  REQUIRE(resp);
  const auto responses = resp->all<PathResponse>();
  REQUIRE(responses.size() == 1);
  CHECK(responses[0].data == challenge.data);

  // Server-only frames from the client are a protocol violation.
  CHECK(p.deliver(encode({HandshakeDone{}})).error() == Error::InvalidPacket);
}
