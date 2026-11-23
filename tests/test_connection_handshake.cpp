// End-to-end handshake: cq::Connection::accept() against a test client that
// runs the real TlsClient and builds its own Initial, Handshake and 1-RTT
// packets.

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "cq/connection.h"
#include "cq/crypto/signature.h"
#include "cq/tls/client.h"
#include "test_util.h"

using namespace cq;
using namespace cq::crypto;
using namespace cq::wire;
using cq::test::hex;

namespace {

const auto kOdcid = hex("8394c8f03e515708");
const auto kServerCid = hex("a1a2a3a4");
const auto kClientCid = hex("c1c2c3c4");

const tls::ServerConfig& server_config() {
  static const tls::ServerConfig cfg = [] {
    tls::ServerConfig c;
    auto key = SigningKey::generate_ecdsa_p256();
    REQUIRE(key);
    auto cert = key->self_signed_certificate("localhost", 1);
    REQUIRE(cert);
    c.key = std::make_shared<const SigningKey>(std::move(*key));
    c.certificate_chain.push_back(std::move(*cert));
    c.alpn = {"h3"};
    return c;
  }();
  return cfg;
}

TransportParams params() {
  TransportParams tp;
  tp.initial_max_data = 1 << 20;
  tp.initial_max_stream_data_bidi_local = 1 << 18;
  tp.initial_max_stream_data_bidi_remote = 1 << 18;
  tp.initial_max_stream_data_uni = 1 << 18;
  tp.initial_max_streams_bidi = 10;
  tp.initial_max_streams_uni = 10;
  return tp;
}

DirectionalKeys keys_from(Algorithm a, Bytes secret) {
  auto m = derive_key_material(a, kVersion1, secret);
  REQUIRE(m);
  auto k = DirectionalKeys::from(*m);
  REQUIRE(k);
  return std::move(*k);
}

struct Client {
  // TlsClient keeps a reference to its config, so it lives on the heap.
  std::unique_ptr<tls::ClientConfig> cfg = std::make_unique<tls::ClientConfig>();
  std::unique_ptr<tls::TlsClient> tls;
  std::optional<ConnectionId> server_cid;
  std::array<std::optional<DirectionalKeys>, 3> seal, open;
  std::array<uint64_t, 3> next_pn{}, largest_rx{};
  std::array<RangeSet, 3> received;
  std::array<bool, 3> ack_pending{};
  std::array<uint64_t, 3> crypto_off{};
  std::array<std::vector<uint8_t>, 3> crypto_out;
  std::vector<uint8_t> app_frames;  // 1-RTT frames to send next
  bool handshake_done = false;
  std::vector<uint8_t> response;
  bool response_fin = false;
  std::vector<uint64_t> close_codes;

  explicit Client(std::vector<std::string> alpn = {"h3"}, std::optional<std::vector<uint8_t>> claimed_cid = {}) {
    cfg->server_name = "localhost";
    cfg->alpn = std::move(alpn);
    cfg->verifier = [](std::span<const std::vector<uint8_t>> chain, std::string_view) -> tls::TlsStatus {
      if (chain.empty()) return std::unexpected(tls::Alert::BadCertificate);
      return {};
    };
    TransportParams tp = params();
    tp.initial_source_connection_id = *ConnectionId::from(claimed_cid ? *claimed_cid : kClientCid);
    std::vector<uint8_t> enc(512);
    auto n = encode_transport_params(tp, false, enc);
    REQUIRE(n);
    enc.resize(*n);
    tls = std::make_unique<tls::TlsClient>(*cfg, std::move(enc));
    auto initial = derive_initial_keys(kVersion1, kOdcid, false);
    REQUIRE(initial);
    seal[0] = std::move(initial->seal);
    open[0] = std::move(initial->open);
    REQUIRE(tls->start());
    pump();
  }

  void pump() {
    for (size_t i = 0; i < 3; ++i) {
      auto d = tls->take_crypto(static_cast<tls::Level>(i));
      crypto_out[i].insert(crypto_out[i].end(), d.begin(), d.end());
    }
    while (auto s = tls->take_secrets()) {
      const size_t i = s->level == tls::Level::Handshake ? 1 : 2;
      seal[i] = keys_from(s->algorithm, s->client.bytes());
      open[i] = keys_from(s->algorithm, s->server.bytes());
    }
  }

  std::vector<uint8_t> packet(size_t level, Bytes plain, size_t pad_to) {
    Header h;
    h.type = level == 0 ? PacketType::Initial : level == 1 ? PacketType::Handshake : PacketType::Short;
    h.version = kVersion1;
    h.dcid = server_cid ? *server_cid : *ConnectionId::from(kOdcid);
    h.scid = *ConnectionId::from(kClientCid);
    h.pkt_num_len = 2;
    const uint64_t pn = next_pn[level]++;
    std::vector<uint8_t> buf(1500, 0);
    Writer w(buf);
    REQUIRE(write_header(w, h));
    const size_t len_off = w.offset();
    if (level != 2) REQUIRE(w.zeros(2));
    REQUIRE(encode_pkt_num(w, pn, 2));
    const size_t header_len = w.offset();
    REQUIRE(w.bytes(plain));
    size_t payload = std::max<size_t>(plain.size(), 2);
    if (header_len + payload + kTagLen < pad_to) payload = pad_to - header_len - kTagLen;
    REQUIRE(w.zeros(payload - plain.size()));
    if (level != 2) {
      Writer lw(MutBytes(buf).subspan(len_off, 2));
      REQUIRE(lw.varint_with_len(2 + payload + kTagLen, 2));
    }
    auto n = protect_packet(buf, header_len, 2, pn, payload, seal[level]->packet, seal[level]->hp);
    REQUIRE(n);
    buf.resize(*n);
    return buf;
  }

  // One datagram per packet; client Initial datagrams are padded to 1200.
  std::vector<std::vector<uint8_t>> flush() {
    std::vector<std::vector<uint8_t>> out;
    for (size_t level = 0; level < 3; ++level) {
      if (!seal[level]) continue;
      std::vector<uint8_t> frames;
      if (ack_pending[level]) {
        std::vector<uint8_t> b(ack_wire_len(received[level], 0));
        Writer w(b);
        REQUIRE(encode_ack(w, received[level], 0));
        frames.insert(frames.end(), b.begin(), b.end());
        ack_pending[level] = false;
      }
      auto& pending = crypto_out[level];
      if (!pending.empty()) {
        std::vector<uint8_t> b(1 + 8 + 2 + pending.size());
        Writer w(b);
        REQUIRE(encode_crypto_header(w, crypto_off[level], pending.size()));
        REQUIRE(w.bytes(pending));
        frames.insert(frames.end(), b.begin(), b.begin() + static_cast<std::ptrdiff_t>(w.offset()));
        crypto_off[level] += pending.size();
        pending.clear();
      }
      if (level == 2) {
        frames.insert(frames.end(), app_frames.begin(), app_frames.end());
        app_frames.clear();
      }
      if (frames.empty()) continue;
      out.push_back(packet(level, frames, level == 0 ? 1200 : 0));
    }
    return out;
  }

  void process(std::vector<uint8_t> dgram) {
    size_t off = 0;
    while (off < dgram.size()) {
      auto h = parse_header(Bytes(dgram.data() + off, dgram.size() - off), kClientCid.size());
      REQUIRE(h);
      const size_t level = h->type == PacketType::Initial ? 0 : h->type == PacketType::Handshake ? 1 : 2;
      if (level == 0 && !server_cid) server_cid = h->scid;
      const size_t len = level == 2 ? dgram.size() - off : h->pn_offset + h->length;
      if (!open[level]) {
        off += len;
        continue;
      }
      MutBytes pkt(dgram.data() + off, len);
      off += len;
      REQUIRE(unprotect_header(pkt, *h, open[level]->hp, largest_rx[level]));
      auto plain = open_payload(pkt, *h, open[level]->packet);
      REQUIRE(plain);
      largest_rx[level] = std::max(largest_rx[level], h->pkt_num);
      received[level].insert(h->pkt_num, h->pkt_num + 1);
      Reader r(Bytes(plain->data(), plain->size()));
      while (r.remaining() != 0) {
        auto f = parse_frame(r, h->type);
        REQUIRE(f);
        if (is_ack_eliciting(*f)) ack_pending[level] = true;
        if (const auto* c = std::get_if<Crypto>(&*f)) {
          REQUIRE(tls->on_crypto(static_cast<tls::Level>(level), c->offset, c->data));
        } else if (std::holds_alternative<HandshakeDone>(*f)) {
          handshake_done = true;
        } else if (const auto* s = std::get_if<Stream>(&*f)) {
          if (response.size() < s->offset + s->data.size()) response.resize(s->offset + s->data.size());
          std::copy(s->data.begin(), s->data.end(), response.begin() + static_cast<std::ptrdiff_t>(s->offset));
          response_fin = response_fin || s->fin;
        } else if (const auto* cc = std::get_if<ConnectionClose>(&*f)) {
          close_codes.push_back(cc->error_code);
        }
      }
    }
    pump();
  }
};

struct Run {
  Connection server;
  Client client;
  Instant now{};
  uint64_t server_bytes_before_validation = 0;
  int timeouts = 0;
  int server_datagrams = 0;
  // Drops server datagram number N (counting from 0) when it returns true.
  std::function<bool(int)> drop = [](int) { return false; };

  explicit Run(Client c = Client{})
      : server(*Connection::accept(kVersion1, kOdcid, kServerCid, server_config(), params())), client(std::move(c)) {}

  // Runs until `done` or nothing moves; fires the server's loss timer when idle.
  void until(const std::function<bool()>& done, int max_rounds = 50) {
    std::vector<uint8_t> buf(1500);
    for (int round = 0; round < max_rounds && !done(); ++round) {
      bool moved = false;
      for (auto& d : client.flush()) {
        moved = true;
        auto r = server.recv(d, now);
        if (!r) REQUIRE(server.local_close_code());
      }
      for (;;) {
        auto n = server.send(buf, now);
        if (!n) {
          REQUIRE(n.error() == Error::Done);
          break;
        }
        moved = true;
        REQUIRE(*n <= 1200);
        if (!server.address_validated()) server_bytes_before_validation += *n;
        if (!drop(server_datagrams++)) client.process(std::vector<uint8_t>(buf.begin(), buf.begin() + *n));
      }
      now += std::chrono::milliseconds(10);
      if (!moved) {
        const auto t = server.next_timeout();
        if (!t) break;
        now = std::max(now, *t);
        server.on_timeout(now);
        ++timeouts;
      }
    }
  }
};

}  // namespace

TEST_CASE("Connection completes a TLS handshake and serves a request", "[connection][handshake]") {
  Run run;
  run.until([&] { return run.client.tls->handshake_complete() && run.client.handshake_done; });
  REQUIRE(run.client.tls->handshake_complete());
  CHECK(run.client.handshake_done);
  CHECK(run.server.handshake_confirmed());
  CHECK(run.server.address_validated());
  CHECK(run.client.tls->alpn() == "h3");
  CHECK(run.server.tls()->alpn() == "h3");
  CHECK(run.server.tls()->server_name() == "localhost");
  // RFC 9000 section 8.1: at most three times the client's 1200-byte Initial
  // before the address is validated.
  CHECK(run.server_bytes_before_validation <= 3 * 1200);
  CHECK(run.timeouts == 0);

  // The client's transport parameters reached the server: its stream limits
  // and the server's original_destination_connection_id check out.
  auto server_tp = decode_transport_params(*run.client.tls->peer_transport_params(), false);
  REQUIRE(server_tp);
  REQUIRE(server_tp->original_destination_connection_id);
  CHECK(server_tp->original_destination_connection_id->bytes().size() == kOdcid.size());
  CHECK(*server_tp->initial_source_connection_id == *ConnectionId::from(kServerCid));

  // Request on stream 0, response with FIN.
  const std::string request = "GET /";
  std::vector<uint8_t> frame(64);
  Writer w(frame);
  REQUIRE(encode_frame(w, Stream{0, 0, Bytes(reinterpret_cast<const uint8_t*>(request.data()), request.size()), true}));
  frame.resize(w.offset());
  run.client.app_frames = frame;
  run.until([&] { return !run.server.readable().empty(); });
  REQUIRE(run.server.readable() == std::vector<uint64_t>{0});
  std::vector<uint8_t> got(64);
  auto r = run.server.stream_recv(0, got);
  REQUIRE(r);
  CHECK(std::string(got.begin(), got.begin() + static_cast<std::ptrdiff_t>(r->len)) == request);
  CHECK(r->fin);

  const std::string body = "hello from cpp-quiche";
  REQUIRE(run.server.stream_send(0, Bytes(reinterpret_cast<const uint8_t*>(body.data()), body.size()), true));
  run.until([&] { return run.client.response_fin; });
  CHECK(std::string(run.client.response.begin(), run.client.response.end()) == body);
}

TEST_CASE("Connection retransmits a lost Handshake flight after PTO", "[connection][handshake]") {
  Run run;
  // Datagram 0 is the padded Initial (ServerHello); 1 carries the Handshake
  // flight. Lose it once.
  run.drop = [](int n) { return n == 1; };
  run.until([&] { return run.client.tls->handshake_complete() && run.client.handshake_done; }, 100);
  REQUIRE(run.client.tls->handshake_complete());
  CHECK(run.client.handshake_done);
  CHECK(run.server.handshake_confirmed());
  CHECK(run.timeouts >= 1);
}

TEST_CASE("Connection closes with the TLS alert when ALPN does not match", "[connection][handshake]") {
  Run run(Client({"h2"}));
  run.until([&] { return !run.client.close_codes.empty(); });
  REQUIRE(run.client.close_codes.size() == 1);
  CHECK(run.client.close_codes[0] == 0x0178);  // CRYPTO_ERROR + no_application_protocol
  CHECK(run.server.local_close_code() == 0x0178);
  CHECK(run.server.closed());
}

TEST_CASE("Connection rejects a client whose initial_source_connection_id is wrong", "[connection][handshake]") {
  Run run(Client({"h3"}, hex("deadbeef")));
  run.until([&] { return !run.client.close_codes.empty(); });
  REQUIRE(run.client.close_codes.size() == 1);
  CHECK(run.client.close_codes[0] == 0x08);  // TRANSPORT_PARAMETER_ERROR
  CHECK_FALSE(run.server.handshake_confirmed());
}

TEST_CASE("Connection closes on a malformed frame in the first Initial", "[connection][handshake]") {
  Run run;
  // Unknown frame type 0x1f in an otherwise valid, padded Initial.
  const std::vector<uint8_t> bad = {0x1f, 0x00};
  auto pkt = run.client.packet(0, bad, 1200);
  CHECK(run.server.recv(pkt, run.now).error() == Error::InvalidFrame);
  CHECK(run.server.local_close_code() == 0x07);  // FRAME_ENCODING_ERROR
  std::vector<uint8_t> buf(1500);
  auto n = run.server.send(buf, run.now);
  REQUIRE(n);
  run.client.process(std::vector<uint8_t>(buf.begin(), buf.begin() + *n));
  CHECK(run.client.close_codes == std::vector<uint64_t>{0x07});
  CHECK(run.server.closed());
  CHECK(run.server.send(buf, run.now).error() == Error::Done);
}

TEST_CASE("Connection drops 1-RTT packets that arrive before the client Finished", "[connection][handshake]") {
  Run run;
  // Get the client to complete its handshake without delivering its Finished.
  std::vector<uint8_t> buf(1500);
  auto deliver_server = [&] {
    for (;;) {
      auto n = run.server.send(buf, run.now);
      if (!n) break;
      run.client.process(std::vector<uint8_t>(buf.begin(), buf.begin() + *n));
    }
  };
  for (auto& d : run.client.flush()) REQUIRE(run.server.recv(d, run.now));
  deliver_server();
  REQUIRE(run.client.tls->handshake_complete());

  const std::string request = "GET /";
  std::vector<uint8_t> frame(64);
  Writer w(frame);
  REQUIRE(encode_frame(w, Stream{0, 0, Bytes(reinterpret_cast<const uint8_t*>(request.data()), request.size()), true}));
  frame.resize(w.offset());
  run.client.app_frames = frame;
  auto datagrams = run.client.flush();  // Initial ACK, Handshake (Finished), 1-RTT
  REQUIRE(datagrams.size() == 3);

  // 1-RTT first: dropped, not a connection error.
  CHECK(run.server.recv(datagrams[2], run.now));
  CHECK_FALSE(run.server.local_close_code());
  CHECK(run.server.readable().empty());
  REQUIRE(run.server.recv(datagrams[0], run.now));
  REQUIRE(run.server.recv(datagrams[1], run.now));
  CHECK(run.server.handshake_confirmed());

  // The client retransmits the request; now it is processed.
  run.client.app_frames = frame;
  run.until([&] { return !run.server.readable().empty(); });
  CHECK(run.server.readable() == std::vector<uint64_t>{0});
  CHECK_FALSE(run.server.local_close_code());
}

TEST_CASE("Connection closes with unexpected_message on a TLS KeyUpdate in 1-RTT", "[connection][handshake]") {
  // RFC 9001 section 6: QUIC endpoints must not use TLS KeyUpdate (found by
  // h3spec: 1-RTT CRYPTO data never reached TLS).
  Run run;
  run.until([&] { return run.client.tls->handshake_complete() && run.client.handshake_done; });
  REQUIRE(run.server.handshake_confirmed());
  const std::vector<uint8_t> key_update = {0x18, 0x00, 0x00, 0x01, 0x01};
  std::vector<uint8_t> frame(32);
  Writer w(frame);
  REQUIRE(encode_crypto_header(w, 0, key_update.size()));
  REQUIRE(w.bytes(key_update));
  frame.resize(w.offset());
  run.client.app_frames = frame;
  run.until([&] { return !run.client.close_codes.empty(); });
  CHECK(run.server.local_close_code() == 0x010a);  // CRYPTO_ERROR + unexpected_message
  CHECK(run.client.close_codes == std::vector<uint64_t>{0x010a});
}

TEST_CASE("Connection processes 1-RTT packets coalesced after the client Finished", "[connection][handshake]") {
  // Chromium sends its Finished and its first request in one datagram; the
  // Handshake packet completes the handshake before the 1-RTT packet is read
  // (RFC 9000 section 12.2).
  Run run;
  std::vector<uint8_t> buf(1500);
  for (auto& d : run.client.flush()) REQUIRE(run.server.recv(d, run.now));
  for (;;) {
    auto n = run.server.send(buf, run.now);
    if (!n) break;
    run.client.process(std::vector<uint8_t>(buf.begin(), buf.begin() + *n));
  }
  REQUIRE(run.client.tls->handshake_complete());

  const std::string request = "GET /";
  std::vector<uint8_t> frame(64);
  Writer w(frame);
  REQUIRE(encode_frame(w, Stream{0, 0, Bytes(reinterpret_cast<const uint8_t*>(request.data()), request.size()), true}));
  frame.resize(w.offset());
  run.client.app_frames = frame;
  auto datagrams = run.client.flush();  // Initial ACK, Handshake (Finished), 1-RTT
  REQUIRE(datagrams.size() == 3);
  REQUIRE(run.server.recv(datagrams[0], run.now));
  std::vector<uint8_t> coalesced = datagrams[1];
  coalesced.insert(coalesced.end(), datagrams[2].begin(), datagrams[2].end());
  auto r = run.server.recv(coalesced, run.now);
  REQUIRE(r);
  CHECK(*r == coalesced.size());
  CHECK(run.server.handshake_confirmed());
  CHECK(run.server.readable() == std::vector<uint64_t>{0});
  CHECK_FALSE(run.server.local_close_code());
}
