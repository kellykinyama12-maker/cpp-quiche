// Fuzzes 1-RTT frame handling in an established server connection and, in
// HTTP/3 mode, the cq::h3::ServerConnection on top. The input is a mode byte
// (bit 0: HTTP/3), then a sequence of packets, each `len: u8` followed by that
// many plaintext frame bytes, protected with the client's 1-RTT keys. After
// each packet the target reads (or, in HTTP/3 mode, serves) every readable
// stream, writes to it, advances the clock 20 ms
// per packet, fires the loss timer every few rounds, and drains send().
// Invariants: connection-level flow control holds, every datagram fits the
// limit, and bytes in flight stay within the congestion window except probes.

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <string_view>
#include <vector>

#include "cq/connection.h"
#include "cq/h3/connection.h"
#include "../tests/vectors/rfc_packet_vectors.inc"

using namespace cq;
using namespace cq::crypto;
using namespace cq::wire;

namespace {

[[noreturn]] void bug() { std::abort(); }

std::vector<uint8_t> unhex(std::string_view s) {
  std::vector<uint8_t> out;
  auto nib = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
  for (size_t i = 0; i + 1 < s.size(); i += 2) out.push_back(static_cast<uint8_t>(nib(s[i]) << 4 | nib(s[i + 1])));
  return out;
}

const std::vector<uint8_t> kOdcid = unhex("8394c8f03e515708");
const std::vector<uint8_t> kScid = unhex("a1a2a3a4");
const std::vector<uint8_t> kClient = unhex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
const std::vector<uint8_t> kServer = unhex("2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40");

TransportParams params() {
  TransportParams tp;
  tp.initial_max_data = 4000;
  tp.initial_max_stream_data_bidi_local = 1500;
  tp.initial_max_stream_data_bidi_remote = 1500;
  tp.initial_max_stream_data_uni = 1500;
  tp.initial_max_streams_bidi = 8;
  tp.initial_max_streams_uni = 8;
  return tp;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;
  // First byte: bit 0 selects HTTP/3 mode, where cq::h3::ServerConnection
  // parses the streams instead of raw stream reads.
  const bool h3_mode = (data[0] & 1) != 0;
  auto conn = Connection::server(kVersion1, kOdcid, kScid, params());
  if (!conn) bug();
  auto initial = unhex(test::rfc::v1_client_protected);
  Instant now{};
  if (!conn->recv(initial, now)) bug();
  if (!conn->install_application_secrets(Algorithm::Aes128Gcm, kClient, kServer)) bug();
  conn->set_peer_transport_params(params());
  auto material = derive_key_material(Algorithm::Aes128Gcm, kVersion1, kClient);
  if (!material) bug();
  auto seal = DirectionalKeys::from(*material);
  if (!seal) bug();

  std::vector<uint8_t> out(1500);
  std::vector<uint8_t> read_buf(512);
  std::optional<h3::ServerConnection> server_h3;
  if (h3_mode) {
    conn->confirm_handshake();
    server_h3.emplace(*conn);
  }
  uint64_t pn = 0;
  size_t i = 1;
  while (i < size) {
    const size_t len = data[i++];
    if (i + len > size) break;
    const Bytes plaintext(data + i, len);
    i += len;

    std::vector<uint8_t> pkt(len + 64, 0);
    Writer w(pkt);
    Header h;
    h.type = PacketType::Short;
    h.dcid = *ConnectionId::from(kScid);
    h.pkt_num_len = 2;
    if (!write_header(w, h) || !encode_pkt_num(w, pn, 2)) bug();
    const size_t header_len = w.offset();
    const size_t payload_len = len < 2 ? 2 : len;
    if (!w.bytes(plaintext) || !w.zeros(payload_len - len)) bug();
    auto n = protect_packet(pkt, header_len, 2, pn, payload_len, seal->packet, seal->hp);
    if (!n) bug();
    pkt.resize(*n);
    ++pn;
    // Errors are connection errors; after one the connection is unusable.
    now += std::chrono::milliseconds(20);
    if (!conn->recv(pkt, now)) return 0;
    if (conn->rx_data() > 4000 + 4000) bug();

    if (server_h3) {
      if (!server_h3->process()) {
        if (!server_h3->close_code()) bug();
      }
      while (auto ev = server_h3->poll()) {
        if (ev->type == h3::Event::Type::Headers && !ev->trailers) {
          const std::vector<h3::Header> resp = {{":status", "200"}};
          if (server_h3->send_response(ev->stream_id, resp, false))
            (void)server_h3->send_body(ev->stream_id, Bytes(read_buf.data(), 100), true);
        } else if (ev->type == h3::Event::Type::Data) {
          while (server_h3->recv_body(ev->stream_id, read_buf)) {
          }
        }
      }
    } else {
      for (uint64_t id : conn->readable()) {
        (void)conn->stream_recv(id, read_buf);
        (void)conn->stream_send(id, Bytes(read_buf.data(), 100), (pn & 1) != 0);
      }
    }
    if (pn % 3 == 0) {
      if (const auto t = conn->next_timeout()) {
        now = std::max(now, *t);
        conn->on_timeout(now);
      }
    }
    for (int k = 0; k < 8; ++k) {
      auto sent = conn->send(out, now);
      if (!sent) {
        if (sent.error() != Error::Done) bug();
        break;
      }
      if (*sent > 1200) bug();
      const auto& rec = conn->recovery();
      if (rec.probes(recovery::Space::Application) == 0 && rec.bytes_in_flight() > rec.cwnd() + 1200) bug();
    }
  }
  return 0;
}
