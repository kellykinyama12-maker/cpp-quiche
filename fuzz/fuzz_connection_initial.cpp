// Fuzzes the handshake entry point: client Initial packets whose plaintext
// frames come from the input are protected with the real Initial keys and
// fed to Connection::accept(), which runs TlsServer. The input is a sequence
// of packets, each `len: u16` followed by that many plaintext bytes; every
// datagram is padded to 1200 bytes. The server's replies are drained and the
// loss timer is fired between packets. Invariants: datagrams fit 1200 bytes
// and never exceed three times the bytes received (anti-amplification).

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string_view>
#include <vector>

#include "cq/connection.h"
#include "cq/crypto/signature.h"

using namespace cq;
using namespace cq::crypto;
using namespace cq::wire;

namespace {

[[noreturn]] void bug() { std::abort(); }

const std::vector<uint8_t> kOdcid = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
const std::vector<uint8_t> kScid = {0xa1, 0xa2, 0xa3, 0xa4};
const std::vector<uint8_t> kClientCid = {0xc1, 0xc2};

const tls::ServerConfig& config() {
  static const tls::ServerConfig cfg = [] {
    tls::ServerConfig c;
    auto key = SigningKey::generate_ecdsa_p256();
    if (!key) bug();
    auto cert = key->self_signed_certificate("localhost", 1);
    if (!cert) bug();
    c.key = std::make_shared<const SigningKey>(std::move(*key));
    c.certificate_chain.push_back(std::move(*cert));
    c.alpn = {"h3"};
    return c;
  }();
  return cfg;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  TransportParams tp;
  tp.initial_max_data = 1 << 16;
  tp.initial_max_stream_data_bidi_remote = 1 << 14;
  tp.initial_max_streams_bidi = 4;
  auto conn = Connection::accept(kVersion1, kOdcid, kScid, config(), tp);
  if (!conn) bug();
  auto keys = derive_initial_keys(kVersion1, kOdcid, false);
  if (!keys) bug();

  Instant now{};
  uint64_t received = 0;
  uint64_t sent = 0;
  std::vector<uint8_t> out(1500);
  uint64_t pn = 0;
  size_t i = 0;
  while (i + 2 <= size) {
    const size_t len = (size_t{data[i]} << 8) | data[i + 1];
    i += 2;
    if (i + len > size || len > 1100) break;
    const Bytes plain(data + i, len);
    i += len;

    Header h;
    h.type = PacketType::Initial;
    h.version = kVersion1;
    h.dcid = *ConnectionId::from(kOdcid);
    h.scid = *ConnectionId::from(kClientCid);
    h.pkt_num_len = 2;
    std::vector<uint8_t> pkt(1200, 0);
    Writer w(pkt);
    if (!write_header(w, h)) bug();
    const size_t len_off = w.offset();
    if (!w.zeros(2) || !encode_pkt_num(w, pn, 2)) bug();
    const size_t header_len = w.offset();
    const size_t payload = 1200 - header_len - kTagLen;
    if (!w.bytes(plain) || !w.zeros(payload - len)) bug();
    Writer lw(MutBytes(pkt).subspan(len_off, 2));
    if (!lw.varint_with_len(2 + payload + kTagLen, 2)) bug();
    if (!protect_packet(pkt, header_len, 2, pn, payload, keys->seal.packet, keys->seal.hp)) bug();
    ++pn;

    now += std::chrono::milliseconds(30);
    received += pkt.size();
    (void)conn->recv(pkt, now);
    if (const auto t = conn->next_timeout(); t && *t <= now + std::chrono::seconds(5)) {
      now = std::max(now, *t);
      conn->on_timeout(now);
    }
    for (int k = 0; k < 8; ++k) {
      auto n = conn->send(out, now);
      if (!n) {
        if (n.error() != Error::Done) {
          std::fprintf(stderr, "send failed: %s\n", to_string(n.error()));
          bug();
        }
        break;
      }
      if (*n > 1200) bug();
      sent += *n;
      if (!conn->address_validated() && sent > 3 * received) bug();
    }
  }
  return 0;
}
