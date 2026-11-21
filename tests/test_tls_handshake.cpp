// HandshakeReader reassembly, TlsServer <-> TlsClient loopback handshakes,
// and handshake failure paths.

#include <catch2/catch_test_macros.hpp>

#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "cq/crypto/signature.h"
#include "cq/tls/client.h"
#include "cq/tls/handshake_reader.h"
#include "cq/tls/server.h"
#include "test_util.h"

using namespace cq;
using namespace cq::tls;
using cq::test::to_hex;

namespace {

std::vector<uint8_t> message(HandshakeType type, size_t body_len, uint8_t fill) {
  std::vector<uint8_t> m(kHeaderLen + body_len, fill);
  m[0] = static_cast<uint8_t>(type);
  m[1] = static_cast<uint8_t>(body_len >> 16);
  m[2] = static_cast<uint8_t>(body_len >> 8);
  m[3] = static_cast<uint8_t>(body_len);
  return m;
}

}  // namespace

// ---- HandshakeReader -----------------------------------------------------------

TEST_CASE("HandshakeReader: message split across frames is held until complete") {
  HandshakeReader r;
  const auto m = message(HandshakeType::Finished, 32, 0xab);
  REQUIRE(r.add(0, Bytes(m).first(3)));
  auto n = r.next();
  REQUIRE(n);
  CHECK_FALSE(n->has_value());
  REQUIRE(r.add(3, Bytes(m).subspan(3, 10)));
  n = r.next();
  REQUIRE(n);
  CHECK_FALSE(n->has_value());  // D6: a partial message is never parsed
  CHECK(r.has_partial_data());
  REQUIRE(r.add(13, Bytes(m).subspan(13)));
  n = r.next();
  REQUIRE(n);
  REQUIRE(n->has_value());
  CHECK((*n)->type == HandshakeType::Finished);
  CHECK((*n)->body.size() == 32);
  CHECK(to_hex((*n)->raw) == to_hex(m));
  CHECK_FALSE(r.has_partial_data());
  CHECK(r.read_offset() == m.size());
}

TEST_CASE("HandshakeReader: out-of-order, duplicate and overlapping data") {
  HandshakeReader r;
  auto stream = message(HandshakeType::EncryptedExtensions, 20, 1);
  const auto second = message(HandshakeType::Certificate, 50, 2);
  stream.insert(stream.end(), second.begin(), second.end());
  const Bytes s(stream);

  REQUIRE(r.add(40, s.subspan(40)));      // tail first
  REQUIRE(r.add(10, s.subspan(10, 20)));  // middle
  REQUIRE(r.add(10, s.subspan(10, 5)));   // duplicate
  auto n = r.next();
  REQUIRE(n);
  CHECK_FALSE(n->has_value());
  REQUIRE(r.add(0, s.first(15)));  // head, overlapping the middle
  REQUIRE(r.add(25, s.subspan(25, 20)));
  n = r.next();
  REQUIRE(n);
  REQUIRE(n->has_value());
  CHECK((*n)->type == HandshakeType::EncryptedExtensions);
  n = r.next();
  REQUIRE(n);
  REQUIRE(n->has_value());
  CHECK((*n)->type == HandshakeType::Certificate);
  CHECK(to_hex((*n)->raw) == to_hex(second));
  n = r.next();
  REQUIRE(n);
  CHECK_FALSE(n->has_value());
  // Retransmission of already consumed data is ignored.
  REQUIRE(r.add(0, s));
  n = r.next();
  REQUIRE(n);
  CHECK_FALSE(n->has_value());
  CHECK_FALSE(r.has_partial_data());
}

TEST_CASE("HandshakeReader: buffer and message limits") {
  HandshakeReader r(4096, 1024);
  const std::vector<uint8_t> chunk(100, 0);
  CHECK(r.add(3996, chunk));
  const auto over = r.add(3997, chunk);
  REQUIRE_FALSE(over);
  CHECK(over.error() == Error::CryptoBufferExceeded);

  HandshakeReader big(4096, 1024);
  const auto m = message(HandshakeType::Certificate, 1025, 0);
  REQUIRE(big.add(0, Bytes(m).first(4)));
  const auto n = big.next();
  REQUIRE_FALSE(n);
  CHECK(n.error() == Error::CryptoBufferExceeded);
}

// ---- Loopback handshakes --------------------------------------------------------

namespace {

struct Credentials {
  ServerConfig server;
  Credentials() {
    auto key = crypto::SigningKey::generate_ecdsa_p256();
    REQUIRE(key);
    auto cert = key->self_signed_certificate("localhost", 1);
    REQUIRE(cert);
    server.key = std::make_shared<const crypto::SigningKey>(std::move(*key));
    server.certificate_chain.push_back(std::move(*cert));
    server.alpn = {"h3"};
  }
};

const Credentials& credentials() {
  static const Credentials c;
  return c;
}

ClientConfig client_config() {
  ClientConfig c;
  c.server_name = "localhost";
  c.alpn = {"h3"};
  c.verifier = [](std::span<const std::vector<uint8_t>> chain, std::string_view name) -> TlsStatus {
    if (chain.empty() || name != "localhost") return std::unexpected(Alert::BadCertificate);
    return {};
  };
  return c;
}

const std::vector<uint8_t> kClientTp{0x01, 0x02, 0x03};
const std::vector<uint8_t> kServerTp{0x04, 0x05};

// Moves CRYPTO data between the endpoints, tracking stream offsets per level.
// `deliver` may split or reorder; the default hands over each flight whole.
using Deliver = std::function<Status(Session& to, Level level, uint64_t offset, Bytes data)>;

Status deliver_whole(Session& to, Level level, uint64_t offset, Bytes data) {
  return to.on_crypto(level, offset, data);
}

struct Link {
  std::array<uint64_t, kLevelCount> offset{};
  Status flush(Session& from, Session& to, const Deliver& deliver = deliver_whole) {
    for (size_t i = 0; i < kLevelCount; ++i) {
      const auto level = static_cast<Level>(i);
      const auto data = from.take_crypto(level);
      if (data.empty()) continue;
      const uint64_t off = offset[i];
      offset[i] += data.size();
      CQ_CHECK(deliver(to, level, off, data));
    }
    return {};
  }
};

std::vector<TrafficSecrets> drain(Session& s) {
  std::vector<TrafficSecrets> v;
  while (auto t = s.take_secrets()) v.push_back(std::move(*t));
  return v;
}

struct Handshake {
  ClientConfig client_cfg = client_config();
  TlsClient client{client_cfg, kClientTp};
  TlsServer server;
  Link c2s, s2c;

  explicit Handshake(const ServerConfig& cfg = credentials().server, RandomSource rng = {})
      : server(cfg, kServerTp, rng) {}

  void run(const Deliver& deliver = deliver_whole) {
    REQUIRE(client.start());
    REQUIRE(c2s.flush(client, server, deliver));
    REQUIRE(s2c.flush(server, client, deliver));
    REQUIRE(c2s.flush(client, server, deliver));
  }
};

void check_agreement(Handshake& h) {
  CHECK(h.client.handshake_complete());
  CHECK(h.server.handshake_complete());
  CHECK(h.client.alpn() == "h3");
  CHECK(h.server.alpn() == "h3");
  CHECK(h.server.server_name() == "localhost");
  CHECK(h.client.cipher_suite() == h.server.cipher_suite());
  REQUIRE(h.client.peer_transport_params());
  REQUIRE(h.server.peer_transport_params());
  CHECK(*h.client.peer_transport_params() == kServerTp);
  CHECK(*h.server.peer_transport_params() == kClientTp);
  CHECK(h.client.peer_certificates() == credentials().server.certificate_chain);

  const auto cs = drain(h.client);
  const auto ss = drain(h.server);
  REQUIRE(cs.size() == 2);
  REQUIRE(ss.size() == 2);
  for (size_t i = 0; i < 2; ++i) {
    CHECK(cs[i].level == ss[i].level);
    CHECK(cs[i].algorithm == ss[i].algorithm);
    CHECK(to_hex(cs[i].client.bytes()) == to_hex(ss[i].client.bytes()));
    CHECK(to_hex(cs[i].server.bytes()) == to_hex(ss[i].server.bytes()));
    CHECK(to_hex(cs[i].client.bytes()) != to_hex(cs[i].server.bytes()));
  }
  CHECK(cs[0].level == Level::Handshake);
  CHECK(cs[1].level == Level::OneRtt);
  CHECK(to_hex(h.client.exporter_master_secret().bytes()) == to_hex(h.server.exporter_master_secret().bytes()));
  CHECK(to_hex(h.client.resumption_master_secret().bytes()) ==
        to_hex(h.server.resumption_master_secret().bytes()));
  CHECK(h.client.resumption_master_secret().size() > 0);
}

}  // namespace

TEST_CASE("TLS loopback: full handshake with ECDSA P-256") {
  Handshake h;
  h.run();
  check_agreement(h);
  CHECK(h.server.cipher_suite() == suite::kAes128GcmSha256);
}

TEST_CASE("TLS loopback: every cipher suite") {
  for (uint16_t s : {suite::kAes128GcmSha256, suite::kAes256GcmSha384, suite::kChaCha20Poly1305Sha256}) {
    Handshake h;
    h.client_cfg.cipher_suites = {s};
    h.run();
    check_agreement(h);
    CHECK(h.server.cipher_suite() == s);
  }
  // Secret length follows the suite hash.
  Handshake h;
  h.client_cfg.cipher_suites = {suite::kAes256GcmSha384};
  h.run();
  const auto secrets = drain(h.client);
  REQUIRE_FALSE(secrets.empty());
  CHECK(secrets[0].client.size() == 48);
  CHECK(secrets[0].algorithm == crypto::Algorithm::Aes256Gcm);
}

TEST_CASE("TLS loopback: one byte at a time, in reverse order (D6)") {
  Handshake h;
  h.run([](Session& to, Level level, uint64_t offset, Bytes data) -> Status {
    for (size_t i = data.size(); i-- > 0;) CQ_CHECK(to.on_crypto(level, offset + i, data.subspan(i, 1)));
    return {};
  });
  check_agreement(h);
}

TEST_CASE("TLS loopback: ServerHello random comes from the RNG, not the clock (D1)") {
  auto server_random = [](RandomSource rng) {
    Handshake h(credentials().server, rng);
    REQUIRE(h.client.start());
    REQUIRE(h.c2s.flush(h.client, h.server));
    const auto sh = h.server.take_crypto(Level::Initial);
    REQUIRE(sh.size() > 38);
    return std::vector<uint8_t>(sh.begin() + 6, sh.begin() + 38);
  };
  const auto a = server_random({});
  const auto b = server_random({});
  CHECK(a != b);

  RandomSource fixed{[](void*, MutBytes out) { std::fill(out.begin(), out.end(), uint8_t{0x5a}); }, nullptr};
  CHECK(server_random(fixed) == std::vector<uint8_t>(32, 0x5a));
}

// ---- Failures --------------------------------------------------------------------

TEST_CASE("TLS: no common ALPN fails with no_application_protocol (D7)") {
  Handshake h;
  h.client_cfg.alpn = {"hq-interop"};
  REQUIRE(h.client.start());
  const auto r = h.c2s.flush(h.client, h.server);
  REQUIRE_FALSE(r);
  CHECK(r.error() == Error::TlsAlert);
  CHECK(h.server.alert() == Alert::NoApplicationProtocol);
  CHECK(crypto_error_code(*h.server.alert()) == 0x0178);
}

TEST_CASE("TLS: server prefers its own ALPN order") {
  ServerConfig cfg = credentials().server;
  cfg.alpn = {"h3", "hq-interop"};
  Handshake h(cfg);
  h.client_cfg.alpn = {"hq-interop", "h3"};
  h.run();
  CHECK(h.client.alpn() == "h3");
  CHECK(h.server.alpn() == "h3");
}

TEST_CASE("TLS: certificate rejected by the verifier") {
  Handshake h;
  h.client_cfg.verifier = [](std::span<const std::vector<uint8_t>>, std::string_view) -> TlsStatus {
    return std::unexpected(Alert::BadCertificate);
  };
  REQUIRE(h.client.start());
  REQUIRE(h.c2s.flush(h.client, h.server));
  const auto r = h.s2c.flush(h.server, h.client);
  REQUIRE_FALSE(r);
  CHECK(h.client.alert() == Alert::BadCertificate);
  CHECK_FALSE(h.client.handshake_complete());
}

TEST_CASE("TLS: client without a verifier refuses to start") {
  ClientConfig cfg = client_config();
  cfg.verifier = nullptr;
  TlsClient c(cfg, kClientTp);
  const auto r = c.start();
  REQUIRE_FALSE(r);
  CHECK(r.error() == Alert::InternalError);
}

TEST_CASE("TLS: corrupted Finished messages fail with decrypt_error") {
  SECTION("server Finished") {
    Handshake h;
    REQUIRE(h.client.start());
    REQUIRE(h.c2s.flush(h.client, h.server));
    auto flight = h.server.take_crypto(Level::Handshake);
    REQUIRE(h.client.on_crypto(Level::Initial, 0, h.server.take_crypto(Level::Initial)));
    flight.back() ^= 1;  // last byte of the server Finished verify_data
    REQUIRE_FALSE(h.client.on_crypto(Level::Handshake, 0, flight));
    CHECK(h.client.alert() == Alert::DecryptError);
  }
  SECTION("client Finished") {
    Handshake h;
    REQUIRE(h.client.start());
    REQUIRE(h.c2s.flush(h.client, h.server));
    REQUIRE(h.s2c.flush(h.server, h.client));
    auto fin = h.client.take_crypto(Level::Handshake);
    fin.back() ^= 1;
    REQUIRE_FALSE(h.server.on_crypto(Level::Handshake, 0, fin));
    CHECK(h.server.alert() == Alert::DecryptError);
    CHECK_FALSE(h.server.handshake_complete());
  }
}

TEST_CASE("TLS: corrupted CertificateVerify fails") {
  Handshake h;
  REQUIRE(h.client.start());
  REQUIRE(h.c2s.flush(h.client, h.server));
  REQUIRE(h.client.on_crypto(Level::Initial, 0, h.server.take_crypto(Level::Initial)));
  auto flight = h.server.take_crypto(Level::Handshake);
  // The Finished message is the last 4 + 32 bytes; the signature ends just before.
  flight[flight.size() - 36 - 1] ^= 1;
  REQUIRE_FALSE(h.client.on_crypto(Level::Handshake, 0, flight));
  CHECK((h.client.alert() == Alert::DecryptError || h.client.alert() == Alert::DecodeError));
}

TEST_CASE("TLS: ClientHello without QUIC transport parameters") {
  std::array<uint8_t, 32> random{};
  crypto::X25519Public pub{};
  REQUIRE(crypto::x25519_public(random, pub));
  const KeyShareEntry share{group::kX25519, Bytes(pub)};
  const uint16_t suites[] = {suite::kAes128GcmSha256};
  const uint16_t groups[] = {group::kX25519};
  const uint16_t sigs[] = {0x0403};
  const Bytes alpn[] = {Bytes(reinterpret_cast<const uint8_t*>("h3"), 2)};
  ClientHelloParams p;
  p.random = random;
  p.cipher_suites = suites;
  p.supported_groups = groups;
  p.signature_algorithms = sigs;
  p.key_shares = std::span<const KeyShareEntry>(&share, 1);
  p.alpn = alpn;
  std::vector<uint8_t> ch;
  write_client_hello(ch, p);

  TlsServer server(credentials().server, kServerTp);
  REQUIRE_FALSE(server.on_crypto(Level::Initial, 0, ch));
  CHECK(server.alert() == Alert::MissingExtension);
}

TEST_CASE("TLS: unsupported key share or cipher suite") {
  SECTION("no common cipher suite") {
    ServerConfig cfg = credentials().server;
    cfg.cipher_suites = {suite::kChaCha20Poly1305Sha256};
    Handshake h(cfg);
    h.client_cfg.cipher_suites = {suite::kAes128GcmSha256};
    REQUIRE(h.client.start());
    REQUIRE_FALSE(h.c2s.flush(h.client, h.server));
    CHECK(h.server.alert() == Alert::HandshakeFailure);
  }
  SECTION("server without credentials") {
    ServerConfig cfg;
    cfg.alpn = {"h3"};
    Handshake h(cfg);
    REQUIRE(h.client.start());
    REQUIRE_FALSE(h.c2s.flush(h.client, h.server));
    CHECK(h.server.alert() == Alert::InternalError);
  }
}

TEST_CASE("TLS: messages must not span a key change") {
  Handshake h;
  REQUIRE(h.client.start());
  auto ch = h.client.take_crypto(Level::Initial);
  // Append the start of another handshake message after the ClientHello.
  ch.insert(ch.end(), {0x01, 0x00, 0x00});
  REQUIRE_FALSE(h.server.on_crypto(Level::Initial, 0, ch));
  CHECK(h.server.alert() == Alert::UnexpectedMessage);
}

TEST_CASE("TLS: unexpected messages and levels") {
  SECTION("1-RTT CRYPTO data at the server") {
    Handshake h;
    h.run();
    const auto m = message(HandshakeType::KeyUpdate, 1, 0);
    REQUIRE_FALSE(h.server.on_crypto(Level::OneRtt, 0, m));
    CHECK(h.server.alert() == Alert::UnexpectedMessage);
  }
  SECTION("Finished at the Initial level") {
    TlsServer server(credentials().server, kServerTp);
    const auto m = message(HandshakeType::Finished, 32, 0);
    REQUIRE_FALSE(server.on_crypto(Level::Initial, 0, m));
    CHECK(server.alert() == Alert::UnexpectedMessage);
  }
  SECTION("NewSessionTicket after the handshake is ignored by the client") {
    Handshake h;
    h.run();
    const auto m = message(HandshakeType::NewSessionTicket, 20, 0);
    CHECK(h.client.on_crypto(Level::OneRtt, 0, m));
    CHECK_FALSE(h.client.alert());
  }
  SECTION("a failed session stays failed") {
    TlsServer server(credentials().server, kServerTp);
    const auto m = message(HandshakeType::Finished, 32, 0);
    REQUIRE_FALSE(server.on_crypto(Level::Initial, 0, m));
    const auto again = server.on_crypto(Level::Initial, 100, m);
    REQUIRE_FALSE(again);
    CHECK(again.error() == Error::TlsAlert);
  }
}

TEST_CASE("TLS: truncated and malformed ClientHello") {
  Handshake h;
  REQUIRE(h.client.start());
  const auto ch = h.client.take_crypto(Level::Initial);
  // Rewrite the length so the body is one byte short of its content.
  for (size_t cut : {size_t{5}, size_t{40}, ch.size() - 1}) {
    std::vector<uint8_t> m(ch.begin(), ch.begin() + static_cast<std::ptrdiff_t>(cut));
    const size_t len = m.size() - kHeaderLen;
    m[1] = static_cast<uint8_t>(len >> 16);
    m[2] = static_cast<uint8_t>(len >> 8);
    m[3] = static_cast<uint8_t>(len);
    TlsServer server(credentials().server, kServerTp);
    REQUIRE_FALSE(server.on_crypto(Level::Initial, 0, m));
    CHECK(server.alert() == Alert::DecodeError);
  }
}
