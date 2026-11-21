// Fuzzes the TLS handshake message parsers and the server state machine.
// data[0] selects: 0 ClientHello, 1 ServerHello, 2 EncryptedExtensions,
// 3 Certificate, 4 CertificateVerify (message bodies), 5 server Initial
// CRYPTO stream (complete messages with headers).

#include <cstdint>
#include <cstdlib>
#include <memory>

#include "cq/crypto/signature.h"
#include "cq/tls/messages.h"
#include "cq/tls/server.h"

using namespace cq;
using namespace cq::tls;

namespace {

const ServerConfig& server_config() {
  static const ServerConfig cfg = [] {
    ServerConfig c;
    auto key = crypto::SigningKey::generate_ecdsa_p256();
    if (!key) std::abort();
    auto cert = key->self_signed_certificate("localhost", 1);
    if (!cert) std::abort();
    c.key = std::make_shared<const crypto::SigningKey>(std::move(*key));
    c.certificate_chain.push_back(std::move(*cert));
    c.alpn = {"h3"};
    return c;
  }();
  return cfg;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;
  const Bytes in(data + 1, size - 1);
  switch (data[0] % 6) {
    case 0: {
      auto ch = parse_client_hello(in);
      if (ch && ch->pre_shared_key) {
        const auto& psk = *ch->pre_shared_key;
        if (psk.binders_offset > in.size() || psk.identities.size() != psk.binders.size()) std::abort();
      }
      break;
    }
    case 1: (void)parse_server_hello(in); break;
    case 2: (void)parse_encrypted_extensions(in); break;
    case 3: (void)parse_certificate(in); break;
    case 4: (void)parse_certificate_verify(in); break;
    case 5: {
      TlsServer server(server_config(), {0x01, 0x02});
      const auto r = server.on_crypto(Level::Initial, 0, in);
      // A failure always records an alert or a transport error; success never
      // leaves an alert behind.
      if (r && server.alert()) std::abort();
      if (!r && r.error() == Error::TlsAlert && !server.alert()) std::abort();
      break;
    }
  }
  return 0;
}
