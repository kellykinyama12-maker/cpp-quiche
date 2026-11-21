#include "cq/tls/messages.h"

#include <algorithm>
#include <bitset>
#include <memory>

namespace cq::tls {

#define TLS_TRY(decl, expr) CQ_TRY(decl, lift((expr), Alert::DecodeError))
#define TLS_CHECK(expr) CQ_CHECK(lift((expr), Alert::DecodeError))

const std::array<uint8_t, kRandomLen> kHelloRetryRequestRandom = {
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};

std::optional<crypto::Algorithm> suite_algorithm(uint16_t cipher_suite) noexcept {
  switch (cipher_suite) {
    case suite::kAes128GcmSha256: return crypto::Algorithm::Aes128Gcm;
    case suite::kAes256GcmSha384: return crypto::Algorithm::Aes256Gcm;
    case suite::kChaCha20Poly1305Sha256: return crypto::Algorithm::ChaCha20Poly1305;
    default: return std::nullopt;
  }
}

namespace {

// ---- Decoding helpers -----------------------------------------------------------

TlsResult<Reader> sub_reader(Reader& r, size_t len_width, size_t min_len = 0) {
  uint32_t n = 0;
  if (len_width == 1) {
    TLS_TRY(n, r.u8());
  } else if (len_width == 2) {
    TLS_TRY(n, r.u16());
  } else {
    TLS_TRY(n, r.u24());
  }
  if (n < min_len) return alert(Alert::DecodeError);
  TLS_TRY(Bytes b, r.bytes(n));
  return Reader(b);
}

TlsResult<Bytes> opaque(Reader& r, size_t len_width, size_t min_len = 0) {
  CQ_TRY(Reader sub, sub_reader(r, len_width, min_len));
  return sub.buffer();
}

// List of uint16 with a `len_width`-byte length prefix; non-empty, even length.
TlsResult<std::vector<uint16_t>> u16_list(Reader& r, size_t len_width) {
  CQ_TRY(Reader sub, sub_reader(r, len_width, 2));
  if (sub.remaining() % 2 != 0) return alert(Alert::DecodeError);
  std::vector<uint16_t> out;
  out.reserve(sub.remaining() / 2);
  while (sub.remaining() > 0) {
    TLS_TRY(uint16_t v, sub.u16());
    out.push_back(v);
  }
  return out;
}

TlsStatus expect_end(const Reader& r) {
  if (r.remaining() != 0) return alert(Alert::DecodeError);
  return {};
}

// Iterates the extensions block. Rejects duplicates (RFC 8446 section 4.2)
// and, when `psk_must_be_last`, a pre_shared_key that is not last.
template <class F>
TlsStatus for_each_extension(Reader& r, bool psk_must_be_last, F&& on_extension) {
  CQ_TRY(Reader exts, sub_reader(r, 2));
  auto seen = std::make_unique<std::bitset<65536>>();
  while (exts.remaining() > 0) {
    TLS_TRY(uint16_t type, exts.u16());
    const size_t body_offset_in_block = exts.offset() + 2;
    CQ_TRY(Reader body, sub_reader(exts, 2));
    if (seen->test(type)) return alert(Alert::IllegalParameter);
    seen->set(type);
    if (psk_must_be_last && type == ext::kPreSharedKey && exts.remaining() != 0)
      return alert(Alert::IllegalParameter);
    CQ_CHECK(on_extension(type, body, body_offset_in_block));
    CQ_CHECK(expect_end(body));
  }
  return {};
}

TlsResult<KeyShareEntry> key_share_entry(Reader& r) {
  KeyShareEntry e;
  TLS_TRY(e.group, r.u16());
  CQ_TRY(e.key_exchange, opaque(r, 2, 1));
  return e;
}

TlsResult<PreSharedKeyOffer> psk_offer(Reader& body, size_t body_offset) {
  PreSharedKeyOffer p;
  CQ_TRY(Reader ids, sub_reader(body, 2, 7));
  while (ids.remaining() > 0) {
    PskIdentity id;
    CQ_TRY(id.identity, opaque(ids, 2, 1));
    TLS_TRY(id.obfuscated_ticket_age, ids.u32());
    p.identities.push_back(id);
  }
  p.binders_offset = body_offset + body.offset();
  CQ_TRY(Reader binders, sub_reader(body, 2, 33));
  while (binders.remaining() > 0) {
    CQ_TRY(Bytes b, opaque(binders, 1, 32));
    p.binders.push_back(b);
  }
  if (p.binders.size() != p.identities.size()) return alert(Alert::IllegalParameter);
  return p;
}

// ---- Encoding helpers -----------------------------------------------------------

class Out {
 public:
  explicit Out(std::vector<uint8_t>& v) : v_(v) {}
  void u8(uint8_t x) { v_.push_back(x); }
  void u16(uint16_t x) {
    v_.push_back(static_cast<uint8_t>(x >> 8));
    v_.push_back(static_cast<uint8_t>(x));
  }
  void bytes(Bytes b) { v_.insert(v_.end(), b.begin(), b.end()); }
  // Reserves a `width`-byte length prefix; close() fills it in.
  size_t open(size_t width) {
    const size_t pos = v_.size();
    v_.insert(v_.end(), width, 0);
    return pos;
  }
  void close(size_t pos, size_t width) {
    const size_t len = v_.size() - pos - width;
    for (size_t i = 0; i < width; ++i) v_[pos + i] = static_cast<uint8_t>(len >> (8 * (width - 1 - i)));
  }
  size_t begin_message(HandshakeType t) {
    u8(static_cast<uint8_t>(t));
    return open(3);
  }
  void end_message(size_t pos) { close(pos, 3); }
  size_t begin_extension(uint16_t type) {
    u16(type);
    return open(2);
  }
  void end_extension(size_t pos) { close(pos, 2); }
  void opaque(Bytes b, size_t width) {
    const size_t p = open(width);
    bytes(b);
    close(p, width);
  }

 private:
  std::vector<uint8_t>& v_;
};

}  // namespace

// ---- ClientHello ----------------------------------------------------------------

TlsResult<ClientHello> parse_client_hello(Bytes body) {
  Reader r(body);
  ClientHello ch;
  TLS_TRY(ch.legacy_version, r.u16());
  TLS_TRY(ch.random, r.bytes(kRandomLen));
  CQ_TRY(ch.legacy_session_id, opaque(r, 1));
  if (ch.legacy_session_id.size() > 32) return alert(Alert::DecodeError);
  CQ_TRY(ch.cipher_suites, u16_list(r, 2));
  CQ_TRY(Bytes compression, opaque(r, 1, 1));
  // TLS 1.3 requires exactly the null compression method (RFC 8446 section 4.1.2).
  if (compression.size() != 1 || compression[0] != 0) return alert(Alert::IllegalParameter);

  CQ_CHECK(for_each_extension(r, true, [&](uint16_t type, Reader& b, size_t off) -> TlsStatus {
    switch (type) {
      case ext::kServerName: {
        CQ_TRY(Reader list, sub_reader(b, 2, 1));
        while (list.remaining() > 0) {
          TLS_TRY(uint8_t name_type, list.u8());
          CQ_TRY(Bytes name, opaque(list, 2, 1));
          if (name_type == 0 && !ch.server_name) ch.server_name = name;
        }
        return {};
      }
      case ext::kSupportedGroups: {
        CQ_TRY(ch.supported_groups, u16_list(b, 2));
        return {};
      }
      case ext::kSignatureAlgorithms: {
        CQ_TRY(ch.signature_algorithms, u16_list(b, 2));
        return {};
      }
      case ext::kAlpn: {
        CQ_TRY(Reader list, sub_reader(b, 2, 2));
        std::vector<Bytes> protocols;
        while (list.remaining() > 0) {
          CQ_TRY(Bytes p, opaque(list, 1, 1));
          protocols.push_back(p);
        }
        ch.alpn = std::move(protocols);
        return {};
      }
      case ext::kSupportedVersions: {
        CQ_TRY(ch.supported_versions, u16_list(b, 1));
        return {};
      }
      case ext::kPskKeyExchangeModes: {
        CQ_TRY(Bytes modes, opaque(b, 1, 1));
        ch.psk_key_exchange_modes.assign(modes.begin(), modes.end());
        return {};
      }
      case ext::kKeyShare: {
        CQ_TRY(Reader list, sub_reader(b, 2));
        std::vector<KeyShareEntry> shares;
        while (list.remaining() > 0) {
          CQ_TRY(KeyShareEntry e, key_share_entry(list));
          for (const auto& s : shares)
            if (s.group == e.group) return alert(Alert::IllegalParameter);
          shares.push_back(e);
        }
        ch.key_shares = std::move(shares);
        return {};
      }
      case ext::kEarlyData: ch.early_data = true; return {};
      case ext::kCookie: {
        CQ_TRY(Bytes c, opaque(b, 2, 1));
        ch.cookie = c;
        return {};
      }
      case ext::kPreSharedKey: {
        // `off` is relative to the extensions block; fixed up below.
        CQ_TRY(ch.pre_shared_key, psk_offer(b, off));
        return {};
      }
      case ext::kQuicTransportParameters: {
        ch.quic_transport_parameters = b.rest();
        TLS_CHECK(b.skip(b.remaining()));
        return {};
      }
      default:
        // Unknown extensions are ignored (RFC 8446 section 4.1.2).
        TLS_CHECK(b.skip(b.remaining()));
        return {};
    }
  }));
  CQ_CHECK(expect_end(r));

  if (ch.pre_shared_key) {
    // The extension block length field sits right after the compression
    // methods; make binders_offset relative to the whole body.
    const size_t ext_block_start = 2 + kRandomLen + 1 + ch.legacy_session_id.size() + 2 +
                                   2 * ch.cipher_suites.size() + 1 + compression.size() + 2;
    ch.pre_shared_key->binders_offset += ext_block_start;
    if (ch.psk_key_exchange_modes.empty()) return alert(Alert::MissingExtension);
  }
  return ch;
}

void write_client_hello(std::vector<uint8_t>& v, const ClientHelloParams& p) {
  Out o(v);
  const size_t m = o.begin_message(HandshakeType::ClientHello);
  o.u16(kLegacyVersion);
  o.bytes(p.random);
  o.u8(0);  // legacy_session_id: empty in QUIC (RFC 9001 section 8.4)
  {
    const size_t s = o.open(2);
    for (uint16_t c : p.cipher_suites) o.u16(c);
    o.close(s, 2);
  }
  o.u8(1);
  o.u8(0);  // null compression
  const size_t exts = o.open(2);
  if (p.server_name) {
    const size_t e = o.begin_extension(ext::kServerName);
    const size_t list = o.open(2);
    o.u8(0);
    o.opaque(*p.server_name, 2);
    o.close(list, 2);
    o.end_extension(e);
  }
  {
    const size_t e = o.begin_extension(ext::kSupportedGroups);
    const size_t l = o.open(2);
    for (uint16_t g : p.supported_groups) o.u16(g);
    o.close(l, 2);
    o.end_extension(e);
  }
  {
    const size_t e = o.begin_extension(ext::kSignatureAlgorithms);
    const size_t l = o.open(2);
    for (uint16_t s : p.signature_algorithms) o.u16(s);
    o.close(l, 2);
    o.end_extension(e);
  }
  if (!p.alpn.empty()) {
    const size_t e = o.begin_extension(ext::kAlpn);
    const size_t l = o.open(2);
    for (Bytes proto : p.alpn) o.opaque(proto, 1);
    o.close(l, 2);
    o.end_extension(e);
  }
  {
    const size_t e = o.begin_extension(ext::kKeyShare);
    const size_t l = o.open(2);
    for (const auto& ks : p.key_shares) {
      o.u16(ks.group);
      o.opaque(ks.key_exchange, 2);
    }
    o.close(l, 2);
    o.end_extension(e);
  }
  {
    const size_t e = o.begin_extension(ext::kSupportedVersions);
    o.u8(2);
    o.u16(kTls13);
    o.end_extension(e);
  }
  if (p.quic_transport_parameters) {
    const size_t e = o.begin_extension(ext::kQuicTransportParameters);
    o.bytes(*p.quic_transport_parameters);
    o.end_extension(e);
  }
  o.close(exts, 2);
  o.end_message(m);
}

// ---- ServerHello ----------------------------------------------------------------

TlsResult<ServerHello> parse_server_hello(Bytes body) {
  Reader r(body);
  ServerHello sh;
  TLS_TRY(uint16_t legacy_version, r.u16());
  if (legacy_version != kLegacyVersion) return alert(Alert::IllegalParameter);
  TLS_TRY(sh.random, r.bytes(kRandomLen));
  sh.is_hello_retry_request =
      std::equal(sh.random.begin(), sh.random.end(), kHelloRetryRequestRandom.begin());
  CQ_TRY(sh.legacy_session_id_echo, opaque(r, 1));
  if (sh.legacy_session_id_echo.size() > 32) return alert(Alert::DecodeError);
  TLS_TRY(sh.cipher_suite, r.u16());
  TLS_TRY(uint8_t compression, r.u8());
  if (compression != 0) return alert(Alert::IllegalParameter);

  CQ_CHECK(for_each_extension(r, false, [&](uint16_t type, Reader& b, size_t) -> TlsStatus {
    switch (type) {
      case ext::kSupportedVersions: {
        TLS_TRY(sh.selected_version, b.u16());
        return {};
      }
      case ext::kKeyShare: {
        if (sh.is_hello_retry_request) {
          TLS_TRY(uint16_t g, b.u16());
          sh.selected_group = g;
        } else {
          CQ_TRY(KeyShareEntry e, key_share_entry(b));
          sh.key_share = e;
        }
        return {};
      }
      case ext::kPreSharedKey: {
        TLS_TRY(uint16_t id, b.u16());
        sh.selected_identity = id;
        return {};
      }
      case ext::kCookie: {
        if (!sh.is_hello_retry_request) return alert(Alert::UnsupportedExtension);
        CQ_TRY(Bytes c, opaque(b, 2, 1));
        sh.cookie = c;
        return {};
      }
      default:
        // A server may only send extensions the client offered (RFC 8446
        // section 4.2).
        return alert(Alert::UnsupportedExtension);
    }
  }));
  CQ_CHECK(expect_end(r));
  return sh;
}

void write_server_hello(std::vector<uint8_t>& v, const ServerHelloParams& p) {
  Out o(v);
  const size_t m = o.begin_message(HandshakeType::ServerHello);
  o.u16(kLegacyVersion);
  o.bytes(p.random);
  o.opaque(p.legacy_session_id_echo, 1);
  o.u16(p.cipher_suite);
  o.u8(0);
  const size_t exts = o.open(2);
  {
    const size_t e = o.begin_extension(ext::kKeyShare);
    o.u16(p.key_share.group);
    o.opaque(p.key_share.key_exchange, 2);
    o.end_extension(e);
  }
  {
    const size_t e = o.begin_extension(ext::kSupportedVersions);
    o.u16(kTls13);
    o.end_extension(e);
  }
  o.close(exts, 2);
  o.end_message(m);
}

// ---- EncryptedExtensions --------------------------------------------------------

TlsResult<EncryptedExtensions> parse_encrypted_extensions(Bytes body) {
  Reader r(body);
  EncryptedExtensions ee;
  CQ_CHECK(for_each_extension(r, false, [&](uint16_t type, Reader& b, size_t) -> TlsStatus {
    switch (type) {
      case ext::kServerName:
        if (b.remaining() != 0) return alert(Alert::DecodeError);
        ee.server_name_acknowledged = true;
        return {};
      case ext::kAlpn: {
        // Exactly one protocol (RFC 7301 section 3.1).
        CQ_TRY(Reader list, sub_reader(b, 2, 2));
        CQ_TRY(Bytes proto, opaque(list, 1, 1));
        CQ_CHECK(expect_end(list));
        ee.alpn = proto;
        return {};
      }
      case ext::kEarlyData: ee.early_data = true; return {};
      case ext::kQuicTransportParameters:
        ee.quic_transport_parameters = b.rest();
        TLS_CHECK(b.skip(b.remaining()));
        return {};
      case ext::kKeyShare:
      case ext::kPreSharedKey:
      case ext::kSupportedVersions:
      case ext::kSignatureAlgorithms:
      case ext::kPskKeyExchangeModes:
      case ext::kCookie:
        // Not allowed in EncryptedExtensions (RFC 8446 section 4.2 table).
        return alert(Alert::IllegalParameter);
      default: TLS_CHECK(b.skip(b.remaining())); return {};
    }
  }));
  CQ_CHECK(expect_end(r));
  return ee;
}

void write_encrypted_extensions(std::vector<uint8_t>& v, const EncryptedExtensionsParams& p) {
  Out o(v);
  const size_t m = o.begin_message(HandshakeType::EncryptedExtensions);
  const size_t exts = o.open(2);
  if (p.server_name_acknowledged) o.end_extension(o.begin_extension(ext::kServerName));
  if (p.alpn) {
    const size_t e = o.begin_extension(ext::kAlpn);
    const size_t l = o.open(2);
    o.opaque(*p.alpn, 1);
    o.close(l, 2);
    o.end_extension(e);
  }
  if (p.early_data) o.end_extension(o.begin_extension(ext::kEarlyData));
  if (p.quic_transport_parameters) {
    const size_t e = o.begin_extension(ext::kQuicTransportParameters);
    o.bytes(*p.quic_transport_parameters);
    o.end_extension(e);
  }
  o.close(exts, 2);
  o.end_message(m);
}

// ---- Certificate / CertificateVerify / Finished ---------------------------------

TlsResult<Certificate> parse_certificate(Bytes body) {
  Reader r(body);
  Certificate c;
  CQ_TRY(c.request_context, opaque(r, 1));
  CQ_TRY(Reader list, sub_reader(r, 3));
  while (list.remaining() > 0) {
    CertificateEntry e;
    CQ_TRY(e.cert_data, opaque(list, 3, 1));
    CQ_TRY(e.extensions, opaque(list, 2));
    c.entries.push_back(e);
  }
  CQ_CHECK(expect_end(r));
  return c;
}

void write_certificate(std::vector<uint8_t>& v, std::span<const std::vector<uint8_t>> chain) {
  Out o(v);
  const size_t m = o.begin_message(HandshakeType::Certificate);
  o.u8(0);  // certificate_request_context
  const size_t list = o.open(3);
  for (const auto& cert : chain) {
    o.opaque(cert, 3);
    o.u16(0);  // no per-certificate extensions
  }
  o.close(list, 3);
  o.end_message(m);
}

TlsResult<CertificateVerify> parse_certificate_verify(Bytes body) {
  Reader r(body);
  CertificateVerify cv;
  TLS_TRY(cv.scheme, r.u16());
  CQ_TRY(cv.signature, opaque(r, 2, 1));
  CQ_CHECK(expect_end(r));
  return cv;
}

void write_certificate_verify(std::vector<uint8_t>& v, uint16_t scheme, Bytes signature) {
  Out o(v);
  const size_t m = o.begin_message(HandshakeType::CertificateVerify);
  o.u16(scheme);
  o.opaque(signature, 2);
  o.end_message(m);
}

void write_finished(std::vector<uint8_t>& v, Bytes verify_data) {
  Out o(v);
  const size_t m = o.begin_message(HandshakeType::Finished);
  o.bytes(verify_data);
  o.end_message(m);
}

std::vector<uint8_t> certificate_verify_input(bool server, Bytes transcript_hash) {
  static constexpr std::string_view kServer = "TLS 1.3, server CertificateVerify";
  static constexpr std::string_view kClient = "TLS 1.3, client CertificateVerify";
  const std::string_view ctx = server ? kServer : kClient;
  std::array<uint8_t, 64 + kServer.size() + 1 + crypto::kMaxSecretLen> buf;
  static_assert(kServer.size() == kClient.size());
  const size_t th = std::min(transcript_hash.size(), crypto::kMaxSecretLen);
  std::fill_n(buf.begin(), 64, uint8_t{0x20});
  std::copy(ctx.begin(), ctx.end(), buf.begin() + 64);
  buf[64 + ctx.size()] = 0;
  std::copy_n(transcript_hash.begin(), th, buf.begin() + 64 + ctx.size() + 1);
  return std::vector<uint8_t>(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(64 + ctx.size() + 1 + th));
}

}  // namespace cq::tls
