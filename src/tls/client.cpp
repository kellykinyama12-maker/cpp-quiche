#include "cq/tls/client.h"

#include "util.h"

namespace cq::tls {

using detail::as_bytes;
using detail::contains;

Bytes TlsClient::transcript(std::array<uint8_t, crypto::kMaxSecretLen>& buf) const noexcept {
  return transcript_->current(MutBytes(buf.data(), buf.size()));
}

TlsStatus TlsClient::start() {
  if (state_ != State::Idle || !config_.verifier || config_.alpn.empty()) return tls::alert(Alert::InternalError);

  std::array<uint8_t, kRandomLen> client_random{};
  random(client_random);
  random(x25519_private_.resize(crypto::kX25519Len));
  crypto::X25519Public pub{};
  CQ_TLS_INTERNAL(crypto::x25519_public(x25519_private_.bytes(), pub));

  std::vector<Bytes> alpn;
  alpn.reserve(config_.alpn.size());
  for (const std::string& p : config_.alpn) {
    if (p.empty() || p.size() > 255) return tls::alert(Alert::InternalError);
    alpn.push_back(as_bytes(p));
  }
  static constexpr std::array<uint16_t, 1> kGroups{group::kX25519};
  const KeyShareEntry share{group::kX25519, Bytes(pub)};

  ClientHelloParams p;
  p.random = client_random;
  p.cipher_suites = config_.cipher_suites;
  p.supported_groups = kGroups;
  p.signature_algorithms = detail::kSignatureSchemes;
  p.key_shares = std::span<const KeyShareEntry>(&share, 1);
  p.alpn = alpn;
  if (!config_.server_name.empty()) p.server_name = as_bytes(config_.server_name);
  p.quic_transport_parameters = Bytes(local_tp_);

  std::vector<uint8_t>& initial = out(Level::Initial);
  const size_t mark = initial.size();
  write_client_hello(initial, p);
  client_hello_.assign(initial.begin() + static_cast<std::ptrdiff_t>(mark), initial.end());
  state_ = State::WaitServerHello;
  return {};
}

TlsStatus TlsClient::handle(Level level, const HandshakeMessage& msg) {
  if (level == Level::OneRtt) {
    // Session tickets are accepted and ignored until resumption is implemented.
    if (state_ == State::Done && msg.type == HandshakeType::NewSessionTicket) return {};
    return tls::alert(Alert::UnexpectedMessage);
  }
  const Level expected_level = state_ == State::WaitServerHello ? Level::Initial : Level::Handshake;
  if (level != expected_level) return tls::alert(Alert::UnexpectedMessage);
  switch (state_) {
    case State::WaitServerHello:
      if (msg.type == HandshakeType::ServerHello) return on_server_hello(msg);
      break;
    case State::WaitEncryptedExtensions:
      if (msg.type == HandshakeType::EncryptedExtensions) return on_encrypted_extensions(msg);
      break;
    case State::WaitCertificate:
      // CertificateRequest (client authentication) is not supported.
      if (msg.type == HandshakeType::Certificate) return on_certificate(msg);
      break;
    case State::WaitCertificateVerify:
      if (msg.type == HandshakeType::CertificateVerify) return on_certificate_verify(msg);
      break;
    case State::WaitFinished:
      if (msg.type == HandshakeType::Finished) return on_finished(msg);
      break;
    case State::Idle:
    case State::Done: break;
  }
  return tls::alert(Alert::UnexpectedMessage);
}

TlsStatus TlsClient::on_server_hello(const HandshakeMessage& msg) {
  CQ_TRY(const ServerHello sh, parse_server_hello(msg.body));
  // Only X25519 is offered, so a HelloRetryRequest cannot change anything
  // (RFC 8446 section 4.1.4).
  if (sh.is_hello_retry_request) return tls::alert(Alert::IllegalParameter);
  if (sh.selected_version != kTls13) return tls::alert(Alert::ProtocolVersion);
  if (!sh.legacy_session_id_echo.empty()) return tls::alert(Alert::IllegalParameter);
  if (!contains(config_.cipher_suites, sh.cipher_suite) || !suite_algorithm(sh.cipher_suite))
    return tls::alert(Alert::IllegalParameter);
  if (sh.selected_identity) return tls::alert(Alert::IllegalParameter);  // no PSK was offered
  if (!sh.key_share || sh.key_share->group != group::kX25519) return tls::alert(Alert::IllegalParameter);

  crypto::Secret shared;
  CQ_CHECK(lift(crypto::x25519(x25519_private_.bytes(), sh.key_share->key_exchange, shared), Alert::IllegalParameter));
  x25519_private_ = crypto::Secret{};

  cipher_suite_ = sh.cipher_suite;
  algorithm_ = *suite_algorithm(sh.cipher_suite);
  const crypto::Hash h = crypto::hash_of(algorithm_);
  transcript_.emplace(h);
  transcript_->update(client_hello_);
  transcript_->update(msg.raw);
  client_hello_ = {};

  std::array<uint8_t, crypto::kMaxSecretLen> th_buf{};
  schedule_.emplace(h);
  CQ_TLS_INTERNAL(schedule_->start());
  CQ_TLS_INTERNAL(schedule_->enter_handshake(shared.bytes()));
  const Bytes th = transcript(th_buf);
  CQ_TLS_INTERNAL(schedule_->derive("c hs traffic", th, client_hs_));
  CQ_TLS_INTERNAL(schedule_->derive("s hs traffic", th, server_hs_));
  CQ_CHECK(require_key_change_boundary(Level::Initial));
  push_secrets(Level::Handshake, client_hs_, server_hs_);
  state_ = State::WaitEncryptedExtensions;
  return {};
}

TlsStatus TlsClient::on_encrypted_extensions(const HandshakeMessage& msg) {
  CQ_TRY(const EncryptedExtensions ee, parse_encrypted_extensions(msg.body));
  if (!ee.alpn) return tls::alert(Alert::NoApplicationProtocol);
  bool offered = false;
  for (const std::string& p : config_.alpn) {
    if (detail::equal(*ee.alpn, p)) {
      alpn_ = p;
      offered = true;
      break;
    }
  }
  if (!offered) return tls::alert(Alert::IllegalParameter);
  if (!ee.quic_transport_parameters) return tls::alert(Alert::MissingExtension);
  if (ee.early_data) return tls::alert(Alert::IllegalParameter);  // 0-RTT was not offered
  peer_tp_.emplace(ee.quic_transport_parameters->begin(), ee.quic_transport_parameters->end());
  transcript_->update(msg.raw);
  state_ = State::WaitCertificate;
  return {};
}

TlsStatus TlsClient::on_certificate(const HandshakeMessage& msg) {
  CQ_TRY(const Certificate c, parse_certificate(msg.body));
  if (!c.request_context.empty()) return tls::alert(Alert::IllegalParameter);
  if (c.entries.empty()) return tls::alert(Alert::DecodeError);  // RFC 8446 section 4.4.2.4
  peer_chain_.clear();
  peer_chain_.reserve(c.entries.size());
  for (const CertificateEntry& e : c.entries) peer_chain_.emplace_back(e.cert_data.begin(), e.cert_data.end());
  CQ_CHECK(config_.verifier(peer_chain_, config_.server_name));
  transcript_->update(msg.raw);
  state_ = State::WaitCertificateVerify;
  return {};
}

TlsStatus TlsClient::on_certificate_verify(const HandshakeMessage& msg) {
  CQ_TRY(const CertificateVerify cv, parse_certificate_verify(msg.body));
  if (!contains(detail::kSignatureSchemes, cv.scheme)) return tls::alert(Alert::IllegalParameter);
  const auto scheme = static_cast<crypto::SignatureScheme>(cv.scheme);
  CQ_TRY(const crypto::VerifyKey key, lift(crypto::VerifyKey::from_certificate(peer_chain_.front()), Alert::BadCertificate));
  if (!key.supports(scheme)) return tls::alert(Alert::IllegalParameter);

  std::array<uint8_t, crypto::kMaxSecretLen> th_buf{};
  const std::vector<uint8_t> content = certificate_verify_input(true, transcript(th_buf));
  CQ_CHECK(lift(key.verify(scheme, content, cv.signature), Alert::DecryptError));
  transcript_->update(msg.raw);
  state_ = State::WaitFinished;
  return {};
}

TlsStatus TlsClient::on_finished(const HandshakeMessage& msg) {
  const crypto::Hash h = schedule_->hash();
  const size_t hlen = crypto::hash_len(h);
  if (msg.body.size() != hlen) return tls::alert(Alert::DecodeError);

  std::array<uint8_t, crypto::kMaxSecretLen> th_buf{};
  std::array<uint8_t, crypto::kMaxSecretLen> verify_data{};
  CQ_TLS_INTERNAL(finished_verify_data(h, server_hs_.bytes(), transcript(th_buf), MutBytes(verify_data.data(), hlen)));
  if (!crypto::constant_time_equal(Bytes(verify_data.data(), hlen), msg.body)) return tls::alert(Alert::DecryptError);
  CQ_CHECK(require_key_change_boundary(Level::Handshake));
  transcript_->update(msg.raw);

  Bytes th = transcript(th_buf);
  CQ_TLS_INTERNAL(schedule_->enter_master());
  crypto::Secret client_ap;
  crypto::Secret server_ap;
  CQ_TLS_INTERNAL(schedule_->derive("c ap traffic", th, client_ap));
  CQ_TLS_INTERNAL(schedule_->derive("s ap traffic", th, server_ap));
  CQ_TLS_INTERNAL(schedule_->derive("exp master", th, exporter_master_));

  CQ_TLS_INTERNAL(finished_verify_data(h, client_hs_.bytes(), th, MutBytes(verify_data.data(), hlen)));
  std::vector<uint8_t>& hs = out(Level::Handshake);
  const size_t mark = hs.size();
  write_finished(hs, Bytes(verify_data.data(), hlen));
  transcript_->update(Bytes(hs.data() + mark, hs.size() - mark));
  CQ_TLS_INTERNAL(schedule_->derive("res master", transcript(th_buf), resumption_master_));

  push_secrets(Level::OneRtt, client_ap, server_ap);
  client_hs_ = crypto::Secret{};
  server_hs_ = crypto::Secret{};
  state_ = State::Done;
  complete_ = true;
  return {};
}

}  // namespace cq::tls
