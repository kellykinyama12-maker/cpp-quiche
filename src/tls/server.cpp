#include "cq/tls/server.h"

#include "util.h"

namespace cq::tls {

using detail::as_bytes;
using detail::contains;

Bytes TlsServer::transcript(std::array<uint8_t, crypto::kMaxSecretLen>& buf) const noexcept {
  return transcript_->current(MutBytes(buf.data(), buf.size()));
}

TlsStatus TlsServer::handle(Level level, const HandshakeMessage& msg) {
  switch (state_) {
    case State::WaitClientHello:
      if (level != Level::Initial || msg.type != HandshakeType::ClientHello) break;
      return on_client_hello(msg);
    case State::WaitFinished:
      if (level != Level::Handshake || msg.type != HandshakeType::Finished) break;
      return on_finished(msg);
    case State::Done: break;  // no post-handshake messages from a QUIC client
  }
  return tls::alert(Alert::UnexpectedMessage);
}

TlsStatus TlsServer::on_client_hello(const HandshakeMessage& msg) {
  CQ_TRY(const ClientHello ch, parse_client_hello(msg.body));

  if (!contains(ch.supported_versions, kTls13)) return tls::alert(Alert::ProtocolVersion);
  // RFC 9001 section 8.4: QUIC clients do not use middlebox compatibility mode.
  if (!ch.legacy_session_id.empty()) return tls::alert(Alert::IllegalParameter);
  if (!config_.key || config_.certificate_chain.empty()) return tls::alert(Alert::InternalError);

  uint16_t chosen_suite = 0;
  for (uint16_t s : config_.cipher_suites) {
    if (suite_algorithm(s) && contains(ch.cipher_suites, s)) {
      chosen_suite = s;
      break;
    }
  }
  if (chosen_suite == 0) return tls::alert(Alert::HandshakeFailure);

  if (!ch.key_shares) return tls::alert(Alert::MissingExtension);
  const KeyShareEntry* share = nullptr;
  for (const KeyShareEntry& e : *ch.key_shares) {
    if (e.group == group::kX25519) {
      share = &e;
      break;
    }
  }
  // HelloRetryRequest is not implemented: a client must offer an X25519 share.
  if (share == nullptr) return tls::alert(Alert::HandshakeFailure);
  if (share->key_exchange.size() != crypto::kX25519Len) return tls::alert(Alert::IllegalParameter);

  uint16_t scheme = 0;
  for (uint16_t s : detail::kSignatureSchemes) {
    if (contains(ch.signature_algorithms, s) && config_.key->supports(static_cast<crypto::SignatureScheme>(s))) {
      scheme = s;
      break;
    }
  }
  if (scheme == 0) return tls::alert(Alert::HandshakeFailure);

  // RFC 9001 section 8.1: ALPN is mandatory; select in server preference order.
  if (!ch.alpn) return tls::alert(Alert::NoApplicationProtocol);
  for (const std::string& p : config_.alpn) {
    for (Bytes offered : *ch.alpn) {
      if (detail::equal(offered, p)) {
        alpn_ = p;
        break;
      }
    }
    if (!alpn_.empty()) break;
  }
  if (alpn_.empty()) return tls::alert(Alert::NoApplicationProtocol);

  // RFC 9001 section 8.2.
  if (!ch.quic_transport_parameters) return tls::alert(Alert::MissingExtension);
  peer_tp_.emplace(ch.quic_transport_parameters->begin(), ch.quic_transport_parameters->end());
  if (ch.server_name) server_name_.assign(ch.server_name->begin(), ch.server_name->end());

  cipher_suite_ = chosen_suite;
  algorithm_ = *suite_algorithm(chosen_suite);
  const crypto::Hash h = crypto::hash_of(algorithm_);
  const size_t hlen = crypto::hash_len(h);
  transcript_.emplace(h);
  transcript_->update(msg.raw);

  // ServerHello. D1: the random comes from the CSPRNG, never the clock.
  std::array<uint8_t, kRandomLen> server_random{};
  random(server_random);
  crypto::Secret priv;
  random(priv.resize(crypto::kX25519Len));
  crypto::X25519Public pub{};
  CQ_TLS_INTERNAL(crypto::x25519_public(priv.bytes(), pub));
  crypto::Secret shared;
  CQ_CHECK(lift(crypto::x25519(priv.bytes(), share->key_exchange, shared), Alert::IllegalParameter));

  std::vector<uint8_t>& initial = out(Level::Initial);
  size_t mark = initial.size();
  write_server_hello(initial, ServerHelloParams{server_random, {}, chosen_suite,
                                                KeyShareEntry{group::kX25519, Bytes(pub)}});
  transcript_->update(Bytes(initial.data() + mark, initial.size() - mark));

  std::array<uint8_t, crypto::kMaxSecretLen> th_buf{};
  schedule_.emplace(h);
  CQ_TLS_INTERNAL(schedule_->start());
  CQ_TLS_INTERNAL(schedule_->enter_handshake(shared.bytes()));
  crypto::Secret server_hs;
  Bytes th = transcript(th_buf);
  CQ_TLS_INTERNAL(schedule_->derive("c hs traffic", th, client_hs_));
  CQ_TLS_INTERNAL(schedule_->derive("s hs traffic", th, server_hs));
  CQ_CHECK(require_key_change_boundary(Level::Initial));
  push_secrets(Level::Handshake, client_hs_, server_hs);

  // EncryptedExtensions, Certificate, CertificateVerify, Finished.
  std::vector<uint8_t>& hs = out(Level::Handshake);
  mark = hs.size();
  write_encrypted_extensions(hs, EncryptedExtensionsParams{as_bytes(alpn_), Bytes(local_tp_), false,
                                                           ch.server_name.has_value()});
  write_certificate(hs, config_.certificate_chain);
  transcript_->update(Bytes(hs.data() + mark, hs.size() - mark));

  th = transcript(th_buf);
  const std::vector<uint8_t> signed_content = certificate_verify_input(true, th);
  std::vector<uint8_t> signature;
  CQ_TLS_INTERNAL(config_.key->sign(static_cast<crypto::SignatureScheme>(scheme), signed_content, signature));
  mark = hs.size();
  write_certificate_verify(hs, scheme, signature);
  transcript_->update(Bytes(hs.data() + mark, hs.size() - mark));

  th = transcript(th_buf);
  std::array<uint8_t, crypto::kMaxSecretLen> verify_data{};
  CQ_TLS_INTERNAL(finished_verify_data(h, server_hs.bytes(), th, MutBytes(verify_data.data(), hlen)));
  mark = hs.size();
  write_finished(hs, Bytes(verify_data.data(), hlen));
  transcript_->update(Bytes(hs.data() + mark, hs.size() - mark));

  // D8: application secrets are derived exactly once, from the transcript
  // through the server Finished (RFC 8446 section 7.1).
  th = transcript(th_buf);
  CQ_TLS_INTERNAL(schedule_->enter_master());
  crypto::Secret client_ap;
  crypto::Secret server_ap;
  CQ_TLS_INTERNAL(schedule_->derive("c ap traffic", th, client_ap));
  CQ_TLS_INTERNAL(schedule_->derive("s ap traffic", th, server_ap));
  CQ_TLS_INTERNAL(schedule_->derive("exp master", th, exporter_master_));
  push_secrets(Level::OneRtt, client_ap, server_ap);

  state_ = State::WaitFinished;
  return {};
}

TlsStatus TlsServer::on_finished(const HandshakeMessage& msg) {
  const crypto::Hash h = schedule_->hash();
  const size_t hlen = crypto::hash_len(h);
  if (msg.body.size() != hlen) return tls::alert(Alert::DecodeError);

  std::array<uint8_t, crypto::kMaxSecretLen> th_buf{};
  std::array<uint8_t, crypto::kMaxSecretLen> expected{};
  CQ_TLS_INTERNAL(finished_verify_data(h, client_hs_.bytes(), transcript(th_buf), MutBytes(expected.data(), hlen)));
  if (!crypto::constant_time_equal(Bytes(expected.data(), hlen), msg.body)) return tls::alert(Alert::DecryptError);
  CQ_CHECK(require_key_change_boundary(Level::Handshake));

  transcript_->update(msg.raw);
  CQ_TLS_INTERNAL(schedule_->derive("res master", transcript(th_buf), resumption_master_));
  client_hs_ = crypto::Secret{};
  state_ = State::Done;
  complete_ = true;
  return {};
}

}  // namespace cq::tls
