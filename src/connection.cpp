#include "cq/connection.h"

#include <algorithm>
#include <cstdint>
#include <utility>

namespace cq {

namespace {

constexpr size_t kInitialMinDatagramSize = 1200;
// CRYPTO, STREAM and DATAGRAM frames use a two-byte length field.
constexpr size_t kMaxStreamFrameData = 16383;

bool packet_number_space_type(wire::PacketType type) noexcept {
  return type == wire::PacketType::Initial || type == wire::PacketType::Handshake;
}

bool is_supported_frame(const wire::Frame& frame) noexcept {
  return std::holds_alternative<wire::Padding>(frame) || std::holds_alternative<wire::Ping>(frame) ||
         std::holds_alternative<wire::Ack>(frame) || std::holds_alternative<wire::Crypto>(frame) ||
         std::holds_alternative<wire::ConnectionClose>(frame);
}

size_t long_header_prefix_len(wire::PacketType type, const ConnectionId& dcid,
                              const ConnectionId& scid) noexcept {
  // first byte, version, CID lengths and CIDs
  size_t len = 7 + dcid.size() + scid.size();
  if (type == wire::PacketType::Initial) ++len;  // empty token length
  return len;
}

Result<crypto::DirectionalKeys> keys_from_secret(crypto::Algorithm algorithm, uint32_t version, Bytes secret) {
  CQ_TRY(const auto material, crypto::derive_key_material(algorithm, version, secret));
  return crypto::DirectionalKeys::from(material);
}

}  // namespace

Connection::Connection(uint32_t version, ConnectionId original_dcid, ConnectionId local_scid,
                       crypto::InitialKeys initial_keys, const wire::TransportParams& local_params) noexcept
    : version_(version),
      original_dcid_(original_dcid),
      local_scid_(local_scid),
      initial_keys_(std::move(initial_keys)),
      local_tp_(local_params),
      streams_(local_params.initial_max_streams_bidi, local_params.initial_max_streams_uni),
      conn_fc_(local_params.initial_max_data, local_params.initial_max_data, local_params.initial_max_data) {}

Result<Connection> Connection::server(uint32_t version, Bytes original_dcid, Bytes local_scid,
                                      const wire::TransportParams& local_params) {
  if (!version_is_supported(version)) return fail(Error::InvalidVersion);
  CQ_TRY(auto odcid, ConnectionId::from(original_dcid));
  CQ_TRY(auto scid, ConnectionId::from(local_scid));
  CQ_TRY(auto keys, crypto::derive_initial_keys(version, original_dcid, true));
  return Connection(version, odcid, scid, std::move(keys), local_params);
}

Status Connection::install_handshake_secrets(crypto::Algorithm algorithm, Bytes client_secret,
                                             Bytes server_secret) noexcept {
  if (handshake_send_keys_ || handshake_recv_keys_) return fail(Error::InvalidState);
  const size_t expected_len = crypto::hash_len(crypto::hash_of(algorithm));
  if (client_secret.size() != expected_len || server_secret.size() != expected_len)
    return fail(Error::CryptoFail);
  CQ_TRY(auto recv_keys, keys_from_secret(algorithm, version_, client_secret));
  CQ_TRY(auto send_keys, keys_from_secret(algorithm, version_, server_secret));
  handshake_recv_keys_.emplace(std::move(recv_keys));
  handshake_send_keys_.emplace(std::move(send_keys));
  recovery_.set_handshake_status(true, handshake_confirmed_);
  return {};
}

Status Connection::install_application_secrets(crypto::Algorithm algorithm, Bytes client_secret,
                                               Bytes server_secret) noexcept {
  if (app_send_keys_ || app_recv_keys_) return fail(Error::InvalidState);
  const size_t expected_len = crypto::hash_len(crypto::hash_of(algorithm));
  if (client_secret.size() != expected_len || server_secret.size() != expected_len)
    return fail(Error::CryptoFail);
  CQ_TRY(auto recv_keys, keys_from_secret(algorithm, version_, client_secret));
  CQ_TRY(auto send_keys, keys_from_secret(algorithm, version_, server_secret));
  app_recv_keys_.emplace(std::move(recv_keys));
  app_send_keys_.emplace(std::move(send_keys));
  return {};
}

void Connection::set_peer_transport_params(const wire::TransportParams& params) {
  peer_tp_ = params;
  peer_max_data_ = std::max(peer_max_data_, params.initial_max_data);
  streams_.update_peer_max_streams_bidi(params.initial_max_streams_bidi);
  streams_.update_peer_max_streams_uni(params.initial_max_streams_uni);
  recovery_.set_max_ack_delay(std::chrono::milliseconds(std::min<uint64_t>(params.max_ack_delay, 1 << 14)));
}

void Connection::confirm_handshake() noexcept {
  if (handshake_confirmed_) return;
  handshake_confirmed_ = true;
  handshake_done_pending_ = true;
  recovery_.set_handshake_status(handshake_recv_keys_.has_value(), true);
}

// ---- Receive ----------------------------------------------------------------------

Result<size_t> Connection::recv(MutBytes datagram, Instant now) {
  if (datagram.empty()) return fail(Error::InvalidPacket);

  size_t process_end = 0;
  size_t offset = 0;
  std::optional<ConnectionId> candidate_peer_scid = peer_scid_;
  bool saw_handshake = false;
  bool saw_initial = false;

  // Check all packet boundaries and routing fields before mutating the
  // datagram. Stop before a packet whose keys TLS has not supplied yet.
  while (offset < datagram.size()) {
    const Bytes remaining(datagram.data() + offset, datagram.size() - offset);
    CQ_TRY(auto header, wire::parse_header(remaining, local_scid_.size()));
    if (header.type == wire::PacketType::Short) {
      // A short header has no length: it runs to the end of the datagram.
      if (header.dcid != local_scid_ || !candidate_peer_scid) return fail(Error::InvalidPacket);
      if (!app_recv_keys_) {
        if (process_end == 0) return fail(Error::InvalidState);
        break;
      }
      process_end = datagram.size();
      break;
    }
    if (!packet_number_space_type(header.type)) return fail(Error::InvalidState);
    if (header.version != version_) return fail(Error::InvalidVersion);
    if (header.type == wire::PacketType::Initial) {
      if (saw_handshake || header.dcid != original_dcid_) return fail(Error::InvalidPacket);
      saw_initial = true;
    } else {
      if (header.dcid != local_scid_ || !candidate_peer_scid) return fail(Error::InvalidPacket);
      saw_handshake = true;
    }
    if (candidate_peer_scid && header.scid != *candidate_peer_scid) return fail(Error::InvalidPacket);
    if (!candidate_peer_scid) candidate_peer_scid = header.scid;

    if (header.type == wire::PacketType::Handshake && !handshake_recv_keys_) {
      if (process_end == 0) return fail(Error::InvalidState);
      break;
    }

    const size_t packet_len = header.pn_offset + static_cast<size_t>(header.length);
    if (packet_len == 0 || packet_len > remaining.size()) return fail(Error::InvalidPacket);
    offset += packet_len;
    process_end = offset;
  }

  if (process_end == 0) return fail(Error::InvalidPacket);
  if (saw_initial && datagram.size() < kInitialMinDatagramSize) return fail(Error::InvalidPacket);

  offset = 0;
  while (offset < process_end) {
    MutBytes remaining(datagram.data() + offset, process_end - offset);
    CQ_TRY(auto header, wire::parse_header(Bytes(remaining.data(), remaining.size()), local_scid_.size()));
    if (header.type == wire::PacketType::Short) {
      CQ_CHECK(process_application_packet(remaining, std::move(header), now));
      offset = process_end;
      break;
    }
    const size_t packet_len = header.pn_offset + static_cast<size_t>(header.length);
    MutBytes packet = remaining.first(packet_len);
    if (header.type == wire::PacketType::Initial) {
      CQ_CHECK(process_packet(packet, std::move(header), initial_space_, initial_keys_.open,
                              EncryptionLevel::Initial));
    } else {
      CQ_CHECK(process_packet(packet, std::move(header), handshake_space_, *handshake_recv_keys_,
                              EncryptionLevel::Handshake));
    }
    offset += packet_len;
  }
  return process_end;
}

Status Connection::process_packet(MutBytes packet, wire::Header header, PacketNumberSpace& space,
                                  const crypto::DirectionalKeys& keys, EncryptionLevel level) {
  const uint64_t largest = space.received_packets.largest().value_or(0);
  CQ_CHECK(crypto::unprotect_header(packet, header, keys.hp, largest));
  if (header.pkt_num > kMaxVarint) return fail(Error::InvalidPacket);
  CQ_TRY(auto plaintext, crypto::open_payload(packet, header, keys.packet));

  Reader reader(Bytes(plaintext.data(), plaintext.size()));
  bool ack_eliciting = false;
  bool connection_close = false;
  const bool duplicate = space.received_packets.contains(header.pkt_num);
  std::optional<uint64_t> largest_acked;
  size_t crypto_bytes = 0;
  while (reader.remaining() != 0) {
    CQ_TRY(auto frame, wire::parse_frame(reader, header.type));
    if (!is_supported_frame(frame)) return fail(Error::InvalidState);
    ack_eliciting = ack_eliciting || wire::is_ack_eliciting(frame);

    if (const auto* ack = std::get_if<wire::Ack>(&frame)) {
      if (space.next_send_packet_number == 0 || ack->largest >= space.next_send_packet_number)
        return fail(Error::InvalidFrame);
      if (!largest_acked || ack->largest > *largest_acked) largest_acked = ack->largest;
    } else if (const auto* crypto = std::get_if<wire::Crypto>(&frame)) {
      if (!duplicate && crypto->data.size() > kMaxPendingCrypto - pending_crypto_bytes_ - crypto_bytes)
        return fail(Error::CryptoBufferExceeded);
      if (!duplicate) crypto_bytes += crypto->data.size();
    } else if (std::holds_alternative<wire::ConnectionClose>(frame)) {
      connection_close = true;
    }
  }

  if (largest_acked && (!space.has_largest_acked || *largest_acked > space.largest_acked)) {
    space.largest_acked = *largest_acked;
    space.has_largest_acked = true;
  }
  if (duplicate) {
    space.ack_pending = space.ack_pending || ack_eliciting;
    return {};
  }

  Reader copy_reader(Bytes(plaintext.data(), plaintext.size()));
  while (copy_reader.remaining() != 0) {
    CQ_TRY(auto frame, wire::parse_frame(copy_reader, header.type));
    if (const auto* crypto = std::get_if<wire::Crypto>(&frame); crypto && !crypto->data.empty()) {
      CryptoData data;
      data.level = level;
      data.offset = crypto->offset;
      data.data.assign(crypto->data.begin(), crypto->data.end());
      crypto_data_.push_back(std::move(data));
    }
  }

  space.received_packets.insert(header.pkt_num, header.pkt_num + 1);
  space.ack_pending = space.ack_pending || ack_eliciting;
  if (connection_close) closed_ = true;
  if (level == EncryptionLevel::Initial && !peer_scid_) peer_scid_ = header.scid;
  pending_crypto_bytes_ += crypto_bytes;
  return {};
}

Status Connection::process_application_packet(MutBytes packet, wire::Header header, Instant now) {
  PacketNumberSpace& space = application_space_;
  const uint64_t largest = space.received_packets.largest().value_or(0);
  CQ_CHECK(crypto::unprotect_header(packet, header, app_recv_keys_->hp, largest));
  if (header.pkt_num > kMaxVarint) return fail(Error::InvalidPacket);
  // Key update (RFC 9001 section 6) is not implemented.
  if (header.key_phase) return fail(Error::InvalidState);
  CQ_TRY(auto plaintext, crypto::open_payload(packet, header, app_recv_keys_->packet));
  if (space.received_packets.contains(header.pkt_num)) return {};

  // 1-RTT frames are applied as they are parsed: any error is a connection
  // error, after which the connection is closed.
  Reader reader(Bytes(plaintext.data(), plaintext.size()));
  bool ack_eliciting = false;
  while (reader.remaining() != 0) {
    CQ_TRY(auto frame, wire::parse_frame(reader, wire::PacketType::Short));
    ack_eliciting = ack_eliciting || wire::is_ack_eliciting(frame);
    CQ_CHECK(on_frame(frame, now));
  }
  space.received_packets.insert(header.pkt_num, header.pkt_num + 1);
  space.ack_pending = space.ack_pending || ack_eliciting;
  return {};
}

Status Connection::queue_crypto(EncryptionLevel level, const wire::Crypto& frame) {
  if (frame.data.empty()) return {};
  if (frame.data.size() > kMaxPendingCrypto - pending_crypto_bytes_) return fail(Error::CryptoBufferExceeded);
  CryptoData data;
  data.level = level;
  data.offset = frame.offset;
  data.data.assign(frame.data.begin(), frame.data.end());
  pending_crypto_bytes_ += data.data.size();
  crypto_data_.push_back(std::move(data));
  return {};
}

Status Connection::charge_rx(uint64_t grown) {
  // D10: the sum of the highest offsets received on all streams is bounded by
  // MAX_DATA.
  rx_data_ += grown;
  if (rx_data_ > conn_fc_.max_data()) return fail(Error::FlowControl);
  return {};
}

Result<stream::Stream*> Connection::peer_stream(uint64_t id, bool needs_recv) {
  if (!peer_tp_) return fail(Error::InvalidState);
  const bool local = stream::is_local(id, true);
  const bool bidi = stream::is_bidi(id);
  // Our unidirectional streams have no receive side, the peer's no send side.
  if (needs_recv && local && !bidi) return fail(Error::InvalidState);
  if (!needs_recv && !local && !bidi) return fail(Error::InvalidState);
  if (stream::Stream* s = streams_.get(id)) return s;
  if (local) {
    if (streams_.is_collected(id)) return static_cast<stream::Stream*>(nullptr);
    return fail(Error::InvalidState);  // a stream we never opened
  }
  auto created = streams_.get_or_create(id, local_tp_, *peer_tp_, false, true);
  if (!created && created.error() == Error::Done) return static_cast<stream::Stream*>(nullptr);
  return created;
}

void Connection::update_stream_sets(stream::Stream& s) {
  streams_.set_readable(s, s.is_readable());
  streams_.set_writable(s, s.is_writable());
  streams_.set_flushable(s, s.is_flushable());
}

void Connection::maybe_collect(stream::Stream& s) {
  if (!s.is_complete()) return;
  const uint64_t id = s.id();
  // A queued RESET_STREAM or STOP_SENDING must be sent first.
  if (streams_.resets().contains(id) || streams_.stopped().contains(id)) return;
  streams_.collect(id);
}

Status Connection::on_frame(const wire::Frame& frame, Instant now) {
  if (const auto* f = std::get_if<wire::Stream>(&frame)) {
    CQ_TRY(stream::Stream* s, peer_stream(f->stream_id, true));
    if (!s) return {};
    CQ_TRY(const uint64_t grown, s->recv.write(f->offset, f->data, f->fin));
    CQ_CHECK(charge_rx(grown));
    // After STOP_SENDING the data is discarded, so its credit is returned.
    if (s->recv.is_draining()) conn_fc_.add_consumed(grown);
    update_stream_sets(*s);
    maybe_collect(*s);
  } else if (const auto* a = std::get_if<wire::Ack>(&frame)) {
    CQ_CHECK(on_application_ack(*a, now));
  } else if (const auto* r = std::get_if<wire::ResetStream>(&frame)) {
    CQ_TRY(stream::Stream* s, peer_stream(r->stream_id, true));
    if (!s) return {};
    CQ_TRY(const auto res, s->recv.reset(r->error_code, r->final_size));
    CQ_CHECK(charge_rx(res.max_data_delta));
    conn_fc_.add_consumed(res.consumed_flowcontrol);
    update_stream_sets(*s);
    maybe_collect(*s);
  } else if (const auto* ss = std::get_if<wire::StopSending>(&frame)) {
    CQ_TRY(stream::Stream* s, peer_stream(ss->stream_id, false));
    if (!s) return {};
    // RFC 9000 section 3.5: answer with RESET_STREAM carrying the final size.
    if (auto res = s->send.stop(ss->error_code)) {
      streams_.set_reset(s->id(), std::pair{ss->error_code, res->final_size});
    }
    update_stream_sets(*s);
  } else if (const auto* md = std::get_if<wire::MaxData>(&frame)) {
    peer_max_data_ = std::max(peer_max_data_, md->max);
  } else if (const auto* msd = std::get_if<wire::MaxStreamData>(&frame)) {
    CQ_TRY(stream::Stream* s, peer_stream(msd->stream_id, false));
    if (!s) return {};
    s->send.update_max_data(msd->max);
    update_stream_sets(*s);
  } else if (const auto* ms = std::get_if<wire::MaxStreams>(&frame)) {
    if (ms->bidi) {
      streams_.update_peer_max_streams_bidi(ms->max);
    } else {
      streams_.update_peer_max_streams_uni(ms->max);
    }
  } else if (const auto* c = std::get_if<wire::Crypto>(&frame)) {
    CQ_CHECK(queue_crypto(EncryptionLevel::Application, *c));
  } else if (const auto* pc = std::get_if<wire::PathChallenge>(&frame)) {
    if (path_responses_.size() < kMaxPathResponses) path_responses_.push_back(pc->data);
  } else if (std::holds_alternative<wire::ConnectionClose>(frame) ||
             std::holds_alternative<wire::ApplicationClose>(frame)) {
    closed_ = true;
  } else if (std::holds_alternative<wire::HandshakeDone>(frame) || std::holds_alternative<wire::NewToken>(frame)) {
    // Server-only frames (RFC 9000 sections 19.7 and 19.20).
    return fail(Error::InvalidPacket);
  } else if (std::holds_alternative<wire::Datagram>(frame)) {
    // RFC 9221 section 3: not advertised, so a protocol violation.
    return fail(local_tp_.max_datagram_frame_size ? Error::InvalidState : Error::InvalidPacket);
  }
  // PADDING, PING, PATH_RESPONSE, the *_BLOCKED frames, and NEW/RETIRE
  // CONNECTION_ID (only the handshake CID is used) need no action.
  return {};
}

Status Connection::on_application_ack(const wire::Ack& ack, Instant now) {
  PacketNumberSpace& space = application_space_;
  if (space.next_send_packet_number == 0 || ack.largest >= space.next_send_packet_number)
    return fail(Error::InvalidFrame);
  if (!space.has_largest_acked || ack.largest > space.largest_acked) {
    space.largest_acked = ack.largest;
    space.has_largest_acked = true;
  }
  // The range count is bounded by the frame size, so nothing is evicted.
  RangeSet acked(SIZE_MAX);
  CQ_CHECK(ack.ranges(acked));
  // ACK Delay is in units of 2^ack_delay_exponent microseconds (RFC 9000
  // section 19.3; dart_quiche uses the raw value, D15).
  const uint64_t exponent = peer_tp_ ? std::min<uint64_t>(peer_tp_->ack_delay_exponent, 20) : 3;
  const uint64_t delay_units = std::min<uint64_t>(ack.ack_delay, uint64_t{1} << 40);
  const Duration ack_delay = std::chrono::microseconds(delay_units << exponent);

  const recovery::AckOutcome outcome = recovery_.on_ack_received(recovery::Space::Application, acked, ack_delay, now);
  for (uint64_t pn : outcome.acked) {
    auto it = sent_.find(pn);
    if (it == sent_.end()) continue;
    for (const SentStreamChunk& c : it->second.streams) {
      if (stream::Stream* s = streams_.get(c.id)) {
        s->send.ack(c.offset, c.len, c.fin);
        maybe_collect(*s);
      }
    }
    sent_.erase(it);
  }
  for (uint64_t pn : outcome.lost) on_packet_lost(pn);
  return {};
}

void Connection::requeue_stream_data(const SentPacket& p) {
  for (const SentStreamChunk& c : p.streams) {
    if (stream::Stream* s = streams_.get(c.id)) {
      s->send.retransmit(c.offset, c.len, c.fin);
      streams_.set_flushable(*s, s->is_flushable());
    }
  }
}

void Connection::on_packet_lost(uint64_t packet_number) {
  auto it = sent_.find(packet_number);
  if (it == sent_.end()) return;
  SentPacket p = std::move(it->second);
  sent_.erase(it);
  requeue_stream_data(p);
  if (p.handshake_done) handshake_done_pending_ = true;
  if (p.max_data) max_data_pending_ = true;
  if (p.max_streams_bidi) max_streams_bidi_pending_ = true;
  if (p.max_streams_uni) max_streams_uni_pending_ = true;
  for (uint64_t id : p.max_stream_data) {
    if (streams_.get(id)) streams_.set_almost_full(id, true);
  }
  for (const auto& [id, code_and_size] : p.resets) streams_.set_reset(id, code_and_size);
  for (const auto& [id, code] : p.stops) {
    if (streams_.get(id)) streams_.set_stopped(id, code);
  }
}

void Connection::on_timeout(Instant now) {
  const auto outcome = recovery_.on_timeout(now);
  if (!outcome || outcome->space != recovery::Space::Application) return;
  for (uint64_t pn : outcome->lost) on_packet_lost(pn);
  for (uint64_t pn : outcome->probes) {
    if (auto it = sent_.find(pn); it != sent_.end()) requeue_stream_data(it->second);
  }
}

// ---- Application stream API ---------------------------------------------------------

Result<size_t> Connection::stream_send(uint64_t id, Bytes data, bool fin) {
  stream::Stream* s = streams_.get(id);
  if (!s) {
    if (streams_.is_collected(id)) return fail(Error::Done);
    if (!stream::is_local(id, true) || !peer_tp_) return fail(Error::InvalidState);
    CQ_TRY(s, streams_.get_or_create(id, local_tp_, *peer_tp_, true, true));
  }
  if (!stream::is_local(id, true) && !stream::is_bidi(id)) return fail(Error::InvalidState);
  CQ_TRY(const size_t n, s->send.write(data, fin));
  update_stream_sets(*s);
  return n;
}

Result<stream::ReadResult> Connection::stream_recv(uint64_t id, MutBytes out) {
  stream::Stream* s = streams_.get(id);
  if (!s) return fail(streams_.is_collected(id) ? Error::Done : Error::InvalidState);
  if (stream::is_local(id, true) && !stream::is_bidi(id)) return fail(Error::InvalidState);
  auto r = s->recv.read(out);
  if (r) {
    conn_fc_.add_consumed(r->len);
    if (s->recv.almost_full()) streams_.set_almost_full(id, true);
  }
  update_stream_sets(*s);
  maybe_collect(*s);
  return r;
}

Status Connection::stream_reset(uint64_t id, uint64_t error_code) {
  stream::Stream* s = streams_.get(id);
  if (!s || (!stream::is_local(id, true) && !stream::is_bidi(id))) return fail(Error::InvalidState);
  CQ_TRY(const auto r, s->send.shutdown());
  streams_.set_reset(id, std::pair{error_code, r.final_size});
  update_stream_sets(*s);
  return {};
}

Status Connection::stream_stop_sending(uint64_t id, uint64_t error_code) {
  stream::Stream* s = streams_.get(id);
  if (!s || (stream::is_local(id, true) && !stream::is_bidi(id))) return fail(Error::InvalidState);
  CQ_TRY(const uint64_t unread, s->recv.shutdown());
  conn_fc_.add_consumed(unread);
  streams_.set_stopped(id, error_code);
  update_stream_sets(*s);
  return {};
}

Result<uint64_t> Connection::stream_capacity(uint64_t id) {
  stream::Stream* s = streams_.get(id);
  if (!s) return fail(streams_.is_collected(id) ? Error::Done : Error::InvalidState);
  return s->send.cap();
}

std::optional<CryptoData> Connection::take_crypto() {
  if (crypto_data_.empty()) return std::nullopt;
  CryptoData data = std::move(crypto_data_.front());
  crypto_data_.pop_front();
  pending_crypto_bytes_ -= data.data.size();
  return data;
}

// ---- Send -------------------------------------------------------------------------

Result<size_t> Connection::write_ack(PacketNumberSpace& space, wire::PacketType type,
                                     const crypto::DirectionalKeys& keys, MutBytes out) {
  if (!space.ack_pending || !peer_scid_) return size_t{0};
  if (space.next_send_packet_number > kMaxVarint) return fail(Error::InvalidState);

  const size_t ack_len = wire::ack_wire_len(space.received_packets, 0);
  const size_t pn_len = wire::pkt_num_len(space.next_send_packet_number,
                                          space.has_largest_acked ? space.largest_acked : 0);
  const size_t payload_len = std::max(ack_len, pn_len < 4 ? 4 - pn_len : size_t{0});
  const size_t protected_len = pn_len + payload_len + crypto::kTagLen;
  const size_t packet_len = long_header_prefix_len(type, *peer_scid_, local_scid_) +
                            varint_len(protected_len) + protected_len;
  if (out.size() < packet_len) return fail(Error::BufferTooShort);

  wire::Header header;
  header.type = type;
  header.version = version_;
  header.dcid = *peer_scid_;
  header.scid = local_scid_;
  header.pkt_num = space.next_send_packet_number;
  header.pkt_num_len = pn_len;

  Writer writer(out.first(packet_len));
  CQ_CHECK(wire::write_header(writer, header));
  CQ_CHECK(writer.varint(protected_len));
  CQ_CHECK(wire::encode_pkt_num(writer, header.pkt_num, pn_len));
  const size_t header_len = writer.offset();
  CQ_CHECK(wire::encode_ack(writer, space.received_packets, 0));
  const size_t encoded_payload_len = writer.offset() - header_len;
  CQ_CHECK(writer.zeros(payload_len - encoded_payload_len));

  CQ_TRY(const size_t written, crypto::protect_packet(out.first(packet_len), header_len, pn_len,
                                                       header.pkt_num, payload_len, keys.packet, keys.hp));
  if (written != packet_len) return fail(Error::InvalidState);
  ++space.next_send_packet_number;
  space.ack_pending = false;
  return written;
}

Result<size_t> Connection::send_acknowledgements(MutBytes out) {
  if (!initial_space_.ack_pending && !handshake_space_.ack_pending) return fail(Error::Done);
  size_t total = 0;

  if (initial_space_.ack_pending) {
    CQ_TRY(const size_t n, write_ack(initial_space_, wire::PacketType::Initial, initial_keys_.seal,
                                     out.subspan(total)));
    total += n;
  }
  if (handshake_space_.ack_pending) {
    if (!handshake_send_keys_) {
      if (total != 0) return total;
      return fail(Error::InvalidState);
    }
    auto n = write_ack(handshake_space_, wire::PacketType::Handshake, *handshake_send_keys_,
                       out.subspan(total));
    if (!n) {
      if (total != 0 && n.error() == Error::BufferTooShort) return total;
      return std::unexpected(n.error());
    }
    total += *n;
  }
  return total;
}

Result<size_t> Connection::write_application(MutBytes out, Instant now) {
  PacketNumberSpace& space = application_space_;
  if (space.next_send_packet_number > kMaxVarint) return fail(Error::InvalidState);
  const uint64_t pn = space.next_send_packet_number;
  const size_t pn_len = wire::pkt_num_len(pn, space.has_largest_acked ? space.largest_acked : 0);
  const size_t header_len = 1 + peer_scid_->size() + pn_len;
  if (out.size() < header_len + 4 + crypto::kTagLen) return fail(Error::BufferTooShort);

  // Congestion control (RFC 9002 section 7; dart_quiche never consults the
  // window, D14). ACK-only packets are not limited; a probe is always allowed.
  const bool probing = recovery_.probes(recovery::Space::Application) != 0;
  bool ack_only = false;
  if (const uint64_t avail = recovery_.cwnd_available(); avail < out.size()) {
    constexpr size_t kMinUsefulPayload = 32;
    if (avail >= header_len + crypto::kTagLen + kMinUsefulPayload) {
      out = out.first(static_cast<size_t>(avail));
    } else {
      ack_only = true;
    }
  }
  if (ack_only && !space.ack_pending) return fail(Error::Done);

  wire::Header header;
  header.type = wire::PacketType::Short;
  header.dcid = *peer_scid_;
  header.pkt_num = pn;
  header.pkt_num_len = pn_len;
  Writer w(out.first(out.size() - crypto::kTagLen));
  CQ_CHECK(wire::write_header(w, header));
  CQ_CHECK(wire::encode_pkt_num(w, pn, pn_len));

  SentPacket sent;
  bool ack_eliciting = false;
  bool ack_written = false;
  if (space.ack_pending && wire::ack_wire_len(space.received_packets, 0) <= w.remaining()) {
    CQ_CHECK(wire::encode_ack(w, space.received_packets, 0));
    ack_written = true;
  }
  // Every frame below is ack-eliciting, so none is sent when the congestion
  // window only leaves room for an ACK.
  auto put = [&](const wire::Frame& f) -> bool {
    if (ack_only || wire::wire_len(f) > w.remaining() || !wire::encode_frame(w, f)) return false;
    ack_eliciting = true;
    return true;
  };

  if (handshake_done_pending_ && put(wire::HandshakeDone{})) {
    handshake_done_pending_ = false;
    sent.handshake_done = true;
  }
  // PATH_RESPONSE is not retransmitted (RFC 9000 section 8.2.2).
  while (!path_responses_.empty() && put(wire::PathResponse{path_responses_.front()})) path_responses_.pop_front();

  if (conn_fc_.should_update_max_data()) {
    conn_fc_.update_max_data(now);
    max_data_pending_ = true;
  }
  if (max_data_pending_ && put(wire::MaxData{conn_fc_.max_data()})) {
    max_data_pending_ = false;
    sent.max_data = true;
  }
  if (streams_.should_update_max_streams_bidi()) {
    streams_.update_max_streams_bidi();
    max_streams_bidi_pending_ = true;
  }
  if (max_streams_bidi_pending_ && put(wire::MaxStreams{true, streams_.max_streams_bidi()})) {
    max_streams_bidi_pending_ = false;
    sent.max_streams_bidi = true;
  }
  if (streams_.should_update_max_streams_uni()) {
    streams_.update_max_streams_uni();
    max_streams_uni_pending_ = true;
  }
  if (max_streams_uni_pending_ && put(wire::MaxStreams{false, streams_.max_streams_uni()})) {
    max_streams_uni_pending_ = false;
    sent.max_streams_uni = true;
  }

  const std::vector<uint64_t> almost_full(streams_.almost_full().begin(), streams_.almost_full().end());
  for (uint64_t id : almost_full) {
    stream::Stream* s = streams_.get(id);
    if (!s || s->recv.fin_off()) {
      streams_.set_almost_full(id, false);
      continue;
    }
    // Committed even if the frame does not fit: the id stays queued and the
    // current limit is sent next time.
    if (s->recv.almost_full()) s->recv.update_max_data(now);
    if (!put(wire::MaxStreamData{id, s->recv.max_data()})) break;
    streams_.set_almost_full(id, false);
    sent.max_stream_data.push_back(id);
  }

  const std::vector<std::pair<uint64_t, std::pair<uint64_t, uint64_t>>> resets(streams_.resets().begin(),
                                                                                streams_.resets().end());
  for (const auto& [id, code_and_size] : resets) {
    if (!put(wire::ResetStream{id, code_and_size.first, code_and_size.second})) break;
    streams_.set_reset(id, std::nullopt);
    sent.resets.emplace_back(id, code_and_size);
    if (stream::Stream* s = streams_.get(id)) maybe_collect(*s);
  }
  const std::vector<std::pair<uint64_t, uint64_t>> stops(streams_.stopped().begin(), streams_.stopped().end());
  for (const auto& [id, code] : stops) {
    if (!put(wire::StopSending{id, code})) break;
    streams_.set_stopped(id, std::nullopt);
    sent.stops.emplace_back(id, code);
    if (stream::Stream* s = streams_.get(id)) maybe_collect(*s);
  }

  bool conn_blocked = false;
  while (!ack_only) {
    const auto id = streams_.peek_flushable();
    if (!id) break;
    stream::Stream* s = streams_.get(*id);
    if (!s->is_flushable()) {
      streams_.set_flushable(*s, false);
      continue;
    }
    const uint64_t off = s->send.off_front();
    // Lost data was already counted; only bytes past emit_off() use
    // connection credit (D11).
    const bool retransmission = off < s->send.emit_off();
    const size_t frame_header = 1 + varint_len(*id) + varint_len(off) + 2;
    if (w.remaining() < frame_header) break;
    size_t room = std::min(w.remaining() - frame_header, kMaxStreamFrameData);
    if (!retransmission) {
      const uint64_t credit = peer_max_data_ > tx_data_ ? peer_max_data_ - tx_data_ : 0;
      room = static_cast<size_t>(std::min<uint64_t>(room, credit));
    }
    const uint64_t emitted_before = s->send.emit_off();
    const auto chunk = s->send.emit(w.buffer().subspan(w.offset() + frame_header, room));
    if (!chunk) {
      if (!retransmission && peer_max_data_ <= tx_data_) conn_blocked = true;
      break;
    }
    CQ_CHECK(wire::encode_stream_header(w, *id, chunk->offset, chunk->len, chunk->fin));
    CQ_CHECK(w.skip(chunk->len));
    tx_data_ += s->send.emit_off() - emitted_before;
    ack_eliciting = true;
    sent.streams.push_back({*id, chunk->offset, chunk->len, chunk->fin});
    if (s->is_flushable()) {
      streams_.rotate_flushable(*s);
    } else {
      streams_.set_flushable(*s, false);
    }
  }
  if (conn_blocked && data_blocked_at_ != peer_max_data_ && put(wire::DataBlocked{peer_max_data_})) {
    data_blocked_at_ = peer_max_data_;
  }
  // A PTO probe must be ack-eliciting (RFC 9002 section 6.2.4).
  if (probing && !ack_eliciting) put(wire::Ping{});

  size_t payload_len = w.offset() - header_len;
  if (payload_len == 0) return fail(Error::Done);
  // Header protection samples 16 bytes starting 4 bytes after the packet number.
  if (pn_len + payload_len < 4) {
    CQ_CHECK(w.zeros(4 - pn_len - payload_len));
    payload_len = 4 - pn_len;
  }
  CQ_TRY(const size_t written, crypto::protect_packet(out, header_len, pn_len, pn, payload_len,
                                                       app_send_keys_->packet, app_send_keys_->hp));
  if (ack_written) space.ack_pending = false;
  if (ack_eliciting) {
    recovery_.on_packet_sent(recovery::Space::Application, pn, written, !sent.streams.empty(), now);
    if (probing) recovery_.on_probe_sent(recovery::Space::Application);
    sent_.emplace(pn, std::move(sent));
  }
  ++space.next_send_packet_number;
  return written;
}

Result<size_t> Connection::send(MutBytes out, Instant now) {
  size_t limit = std::min(out.size(), kMaxDatagramSize);
  if (peer_tp_) limit = static_cast<size_t>(std::min<uint64_t>(limit, peer_tp_->max_udp_payload_size));
  out = out.first(limit);

  size_t total = 0;
  if (initial_space_.ack_pending || handshake_space_.ack_pending) {
    auto n = send_acknowledgements(out);
    if (n) {
      total += *n;
    } else if (n.error() != Error::Done) {
      return std::unexpected(n.error());
    }
  }
  if (app_send_keys_ && peer_scid_) {
    auto n = write_application(out.subspan(total), now);
    if (n) {
      total += *n;
    } else if (n.error() != Error::Done && !(n.error() == Error::BufferTooShort && total != 0)) {
      return std::unexpected(n.error());
    }
  }
  if (total == 0) return fail(Error::Done);
  return total;
}

}  // namespace cq
