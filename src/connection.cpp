#include "cq/connection.h"

#include <algorithm>
#include <utility>

namespace cq {

namespace {

constexpr size_t kInitialMinDatagramSize = 1200;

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

}  // namespace

Connection::Connection(uint32_t version, ConnectionId original_dcid, ConnectionId local_scid,
                       crypto::InitialKeys initial_keys) noexcept
    : version_(version),
      original_dcid_(original_dcid),
      local_scid_(local_scid),
      initial_keys_(std::move(initial_keys)) {}

Result<Connection> Connection::server(uint32_t version, Bytes original_dcid, Bytes local_scid) {
  if (!version_is_supported(version)) return fail(Error::InvalidVersion);
  CQ_TRY(auto odcid, ConnectionId::from(original_dcid));
  CQ_TRY(auto scid, ConnectionId::from(local_scid));
  CQ_TRY(auto keys, crypto::derive_initial_keys(version, original_dcid, true));
  return Connection(version, odcid, scid, std::move(keys));
}

Status Connection::install_handshake_secrets(crypto::Algorithm algorithm, Bytes client_secret,
                                             Bytes server_secret) noexcept {
  if (handshake_send_keys_ || handshake_recv_keys_) return fail(Error::InvalidState);
  const size_t expected_len = crypto::hash_len(crypto::hash_of(algorithm));
  if (client_secret.size() != expected_len || server_secret.size() != expected_len)
    return fail(Error::CryptoFail);

  CQ_TRY(const auto client_material, crypto::derive_key_material(algorithm, version_, client_secret));
  CQ_TRY(const auto server_material, crypto::derive_key_material(algorithm, version_, server_secret));
  CQ_TRY(auto recv_keys, crypto::DirectionalKeys::from(client_material));
  CQ_TRY(auto send_keys, crypto::DirectionalKeys::from(server_material));
  handshake_recv_keys_.emplace(std::move(recv_keys));
  handshake_send_keys_.emplace(std::move(send_keys));
  return {};
}

Result<size_t> Connection::recv(MutBytes datagram) {
  if (datagram.empty()) return fail(Error::InvalidPacket);

  size_t process_end = 0;
  size_t offset = 0;
  std::optional<ConnectionId> candidate_peer_scid = peer_scid_;
  bool saw_handshake = false;
  bool saw_initial = false;

  // Check all packet boundaries and routing fields before mutating the datagram.
  // Stop before a Handshake packet if TLS has not supplied its keys yet.
  while (offset < datagram.size()) {
    const Bytes remaining(datagram.data() + offset, datagram.size() - offset);
    CQ_TRY(auto header, wire::parse_header(remaining, local_scid_.size()));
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

std::optional<CryptoData> Connection::take_crypto() {
  if (crypto_data_.empty()) return std::nullopt;
  CryptoData data = std::move(crypto_data_.front());
  crypto_data_.pop_front();
  pending_crypto_bytes_ -= data.data.size();
  return data;
}

}  // namespace cq
