#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <vector>

#include "cq/crypto/packet_protection.h"
#include "cq/ranges.h"
#include "cq/wire/frame.h"

namespace cq {

enum class EncryptionLevel : uint8_t { Initial, Handshake };

struct CryptoData {
  EncryptionLevel level = EncryptionLevel::Initial;
  uint64_t offset = 0;
  std::vector<uint8_t> data;
};

struct PacketNumberSpace {
  RangeSet received_packets;
  uint64_t next_send_packet_number = 0;
  uint64_t largest_acked = 0;
  bool has_largest_acked = false;
  bool ack_pending = false;
};

// Server-side packet-layer skeleton. Streams, recovery, migration, and 0-RTT
// are intentionally handled by later phases.
class Connection {
 public:
  static Result<Connection> server(uint32_t version, Bytes original_dcid, Bytes local_scid);

  Connection(const Connection&) = delete;
  Connection& operator=(const Connection&) = delete;
  Connection(Connection&&) noexcept = default;
  Connection& operator=(Connection&&) noexcept = default;

  // Installs QUIC Handshake keys from the TLS traffic secrets.
  Status install_handshake_secrets(crypto::Algorithm algorithm, Bytes client_secret,
                                   Bytes server_secret) noexcept;

  // Processes complete Initial/Handshake packets from a possibly coalesced
  // datagram in place and returns the number of bytes consumed. If Handshake
  // keys are not installed yet, a preceding Initial packet can be consumed
  // first and the remainder retried after installing them.
  Result<size_t> recv(MutBytes datagram);

  // Writes pending ACK-only packets, coalescing Initial before Handshake.
  // Returns Error::Done when no ACK is pending.
  Result<size_t> send_acknowledgements(MutBytes out);

  std::optional<CryptoData> take_crypto();
  const PacketNumberSpace& initial_space() const noexcept { return initial_space_; }
  const PacketNumberSpace& handshake_space() const noexcept { return handshake_space_; }
  bool closed() const noexcept { return closed_; }

 private:
  Connection(uint32_t version, ConnectionId original_dcid, ConnectionId local_scid,
             crypto::InitialKeys initial_keys) noexcept;

  Status process_packet(MutBytes packet, wire::Header header, PacketNumberSpace& space,
                        const crypto::DirectionalKeys& keys, EncryptionLevel level);
  Result<size_t> write_ack(PacketNumberSpace& space, wire::PacketType type,
                           const crypto::DirectionalKeys& keys, MutBytes out);

  static constexpr size_t kMaxPendingCrypto = 64 * 1024;

  uint32_t version_;
  ConnectionId original_dcid_;
  ConnectionId local_scid_;
  std::optional<ConnectionId> peer_scid_;
  crypto::InitialKeys initial_keys_;
  std::optional<crypto::DirectionalKeys> handshake_send_keys_;
  std::optional<crypto::DirectionalKeys> handshake_recv_keys_;
  PacketNumberSpace initial_space_;
  PacketNumberSpace handshake_space_;
  std::deque<CryptoData> crypto_data_;
  size_t pending_crypto_bytes_ = 0;
  bool closed_ = false;
};

}  // namespace cq
