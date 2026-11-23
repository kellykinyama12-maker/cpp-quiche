#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <utility>
#include <vector>

#include "cq/crypto/packet_protection.h"
#include "cq/ranges.h"
#include "cq/recovery/recovery.h"
#include "cq/stream/flow_control.h"
#include "cq/stream/stream_map.h"
#include "cq/time.h"
#include "cq/wire/frame.h"
#include "cq/wire/transport_params.h"

namespace cq {

enum class EncryptionLevel : uint8_t { Initial, Handshake, Application };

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

// Server-side connection. Covers Initial/Handshake packet handling, 1-RTT
// packets with streams and flow control, acknowledgements, loss detection and
// NewReno congestion control (RFC 9002). 0-RTT, Retry, key update, migration
// and client connections are not implemented.
class Connection {
 public:
  static Result<Connection> server(uint32_t version, Bytes original_dcid, Bytes local_scid,
                                   const wire::TransportParams& local_params = {});

  Connection(const Connection&) = delete;
  Connection& operator=(const Connection&) = delete;
  Connection(Connection&&) noexcept = default;
  Connection& operator=(Connection&&) noexcept = default;

  // Installs QUIC Handshake or 1-RTT keys from the TLS traffic secrets.
  Status install_handshake_secrets(crypto::Algorithm algorithm, Bytes client_secret,
                                   Bytes server_secret) noexcept;
  Status install_application_secrets(crypto::Algorithm algorithm, Bytes client_secret,
                                     Bytes server_secret) noexcept;
  // The client's transport parameters, from the TLS handshake. Required
  // before 1-RTT stream frames are processed.
  void set_peer_transport_params(const wire::TransportParams& params);
  // The handshake is complete; queues HANDSHAKE_DONE (RFC 9001 section 4.1.2).
  void confirm_handshake() noexcept;

  // Processes complete packets from a possibly coalesced datagram in place
  // and returns the number of bytes consumed. Processing stops before a
  // packet whose keys are not installed yet, so a preceding packet can be
  // consumed and the remainder retried after installing them.
  Result<size_t> recv(MutBytes datagram, Instant now);

  // Loss-detection timer (RFC 9002 section 6): when it expires, call
  // on_timeout() and then send(). nullopt when no timer is armed.
  std::optional<Instant> next_timeout() const noexcept { return recovery_.loss_detection_timer(); }
  void on_timeout(Instant now);

  // Writes one datagram: pending Initial/Handshake ACKs, then a 1-RTT packet
  // with ACK, control and STREAM frames. Error::Done when nothing is pending.
  Result<size_t> send(MutBytes out, Instant now);
  // Writes pending Initial/Handshake ACK-only packets only.
  Result<size_t> send_acknowledgements(MutBytes out);

  // Application stream API. Server-initiated streams are opened on first
  // send. stream_recv/stream_send fail with Error::Done for a collected
  // stream and InvalidState for a stream that does not exist or has no such
  // direction.
  Result<size_t> stream_send(uint64_t id, Bytes data, bool fin);
  Result<stream::ReadResult> stream_recv(uint64_t id, MutBytes out);
  // RESET_STREAM / STOP_SENDING from the application.
  Status stream_reset(uint64_t id, uint64_t error_code);
  Status stream_stop_sending(uint64_t id, uint64_t error_code);
  // Bytes stream_send() would accept (stream credit only; connection credit
  // limits transmission, not buffering).
  Result<uint64_t> stream_capacity(uint64_t id);
  std::vector<uint64_t> readable() const { return streams_.readable(); }
  std::vector<uint64_t> writable() const { return streams_.writable(); }

  std::optional<CryptoData> take_crypto();
  const PacketNumberSpace& initial_space() const noexcept { return initial_space_; }
  const PacketNumberSpace& handshake_space() const noexcept { return handshake_space_; }
  const PacketNumberSpace& application_space() const noexcept { return application_space_; }
  // Connection-level flow control: highest offsets received/sent, summed over
  // all streams (RFC 9000 section 4.1).
  uint64_t rx_data() const noexcept { return rx_data_; }
  uint64_t tx_data() const noexcept { return tx_data_; }
  size_t sent_packets_in_flight() const noexcept { return sent_.size(); }
  const recovery::Recovery& recovery() const noexcept { return recovery_; }
  bool closed() const noexcept { return closed_; }

 private:
  struct SentStreamChunk {
    uint64_t id;
    uint64_t offset;
    size_t len;
    bool fin;
  };
  // Retransmittable content of an ack-eliciting 1-RTT packet.
  struct SentPacket {
    std::vector<SentStreamChunk> streams;
    std::vector<uint64_t> max_stream_data;
    std::vector<std::pair<uint64_t, std::pair<uint64_t, uint64_t>>> resets;
    std::vector<std::pair<uint64_t, uint64_t>> stops;
    bool handshake_done = false;
    bool max_data = false;
    bool max_streams_bidi = false;
    bool max_streams_uni = false;
  };

  Connection(uint32_t version, ConnectionId original_dcid, ConnectionId local_scid,
             crypto::InitialKeys initial_keys, const wire::TransportParams& local_params) noexcept;

  Status process_packet(MutBytes packet, wire::Header header, PacketNumberSpace& space,
                        const crypto::DirectionalKeys& keys, EncryptionLevel level);
  Status process_application_packet(MutBytes packet, wire::Header header, Instant now);
  Status on_frame(const wire::Frame& frame, Instant now);
  Status on_application_ack(const wire::Ack& ack, Instant now);
  // Requeues what a lost 1-RTT packet carried and drops its record.
  void on_packet_lost(uint64_t packet_number);
  // PTO probe: resends a packet's stream data but keeps its record, since
  // the original may still be acknowledged.
  void requeue_stream_data(const SentPacket& packet);
  Status queue_crypto(EncryptionLevel level, const wire::Crypto& frame);
  Status charge_rx(uint64_t grown);
  // The stream a peer frame refers to; nullptr for a collected stream, whose
  // frames are ignored.
  Result<stream::Stream*> peer_stream(uint64_t id, bool needs_recv);
  void update_stream_sets(stream::Stream& s);
  void maybe_collect(stream::Stream& s);

  Result<size_t> write_ack(PacketNumberSpace& space, wire::PacketType type,
                           const crypto::DirectionalKeys& keys, MutBytes out);
  Result<size_t> write_application(MutBytes out, Instant now);

  static constexpr size_t kMaxPendingCrypto = 64 * 1024;
  static constexpr size_t kMaxDatagramSize = 1200;
  static constexpr size_t kMaxPathResponses = 8;

  uint32_t version_;
  ConnectionId original_dcid_;
  ConnectionId local_scid_;
  std::optional<ConnectionId> peer_scid_;
  crypto::InitialKeys initial_keys_;
  std::optional<crypto::DirectionalKeys> handshake_send_keys_;
  std::optional<crypto::DirectionalKeys> handshake_recv_keys_;
  std::optional<crypto::DirectionalKeys> app_send_keys_;
  std::optional<crypto::DirectionalKeys> app_recv_keys_;
  PacketNumberSpace initial_space_;
  PacketNumberSpace handshake_space_;
  PacketNumberSpace application_space_;
  std::deque<CryptoData> crypto_data_;
  size_t pending_crypto_bytes_ = 0;

  wire::TransportParams local_tp_;
  std::optional<wire::TransportParams> peer_tp_;
  stream::StreamMap streams_;
  stream::FlowControl conn_fc_;  // receive side
  uint64_t rx_data_ = 0;
  uint64_t peer_max_data_ = 0;  // send side
  uint64_t tx_data_ = 0;
  std::optional<uint64_t> data_blocked_at_;
  std::map<uint64_t, SentPacket> sent_;
  std::deque<std::array<uint8_t, 8>> path_responses_;
  recovery::Recovery recovery_{kMaxDatagramSize};
  bool max_data_pending_ = false;
  bool max_streams_bidi_pending_ = false;
  bool max_streams_uni_pending_ = false;
  bool handshake_done_pending_ = false;
  bool handshake_confirmed_ = false;
  bool closed_ = false;
};

}  // namespace cq
