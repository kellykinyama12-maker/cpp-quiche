#pragma once

#include <array>
#include <cstdint>
#include <optional>

#include "cq/bytes.h"
#include "cq/cid.h"

namespace cq::wire {

// QUIC transport parameters (RFC 9000 section 18). Port of dart_quiche
// `TransportParams`. Defaults match the RFC and the Dart implementation.
struct TransportParams {
  std::optional<ConnectionId> original_destination_connection_id;  // 0x00
  uint64_t max_idle_timeout = 0;                                   // 0x01, ms
  std::optional<std::array<uint8_t, 16>> stateless_reset_token;    // 0x02
  uint64_t max_udp_payload_size = 65527;                           // 0x03
  uint64_t initial_max_data = 0;                                   // 0x04
  uint64_t initial_max_stream_data_bidi_local = 0;                 // 0x05
  uint64_t initial_max_stream_data_bidi_remote = 0;                // 0x06
  uint64_t initial_max_stream_data_uni = 0;                        // 0x07
  uint64_t initial_max_streams_bidi = 0;                           // 0x08
  uint64_t initial_max_streams_uni = 0;                            // 0x09
  uint64_t ack_delay_exponent = 3;                                 // 0x0a
  uint64_t max_ack_delay = 25;                                     // 0x0b, ms
  bool disable_active_migration = false;                           // 0x0c
  // 0x0d preferred_address: accepted from servers but not interpreted yet,
  // matching the Dart implementation.
  uint64_t active_conn_id_limit = 2;                               // 0x0e
  std::optional<ConnectionId> initial_source_connection_id;        // 0x0f
  std::optional<ConnectionId> retry_source_connection_id;          // 0x10
  std::optional<uint64_t> max_datagram_frame_size;                 // 0x20 (RFC 9221)
};

// Decodes the peer's parameters. `local_is_server` is true when this endpoint
// is the server, i.e. the input came from a client, which must not send
// server-only parameters.
Result<TransportParams> decode_transport_params(Bytes buf, bool local_is_server) noexcept;

// Encodes this endpoint's parameters; server-only parameters are emitted only
// when `local_is_server`. Returns the number of bytes written.
Result<size_t> encode_transport_params(const TransportParams& tp, bool local_is_server, MutBytes out) noexcept;

}  // namespace cq::wire
