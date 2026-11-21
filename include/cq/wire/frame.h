#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <variant>

#include "cq/bytes.h"
#include "cq/cid.h"
#include "cq/ranges.h"
#include "cq/wire/packet.h"

namespace cq::wire {

inline constexpr uint64_t kMaxStreamSize = uint64_t{1} << 62;
inline constexpr uint64_t kMaxStreamsLimit = uint64_t{1} << 60;
inline constexpr size_t kMaxCryptoOverhead = 8;
inline constexpr size_t kMaxDgramOverhead = 2;
inline constexpr size_t kMaxStreamOverhead = 12;

struct EcnCounts {
  uint64_t ect0 = 0, ect1 = 0, ce = 0;
  friend constexpr bool operator==(const EcnCounts&, const EcnCounts&) = default;
};

struct Padding { size_t len = 1; };
struct Ping {};
// ACK frame. The additional ranges stay encoded in the packet buffer so
// parsing never allocates; `ranges()` decodes them on demand. They are
// validated once during parsing.
struct Ack {
  uint64_t largest = 0;
  uint64_t ack_delay = 0;
  uint64_t first_range = 0;
  uint64_t range_count = 0;
  Bytes encoded_ranges;  // gap/length varint pairs
  std::optional<EcnCounts> ecn;

  // Decodes all acknowledged ranges into `out`.
  Status ranges(RangeSet& out) const;
};
struct ResetStream { uint64_t stream_id = 0, error_code = 0, final_size = 0; };
struct StopSending { uint64_t stream_id = 0, error_code = 0; };
struct Crypto { uint64_t offset = 0; Bytes data; };
struct NewToken { Bytes token; };
struct Stream { uint64_t stream_id = 0, offset = 0; Bytes data; bool fin = false; };
struct MaxData { uint64_t max = 0; };
struct MaxStreamData { uint64_t stream_id = 0, max = 0; };
struct MaxStreams { bool bidi = true; uint64_t max = 0; };
struct DataBlocked { uint64_t limit = 0; };
struct StreamDataBlocked { uint64_t stream_id = 0, limit = 0; };
struct StreamsBlocked { bool bidi = true; uint64_t limit = 0; };
struct NewConnectionId {
  uint64_t seq = 0, retire_prior_to = 0;
  ConnectionId cid;
  std::array<uint8_t, 16> reset_token{};
};
struct RetireConnectionId { uint64_t seq = 0; };
struct PathChallenge { std::array<uint8_t, 8> data{}; };
struct PathResponse { std::array<uint8_t, 8> data{}; };
struct ConnectionClose { uint64_t error_code = 0, frame_type = 0; Bytes reason; };
struct ApplicationClose { uint64_t error_code = 0; Bytes reason; };
struct HandshakeDone {};
struct Datagram { Bytes data; };

using Frame = std::variant<Padding, Ping, Ack, ResetStream, StopSending, Crypto, NewToken, Stream, MaxData,
                           MaxStreamData, MaxStreams, DataBlocked, StreamDataBlocked, StreamsBlocked,
                           NewConnectionId, RetireConnectionId, PathChallenge, PathResponse, ConnectionClose,
                           ApplicationClose, HandshakeDone, Datagram>;

// Parses one frame and checks that it is permitted in `pkt` (RFC 9000
// section 12.4). Byte spans in the result alias the reader's buffer.
Result<Frame> parse_frame(Reader& r, PacketType pkt) noexcept;
bool frame_allowed_in(const Frame& f, PacketType pkt) noexcept;
// Ack-eliciting per RFC 9002: anything except ACK, PADDING and CONNECTION_CLOSE.
bool is_ack_eliciting(const Frame& f) noexcept;

// Serializes a frame. CRYPTO, STREAM and DATAGRAM use a two-byte length
// field, as in dart_quiche and Rust quiche, so their payloads are limited to
// 16383 bytes per frame.
Status encode_frame(Writer& w, const Frame& f) noexcept;
size_t wire_len(const Frame& f) noexcept;

// ACK encoding from a RangeSet (largest range first).
Status encode_ack(Writer& w, const RangeSet& ranges, uint64_t ack_delay,
                  const std::optional<EcnCounts>& ecn = std::nullopt) noexcept;
size_t ack_wire_len(const RangeSet& ranges, uint64_t ack_delay,
                    const std::optional<EcnCounts>& ecn = std::nullopt) noexcept;

// Header-only encoders used when the payload is written in place afterward.
Status encode_crypto_header(Writer& w, uint64_t offset, size_t length) noexcept;
Status encode_stream_header(Writer& w, uint64_t stream_id, uint64_t offset, size_t length, bool fin) noexcept;
Status encode_dgram_header(Writer& w, size_t length) noexcept;

}  // namespace cq::wire
