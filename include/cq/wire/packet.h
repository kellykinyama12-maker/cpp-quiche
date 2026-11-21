#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include "cq/bytes.h"
#include "cq/cid.h"

namespace cq::wire {

inline constexpr uint8_t kFormBit = 0x80;
inline constexpr uint8_t kFixedBit = 0x40;
inline constexpr uint8_t kKeyPhaseBit = 0x04;
inline constexpr uint8_t kTypeMask = 0x30;
inline constexpr uint8_t kPktNumMask = 0x03;
inline constexpr size_t kMaxPktNumLen = 4;
inline constexpr size_t kSampleLen = 16;
inline constexpr size_t kRetryTagLen = 16;

enum class PacketType : uint8_t { Initial, Retry, Handshake, ZeroRtt, VersionNegotiation, Short };
enum class Epoch : uint8_t { Initial, Handshake, Application };

Epoch to_epoch(PacketType t) noexcept;

// Parsed packet header. Token and version-list spans alias the datagram.
struct Header {
  PacketType type = PacketType::Short;
  uint32_t version = 0;
  ConnectionId dcid;
  ConnectionId scid;
  Bytes token;     // Initial: token field; Retry: retry token (tag excluded)
  Bytes versions;  // Version Negotiation: raw list of 32-bit versions
  // Initial, 0-RTT and Handshake: the Length field (packet number + payload).
  uint64_t length = 0;
  // Offset of the (protected) packet number from the packet start. Valid for
  // Initial, 0-RTT, Handshake and Short packets.
  size_t pn_offset = 0;

  // Populated by header-protection removal.
  uint64_t pkt_num = 0;
  size_t pkt_num_len = 0;
  bool key_phase = false;
};

// Parses the header at the start of `pkt`. Short headers have no DCID length
// on the wire, so the caller supplies its own CID length. For long headers
// this differs from dart_quiche, which reads the Length field later in
// `Connection.recv`: here it is parsed and bounds-checked up front so
// coalesced datagrams can be split without copying.
Result<Header> parse_header(Bytes pkt, size_t short_dcid_len) noexcept;

// Writes the header up to, but excluding, the Length field (long headers) or
// the packet number (short headers). The packet-number length bits come from
// `hdr.pkt_num_len`. Port of dart_quiche `Header.toBytes`.
Status write_header(Writer& w, const Header& hdr) noexcept;

// Bytes needed to encode `pn` given the largest acknowledged packet number.
size_t pkt_num_len(uint64_t pn, uint64_t largest_acked) noexcept;
Status encode_pkt_num(Writer& w, uint64_t pn, size_t len) noexcept;
// RFC 9000 appendix A.3.
uint64_t decode_pkt_num(uint64_t largest_pn, uint64_t truncated_pn, size_t len) noexcept;

// Writes a Version Negotiation packet in reply to a client packet whose
// source/destination CIDs are `scid`/`dcid`. `first_byte_entropy` should be random;
// the form bit is forced on. Returns the number of bytes written.
Result<size_t> write_version_negotiation(Bytes scid, Bytes dcid, std::span<const uint32_t> versions,
                                         uint8_t first_byte_entropy, MutBytes out) noexcept;

}  // namespace cq::wire
