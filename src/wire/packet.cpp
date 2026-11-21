#include "cq/wire/packet.h"

#include <bit>

namespace cq::wire {

Epoch to_epoch(PacketType t) noexcept {
  switch (t) {
    case PacketType::Initial: return Epoch::Initial;
    case PacketType::Handshake: return Epoch::Handshake;
    default: return Epoch::Application;
  }
}

namespace {

PacketType long_type(uint8_t ty_bits, uint32_t version) noexcept {
  const bool v2 = version == kVersion2;
  switch (ty_bits & 0x03) {
    case 0x00: return v2 ? PacketType::Retry : PacketType::Initial;
    case 0x01: return v2 ? PacketType::Initial : PacketType::ZeroRtt;
    case 0x02: return v2 ? PacketType::ZeroRtt : PacketType::Handshake;
    default: return v2 ? PacketType::Handshake : PacketType::Retry;
  }
}

Result<uint8_t> long_type_bits(PacketType t, uint32_t version) noexcept {
  const bool v2 = version == kVersion2;
  switch (t) {
    case PacketType::Initial: return v2 ? 0x01 : 0x00;
    case PacketType::ZeroRtt: return v2 ? 0x02 : 0x01;
    case PacketType::Handshake: return v2 ? 0x03 : 0x02;
    case PacketType::Retry: return v2 ? 0x00 : 0x03;
    default: return fail(Error::InvalidPacket);
  }
}

Result<ConnectionId> read_cid(Reader& r, bool supported) noexcept {
  CQ_TRY(auto len, r.u8());
  // Unsupported versions may use CIDs up to 255 bytes (RFC 8999); those
  // cannot be represented inline and are reported as InvalidVersion.
  if (len > kMaxCidLen) return fail(supported ? Error::InvalidPacket : Error::InvalidVersion);
  CQ_TRY(auto b, r.bytes(len));
  return ConnectionId::from(b);
}

}  // namespace

Result<Header> parse_header(Bytes pkt, size_t short_dcid_len) noexcept {
  Reader r(pkt);
  CQ_TRY(const uint8_t first, r.u8());
  Header h;

  if ((first & kFormBit) == 0) {
    h.type = PacketType::Short;
    if (short_dcid_len > kMaxCidLen) return fail(Error::InvalidPacket);
    CQ_TRY(auto dcid, r.bytes(short_dcid_len));
    CQ_TRY(h.dcid, ConnectionId::from(dcid));
    h.pn_offset = r.offset();
    return h;
  }

  CQ_TRY(h.version, r.u32());
  if (h.version == 0) {
    h.type = PacketType::VersionNegotiation;
  } else {
    h.type = long_type(static_cast<uint8_t>((first & kTypeMask) >> 4), h.version);
  }
  const bool supported = version_is_supported(h.version);

  CQ_TRY(h.dcid, read_cid(r, supported || h.version == 0));
  CQ_TRY(h.scid, read_cid(r, supported || h.version == 0));

  if (h.type == PacketType::VersionNegotiation) {
    if (r.remaining() % 4 != 0) return fail(Error::InvalidPacket);
    h.versions = r.rest();
    return h;
  }
  // Only the version-independent fields are meaningful for unknown versions.
  if (!supported) return h;

  switch (h.type) {
    case PacketType::Retry: {
      if (r.remaining() < kRetryTagLen) return fail(Error::InvalidPacket);
      CQ_TRY(h.token, r.bytes(r.remaining() - kRetryTagLen));
      return h;
    }
    case PacketType::Initial: {
      CQ_TRY(h.token, r.bytes_varint_len());
      break;
    }
    default: break;
  }

  CQ_TRY(h.length, r.varint());
  if (h.length > r.remaining()) return fail(Error::InvalidPacket);
  h.pn_offset = r.offset();
  return h;
}

Status write_header(Writer& w, const Header& hdr) noexcept {
  uint8_t first = hdr.pkt_num_len == 0 ? 0 : static_cast<uint8_t>((hdr.pkt_num_len - 1) & kPktNumMask);

  if (hdr.type == PacketType::Short) {
    first |= kFixedBit;
    if (hdr.key_phase) first |= kKeyPhaseBit;
    CQ_CHECK(w.u8(first));
    return w.bytes(hdr.dcid.bytes());
  }

  CQ_TRY(const uint8_t ty, long_type_bits(hdr.type, hdr.version));
  first |= kFormBit | kFixedBit | static_cast<uint8_t>(ty << 4);
  CQ_CHECK(w.u8(first));
  CQ_CHECK(w.u32(hdr.version));
  CQ_CHECK(w.u8(static_cast<uint8_t>(hdr.dcid.size())));
  CQ_CHECK(w.bytes(hdr.dcid.bytes()));
  CQ_CHECK(w.u8(static_cast<uint8_t>(hdr.scid.size())));
  CQ_CHECK(w.bytes(hdr.scid.bytes()));

  if (hdr.type == PacketType::Initial) {
    CQ_CHECK(w.varint(hdr.token.size()));
    CQ_CHECK(w.bytes(hdr.token));
  } else if (hdr.type == PacketType::Retry) {
    CQ_CHECK(w.bytes(hdr.token));
  }
  return {};
}

size_t pkt_num_len(uint64_t pn, uint64_t largest_acked) noexcept {
  const uint64_t diff = pn > largest_acked ? pn - largest_acked : 0;
  const uint64_t unacked = diff == UINT64_MAX ? UINT64_MAX : diff + 1;
  const size_t min_bits = static_cast<size_t>(64 - std::countl_zero(unacked)) + 1;
  const size_t len = (min_bits + 7) / 8;
  return len > kMaxPktNumLen ? kMaxPktNumLen : len;
}

Status encode_pkt_num(Writer& w, uint64_t pn, size_t len) noexcept {
  switch (len) {
    case 1: return w.u8(static_cast<uint8_t>(pn));
    case 2: return w.u16(static_cast<uint16_t>(pn));
    case 3: return w.u24(static_cast<uint32_t>(pn & 0xffffff));
    case 4: return w.u32(static_cast<uint32_t>(pn));
    default: return fail(Error::InvalidPacket);
  }
}

uint64_t decode_pkt_num(uint64_t largest_pn, uint64_t truncated_pn, size_t len) noexcept {
  const uint64_t expected = largest_pn + 1;
  const uint64_t win = uint64_t{1} << (len * 8);
  const uint64_t hwin = win / 2;
  const uint64_t mask = win - 1;
  const uint64_t candidate = (expected & ~mask) | truncated_pn;

  if (candidate + hwin <= expected && candidate < (uint64_t{1} << 62) - win) return candidate + win;
  if (candidate > expected + hwin && candidate >= win) return candidate - win;
  return candidate;
}

Result<size_t> write_version_negotiation(Bytes scid, Bytes dcid, std::span<const uint32_t> versions,
                                         uint8_t first_byte_entropy, MutBytes out) noexcept {
  if (scid.size() > 255 || dcid.size() > 255) return fail(Error::InvalidPacket);
  Writer w(out);
  CQ_CHECK(w.u8(first_byte_entropy | kFormBit));
  CQ_CHECK(w.u32(0));
  // `scid`/`dcid` are the client packet's CIDs; the response swaps them
  // (RFC 9000 section 17.2.1).
  CQ_CHECK(w.u8(static_cast<uint8_t>(scid.size())));
  CQ_CHECK(w.bytes(scid));
  CQ_CHECK(w.u8(static_cast<uint8_t>(dcid.size())));
  CQ_CHECK(w.bytes(dcid));
  for (uint32_t v : versions) CQ_CHECK(w.u32(v));
  return w.offset();
}

}  // namespace cq::wire
