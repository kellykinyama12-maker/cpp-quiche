#include "cq/wire/frame.h"

#include <type_traits>

namespace cq::wire {

namespace {

template <class... Ts>
struct Overloaded : Ts... {
  using Ts::operator()...;
};

Result<Ack> parse_ack(uint64_t ty, Reader& r) noexcept {
  Ack a;
  CQ_TRY(a.largest, r.varint());
  CQ_TRY(a.ack_delay, r.varint());
  CQ_TRY(a.range_count, r.varint());
  CQ_TRY(a.first_range, r.varint());
  if (a.largest < a.first_range) return fail(Error::InvalidFrame);

  // Each gap/length pair takes at least two bytes; reject absurd counts
  // before looping.
  if (a.range_count > r.remaining() / 2) return fail(Error::BufferTooShort);

  const size_t ranges_start = r.offset();
  uint64_t smallest = a.largest - a.first_range;
  for (uint64_t i = 0; i < a.range_count; ++i) {
    CQ_TRY(const uint64_t gap, r.varint());
    if (smallest < 2 + gap) return fail(Error::InvalidFrame);
    const uint64_t block_largest = smallest - gap - 2;
    CQ_TRY(const uint64_t block, r.varint());
    if (block_largest < block) return fail(Error::InvalidFrame);
    smallest = block_largest - block;
  }
  a.encoded_ranges = r.buffer().subspan(ranges_start, r.offset() - ranges_start);

  if (ty & 0x01) {
    EcnCounts e;
    CQ_TRY(e.ect0, r.varint());
    CQ_TRY(e.ect1, r.varint());
    CQ_TRY(e.ce, r.varint());
    a.ecn = e;
  }
  return a;
}

Result<Stream> parse_stream(uint64_t ty, Reader& r) noexcept {
  Stream s;
  CQ_TRY(s.stream_id, r.varint());
  if (ty & 0x04) {
    CQ_TRY(s.offset, r.varint());
  }
  uint64_t len = r.remaining();
  if (ty & 0x02) {
    CQ_TRY(len, r.varint());
  }
  if (s.offset + len >= kMaxStreamSize) return fail(Error::InvalidFrame);
  if (len > r.remaining()) return fail(Error::BufferTooShort);
  s.fin = (ty & 0x01) != 0;
  CQ_TRY(s.data, r.bytes(static_cast<size_t>(len)));
  return s;
}

template <size_t N>
Result<std::array<uint8_t, N>> read_array(Reader& r) noexcept {
  CQ_TRY(auto b, r.bytes(N));
  std::array<uint8_t, N> out;
  std::copy(b.begin(), b.end(), out.begin());
  return out;
}

Result<Frame> parse_frame_body(uint64_t ty, Reader& r) noexcept {
  switch (ty) {
    case 0x00: {
      size_t len = 1;
      while (r.remaining() > 0 && r.rest()[0] == 0x00) {
        (void)r.skip(1);
        ++len;
      }
      return Padding{len};
    }
    case 0x01: return Ping{};
    case 0x02:
    case 0x03: {
      CQ_TRY(auto a, parse_ack(ty, r));
      return a;
    }
    case 0x04: {
      ResetStream f;
      CQ_TRY(f.stream_id, r.varint());
      CQ_TRY(f.error_code, r.varint());
      CQ_TRY(f.final_size, r.varint());
      return f;
    }
    case 0x05: {
      StopSending f;
      CQ_TRY(f.stream_id, r.varint());
      CQ_TRY(f.error_code, r.varint());
      return f;
    }
    case 0x06: {
      Crypto f;
      CQ_TRY(f.offset, r.varint());
      CQ_TRY(f.data, r.bytes_varint_len());
      if (f.offset + f.data.size() > kMaxVarint) return fail(Error::InvalidFrame);
      return f;
    }
    case 0x07: {
      NewToken f;
      CQ_TRY(f.token, r.bytes_varint_len());
      if (f.token.empty()) return fail(Error::InvalidFrame);
      return f;
    }
    case 0x08: case 0x09: case 0x0a: case 0x0b:
    case 0x0c: case 0x0d: case 0x0e: case 0x0f: {
      CQ_TRY(auto s, parse_stream(ty, r));
      return s;
    }
    case 0x10: {
      MaxData f;
      CQ_TRY(f.max, r.varint());
      return f;
    }
    case 0x11: {
      MaxStreamData f;
      CQ_TRY(f.stream_id, r.varint());
      CQ_TRY(f.max, r.varint());
      return f;
    }
    case 0x12:
    case 0x13: {
      MaxStreams f{ty == 0x12, 0};
      CQ_TRY(f.max, r.varint());
      if (f.max > kMaxStreamsLimit) return fail(Error::InvalidFrame);
      return f;
    }
    case 0x14: {
      DataBlocked f;
      CQ_TRY(f.limit, r.varint());
      return f;
    }
    case 0x15: {
      StreamDataBlocked f;
      CQ_TRY(f.stream_id, r.varint());
      CQ_TRY(f.limit, r.varint());
      return f;
    }
    case 0x16:
    case 0x17: {
      StreamsBlocked f{ty == 0x16, 0};
      CQ_TRY(f.limit, r.varint());
      if (f.limit > kMaxStreamsLimit) return fail(Error::InvalidFrame);
      return f;
    }
    case 0x18: {
      NewConnectionId f;
      CQ_TRY(f.seq, r.varint());
      CQ_TRY(f.retire_prior_to, r.varint());
      if (f.retire_prior_to > f.seq) return fail(Error::InvalidFrame);
      CQ_TRY(const uint8_t cid_len, r.u8());
      if (cid_len < 1 || cid_len > kMaxCidLen) return fail(Error::InvalidFrame);
      CQ_TRY(auto cid, r.bytes(cid_len));
      CQ_TRY(f.cid, ConnectionId::from(cid));
      CQ_TRY(f.reset_token, read_array<16>(r));
      return f;
    }
    case 0x19: {
      RetireConnectionId f;
      CQ_TRY(f.seq, r.varint());
      return f;
    }
    case 0x1a: {
      PathChallenge f;
      CQ_TRY(f.data, read_array<8>(r));
      return f;
    }
    case 0x1b: {
      PathResponse f;
      CQ_TRY(f.data, read_array<8>(r));
      return f;
    }
    case 0x1c: {
      ConnectionClose f;
      CQ_TRY(f.error_code, r.varint());
      CQ_TRY(f.frame_type, r.varint());
      CQ_TRY(f.reason, r.bytes_varint_len());
      return f;
    }
    case 0x1d: {
      ApplicationClose f;
      CQ_TRY(f.error_code, r.varint());
      CQ_TRY(f.reason, r.bytes_varint_len());
      return f;
    }
    case 0x1e: return HandshakeDone{};
    case 0x30:
    case 0x31: {
      Datagram f;
      uint64_t len = r.remaining();
      if (ty & 0x01) {
        CQ_TRY(len, r.varint());
      }
      if (len > r.remaining()) return fail(Error::BufferTooShort);
      CQ_TRY(f.data, r.bytes(static_cast<size_t>(len)));
      return f;
    }
    default: return fail(Error::InvalidFrame);
  }
}

size_t vl(uint64_t v) noexcept { return varint_len(v); }

}  // namespace

Status Ack::ranges(RangeSet& out) const {
  uint64_t smallest = largest - first_range;
  out.insert(smallest, largest + 1);
  Reader r(encoded_ranges);
  for (uint64_t i = 0; i < range_count; ++i) {
    CQ_TRY(const uint64_t gap, r.varint());
    CQ_TRY(const uint64_t block, r.varint());
    if (smallest < 2 + gap) return fail(Error::InvalidFrame);
    const uint64_t block_largest = smallest - gap - 2;
    if (block_largest < block) return fail(Error::InvalidFrame);
    smallest = block_largest - block;
    out.insert(smallest, block_largest + 1);
  }
  return {};
}

bool frame_allowed_in(const Frame& f, PacketType pkt) noexcept {
  // RFC 9000 section 12.4, table 3. Unlike dart_quiche, CONNECTION_CLOSE
  // (0x1c) is accepted in 0-RTT packets as the RFC permits.
  enum : uint8_t { I = 1, H = 2, Z = 4, O = 8 };
  const uint8_t allowed = std::visit(
      Overloaded{
          [](const Padding&) -> uint8_t { return I | H | Z | O; },
          [](const Ping&) -> uint8_t { return I | H | Z | O; },
          [](const Ack&) -> uint8_t { return I | H | O; },
          [](const Crypto&) -> uint8_t { return I | H | O; },
          [](const ConnectionClose&) -> uint8_t { return I | H | Z | O; },
          [](const NewToken&) -> uint8_t { return O; },
          [](const HandshakeDone&) -> uint8_t { return O; },
          [](const PathResponse&) -> uint8_t { return O; },
          [](const RetireConnectionId&) -> uint8_t { return O; },
          [](const auto&) -> uint8_t { return Z | O; },
      },
      f);
  switch (pkt) {
    case PacketType::Initial: return allowed & I;
    case PacketType::Handshake: return allowed & H;
    case PacketType::ZeroRtt: return allowed & Z;
    case PacketType::Short: return allowed & O;
    default: return false;
  }
}

bool is_ack_eliciting(const Frame& f) noexcept {
  return !std::holds_alternative<Padding>(f) && !std::holds_alternative<Ack>(f) &&
         !std::holds_alternative<ConnectionClose>(f) && !std::holds_alternative<ApplicationClose>(f);
}

Result<Frame> parse_frame(Reader& r, PacketType pkt) noexcept {
  CQ_TRY(const uint64_t ty, r.varint());
  CQ_TRY(Frame f, parse_frame_body(ty, r));
  if (!frame_allowed_in(f, pkt)) return fail(Error::InvalidPacket);
  return f;
}

Status encode_crypto_header(Writer& w, uint64_t offset, size_t length) noexcept {
  CQ_CHECK(w.varint(0x06));
  CQ_CHECK(w.varint(offset));
  return w.varint_with_len(length, 2);
}

Status encode_stream_header(Writer& w, uint64_t stream_id, uint64_t offset, size_t length, bool fin) noexcept {
  CQ_CHECK(w.varint(fin ? 0x0f : 0x0e));
  CQ_CHECK(w.varint(stream_id));
  CQ_CHECK(w.varint(offset));
  return w.varint_with_len(length, 2);
}

Status encode_dgram_header(Writer& w, size_t length) noexcept {
  CQ_CHECK(w.varint(0x31));
  return w.varint_with_len(length, 2);
}

Status encode_ack(Writer& w, const RangeSet& ranges, uint64_t ack_delay,
                  const std::optional<EcnCounts>& ecn) noexcept {
  if (ranges.empty()) return fail(Error::InvalidFrame);
  auto it = ranges.rbegin();
  CQ_CHECK(w.varint(ecn ? 0x03 : 0x02));
  CQ_CHECK(w.varint(it->end - 1));
  CQ_CHECK(w.varint(ack_delay));
  CQ_CHECK(w.varint(ranges.size() - 1));
  CQ_CHECK(w.varint(it->end - 1 - it->start));
  uint64_t smallest = it->start;
  for (++it; it != ranges.rend(); ++it) {
    CQ_CHECK(w.varint(smallest - it->end - 1));
    CQ_CHECK(w.varint(it->end - 1 - it->start));
    smallest = it->start;
  }
  if (ecn) {
    CQ_CHECK(w.varint(ecn->ect0));
    CQ_CHECK(w.varint(ecn->ect1));
    CQ_CHECK(w.varint(ecn->ce));
  }
  return {};
}

size_t ack_wire_len(const RangeSet& ranges, uint64_t ack_delay, const std::optional<EcnCounts>& ecn) noexcept {
  if (ranges.empty()) return 0;
  auto it = ranges.rbegin();
  size_t len = 1 + vl(it->end - 1) + vl(ack_delay) + vl(ranges.size() - 1) + vl(it->end - 1 - it->start);
  uint64_t smallest = it->start;
  for (++it; it != ranges.rend(); ++it) {
    len += vl(smallest - it->end - 1) + vl(it->end - 1 - it->start);
    smallest = it->start;
  }
  if (ecn) len += vl(ecn->ect0) + vl(ecn->ect1) + vl(ecn->ce);
  return len;
}

Status encode_frame(Writer& w, const Frame& frame) noexcept {
  return std::visit(
      Overloaded{
          [&](const Padding& f) -> Status { return w.zeros(f.len); },
          [&](const Ping&) -> Status { return w.varint(0x01); },
          [&](const Ack& f) -> Status {
            CQ_CHECK(w.varint(f.ecn ? 0x03 : 0x02));
            CQ_CHECK(w.varint(f.largest));
            CQ_CHECK(w.varint(f.ack_delay));
            CQ_CHECK(w.varint(f.range_count));
            CQ_CHECK(w.varint(f.first_range));
            CQ_CHECK(w.bytes(f.encoded_ranges));
            if (f.ecn) {
              CQ_CHECK(w.varint(f.ecn->ect0));
              CQ_CHECK(w.varint(f.ecn->ect1));
              CQ_CHECK(w.varint(f.ecn->ce));
            }
            return {};
          },
          [&](const ResetStream& f) -> Status {
            CQ_CHECK(w.varint(0x04));
            CQ_CHECK(w.varint(f.stream_id));
            CQ_CHECK(w.varint(f.error_code));
            return w.varint(f.final_size);
          },
          [&](const StopSending& f) -> Status {
            CQ_CHECK(w.varint(0x05));
            CQ_CHECK(w.varint(f.stream_id));
            return w.varint(f.error_code);
          },
          [&](const Crypto& f) -> Status {
            CQ_CHECK(encode_crypto_header(w, f.offset, f.data.size()));
            return w.bytes(f.data);
          },
          [&](const NewToken& f) -> Status {
            CQ_CHECK(w.varint(0x07));
            CQ_CHECK(w.varint(f.token.size()));
            return w.bytes(f.token);
          },
          [&](const Stream& f) -> Status {
            CQ_CHECK(encode_stream_header(w, f.stream_id, f.offset, f.data.size(), f.fin));
            return w.bytes(f.data);
          },
          [&](const MaxData& f) -> Status {
            CQ_CHECK(w.varint(0x10));
            return w.varint(f.max);
          },
          [&](const MaxStreamData& f) -> Status {
            CQ_CHECK(w.varint(0x11));
            CQ_CHECK(w.varint(f.stream_id));
            return w.varint(f.max);
          },
          [&](const MaxStreams& f) -> Status {
            CQ_CHECK(w.varint(f.bidi ? 0x12 : 0x13));
            return w.varint(f.max);
          },
          [&](const DataBlocked& f) -> Status {
            CQ_CHECK(w.varint(0x14));
            return w.varint(f.limit);
          },
          [&](const StreamDataBlocked& f) -> Status {
            CQ_CHECK(w.varint(0x15));
            CQ_CHECK(w.varint(f.stream_id));
            return w.varint(f.limit);
          },
          [&](const StreamsBlocked& f) -> Status {
            CQ_CHECK(w.varint(f.bidi ? 0x16 : 0x17));
            return w.varint(f.limit);
          },
          [&](const NewConnectionId& f) -> Status {
            CQ_CHECK(w.varint(0x18));
            CQ_CHECK(w.varint(f.seq));
            CQ_CHECK(w.varint(f.retire_prior_to));
            CQ_CHECK(w.u8(static_cast<uint8_t>(f.cid.size())));
            CQ_CHECK(w.bytes(f.cid.bytes()));
            return w.bytes(f.reset_token);
          },
          [&](const RetireConnectionId& f) -> Status {
            CQ_CHECK(w.varint(0x19));
            return w.varint(f.seq);
          },
          [&](const PathChallenge& f) -> Status {
            CQ_CHECK(w.varint(0x1a));
            return w.bytes(f.data);
          },
          [&](const PathResponse& f) -> Status {
            CQ_CHECK(w.varint(0x1b));
            return w.bytes(f.data);
          },
          [&](const ConnectionClose& f) -> Status {
            CQ_CHECK(w.varint(0x1c));
            CQ_CHECK(w.varint(f.error_code));
            CQ_CHECK(w.varint(f.frame_type));
            CQ_CHECK(w.varint(f.reason.size()));
            return w.bytes(f.reason);
          },
          [&](const ApplicationClose& f) -> Status {
            CQ_CHECK(w.varint(0x1d));
            CQ_CHECK(w.varint(f.error_code));
            CQ_CHECK(w.varint(f.reason.size()));
            return w.bytes(f.reason);
          },
          [&](const HandshakeDone&) -> Status { return w.varint(0x1e); },
          [&](const Datagram& f) -> Status {
            CQ_CHECK(encode_dgram_header(w, f.data.size()));
            return w.bytes(f.data);
          },
      },
      frame);
}

size_t wire_len(const Frame& frame) noexcept {
  return std::visit(
      Overloaded{
          [](const Padding& f) -> size_t { return f.len; },
          [](const Ping&) -> size_t { return 1; },
          [](const Ack& f) -> size_t {
            size_t n = 1 + vl(f.largest) + vl(f.ack_delay) + vl(f.range_count) + vl(f.first_range) +
                       f.encoded_ranges.size();
            if (f.ecn) n += vl(f.ecn->ect0) + vl(f.ecn->ect1) + vl(f.ecn->ce);
            return n;
          },
          [](const ResetStream& f) -> size_t { return 1 + vl(f.stream_id) + vl(f.error_code) + vl(f.final_size); },
          [](const StopSending& f) -> size_t { return 1 + vl(f.stream_id) + vl(f.error_code); },
          [](const Crypto& f) -> size_t { return 1 + vl(f.offset) + 2 + f.data.size(); },
          [](const NewToken& f) -> size_t { return 1 + vl(f.token.size()) + f.token.size(); },
          [](const Stream& f) -> size_t { return 1 + vl(f.stream_id) + vl(f.offset) + 2 + f.data.size(); },
          [](const MaxData& f) -> size_t { return 1 + vl(f.max); },
          [](const MaxStreamData& f) -> size_t { return 1 + vl(f.stream_id) + vl(f.max); },
          [](const MaxStreams& f) -> size_t { return 1 + vl(f.max); },
          [](const DataBlocked& f) -> size_t { return 1 + vl(f.limit); },
          [](const StreamDataBlocked& f) -> size_t { return 1 + vl(f.stream_id) + vl(f.limit); },
          [](const StreamsBlocked& f) -> size_t { return 1 + vl(f.limit); },
          [](const NewConnectionId& f) -> size_t {
            return 1 + vl(f.seq) + vl(f.retire_prior_to) + 1 + f.cid.size() + 16;
          },
          [](const RetireConnectionId& f) -> size_t { return 1 + vl(f.seq); },
          [](const PathChallenge&) -> size_t { return 9; },
          [](const PathResponse&) -> size_t { return 9; },
          [](const ConnectionClose& f) -> size_t {
            return 1 + vl(f.error_code) + vl(f.frame_type) + vl(f.reason.size()) + f.reason.size();
          },
          [](const ApplicationClose& f) -> size_t {
            return 1 + vl(f.error_code) + vl(f.reason.size()) + f.reason.size();
          },
          [](const HandshakeDone&) -> size_t { return 1; },
          [](const Datagram& f) -> size_t { return 1 + 2 + f.data.size(); },
      },
      frame);
}

}  // namespace cq::wire
