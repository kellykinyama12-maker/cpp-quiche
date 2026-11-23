#include "cq/h3/connection.h"

#include <algorithm>
#include <string_view>

namespace cq::h3 {

namespace {

constexpr size_t kMaxControlPayload = 4096;
constexpr size_t kMaxEncoderBuffered = 64;

bool is_http2_reserved_frame(uint64_t type) noexcept {
  // RFC 9114 section 7.2.8: HTTP/2 PRIORITY, PING, WINDOW_UPDATE, CONTINUATION.
  return type == 0x02 || type == 0x06 || type == 0x08 || type == 0x09;
}

bool is_connection_specific(std::string_view name) noexcept {
  return name == "connection" || name == "keep-alive" || name == "proxy-connection" ||
         name == "transfer-encoding" || name == "upgrade";
}

}  // namespace

std::unexpected<Error> ServerConnection::connection_error(uint64_t h3_code) {
  if (!close_code_) {
    close_code_ = h3_code;
    quic_.close(h3_code, true);
  }
  return std::unexpected(Error::InvalidState);
}

Result<size_t> ServerConnection::read(uint64_t id, MutBytes out, bool& fin) {
  if (out.empty()) return size_t{0};
  auto r = quic_.stream_recv(id, out);
  if (!r) {
    if (r.error() == Error::Done) return size_t{0};
    return std::unexpected(r.error());
  }
  if (r->fin) fin = true;
  return r->len;
}

Result<std::optional<uint64_t>> ServerConnection::read_varint(uint64_t id, VarintReader& v, bool& fin) {
  while (v.need == 0 || v.have < v.need) {
    const size_t want = v.need == 0 ? 1 : v.need - v.have;
    CQ_TRY(const size_t n, read(id, MutBytes(v.buf.data() + v.have, want), fin));
    if (n == 0) return std::optional<uint64_t>{};
    v.have += n;
    if (v.need == 0) v.need = varint_parse_len(v.buf[0]);
  }
  Reader r(Bytes(v.buf.data(), v.have));
  CQ_TRY(const uint64_t value, r.varint());
  v.reset();
  return std::optional<uint64_t>(value);
}

Status ServerConnection::skip_payload(uint64_t id, FrameState& f, bool& fin) {
  std::array<uint8_t, 512> scratch{};
  while (f.remaining > 0) {
    CQ_TRY(const size_t n, read(id, MutBytes(scratch.data(), std::min<uint64_t>(f.remaining, scratch.size())), fin));
    if (n == 0) break;
    f.remaining -= n;
  }
  return {};
}

Status ServerConnection::collect_payload(uint64_t id, FrameState& f, std::vector<uint8_t>& into, bool& fin) {
  if (f.remaining == 0) return {};
  const size_t old = into.size();
  into.resize(old + static_cast<size_t>(f.remaining));
  auto n = read(id, MutBytes(into.data() + old, static_cast<size_t>(f.remaining)), fin);
  if (!n) {
    into.resize(old);
    return std::unexpected(n.error());
  }
  into.resize(old + *n);
  f.remaining -= *n;
  return {};
}

// ---- Control stream -------------------------------------------------------------------

Status ServerConnection::open_control_stream() {
  // Server-initiated unidirectional streams: 3, 7, 11, ... (RFC 9000 2.1).
  constexpr uint64_t kControlStream = 3;
  std::array<uint8_t, 64> payload{};
  Writer p(payload);
  CQ_CHECK(p.varint(setting::kQpackMaxTableCapacity));
  CQ_CHECK(p.varint(0));
  CQ_CHECK(p.varint(setting::kQpackBlockedStreams));
  CQ_CHECK(p.varint(0));
  CQ_CHECK(p.varint(setting::kMaxFieldSectionSize));
  CQ_CHECK(p.varint(settings_.max_field_section_size));
  std::array<uint8_t, 96> buf{};
  Writer w(buf);
  CQ_CHECK(w.varint(0x00));  // stream type: control
  CQ_CHECK(w.varint(frame::kSettings));
  CQ_CHECK(w.varint(p.offset()));
  CQ_CHECK(w.bytes(p.written()));
  auto n = quic_.stream_send(kControlStream, w.written(), false);
  if (!n || *n != w.offset()) return connection_error(code::kInternalError);
  control_opened_ = true;
  return {};
}

Status ServerConnection::on_settings(Bytes payload) {
  std::map<uint64_t, uint64_t> settings;
  Reader r(payload);
  while (r.remaining() != 0) {
    auto id = r.varint();
    auto value = r.varint();
    if (!id || !value) return connection_error(code::kFrameError);
    // HTTP/2 setting identifiers are reserved (RFC 9114 section 7.2.4.1).
    if (*id >= 0x02 && *id <= 0x05) return connection_error(code::kSettingsError);
    if (!settings.emplace(*id, *value).second) return connection_error(code::kSettingsError);
  }
  peer_settings_ = std::move(settings);
  return {};
}

Status ServerConnection::on_control_frame(UniStream& s) {
  // Called with a complete frame payload in s.payload.
  if (s.frame.type == frame::kSettings) {
    CQ_CHECK(on_settings(s.payload));
    s.payload.clear();
    return {};
  }
  // GOAWAY, MAX_PUSH_ID and CANCEL_PUSH carry exactly one varint, a push ID
  // when sent by a client (RFC 9114 sections 5.2, 7.2.3, 7.2.7 and 7.1).
  Reader r(s.payload);
  auto id = r.varint();
  if (!id || r.remaining() != 0) return connection_error(code::kFrameError);
  s.payload.clear();
  if (s.frame.type == frame::kMaxPushId) {
    if (max_push_id_ && *id < *max_push_id_) return connection_error(code::kIdError);
    max_push_id_ = *id;
  } else if (s.frame.type == frame::kCancelPush) {
    // This server never pushes, but the ID must still be one the client
    // allowed.
    if (!max_push_id_ || *id > *max_push_id_) return connection_error(code::kIdError);
  } else if (s.frame.type == frame::kGoaway) {
    if (peer_goaway_ && *id > *peer_goaway_) return connection_error(code::kIdError);
    peer_goaway_ = *id;
  }
  return {};
}

Status ServerConnection::on_decoder_stream(UniStream& s) {
  // With no dynamic table, no field section needs acknowledging and nothing
  // was inserted, so only Stream Cancellation is valid (RFC 9204 sections
  // 4.4.1 to 4.4.3).
  while (!s.payload.empty()) {
    const uint8_t first = s.payload[0];
    if ((first & 0xc0) != 0x40) return connection_error(code::kQpackDecoderStreamError);
    Reader r(s.payload);
    auto stream_id = decode_prefix_int(r, 6);
    if (!stream_id) {
      if (stream_id.error() == Error::BufferTooShort && s.payload.size() < kMaxEncoderBuffered) return {};
      return connection_error(code::kQpackDecoderStreamError);
    }
    s.payload.erase(s.payload.begin(), s.payload.begin() + static_cast<std::ptrdiff_t>(r.offset()));
  }
  return {};
}

Status ServerConnection::on_encoder_stream(UniStream& s) {
  // Only Set Dynamic Table Capacity 0 is valid: the advertised capacity is
  // zero (RFC 9204 section 4.3.1).
  while (!s.payload.empty()) {
    const uint8_t first = s.payload[0];
    if ((first & 0xe0) != 0x20) return connection_error(code::kQpackEncoderStreamError);
    Reader r(s.payload);
    auto cap = decode_prefix_int(r, 5);
    if (!cap) {
      if (cap.error() == Error::BufferTooShort && s.payload.size() < kMaxEncoderBuffered) return {};
      return connection_error(code::kQpackEncoderStreamError);
    }
    if (*cap != 0) return connection_error(code::kQpackEncoderStreamError);
    s.payload.erase(s.payload.begin(), s.payload.begin() + static_cast<std::ptrdiff_t>(r.offset()));
  }
  return {};
}

Status ServerConnection::process_uni(uint64_t id) {
  UniStream& s = uni_[id];
  bool fin = false;
  auto critical_closed = [&](Error e) -> Status {
    if (e == Error::StreamReset) return connection_error(code::kClosedCriticalStream);
    return std::unexpected(e);
  };
  if (s.kind == UniKind::Unknown) {
    auto t = read_varint(id, s.type, fin);
    if (!t) {
      if (t.error() == Error::StreamReset) {
        s.kind = UniKind::Ignored;
        return {};
      }
      return std::unexpected(t.error());
    }
    if (!*t) {
      if (fin) s.kind = UniKind::Ignored;
      return {};
    }
    switch (**t) {
      case 0x00:
        if (control_id_) return connection_error(code::kStreamCreationError);
        control_id_ = id;
        s.kind = UniKind::Control;
        break;
      case 0x02:
        if (encoder_id_) return connection_error(code::kStreamCreationError);
        encoder_id_ = id;
        s.kind = UniKind::QpackEncoder;
        break;
      case 0x03:
        if (decoder_id_) return connection_error(code::kStreamCreationError);
        decoder_id_ = id;
        s.kind = UniKind::QpackDecoder;
        break;
      case 0x01:
        // Only servers push (RFC 9114 section 6.2.2).
        return connection_error(code::kStreamCreationError);
      default:
        // Unknown stream types are ignored (RFC 9114 section 6.2).
        s.kind = UniKind::Ignored;
        (void)quic_.stream_stop_sending(id, code::kStreamCreationError);
        return {};
    }
  }

  switch (s.kind) {
    case UniKind::Control:
      for (;;) {
        FrameState& f = s.frame;
        if (f.phase == Phase::Type) {
          auto t = read_varint(id, f.varint, fin);
          if (!t) return critical_closed(t.error());
          if (!*t) break;
          f.type = **t;
          f.phase = Phase::Length;
        }
        if (f.phase == Phase::Length) {
          auto l = read_varint(id, f.varint, fin);
          if (!l) return critical_closed(l.error());
          if (!*l) break;
          f.remaining = **l;
          f.phase = Phase::Payload;
          // RFC 9114 sections 6.2.1 and 7.2.
          if (!peer_settings_ && f.type != frame::kSettings) return connection_error(code::kMissingSettings);
          if (peer_settings_ && f.type == frame::kSettings) return connection_error(code::kFrameUnexpected);
          if (f.type == frame::kData || f.type == frame::kHeaders || f.type == frame::kPushPromise ||
              is_http2_reserved_frame(f.type))
            return connection_error(code::kFrameUnexpected);
          const bool known = f.type == frame::kSettings || f.type == frame::kGoaway ||
                             f.type == frame::kMaxPushId || f.type == frame::kCancelPush;
          if (known && f.remaining > kMaxControlPayload) return connection_error(code::kExcessiveLoad);
        }
        const bool known = f.type == frame::kSettings || f.type == frame::kGoaway || f.type == frame::kMaxPushId ||
                           f.type == frame::kCancelPush;
        if (auto st = known ? collect_payload(id, f, s.payload, fin) : skip_payload(id, f, fin); !st)
          return critical_closed(st.error());
        if (f.remaining > 0) break;
        if (known) CQ_CHECK(on_control_frame(s));
        f.phase = Phase::Type;
      }
      break;
    case UniKind::QpackEncoder:
    case UniKind::QpackDecoder: {
      std::array<uint8_t, 64> buf{};
      for (;;) {
        auto n = read(id, buf, fin);
        if (!n) return critical_closed(n.error());
        if (*n == 0) break;
        s.payload.insert(s.payload.end(), buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(*n));
        CQ_CHECK(s.kind == UniKind::QpackEncoder ? on_encoder_stream(s) : on_decoder_stream(s));
      }
      break;
    }
    case UniKind::Ignored: {
      std::array<uint8_t, 256> buf{};
      for (;;) {
        auto n = read(id, buf, fin);
        if (!n || *n == 0) break;
      }
      break;
    }
    case UniKind::Unknown: break;
  }
  // The control and QPACK streams must stay open (RFC 9114 6.2.1, RFC 9204 4.2).
  if (fin && s.kind != UniKind::Ignored) return connection_error(code::kClosedCriticalStream);
  return {};
}

// ---- Request streams -------------------------------------------------------------------

Status ServerConnection::validate_request(const std::vector<Header>& headers, bool trailers) const {
  bool regular_seen = false;
  bool method = false, scheme = false, path = false, authority = false;
  bool is_connect = false;
  bool needs_authority = false;  // http and https (RFC 9114 section 4.3.1)
  bool host = false;
  for (const Header& h : headers) {
    if (h.name.empty()) return fail(Error::InvalidFrame);
    for (char c : h.name) {
      if (c >= 'A' && c <= 'Z') return fail(Error::InvalidFrame);  // RFC 9114 section 4.2
    }
    for (char c : h.value) {
      if (c == '\0' || c == '\r' || c == '\n') return fail(Error::InvalidFrame);
    }
    if (h.name[0] == ':') {
      // Pseudo-headers come first, never in trailers (RFC 9114 section 4.3).
      if (trailers || regular_seen) return fail(Error::InvalidFrame);
      bool* seen = nullptr;
      if (h.name == ":method") {
        seen = &method;
        is_connect = h.value == "CONNECT";
      } else if (h.name == ":scheme") {
        seen = &scheme;
        needs_authority = h.value == "http" || h.value == "https";
      } else if (h.name == ":path") {
        seen = &path;
        if (h.value.empty()) return fail(Error::InvalidFrame);
      } else if (h.name == ":authority") {
        seen = &authority;
        if (h.value.empty()) return fail(Error::InvalidFrame);
      } else {
        return fail(Error::InvalidFrame);
      }
      if (*seen) return fail(Error::InvalidFrame);
      *seen = true;
      continue;
    }
    regular_seen = true;
    if (is_connection_specific(h.name)) return fail(Error::InvalidFrame);
    if (h.name == "te" && h.value != "trailers") return fail(Error::InvalidFrame);
    if (h.name == "host") {
      if (h.value.empty()) return fail(Error::InvalidFrame);
      host = true;
    }
  }
  if (trailers) return {};
  if (!method) return fail(Error::InvalidFrame);
  if (is_connect) {
    if (!authority || scheme || path) return fail(Error::InvalidFrame);
  } else if (!scheme || !path) {
    return fail(Error::InvalidFrame);
  } else if (needs_authority && !authority && !host) {
    return fail(Error::InvalidFrame);
  }
  return {};
}

void ServerConnection::abort_request(uint64_t id, RequestStream& s, uint64_t h3_code) {
  s.aborted = true;
  s.out.clear();
  s.out_fin = false;
  s.response_done = true;
  (void)quic_.stream_stop_sending(id, h3_code);
  (void)quic_.stream_reset(id, h3_code);
}

Status ServerConnection::process_request(uint64_t id) {
  RequestStream& s = requests_[id];
  auto on_error = [&](Error e) -> Status {
    if (e == Error::StreamReset) {
      s.aborted = true;
      s.response_done = true;
      s.out.clear();
      events_.push_back(Event{Event::Type::Reset, id, {}, false});
      return {};
    }
    return std::unexpected(e);
  };
  if (s.aborted || s.finished) {
    // Discard anything more; the request is over.
    std::array<uint8_t, 256> scratch{};
    bool fin = false;
    for (;;) {
      auto n = read(id, scratch, fin);
      if (!n) return on_error(n.error());
      if (*n == 0) return {};
    }
  }
  for (;;) {
    FrameState& f = s.frame;
    bool fin = false;
    if (f.phase == Phase::Payload) {
      if (f.type == frame::kData) {
        if (f.remaining > 0) {
          if (!s.data_event_pending) {
            s.data_event_pending = true;
            // Inside recv_body() the application is already reading.
            if (!reading_body_) events_.push_back(Event{Event::Type::Data, id, {}, false});
          }
          return {};
        }
        f.phase = Phase::Type;
        continue;
      }
      if (f.type == frame::kHeaders) {
        if (auto st = collect_payload(id, f, s.headers, fin); !st) return on_error(st.error());
        s.fin = s.fin || fin;
        if (f.remaining > 0) {
          if (s.fin) return connection_error(code::kFrameError);
          return {};
        }
        auto decoded = decode_field_section(s.headers, static_cast<size_t>(settings_.max_field_section_size));
        s.headers.clear();
        if (!decoded) {
          if (decoded.error() == Error::ExcessiveLoad) {
            abort_request(id, s, code::kExcessiveLoad);
            return {};
          }
          return connection_error(code::kQpackDecompressionFailed);
        }
        const bool trailers = s.header_sections == 1;
        if (!validate_request(*decoded, trailers)) {
          abort_request(id, s, code::kMessageError);
          return {};
        }
        ++s.header_sections;
        events_.push_back(Event{Event::Type::Headers, id, std::move(*decoded), trailers});
        f.phase = Phase::Type;
        continue;
      }
      // Unknown and extension frames are skipped (RFC 9114 section 9).
      if (auto st = skip_payload(id, f, fin); !st) return on_error(st.error());
      s.fin = s.fin || fin;
      if (f.remaining > 0) {
        if (s.fin) return connection_error(code::kFrameError);
        return {};
      }
      f.phase = Phase::Type;
      continue;
    }
    if (f.phase == Phase::Type) {
      auto t = read_varint(id, f.varint, fin);
      if (!t) return on_error(t.error());
      s.fin = s.fin || fin;
      if (!*t) {
        if (!s.fin) return {};
        // The stream ended at a frame boundary or inside a frame header.
        if (f.varint.have != 0) return connection_error(code::kFrameError);
        if (s.header_sections == 0) {
          abort_request(id, s, code::kRequestIncomplete);
          return {};
        }
        s.finished = true;
        events_.push_back(Event{Event::Type::Finished, id, {}, false});
        return {};
      }
      f.type = **t;
      f.phase = Phase::Length;
    }
    if (f.phase == Phase::Length) {
      auto l = read_varint(id, f.varint, fin);
      if (!l) return on_error(l.error());
      s.fin = s.fin || fin;
      if (!*l) {
        if (s.fin) return connection_error(code::kFrameError);
        return {};
      }
      f.remaining = **l;
      f.phase = Phase::Payload;
      // Frame sequence on request streams (RFC 9114 sections 4.1 and 7.2).
      switch (f.type) {
        case frame::kData:
          if (s.header_sections != 1) return connection_error(code::kFrameUnexpected);
          break;
        case frame::kHeaders:
          if (s.header_sections >= 2) return connection_error(code::kFrameUnexpected);
          if (f.remaining > settings_.max_field_section_size) {
            abort_request(id, s, code::kExcessiveLoad);
            return {};
          }
          break;
        case frame::kCancelPush:
        case frame::kSettings:
        case frame::kPushPromise:
        case frame::kGoaway:
        case frame::kMaxPushId:
          return connection_error(code::kFrameUnexpected);
        default:
          if (is_http2_reserved_frame(f.type)) return connection_error(code::kFrameUnexpected);
          break;
      }
    }
  }
}

Result<size_t> ServerConnection::recv_body(uint64_t stream_id, MutBytes out) {
  auto it = requests_.find(stream_id);
  if (it == requests_.end()) return fail(Error::Done);
  RequestStream& s = it->second;
  FrameState& f = s.frame;
  if (s.aborted || f.phase != Phase::Payload || f.type != frame::kData || f.remaining == 0 || out.empty())
    return fail(Error::Done);
  bool fin = false;
  auto n = read(stream_id, out.first(static_cast<size_t>(std::min<uint64_t>(out.size(), f.remaining))), fin);
  if (!n) {
    if (n.error() == Error::StreamReset) {
      s.aborted = true;
      s.response_done = true;
      events_.push_back(Event{Event::Type::Reset, stream_id, {}, false});
      return fail(Error::Done);
    }
    return std::unexpected(n.error());
  }
  s.fin = s.fin || fin;
  f.remaining -= *n;
  if (f.remaining == 0) {
    s.data_event_pending = false;
    f.phase = Phase::Type;
    reading_body_ = true;
    auto st = process_request(stream_id);
    reading_body_ = false;
    CQ_CHECK(st);
  } else if (s.fin) {
    return connection_error(code::kFrameError);
  }
  if (*n == 0) {
    // Nothing buffered yet: raise Data again when more of the frame arrives.
    s.data_event_pending = false;
    return fail(Error::Done);
  }
  return *n;
}

// ---- Responses ------------------------------------------------------------------------

Status ServerConnection::flush(uint64_t id, RequestStream& s) {
  if (s.out.empty() && !s.out_fin) return {};
  auto n = quic_.stream_send(id, s.out, s.out_fin);
  if (!n) {
    if (n.error() == Error::StreamStopped || n.error() == Error::Done) {
      // The client stopped reading (STOP_SENDING) or the stream is gone.
      s.out.clear();
      s.out_fin = false;
      s.response_done = true;
      return {};
    }
    return std::unexpected(n.error());
  }
  s.out.erase(s.out.begin(), s.out.begin() + static_cast<std::ptrdiff_t>(*n));
  if (s.out.empty() && s.out_fin) {
    s.out_fin = false;
    s.response_done = true;
  }
  return {};
}

Status ServerConnection::send_response(uint64_t stream_id, std::span<const Header> headers, bool fin) {
  auto it = requests_.find(stream_id);
  if (it == requests_.end()) return fail(Error::InvalidState);
  RequestStream& s = it->second;
  if (s.aborted || s.response_done || s.out_fin) return fail(Error::InvalidState);
  std::vector<uint8_t> block(field_section_max_len(headers));
  Writer bw(block);
  CQ_CHECK(encode_field_section(headers, bw));
  std::array<uint8_t, 16> hdr{};
  Writer hw(hdr);
  CQ_CHECK(hw.varint(frame::kHeaders));
  CQ_CHECK(hw.varint(bw.offset()));
  s.out.insert(s.out.end(), hdr.begin(), hdr.begin() + static_cast<std::ptrdiff_t>(hw.offset()));
  s.out.insert(s.out.end(), block.begin(), block.begin() + static_cast<std::ptrdiff_t>(bw.offset()));
  s.out_fin = fin;
  return flush(stream_id, s);
}

Result<size_t> ServerConnection::send_body(uint64_t stream_id, Bytes body, bool fin) {
  auto it = requests_.find(stream_id);
  if (it == requests_.end()) return fail(Error::InvalidState);
  RequestStream& s = it->second;
  if (s.aborted || s.response_done || s.out_fin) return fail(Error::InvalidState);
  CQ_CHECK(flush(stream_id, s));
  if (!s.out.empty()) return size_t{0};
  if (body.empty()) {
    if (fin) {
      s.out_fin = true;
      CQ_CHECK(flush(stream_id, s));
    }
    return size_t{0};
  }
  auto cap = quic_.stream_capacity(stream_id);
  if (!cap) {
    if (cap.error() == Error::StreamStopped) {
      s.response_done = true;
      return fail(Error::InvalidState);
    }
    return std::unexpected(cap.error());
  }
  size_t len = static_cast<size_t>(std::min<uint64_t>(body.size(), *cap));
  while (len > 0 && 1 + varint_len(len) + len > *cap) --len;
  if (len == 0) return size_t{0};
  std::array<uint8_t, 9> hdr{};
  Writer hw(hdr);
  CQ_CHECK(hw.varint(frame::kData));
  CQ_CHECK(hw.varint(len));
  const bool last = fin && len == body.size();
  // Both fit the stream credit just checked, so they are accepted whole.
  CQ_TRY(const size_t h, quic_.stream_send(stream_id, hw.written(), false));
  CQ_TRY(const size_t b, quic_.stream_send(stream_id, body.first(len), last));
  if (h != hw.offset() || b != len) return connection_error(code::kInternalError);
  if (last) s.response_done = true;
  return len;
}

// ---- Driver -----------------------------------------------------------------------------

Status ServerConnection::process() {
  if (close_code_) return fail(Error::InvalidState);
  if (!control_opened_ && quic_.handshake_confirmed()) CQ_CHECK(open_control_stream());
  for (uint64_t id : quic_.readable()) {
    if (stream::is_local(id, true)) continue;
    if (stream::is_bidi(id)) {
      if (done_requests_.contains(id >> 2)) {
        std::array<uint8_t, 256> scratch{};
        bool fin = false;
        while (true) {
          auto n = read(id, scratch, fin);
          if (!n || *n == 0) break;
        }
        continue;
      }
      CQ_CHECK(process_request(id));
    } else {
      CQ_CHECK(process_uni(id));
    }
  }
  for (auto it = requests_.begin(); it != requests_.end();) {
    CQ_CHECK(flush(it->first, it->second));
    const RequestStream& s = it->second;
    if ((s.finished || s.aborted) && s.response_done && s.out.empty()) {
      done_requests_.insert(it->first >> 2, (it->first >> 2) + 1);
      it = requests_.erase(it);
    } else {
      ++it;
    }
  }
  return {};
}

std::optional<Event> ServerConnection::poll() {
  if (events_.empty()) return std::nullopt;
  Event e = std::move(events_.front());
  events_.pop_front();
  return e;
}

}  // namespace cq::h3
