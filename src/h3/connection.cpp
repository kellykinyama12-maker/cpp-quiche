#include "cq/h3/connection.h"

#include <algorithm>
#include <string_view>

namespace cq::h3 {

namespace {

constexpr size_t kMaxControlPayload = 4096;
constexpr uint64_t kControlStreamId = 3;  // our control stream (RFC 9000 section 2.1)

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
  // The dynamic table needs our encoder and decoder streams too.
  const auto& tp = quic_.peer_transport_params();
  qpack_streams_open_ = tp && tp->initial_max_streams_uni >= 3;
  const uint64_t table = qpack_streams_open_ ? settings_.qpack_max_table_capacity : 0;
  const uint64_t blocked = qpack_streams_open_ ? settings_.qpack_blocked_streams : 0;
  decoder_.emplace(table, blocked);
  std::array<uint8_t, 64> payload{};
  Writer p(payload);
  CQ_CHECK(p.varint(setting::kQpackMaxTableCapacity));
  CQ_CHECK(p.varint(table));
  CQ_CHECK(p.varint(setting::kQpackBlockedStreams));
  CQ_CHECK(p.varint(blocked));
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
  if (qpack_streams_open_) {
    encoder_out_.push_back(0x02);  // stream types (RFC 9204 section 4.2)
    decoder_out_.push_back(0x03);
    CQ_CHECK(flush_qpack());
  }
  // Critical streams go out before request data: SETTINGS first, and
  // encoder instructions ahead of the field sections that reference them,
  // so a response does not wait for (or arrive before) its inserts.
  for (uint64_t id : {kControlStream, uint64_t{7}, uint64_t{11}}) (void)quic_.stream_priority(id, 0, false);
  return {};
}

Status ServerConnection::flush_qpack() {
  if (!qpack_streams_open_) return {};
  const auto enc = encoder_.take_instructions();
  encoder_out_.insert(encoder_out_.end(), enc.begin(), enc.end());
  if (decoder_) {
    const auto dec = decoder_->take_instructions();
    decoder_out_.insert(decoder_out_.end(), dec.begin(), dec.end());
  }
  constexpr uint64_t kEncoderStream = 7;
  constexpr uint64_t kDecoderStream = 11;
  for (auto [id, out] : {std::pair{kEncoderStream, &encoder_out_}, std::pair{kDecoderStream, &decoder_out_}}) {
    if (out->empty()) continue;
    auto n = quic_.stream_send(id, *out, false);
    if (!n) {
      if (n.error() == Error::Done) continue;  // no credit yet
      // The client stopped reading a critical stream (RFC 9204 section 4.2).
      if (n.error() == Error::StreamStopped) return connection_error(code::kClosedCriticalStream);
      return connection_error(code::kInternalError);
    }
    out->erase(out->begin(), out->begin() + static_cast<std::ptrdiff_t>(*n));
  }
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
  if (qpack_streams_open_) {
    auto get = [&](uint64_t id) { return settings.contains(id) ? settings.at(id) : uint64_t{0}; };
    encoder_.configure(get(setting::kQpackMaxTableCapacity), get(setting::kQpackBlockedStreams));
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
    const bool first = !peer_goaway_;
    peer_goaway_ = *id;
    if (first) events_.push_back(Event{Event::Type::GoAway, *id, {}, false});
  }
  return {};
}

Status ServerConnection::on_decoder_stream(Bytes data) {
  // Acknowledgments for our encoder (RFC 9204 section 4.4).
  if (!encoder_.on_decoder_stream(data)) return connection_error(code::kQpackDecoderStreamError);
  return {};
}

Status ServerConnection::on_encoder_stream(Bytes data) {
  // The client's inserts into the table we decode requests with (RFC 9204
  // section 4.3); they may unblock request streams.
  if (!decoder_ || !decoder_->on_encoder_stream(data)) return connection_error(code::kQpackEncoderStreamError);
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
      std::array<uint8_t, 1024> buf{};
      for (;;) {
        auto n = read(id, buf, fin);
        if (!n) return critical_closed(n.error());
        if (*n == 0) break;
        const Bytes data(buf.data(), *n);
        CQ_CHECK(s.kind == UniKind::QpackEncoder ? on_encoder_stream(data) : on_decoder_stream(data));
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
  s.blocked = false;
  s.headers.clear();
  s.out.clear();
  s.out_fin = false;
  s.response_done = true;
  if (decoder_ && !s.finished) decoder_->cancel_stream(id);
  (void)quic_.stream_stop_sending(id, h3_code);
  (void)quic_.stream_reset(id, h3_code);
}

Status ServerConnection::decode_headers(uint64_t id, RequestStream& s) {
  // Before our SETTINGS are sent the client may not use the dynamic table.
  if (!decoder_) decoder_.emplace(0, 0);
  auto decoded = decoder_->decode(id, s.headers, static_cast<size_t>(settings_.max_field_section_size));
  if (!decoded) {
    if (decoded.error() == Error::ExcessiveLoad) {
      abort_request(id, s, code::kExcessiveLoad);
      return {};
    }
    return connection_error(code::kQpackDecompressionFailed);
  }
  if (!*decoded) {
    // RFC 9204 section 2.2.1: the rest of the stream stays unread (and in
    // its flow-control window) until the inserts arrive.
    s.blocked = true;
    return {};
  }
  s.blocked = false;
  s.headers.clear();
  const bool trailers = s.header_sections == 1;
  if (!validate_request(**decoded, trailers)) {
    abort_request(id, s, code::kMessageError);
    return {};
  }
  ++s.header_sections;
  events_.push_back(Event{Event::Type::Headers, id, std::move(**decoded), trailers});
  s.frame.phase = Phase::Type;
  return {};
}

Status ServerConnection::process_request(uint64_t id) {
  RequestStream& s = requests_[id];
  auto on_error = [&](Error e) -> Status {
    if (e == Error::StreamReset) {
      if (decoder_ && !s.finished) decoder_->cancel_stream(id);
      s.aborted = true;
      s.blocked = false;
      s.headers.clear();
      s.response_done = true;
      s.out.clear();
      events_.push_back(Event{Event::Type::Reset, id, {}, false});
      return {};
    }
    return std::unexpected(e);
  };
  if (s.blocked) {
    // Nothing is read while blocked, but a reset must still be noticed.
    auto r = quic_.stream_recv(id, MutBytes{});
    if (!r && r.error() == Error::StreamReset) return on_error(r.error());
    return {};
  }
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
        CQ_CHECK(decode_headers(id, s));
        // Blocked on QPACK inserts, or rejected.
        if (s.blocked || s.aborted) return {};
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
  std::vector<HeaderRef> refs;
  refs.reserve(headers.size());
  for (const Header& h : headers) refs.push_back({h.name, h.value});
  return send_response(stream_id, std::span<const HeaderRef>(refs), fin);
}

Status ServerConnection::send_response(uint64_t stream_id, std::span<const HeaderRef> headers, bool fin) {
  auto it = requests_.find(stream_id);
  if (it == requests_.end()) return fail(Error::InvalidState);
  RequestStream& s = it->second;
  if (s.aborted || s.response_done || s.out_fin) return fail(Error::InvalidState);
  std::vector<uint8_t> block;
  CQ_CHECK(encoder_.encode(stream_id, headers, block));
  // Insert instructions go out before the HEADERS that may reference them.
  CQ_CHECK(flush_qpack());
  std::array<uint8_t, 16> hdr{};
  Writer hw(hdr);
  CQ_CHECK(hw.varint(frame::kHeaders));
  CQ_CHECK(hw.varint(block.size()));
  s.out.insert(s.out.end(), hdr.begin(), hdr.begin() + static_cast<std::ptrdiff_t>(hw.offset()));
  s.out.insert(s.out.end(), block.begin(), block.end());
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
      if (!requests_.contains(id)) {
        if (goaway_id_ && id >= *goaway_id_) {
          // Reset only once the client has the GOAWAY, so it knows the
          // request was not processed and retries it (Chromium treats an
          // earlier H3_REQUEST_REJECTED as a failure).
          pending_rejects_.insert(id);
          continue;
        }
        next_request_id_ = std::max(next_request_id_, id + 4);
      }
      CQ_CHECK(process_request(id));
    } else {
      CQ_CHECK(process_uni(id));
    }
  }
  // Inserts that arrived on the encoder stream may unblock request streams.
  if (decoder_ && decoder_->blocked_streams() > 0) {
    for (auto& [id, s] : requests_) {
      if (!s.blocked) continue;
      CQ_CHECK(decode_headers(id, s));
      if (!s.blocked && !s.aborted) CQ_CHECK(process_request(id));
    }
  }
  CQ_CHECK(flush_qpack());
  if (!pending_rejects_.empty() && quic_.stream_acked(kControlStreamId)) {
    for (uint64_t id : pending_rejects_) {
      if (auto it = requests_.find(id); it != requests_.end()) {
        if (!it->second.aborted) abort_request(id, it->second, code::kRequestRejected);
      } else {
        reject_request(id);
      }
    }
    pending_rejects_.clear();
  }
  for (auto it = requests_.begin(); it != requests_.end();) {
    CQ_CHECK(flush(it->first, it->second));
    const RequestStream& s = it->second;
    if ((s.finished || s.aborted) && s.response_done && s.out.empty()) {
      done_requests_.insert(it->first >> 2, (it->first >> 2) + 1);
      if (quic_.stream_open(it->first)) delivering_.insert(it->first);
      it = requests_.erase(it);
    } else {
      ++it;
    }
  }
  std::erase_if(delivering_, [&](uint64_t id) { return !quic_.stream_open(id); });
  return {};
}

std::optional<Event> ServerConnection::poll() {
  if (events_.empty()) return std::nullopt;
  Event e = std::move(events_.front());
  events_.pop_front();
  return e;
}

// ---- Graceful shutdown -----------------------------------------------------------------

Status ServerConnection::goaway(std::optional<uint64_t> first_rejected) {
  if (close_code_ || !control_opened_) return fail(Error::InvalidState);
  const uint64_t id = first_rejected.value_or(next_request_id_);
  // A server's GOAWAY carries a client-initiated bidirectional stream ID.
  if (id % 4 != 0 || id > kMaxVarint) return fail(Error::InvalidState);
  if (goaway_id_) {
    if (id > *goaway_id_) return fail(Error::InvalidState);
    if (id == *goaway_id_) return {};
  }
  std::array<uint8_t, 16> buf{};
  Writer w(buf);
  CQ_CHECK(w.varint(frame::kGoaway));
  CQ_CHECK(w.varint(varint_len(id)));
  CQ_CHECK(w.varint(id));
  constexpr uint64_t kControlStream = 3;
  auto n = quic_.stream_send(kControlStream, w.written(), false);
  if (!n || *n != w.offset()) return connection_error(code::kInternalError);
  goaway_id_ = id;
  // Requests already open at or above the ID are rejected too, once the
  // client has the GOAWAY.
  for (auto& [sid, s] : requests_) {
    if (sid >= id && !s.aborted) pending_rejects_.insert(sid);
  }
  return {};
}

void ServerConnection::reject_request(uint64_t id) {
  // RFC 9114 section 5.2: not processed; the client may retry it.
  if (decoder_) decoder_->cancel_stream(id);
  (void)quic_.stream_stop_sending(id, code::kRequestRejected);
  (void)quic_.stream_reset(id, code::kRequestRejected);
  std::array<uint8_t, 256> scratch{};
  for (;;) {
    auto n = quic_.stream_recv(id, scratch);
    if (!n || n->len == 0) break;
  }
  done_requests_.insert(id >> 2, (id >> 2) + 1);
}

bool ServerConnection::drained() const noexcept {
  if (!goaway_id_ || !requests_.empty()) return false;
  // The client must have the GOAWAY: once closing, QUIC sends nothing else.
  if (!quic_.stream_acked(kControlStreamId)) return false;
  // Responses must have reached the client, not just QUIC's send buffer.
  for (uint64_t id : delivering_) {
    if (quic_.stream_open(id)) return false;
  }
  // Every stream below the ID has been seen and completed.
  const uint64_t need = *goaway_id_ / 4;
  if (need == 0) return true;
  const auto it = done_requests_.begin();
  return it != done_requests_.end() && it->start == 0 && it->end >= need;
}

}  // namespace cq::h3
