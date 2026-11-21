#include "cq/wire/transport_params.h"

#include <algorithm>
#include <vector>

namespace cq::wire {

namespace {

// Parses a parameter value that must be exactly one varint.
Result<uint64_t> varint_value(Bytes val) noexcept {
  Reader r(val);
  auto v = r.varint();
  if (!v || r.remaining() != 0) return fail(Error::InvalidTransportParam);
  return *v;
}

Result<ConnectionId> cid_value(Bytes val) noexcept {
  auto c = ConnectionId::from(val);
  if (!c) return fail(Error::InvalidTransportParam);
  return *c;
}

Status put_param_header(Writer& w, uint64_t id, size_t len) noexcept {
  CQ_CHECK(w.varint(id));
  return w.varint(len);
}

Status put_varint_param(Writer& w, uint64_t id, uint64_t v) noexcept {
  const size_t len = varint_len(v);
  if (len == 0) return fail(Error::InvalidTransportParam);
  CQ_CHECK(put_param_header(w, id, len));
  return w.varint(v);
}

Status put_bytes_param(Writer& w, uint64_t id, Bytes b) noexcept {
  CQ_CHECK(put_param_header(w, id, b.size()));
  return w.bytes(b);
}

}  // namespace

Result<TransportParams> decode_transport_params(Bytes buf, bool local_is_server) noexcept {
  Reader r(buf);
  TransportParams tp;
  uint64_t seen_known = 0;  // bit i: id i (0x00..0x10), bit 63: id 0x20
  std::vector<uint64_t> seen_unknown;

  while (r.remaining() > 0) {
    CQ_TRY(const uint64_t id, r.varint());
    CQ_TRY(const Bytes val, r.bytes_varint_len());

    const int bit = id <= 0x10 ? static_cast<int>(id) : (id == 0x20 ? 63 : -1);
    if (bit >= 0) {
      if (seen_known & (uint64_t{1} << bit)) return fail(Error::InvalidTransportParam);
      seen_known |= uint64_t{1} << bit;
    } else {
      if (std::find(seen_unknown.begin(), seen_unknown.end(), id) != seen_unknown.end())
        return fail(Error::InvalidTransportParam);
      seen_unknown.push_back(id);
    }

    switch (id) {
      case 0x00: {
        if (local_is_server) return fail(Error::InvalidTransportParam);
        CQ_TRY(tp.original_destination_connection_id, cid_value(val));
        break;
      }
      case 0x01: {
        CQ_TRY(tp.max_idle_timeout, varint_value(val));
        break;
      }
      case 0x02: {
        if (local_is_server || val.size() != 16) return fail(Error::InvalidTransportParam);
        std::array<uint8_t, 16> tok;
        std::copy(val.begin(), val.end(), tok.begin());
        tp.stateless_reset_token = tok;
        break;
      }
      case 0x03: {
        CQ_TRY(tp.max_udp_payload_size, varint_value(val));
        if (tp.max_udp_payload_size < 1200) return fail(Error::InvalidTransportParam);
        break;
      }
      case 0x04: {
        CQ_TRY(tp.initial_max_data, varint_value(val));
        break;
      }
      case 0x05: {
        CQ_TRY(tp.initial_max_stream_data_bidi_local, varint_value(val));
        break;
      }
      case 0x06: {
        CQ_TRY(tp.initial_max_stream_data_bidi_remote, varint_value(val));
        break;
      }
      case 0x07: {
        CQ_TRY(tp.initial_max_stream_data_uni, varint_value(val));
        break;
      }
      case 0x08: {
        CQ_TRY(tp.initial_max_streams_bidi, varint_value(val));
        if (tp.initial_max_streams_bidi > (uint64_t{1} << 60)) return fail(Error::InvalidTransportParam);
        break;
      }
      case 0x09: {
        CQ_TRY(tp.initial_max_streams_uni, varint_value(val));
        if (tp.initial_max_streams_uni > (uint64_t{1} << 60)) return fail(Error::InvalidTransportParam);
        break;
      }
      case 0x0a: {
        CQ_TRY(tp.ack_delay_exponent, varint_value(val));
        if (tp.ack_delay_exponent > 20) return fail(Error::InvalidTransportParam);
        break;
      }
      case 0x0b: {
        CQ_TRY(tp.max_ack_delay, varint_value(val));
        if (tp.max_ack_delay >= (uint64_t{1} << 14)) return fail(Error::InvalidTransportParam);
        break;
      }
      case 0x0c: {
        if (!val.empty()) return fail(Error::InvalidTransportParam);
        tp.disable_active_migration = true;
        break;
      }
      case 0x0d: {
        if (local_is_server) return fail(Error::InvalidTransportParam);
        break;
      }
      case 0x0e: {
        CQ_TRY(tp.active_conn_id_limit, varint_value(val));
        if (tp.active_conn_id_limit < 2) return fail(Error::InvalidTransportParam);
        break;
      }
      case 0x0f: {
        CQ_TRY(tp.initial_source_connection_id, cid_value(val));
        break;
      }
      case 0x10: {
        if (local_is_server) return fail(Error::InvalidTransportParam);
        CQ_TRY(tp.retry_source_connection_id, cid_value(val));
        break;
      }
      case 0x20: {
        CQ_TRY(const uint64_t v, varint_value(val));
        tp.max_datagram_frame_size = v;
        break;
      }
      default: break;  // unknown and reserved (greased) parameters are ignored
    }
  }
  return tp;
}

Result<size_t> encode_transport_params(const TransportParams& tp, bool local_is_server, MutBytes out) noexcept {
  Writer w(out);
  // Same order and omission rules as dart_quiche `TransportParams.encode`.
  if (local_is_server && tp.original_destination_connection_id)
    CQ_CHECK(put_bytes_param(w, 0x00, tp.original_destination_connection_id->bytes()));
  if (tp.max_idle_timeout != 0) CQ_CHECK(put_varint_param(w, 0x01, tp.max_idle_timeout));
  if (local_is_server && tp.stateless_reset_token) CQ_CHECK(put_bytes_param(w, 0x02, *tp.stateless_reset_token));
  if (tp.max_udp_payload_size != 0) CQ_CHECK(put_varint_param(w, 0x03, tp.max_udp_payload_size));
  if (tp.initial_max_data != 0) CQ_CHECK(put_varint_param(w, 0x04, tp.initial_max_data));
  if (tp.initial_max_stream_data_bidi_local != 0)
    CQ_CHECK(put_varint_param(w, 0x05, tp.initial_max_stream_data_bidi_local));
  if (tp.initial_max_stream_data_bidi_remote != 0)
    CQ_CHECK(put_varint_param(w, 0x06, tp.initial_max_stream_data_bidi_remote));
  if (tp.initial_max_stream_data_uni != 0) CQ_CHECK(put_varint_param(w, 0x07, tp.initial_max_stream_data_uni));
  if (tp.initial_max_streams_bidi != 0) CQ_CHECK(put_varint_param(w, 0x08, tp.initial_max_streams_bidi));
  if (tp.initial_max_streams_uni != 0) CQ_CHECK(put_varint_param(w, 0x09, tp.initial_max_streams_uni));
  if (tp.ack_delay_exponent != 0) CQ_CHECK(put_varint_param(w, 0x0a, tp.ack_delay_exponent));
  if (tp.max_ack_delay != 0) CQ_CHECK(put_varint_param(w, 0x0b, tp.max_ack_delay));
  if (tp.disable_active_migration) CQ_CHECK(put_param_header(w, 0x0c, 0));
  if (tp.active_conn_id_limit != 2) CQ_CHECK(put_varint_param(w, 0x0e, tp.active_conn_id_limit));
  if (tp.initial_source_connection_id) CQ_CHECK(put_bytes_param(w, 0x0f, tp.initial_source_connection_id->bytes()));
  if (local_is_server && tp.retry_source_connection_id)
    CQ_CHECK(put_bytes_param(w, 0x10, tp.retry_source_connection_id->bytes()));
  if (tp.max_datagram_frame_size) CQ_CHECK(put_varint_param(w, 0x20, *tp.max_datagram_frame_size));
  return w.offset();
}

}  // namespace cq::wire
