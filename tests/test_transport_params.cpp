#include <catch2/catch_test_macros.hpp>

#include <array>
#include <vector>

#include "cq/wire/transport_params.h"
#include "test_util.h"

using namespace cq;
using namespace cq::wire;
using cq::test::hex;

namespace {

TransportParams sample_params() {
  TransportParams tp;
  tp.original_destination_connection_id = *ConnectionId::from(hex("0102030405060708"));
  tp.max_idle_timeout = 30000;
  tp.stateless_reset_token = std::array<uint8_t, 16>{};
  tp.stateless_reset_token->fill(0x11);
  tp.max_udp_payload_size = 1472;
  tp.initial_max_data = 10'000'000;
  tp.initial_max_stream_data_bidi_local = 1'000'000;
  tp.initial_max_stream_data_bidi_remote = 1'000'001;
  tp.initial_max_stream_data_uni = 1'000'002;
  tp.initial_max_streams_bidi = 100;
  tp.initial_max_streams_uni = 3;
  tp.ack_delay_exponent = 8;
  tp.max_ack_delay = 100;
  tp.disable_active_migration = true;
  tp.active_conn_id_limit = 4;
  tp.initial_source_connection_id = *ConnectionId::from(hex("a1a2a3a4"));
  tp.retry_source_connection_id = *ConnectionId::from(hex("b1b2"));
  tp.max_datagram_frame_size = 65535;
  return tp;
}

}  // namespace

TEST_CASE("server transport params round-trip to a client", "[tp]") {
  const auto tp = sample_params();
  std::array<uint8_t, 256> buf{};
  auto n = encode_transport_params(tp, /*local_is_server=*/true, buf);
  REQUIRE(n);
  auto d = decode_transport_params(Bytes(buf.data(), *n), /*local_is_server=*/false);
  REQUIRE(d);
  CHECK(d->original_destination_connection_id == tp.original_destination_connection_id);
  CHECK(d->max_idle_timeout == 30000);
  CHECK(d->stateless_reset_token == tp.stateless_reset_token);
  CHECK(d->max_udp_payload_size == 1472);
  CHECK(d->initial_max_data == 10'000'000);
  CHECK(d->initial_max_stream_data_bidi_local == 1'000'000);
  CHECK(d->initial_max_stream_data_bidi_remote == 1'000'001);
  CHECK(d->initial_max_stream_data_uni == 1'000'002);
  CHECK(d->initial_max_streams_bidi == 100);
  CHECK(d->initial_max_streams_uni == 3);
  CHECK(d->ack_delay_exponent == 8);
  CHECK(d->max_ack_delay == 100);
  CHECK(d->disable_active_migration);
  CHECK(d->active_conn_id_limit == 4);
  CHECK(d->initial_source_connection_id == tp.initial_source_connection_id);
  CHECK(d->retry_source_connection_id == tp.retry_source_connection_id);
  CHECK(d->max_datagram_frame_size == 65535);
}

TEST_CASE("clients omit server-only params", "[tp]") {
  const auto tp = sample_params();
  std::array<uint8_t, 256> buf{};
  auto n = encode_transport_params(tp, /*local_is_server=*/false, buf);
  REQUIRE(n);
  auto d = decode_transport_params(Bytes(buf.data(), *n), /*local_is_server=*/true);
  REQUIRE(d);
  CHECK(!d->original_destination_connection_id);
  CHECK(!d->stateless_reset_token);
  CHECK(!d->retry_source_connection_id);
  CHECK(d->initial_source_connection_id == tp.initial_source_connection_id);
}

TEST_CASE("empty params decode to RFC defaults", "[tp]") {
  auto d = decode_transport_params({}, true);
  REQUIRE(d);
  CHECK(d->max_udp_payload_size == 65527);
  CHECK(d->ack_delay_exponent == 3);
  CHECK(d->max_ack_delay == 25);
  CHECK(d->active_conn_id_limit == 2);
  CHECK(!d->max_datagram_frame_size);
}

TEST_CASE("invalid transport params are rejected", "[tp]") {
  auto bad = [](std::string_view h, bool local_is_server = true) {
    const auto b = hex(h);
    auto d = decode_transport_params(b, local_is_server);
    return !d && d.error() == Error::InvalidTransportParam;
  };
  CHECK(bad("0001aa"));                    // client sent original_destination_connection_id
  CHECK(bad("0210" "00000000000000000000000000000000"));  // client sent stateless_reset_token
  CHECK(bad("0d00"));                      // client sent preferred_address
  CHECK(bad("1000"));                      // client sent retry_source_connection_id
  CHECK(bad("0202aabb", false));           // reset token must be 16 bytes
  CHECK(bad("030244af"));                  // max_udp_payload_size 1199
  CHECK(bad("0a0115"));                    // ack_delay_exponent 21
  CHECK(bad("0b0480004000"));              // max_ack_delay 2^14
  CHECK(bad("0e0101"));                    // active_conn_id_limit 1
  CHECK(bad("0808d000000000000001"));      // initial_max_streams_bidi > 2^60
  CHECK(bad("01010a" "01010a"));           // duplicate parameter
  CHECK(bad("2a00" "2a00"));               // duplicate unknown parameter
  CHECK(bad("0c0100"));                    // disable_active_migration with a value
  CHECK(bad("0102050500"));                // trailing bytes after varint value
  CHECK(bad("0f15" "000000000000000000000000000000000000000000"));  // 21-byte CID
}

TEST_CASE("truncated transport params report BufferTooShort", "[tp]") {
  const auto b = hex("0105aa");
  CHECK(decode_transport_params(b, true).error() == Error::BufferTooShort);
}

TEST_CASE("unknown and greased params are ignored", "[tp]") {
  const auto b = hex("4a3a03aabbcc" "0102" "4064");  // unknown id 0x0a3a, then max_idle_timeout 100
  auto d = decode_transport_params(b, true);
  REQUIRE(d);
  CHECK(d->max_idle_timeout == 100);
}

TEST_CASE("encode reports a short output buffer", "[tp]") {
  std::array<uint8_t, 8> buf{};
  CHECK(encode_transport_params(sample_params(), true, buf).error() == Error::BufferTooShort);
}
