// HTTP/3 server (doc 24 phase Q8) over cq::Connection, driven by the 1-RTT
// test peer: requests, bodies, responses, and RFC 9114 error handling.

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "connection_harness.h"
#include "cq/h3/connection.h"

using namespace cq;
using namespace cq::wire;
using namespace harness;
using cq::h3::Event;
using H3Header = cq::h3::Header;
namespace h3 = cq::h3;

namespace {

std::vector<uint8_t> vi(std::initializer_list<uint64_t> values) {
  std::vector<uint8_t> out(values.size() * 8);
  Writer w(out);
  for (uint64_t v : values) REQUIRE(w.varint(v));
  out.resize(w.offset());
  return out;
}

std::vector<uint8_t> cat(std::initializer_list<std::vector<uint8_t>> parts) {
  std::vector<uint8_t> out;
  for (const auto& p : parts) out.insert(out.end(), p.begin(), p.end());
  return out;
}

std::vector<uint8_t> h3_frame(uint64_t type, const std::vector<uint8_t>& payload) {
  return cat({vi({type, payload.size()}), payload});
}

std::vector<uint8_t> headers_frame(const std::vector<H3Header>& headers) {
  std::vector<uint8_t> block(h3::field_section_max_len(headers));
  Writer w(block);
  REQUIRE(h3::encode_field_section(headers, w));
  block.resize(w.offset());
  return h3_frame(h3::frame::kHeaders, block);
}

std::vector<uint8_t> client_control(const std::vector<uint8_t>& settings_payload = vi({0x06, 1000, 0x21, 7})) {
  return cat({vi({0x00}), h3_frame(h3::frame::kSettings, settings_payload)});
}

const std::vector<H3Header> kGet = {{":method", "GET"}, {":scheme", "https"}, {":authority", "localhost"}, {":path", "/"}};

std::vector<std::pair<uint64_t, std::vector<uint8_t>>> parse_frames(const std::vector<uint8_t>& data, size_t skip) {
  std::vector<std::pair<uint64_t, std::vector<uint8_t>>> out;
  Reader r(Bytes(data).subspan(skip));
  while (r.remaining() != 0) {
    auto type = r.varint();
    auto len = r.varint();
    REQUIRE(type);
    REQUIRE(len);
    auto payload = r.bytes(static_cast<size_t>(*len));
    REQUIRE(payload);
    out.emplace_back(*type, std::vector<uint8_t>(payload->begin(), payload->end()));
  }
  return out;
}

struct H3Peer {
  Peer p;
  h3::ServerConnection h3;
  std::map<uint64_t, std::vector<uint8_t>> rx;  // server stream bytes by stream id
  std::set<uint64_t> fins;
  std::vector<ResetStream> resets;
  std::vector<StopSending> stops;
  std::vector<uint64_t> app_closes;
  std::map<uint64_t, uint64_t> sent_off;  // client stream send offsets

  explicit H3Peer(uint64_t server_send_credit = 1 << 20)
      : p(make_peer(local_params(1 << 20, 1 << 18, 16), local_params(1 << 20, server_send_credit, 16))),
        h3(p.conn) {
    p.conn.confirm_handshake();
  }

  // Sends `data` on client stream `id` (continuing at the stream's offset).
  Result<size_t> send(uint64_t id, const std::vector<uint8_t>& data, bool fin = false) {
    const uint64_t off = sent_off[id];
    sent_off[id] += data.size();
    return p.deliver(encode({Stream{id, off, data, fin}}));
  }

  void drain() {
    while (auto sp = p.pull()) {
      for (const Stream& s : sp->all<Stream>()) {
        auto& v = rx[s.stream_id];
        if (v.size() < s.offset + s.data.size()) v.resize(s.offset + s.data.size());
        std::copy(s.data.begin(), s.data.end(), v.begin() + static_cast<std::ptrdiff_t>(s.offset));
        if (s.fin) fins.insert(s.stream_id);
      }
      for (const ResetStream& r : sp->all<ResetStream>()) resets.push_back(r);
      for (const StopSending& s : sp->all<StopSending>()) stops.push_back(s);
      for (const ApplicationClose& c : sp->all<ApplicationClose>()) app_closes.push_back(c.error_code);
    }
  }

  std::vector<Event> events() {
    std::vector<Event> out;
    while (auto e = h3.poll()) out.push_back(std::move(*e));
    return out;
  }

  // Delivers `frames` on a client stream and expects the HTTP/3 layer to
  // close the connection with `code`.
  void expect_close(uint64_t id, const std::vector<uint8_t>& data, uint64_t h3_code, bool fin = false) {
    REQUIRE(send(id, data, fin));
    CHECK_FALSE(h3.process());
    CHECK(h3.close_code() == h3_code);
    drain();
    CHECK(app_closes == std::vector<uint64_t>{h3_code});
  }
};

}  // namespace

TEST_CASE("HTTP/3 serves a GET with SETTINGS on the control stream", "[h3]") {
  H3Peer t;
  REQUIRE(t.send(2, client_control()));
  REQUIRE(t.send(0, headers_frame(kGet), true));
  REQUIRE(t.h3.process());
  auto ev = t.events();
  REQUIRE(ev.size() == 2);
  CHECK(ev[0].type == Event::Type::Headers);
  CHECK(ev[0].stream_id == 0);
  CHECK(ev[0].headers == kGet);
  CHECK_FALSE(ev[0].trailers);
  CHECK(ev[1].type == Event::Type::Finished);
  REQUIRE(t.h3.peer_settings());
  CHECK(t.h3.peer_settings()->at(0x06) == 1000);
  CHECK(t.h3.peer_settings()->at(0x21) == 7);  // unknown settings are kept, not rejected

  const std::vector<H3Header> response = {{":status", "200"}, {"content-length", "5"}};
  REQUIRE(t.h3.send_response(0, response, false));
  const std::vector<uint8_t> body = bytes("hello");
  CHECK(*t.h3.send_body(0, body, true) == 5);
  REQUIRE(t.h3.process());
  t.drain();

  // Server control stream 3: type 0x00, then SETTINGS.
  REQUIRE(t.rx.count(3));
  REQUIRE(t.rx[3][0] == 0x00);
  auto control = parse_frames(t.rx[3], 1);
  REQUIRE(control.size() == 1);
  CHECK(control[0].first == h3::frame::kSettings);
  Reader sr(control[0].second);
  std::map<uint64_t, uint64_t> settings;
  while (sr.remaining()) {
    const uint64_t id = *sr.varint();
    settings[id] = *sr.varint();
  }
  CHECK(settings.at(h3::setting::kQpackMaxTableCapacity) == 4096);
  CHECK(settings.at(h3::setting::kQpackBlockedStreams) == 16);
  CHECK(settings.at(h3::setting::kMaxFieldSectionSize) == 64 * 1024);
  CHECK_FALSE(t.fins.count(3));
  // QPACK encoder (7) and decoder (11) streams carry only their type: the
  // client advertised no table, so the encoder has nothing to send.
  CHECK(t.rx[7] == std::vector<uint8_t>{0x02});
  CHECK(t.rx[11] == std::vector<uint8_t>{0x03});

  auto frames = parse_frames(t.rx[0], 0);
  REQUIRE(frames.size() == 2);
  CHECK(frames[0].first == h3::frame::kHeaders);
  auto decoded = h3::decode_field_section(frames[0].second, 4096);
  REQUIRE(decoded);
  CHECK(*decoded == response);
  CHECK(frames[1].first == h3::frame::kData);
  CHECK(frames[1].second == body);
  CHECK(t.fins.count(0));
}

TEST_CASE("HTTP/3 delivers a request body as it arrives", "[h3]") {
  H3Peer t;
  REQUIRE(t.send(2, client_control()));
  std::vector<H3Header> post = kGet;
  post[0].value = "POST";
  const auto data1 = bytes("abcdefg");
  // HEADERS, then a DATA frame whose payload is split across packets.
  const auto data_frame = h3_frame(h3::frame::kData, data1);
  REQUIRE(t.send(0, cat({headers_frame(post), std::vector<uint8_t>(data_frame.begin(), data_frame.begin() + 4)})));
  REQUIRE(t.h3.process());
  auto ev = t.events();
  REQUIRE(ev.size() == 2);
  CHECK(ev[0].type == Event::Type::Headers);
  CHECK(ev[1].type == Event::Type::Data);
  std::vector<uint8_t> buf(64);
  CHECK(*t.h3.recv_body(0, buf) == 2);  // "ab"
  CHECK(t.h3.recv_body(0, buf).error() == Error::Done);

  // The rest of the frame, a second DATA frame, trailers and FIN.
  const std::vector<H3Header> trailers = {{"x-checksum", "42"}};
  REQUIRE(t.send(0, cat({std::vector<uint8_t>(data_frame.begin() + 4, data_frame.end()),
                         h3_frame(h3::frame::kData, bytes("hij")), headers_frame(trailers)}),
                 true));
  REQUIRE(t.h3.process());
  ev = t.events();
  REQUIRE(ev.size() == 1);
  CHECK(ev[0].type == Event::Type::Data);
  std::string body = "ab";
  for (;;) {
    auto n = t.h3.recv_body(0, buf);
    if (!n) break;
    body.append(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(*n));
  }
  CHECK(body == "abcdefghij");
  ev = t.events();
  REQUIRE(ev.size() == 2);
  CHECK(ev[0].type == Event::Type::Headers);
  CHECK(ev[0].trailers);
  CHECK(ev[0].headers == trailers);
  CHECK(ev[1].type == Event::Type::Finished);
}

TEST_CASE("HTTP/3 send_body follows stream flow control", "[h3]") {
  H3Peer t(1000);
  REQUIRE(t.send(2, client_control()));
  REQUIRE(t.send(0, headers_frame(kGet), true));
  REQUIRE(t.h3.process());
  (void)t.events();
  REQUIRE(t.h3.send_response(0, std::vector<H3Header>{{":status", "200"}}, false));
  const auto body = pattern(5000);
  const size_t first = *t.h3.send_body(0, body, true);
  CHECK(first > 900);
  CHECK(first < 1000);
  CHECK(*t.h3.send_body(0, Bytes(body).subspan(first), true) == 0);  // no credit left
  REQUIRE(t.p.deliver(encode({MaxStreamData{0, 10000}})));
  const size_t second = *t.h3.send_body(0, Bytes(body).subspan(first), true);
  CHECK(first + second == body.size());
  REQUIRE(t.h3.process());
  t.drain();
  auto frames = parse_frames(t.rx[0], 0);
  REQUIRE(frames.size() == 3);
  CHECK(frames[1].second.size() + frames[2].second.size() == body.size());
  CHECK(t.fins.count(0));
}

TEST_CASE("HTTP/3 rejects malformed requests with H3_MESSAGE_ERROR", "[h3]") {
  struct Case {
    std::vector<uint8_t> frame;
    bool fin;
    uint64_t code;
  };
  // Our encoder lower-cases names, so the upper-case case is written raw:
  // literal field line with literal name "Host" (RFC 9204 section 4.5.6).
  auto upper_case = [] {
    std::vector<uint8_t> block(256);
    Writer w(block);
    REQUIRE(h3::encode_field_section(
        std::vector<H3Header>{{":method", "GET"}, {":scheme", "https"}, {":path", "/"}}, w));
    for (uint8_t b : std::initializer_list<uint8_t>{0x24, 'H', 'o', 's', 't', 0x01, 'x'}) REQUIRE(w.u8(b));
    block.resize(w.offset());
    return h3_frame(h3::frame::kHeaders, block);
  };
  const Case cases[] = {
      {upper_case(), true, h3::code::kMessageError},
      {headers_frame({{":method", "GET"}, {":scheme", "https"}}), true, h3::code::kMessageError},  // no :path
      {headers_frame({{":method", "GET"}, {"accept", "*/*"}, {":scheme", "https"}, {":path", "/"}}), true,
       h3::code::kMessageError},
      {headers_frame({{":method", "GET"}, {":method", "GET"}, {":scheme", "https"}, {":path", "/"}}), true,
       h3::code::kMessageError},
      {headers_frame({{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {"connection", "close"}}), true,
       h3::code::kMessageError},
      {headers_frame({{":method", "CONNECT"}, {":scheme", "https"}, {":authority", "x"}}), true,
       h3::code::kMessageError},
      {headers_frame({{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {":status", "200"}}), true,
       h3::code::kMessageError},
      // https needs :authority or Host, and neither may be empty (RFC 9114 section 4.3.1).
      {headers_frame({{":method", "GET"}, {":scheme", "https"}, {":path", "/"}}), true, h3::code::kMessageError},
      {headers_frame({{":method", "GET"}, {":scheme", "https"}, {":authority", ""}, {":path", "/"}}), true,
       h3::code::kMessageError},
  };
  for (const Case& c : cases) {
    H3Peer t;
    REQUIRE(t.send(2, client_control()));
    REQUIRE(t.send(0, c.frame, c.fin));
    REQUIRE(t.h3.process());
    CHECK(t.events().empty());
    t.drain();
    REQUIRE(t.resets.size() == 1);
    CHECK((t.resets[0].stream_id == 0 && t.resets[0].error_code == c.code));
    REQUIRE(t.stops.size() == 1);
    CHECK(t.stops[0].error_code == c.code);
    CHECK(t.app_closes.empty());
    CHECK_FALSE(t.h3.close_code());
  }

  // A stream that ends before any HEADERS is incomplete.
  H3Peer t;
  REQUIRE(t.send(2, client_control()));
  REQUIRE(t.send(0, {}, true));
  REQUIRE(t.h3.process());
  t.drain();
  REQUIRE(t.resets.size() == 1);
  CHECK(t.resets[0].error_code == h3::code::kRequestIncomplete);
}

TEST_CASE("HTTP/3 connection errors follow RFC 9114 and RFC 9204", "[h3]") {
  SECTION("DATA before HEADERS") {
    H3Peer t;
    t.expect_close(0, h3_frame(h3::frame::kData, bytes("x")), h3::code::kFrameUnexpected);
  }
  SECTION("SETTINGS on a request stream") {
    H3Peer t;
    t.expect_close(0, h3_frame(h3::frame::kSettings, {}), h3::code::kFrameUnexpected);
  }
  SECTION("first control frame is not SETTINGS") {
    H3Peer t;
    t.expect_close(2, cat({vi({0x00}), h3_frame(h3::frame::kGoaway, vi({0}))}), h3::code::kMissingSettings);
  }
  SECTION("second SETTINGS") {
    H3Peer t;
    t.expect_close(2, cat({client_control(), h3_frame(h3::frame::kSettings, {})}), h3::code::kFrameUnexpected);
  }
  SECTION("HTTP/2 frame type on the control stream") {
    H3Peer t;
    t.expect_close(2, cat({client_control(), h3_frame(0x02, {})}), h3::code::kFrameUnexpected);
  }
  SECTION("HTTP/2 setting identifier") {
    H3Peer t;
    t.expect_close(2, client_control(vi({0x02, 1})), h3::code::kSettingsError);
  }
  SECTION("duplicate setting") {
    H3Peer t;
    t.expect_close(2, client_control(vi({0x06, 1, 0x06, 2})), h3::code::kSettingsError);
  }
  SECTION("second control stream") {
    H3Peer t;
    REQUIRE(t.send(2, client_control()));
    REQUIRE(t.h3.process());
    t.expect_close(6, client_control(), h3::code::kStreamCreationError);
  }
  SECTION("control stream closed") {
    H3Peer t;
    t.expect_close(2, client_control(), h3::code::kClosedCriticalStream, true);
  }
  SECTION("push stream from a client") {
    H3Peer t;
    t.expect_close(2, vi({0x01}), h3::code::kStreamCreationError);
  }
  SECTION("QPACK encoder stream insert") {
    H3Peer t;
    // Set Dynamic Table Capacity 0 is fine; Insert with Literal Name is not.
    REQUIRE(t.send(6, cat({vi({0x02}), {0x20}})));
    REQUIRE(t.h3.process());
    t.expect_close(6, {0x43, 'a', 'b', 'c', 0x01, 'x'}, h3::code::kQpackEncoderStreamError);
  }
  SECTION("dynamic table reference in HEADERS") {
    H3Peer t;
    t.expect_close(0, h3_frame(h3::frame::kHeaders, {0x00, 0x00, 0x80}), h3::code::kQpackDecompressionFailed);
  }
  SECTION("stream ends inside a frame") {
    H3Peer t;
    auto frame = headers_frame(kGet);
    frame.pop_back();
    t.expect_close(0, frame, h3::code::kFrameError, true);
  }
  SECTION("MAX_PUSH_ID with octets after the push ID") {
    H3Peer t;
    t.expect_close(2, cat({client_control(), h3_frame(h3::frame::kMaxPushId, {0x05, 0x00})}),
                   h3::code::kFrameError);
  }
  SECTION("MAX_PUSH_ID goes down") {
    H3Peer t;
    t.expect_close(2,
                   cat({client_control(), h3_frame(h3::frame::kMaxPushId, vi({5})),
                        h3_frame(h3::frame::kMaxPushId, vi({3}))}),
                   h3::code::kIdError);
  }
  SECTION("CANCEL_PUSH beyond MAX_PUSH_ID") {
    H3Peer t;
    t.expect_close(2, cat({client_control(), h3_frame(h3::frame::kCancelPush, vi({0}))}), h3::code::kIdError);
  }
  SECTION("GOAWAY goes up") {
    H3Peer t;
    t.expect_close(2,
                   cat({client_control(), h3_frame(h3::frame::kGoaway, vi({0})),
                        h3_frame(h3::frame::kGoaway, vi({4}))}),
                   h3::code::kIdError);
  }
  SECTION("QPACK decoder stream Insert Count Increment") {
    H3Peer t;
    // Stream Cancellation is fine; nothing was inserted, so no increment is.
    REQUIRE(t.send(10, cat({vi({0x03}), {0x40}})));
    REQUIRE(t.h3.process());
    t.expect_close(10, {0x00}, h3::code::kQpackDecoderStreamError);
  }
}

TEST_CASE("HTTP/3 accepts valid push ID frames and a Host header", "[h3]") {
  H3Peer t;
  REQUIRE(t.send(2, cat({client_control(), h3_frame(h3::frame::kMaxPushId, vi({3})),
                         h3_frame(h3::frame::kMaxPushId, vi({3})), h3_frame(h3::frame::kCancelPush, vi({3})),
                         h3_frame(h3::frame::kGoaway, vi({8})), h3_frame(h3::frame::kGoaway, vi({4}))})));
  REQUIRE(t.send(0, headers_frame({{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {"host", "x"}}), true));
  REQUIRE(t.h3.process());
  const auto events = t.events();
  REQUIRE(events.size() >= 2);
  // The client's first GOAWAY is surfaced once, with its push ID.
  CHECK(events[0].type == Event::Type::GoAway);
  CHECK(events[0].stream_id == 8);
  CHECK(events[1].type == Event::Type::Headers);
  CHECK_FALSE(t.h3.close_code());
}

TEST_CASE("HTTP/3 ignores unknown stream types, frames and settings", "[h3]") {
  H3Peer t;
  // Unknown uni stream type 0x21: STOP_SENDING, not an error.
  REQUIRE(t.send(10, cat({vi({0x21}), bytes("junk")})));
  // Unknown (reserved 0x1f * N + 0x21) frame types on control and request
  // streams are skipped.
  REQUIRE(t.send(2, cat({client_control(), h3_frame(0x21, bytes("grease"))})));
  REQUIRE(t.send(0, cat({h3_frame(0x40, bytes("ext")), headers_frame(kGet)}), true));
  REQUIRE(t.h3.process());
  auto ev = t.events();
  REQUIRE(ev.size() == 2);
  CHECK(ev[0].type == Event::Type::Headers);
  CHECK(ev[1].type == Event::Type::Finished);
  t.drain();
  REQUIRE(t.stops.size() == 1);
  CHECK((t.stops[0].stream_id == 10 && t.stops[0].error_code == h3::code::kStreamCreationError));
  CHECK_FALSE(t.h3.close_code());
}

TEST_CASE("HTTP/3 decodes requests that use the client's dynamic table, blocking until inserts arrive", "[h3]") {
  H3Peer t;
  REQUIRE(t.send(2, client_control()));
  REQUIRE(t.h3.process());
  // RIC 1 (encoded 2), Base 1: :method GET, :scheme https, dynamic 0, :path /.
  REQUIRE(t.send(0, h3_frame(h3::frame::kHeaders, {0x02, 0x00, 0xd1, 0xd7, 0x80, 0xc1}), true));
  REQUIRE(t.h3.process());
  CHECK(t.events().empty());
  REQUIRE(t.h3.decoder());
  CHECK(t.h3.decoder()->blocked_streams() == 1);
  // Encoder stream: capacity 4096, insert :authority=localhost.
  const auto inserts = cat({vi({0x02}), hex("3fe11fc0096c6f63616c686f7374")});
  REQUIRE(t.send(6, inserts));
  REQUIRE(t.h3.process());
  const auto ev = t.events();
  REQUIRE(ev.size() == 2);
  CHECK(ev[0].type == Event::Type::Headers);
  CHECK(ev[0].headers == kGet);
  CHECK(ev[1].type == Event::Type::Finished);
  t.drain();
  CHECK(t.rx[11] == std::vector<uint8_t>{0x03, 0x80});  // Section Acknowledgment, stream 0
}

TEST_CASE("HTTP/3 cancels a blocked stream the client resets", "[h3]") {
  H3Peer t;
  REQUIRE(t.send(2, client_control()));
  REQUIRE(t.h3.process());
  REQUIRE(t.send(0, h3_frame(h3::frame::kHeaders, {0x02, 0x00, 0x80})));
  REQUIRE(t.h3.process());
  REQUIRE(t.p.deliver(encode({ResetStream{0, h3::code::kRequestCancelled, t.sent_off[0]}})));
  REQUIRE(t.h3.process());
  const auto ev = t.events();
  REQUIRE(ev.size() == 1);
  CHECK(ev[0].type == Event::Type::Reset);
  CHECK(t.h3.decoder()->blocked_streams() == 0);
  t.drain();
  CHECK(t.rx[11] == std::vector<uint8_t>{0x03, 0x40});  // Stream Cancellation, stream 0
}

TEST_CASE("HTTP/3 responses use the dynamic table the client allows", "[h3]") {
  H3Peer t;
  REQUIRE(t.send(2, client_control(vi({0x01, 4096, 0x07, 16}))));
  const std::vector<H3Header> response = {
      {":status", "200"}, {"server", "cq-server"}, {"content-type", "text/plain; charset=utf-8"}};
  for (uint64_t id : {0, 4, 8}) {
    REQUIRE(t.send(id, headers_frame(kGet), true));
    REQUIRE(t.h3.process());
    (void)t.events();
    REQUIRE(t.h3.send_response(id, response, true));
  }
  REQUIRE(t.h3.process());
  t.drain();
  REQUIRE(t.rx[7].size() > 4);
  CHECK(t.rx[7][0] == 0x02);
  h3::QpackDecoder client(4096, 16);
  REQUIRE(client.on_encoder_stream(Bytes(t.rx[7]).subspan(1)));
  std::vector<size_t> sizes;
  for (uint64_t id : {0, 4, 8}) {
    auto frames = parse_frames(t.rx[id], 0);
    REQUIRE(frames.size() == 1);
    sizes.push_back(frames[0].second.size());
    auto decoded = client.decode(id, frames[0].second, 4096);
    REQUIRE(decoded);
    REQUIRE(*decoded);
    CHECK(**decoded == response);
  }
  CHECK(sizes[2] < sizes[0]);
  // The client's acknowledgments reach the server's encoder.
  REQUIRE(t.send(10, cat({vi({0x03}), client.take_instructions()})));
  REQUIRE(t.h3.process());
  CHECK(t.h3.encoder().known_received_count() == t.h3.encoder().table().insert_count());
  CHECK_FALSE(t.h3.close_code());
}

TEST_CASE("HTTP/3 sends control and QPACK streams ahead of response data", "[h3]") {
  // Requests that arrive before the server's own streams exist (they open
  // with the first process()) must still not overtake SETTINGS and the
  // encoder instructions their responses reference: a client that sees a
  // complete response stream before the inserts it needs may drop it (h2load).
  H3Peer t;
  REQUIRE(t.send(2, client_control(vi({0x01, 4096, 0x07, 16}))));
  const std::vector<uint64_t> ids = {0, 4, 8, 12, 16, 20, 24, 28};
  for (uint64_t id : ids) REQUIRE(t.send(id, headers_frame(kGet), true));
  REQUIRE(t.h3.process());
  (void)t.events();
  const std::vector<H3Header> response = {
      {":status", "200"}, {"server", "cq-server"}, {"content-type", "application/octet-stream"}};
  for (uint64_t id : ids) REQUIRE(t.h3.send_response(id, response, true));
  REQUIRE(t.h3.process());
  std::vector<uint64_t> order;  // stream IDs in the order their bytes were sent
  while (auto sp = t.p.pull()) {
    for (const Stream& s : sp->all<Stream>()) order.push_back(s.stream_id);
  }
  auto first = [&](auto pred) { return std::find_if(order.begin(), order.end(), pred) - order.begin(); };
  const auto control = first([](uint64_t id) { return id == 3; });
  const auto encoder = first([](uint64_t id) { return id == 7; });
  const auto request = first([](uint64_t id) { return stream::is_bidi(id); });
  REQUIRE(static_cast<size_t>(request) < order.size());
  CHECK(control < request);
  CHECK(encoder < request);
}

TEST_CASE("HTTP/3 GOAWAY keeps received requests, rejects later ones and drains", "[h3]") {
  H3Peer t;
  CHECK(t.h3.goaway().error() == Error::InvalidState);  // no control stream yet
  REQUIRE(t.send(2, client_control()));
  REQUIRE(t.send(0, headers_frame(kGet), true));
  REQUIRE(t.h3.process());
  CHECK(t.events().size() == 2);

  REQUIRE(t.h3.goaway());
  CHECK(t.h3.goaway_id() == 4);  // the first stream not received
  CHECK(t.h3.goaway(2).error() == Error::InvalidState);  // not a client bidi stream
  CHECK(t.h3.goaway(8).error() == Error::InvalidState);  // may not increase
  t.drain();
  auto control = parse_frames(t.rx[3], 1);
  REQUIRE(control.size() == 2);
  CHECK(control[1].first == h3::frame::kGoaway);
  CHECK(control[1].second == vi({4}));

  // A request at the GOAWAY ID is rejected unread, but only once the client
  // has acknowledged the GOAWAY.
  REQUIRE(t.send(4, headers_frame(kGet), true));
  REQUIRE(t.h3.process());
  CHECK(t.events().empty());
  t.drain();
  CHECK(t.resets.empty());
  t.p.ack_all();
  REQUIRE(t.h3.process());
  CHECK(t.events().empty());
  t.drain();
  REQUIRE(t.resets.size() == 1);
  CHECK((t.resets[0].stream_id == 4 && t.resets[0].error_code == h3::code::kRequestRejected));

  // Drained once the kept request is answered and the answer acknowledged.
  CHECK_FALSE(t.h3.drained());
  REQUIRE(t.h3.send_response(0, std::vector<H3Header>{{":status", "204"}}, true));
  REQUIRE(t.h3.process());
  CHECK_FALSE(t.h3.drained());  // still in flight
  t.drain();
  t.p.ack_all();
  REQUIRE(t.h3.process());
  CHECK(t.h3.drained());
  t.h3.close();
  t.drain();
  CHECK(t.app_closes == std::vector<uint64_t>{h3::code::kNoError});
}

TEST_CASE("HTTP/3 GOAWAY drains only when every stream below its ID is done", "[h3]") {
  H3Peer t;
  REQUIRE(t.send(2, client_control()));
  // Stream 4 arrives first; stream 0 is still in flight.
  REQUIRE(t.send(4, headers_frame(kGet), true));
  REQUIRE(t.h3.process());
  (void)t.events();
  REQUIRE(t.h3.goaway());
  CHECK(t.h3.goaway_id() == 8);
  REQUIRE(t.h3.send_response(4, std::vector<H3Header>{{":status", "204"}}, true));
  REQUIRE(t.h3.process());
  CHECK_FALSE(t.h3.drained());
  REQUIRE(t.send(0, headers_frame(kGet), true));
  REQUIRE(t.h3.process());
  const auto ev = t.events();
  REQUIRE_FALSE(ev.empty());
  CHECK(ev[0].stream_id == 0);  // below the GOAWAY ID: processed
  REQUIRE(t.h3.send_response(0, std::vector<H3Header>{{":status", "204"}}, true));
  REQUIRE(t.h3.process());
  t.drain();
  t.p.ack_all();
  REQUIRE(t.h3.process());
  CHECK(t.h3.drained());
  // A lower GOAWAY is allowed.
  REQUIRE(t.h3.goaway(0));
  CHECK(t.h3.goaway_id() == 0);
}
