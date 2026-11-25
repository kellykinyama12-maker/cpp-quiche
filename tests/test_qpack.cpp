// QPACK static-table coding and the HPACK Huffman code (doc 24 phase Q8),
// checked against RFC 7541 Appendix C and RFC 9204 Appendices A and B.

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>

#include "cq/h3/qpack.h"
#include "test_util.h"

using namespace cq;
using namespace cq::h3;
using cq::test::hex;
using cq::test::to_hex;

namespace {

std::string huffman(std::string_view s) {
  std::vector<uint8_t> buf(s.size() * 4 + 8);
  Writer w(buf);
  REQUIRE(huffman_encode(s, w));
  CHECK(w.offset() == huffman_encoded_len(s));
  return to_hex(w.written());
}

std::optional<std::string> unhuffman(std::string_view hex_in) {
  const auto in = hex(hex_in);
  std::string out;
  if (!huffman_decode(in, out, 4096)) return std::nullopt;
  return out;
}

}  // namespace

TEST_CASE("Huffman code matches RFC 7541 Appendix C", "[qpack]") {
  struct Case {
    std::string_view text, encoded;
  };
  const Case cases[] = {
      {"www.example.com", "f1e3c2e5f23a6ba0ab90f4ff"},                // C.4.1
      {"no-cache", "a8eb10649cbf"},                                   // C.4.2
      {"custom-key", "25a849e95ba97d7f"},                             // C.4.3
      {"custom-value", "25a849e95bb8e8b4bf"},                         // C.4.3
      {"302", "6402"},                                                // C.6.1
      {"private", "aec3771a4b"},                                      // C.6.1
      {"Mon, 21 Oct 2013 20:13:21 GMT", "d07abe941054d444a8200595040b8166e082a62d1bff"},
      {"https://www.example.com", "9d29ad171863c78f0b97c8e9ae82ae43d3"},
      {"gzip", "9bd9ab"},                                             // C.6.3
      {"foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
       "94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007"},
  };
  for (const Case& c : cases) {
    CHECK(huffman(c.text) == c.encoded);
    CHECK(unhuffman(c.encoded) == std::string(c.text));
  }
}

TEST_CASE("Huffman code round-trips every byte and rejects bad padding", "[qpack]") {
  std::string all;
  for (int i = 0; i < 256; ++i) all.push_back(static_cast<char>(i));
  std::vector<uint8_t> buf(all.size() * 4);
  Writer w(buf);
  REQUIRE(huffman_encode(all, w));
  std::string back;
  REQUIRE(huffman_decode(w.written(), back, 1024));
  CHECK(back == all);

  // "www.example.com" ends with 2 padding bits '11'; zero padding is invalid.
  CHECK_FALSE(unhuffman("f1e3c2e5f23a6ba0ab90f4fc"));
  // A full extra byte of ones is more than 7 bits of padding.
  CHECK_FALSE(unhuffman("f1e3c2e5f23a6ba0ab90f4ffff"));
  // The 30-bit EOS code inside a string.
  CHECK_FALSE(unhuffman("fffffffc"));
  // Output limit.
  std::string out;
  CHECK_FALSE(huffman_decode(hex("f1e3c2e5f23a6ba0ab90f4ff"), out, 5));
}

TEST_CASE("QPACK prefix integers follow RFC 7541 C.1", "[qpack]") {
  std::vector<uint8_t> buf(16);
  auto enc = [&](uint64_t v, unsigned prefix) {
    Writer w(buf);
    REQUIRE(encode_prefix_int(w, v, 0, prefix));
    return to_hex(w.written());
  };
  CHECK(enc(10, 5) == "0a");
  CHECK(enc(1337, 5) == "1f9a0a");
  CHECK(enc(42, 8) == "2a");
  for (uint64_t v : std::initializer_list<uint64_t>{0, 30, 31, 127, 128, 1337, 1ull << 40, kMaxVarint}) {
    Writer w(buf);
    REQUIRE(encode_prefix_int(w, v, 0xe0, 5));
    Reader r(w.written());
    auto back = decode_prefix_int(r, 5);
    REQUIRE(back);
    CHECK(*back == v);
    CHECK(r.remaining() == 0);
  }
  // Truncated, and longer than 62 bits.
  const auto truncated = hex("1f9a");
  Reader t(truncated);
  CHECK_FALSE(decode_prefix_int(t, 5));
  const auto huge = hex("1fffffffffffffffffff7f");
  Reader h(huge);
  CHECK(decode_prefix_int(h, 5).error() == Error::InvalidFrame);
}

TEST_CASE("QPACK static table matches RFC 9204 Appendix A", "[qpack]") {
  const auto t = static_table();
  REQUIRE(t.size() == 99);
  CHECK((t[0].name == ":authority" && t[0].value.empty()));
  CHECK((t[1].name == ":path" && t[1].value == "/"));
  CHECK((t[15].name == ":method" && t[15].value == "CONNECT"));
  CHECK((t[17].name == ":method" && t[17].value == "GET"));
  CHECK((t[23].name == ":scheme" && t[23].value == "https"));
  CHECK((t[25].name == ":status" && t[25].value == "200"));
  CHECK((t[31].name == "accept-encoding" && t[31].value == "gzip, deflate, br"));
  CHECK((t[52].name == "content-type" && t[52].value == "text/html; charset=utf-8"));
  CHECK((t[63].name == ":status" && t[63].value == "100"));
  CHECK((t[98].name == "x-frame-options" && t[98].value == "sameorigin"));
}

TEST_CASE("QPACK decodes the RFC 9204 B.1 field section", "[qpack]") {
  auto h = decode_field_section(hex("0000510b2f696e6465782e68746d6c"), 4096);
  REQUIRE(h);
  REQUIRE(h->size() == 1);
  CHECK(((*h)[0] == Header{":path", "/index.html"}));
}

TEST_CASE("QPACK static-only encoding round-trips", "[qpack]") {
  const std::vector<Header> headers = {
      {":status", "200"},                       // full static match
      {":status", "418"},                       // static name, literal value
      {"content-type", "text/html; charset=utf-8"},
      {"Server", "cq-server"},                  // literal name, written lower-case
      {"x-custom", std::string(300, 'z')},      // long value, multi-byte length
  };
  std::vector<uint8_t> buf(field_section_max_len(headers));
  Writer w(buf);
  REQUIRE(encode_field_section(headers, w));
  // Prefix 00 00, then ":status 200" as static index 25: 0xc0 | 25.
  CHECK(to_hex(w.written().first(3)) == "0000d9");
  auto back = decode_field_section(w.written(), 65536);
  REQUIRE(back);
  REQUIRE(back->size() == headers.size());
  CHECK(((*back)[0] == headers[0]));
  CHECK(((*back)[1] == headers[1]));
  CHECK(((*back)[2] == headers[2]));
  CHECK(((*back)[3] == Header{"server", "cq-server"}));
  CHECK(((*back)[4] == headers[4]));
}

TEST_CASE("QPACK rejects dynamic-table references and oversized sections", "[qpack]") {
  CHECK_FALSE(decode_field_section(hex("0200d1"), 4096));  // Required Insert Count 1
  CHECK_FALSE(decode_field_section(hex("000080"), 4096));  // indexed, dynamic
  CHECK_FALSE(decode_field_section(hex("000040"), 4096));  // name reference, dynamic
  CHECK_FALSE(decode_field_section(hex("000010"), 4096));  // post-base indexed
  CHECK_FALSE(decode_field_section(hex("0000ff7f"), 4096));  // static index 190
  CHECK_FALSE(decode_field_section(hex("00"), 4096));      // truncated prefix
  // ":path /index.html" is 5 + 11 + 32 = 48 bytes against a 47-byte limit.
  CHECK(decode_field_section(hex("0000510b2f696e6465782e68746d6c"), 47).error() == Error::ExcessiveLoad);
  CHECK(decode_field_section(hex("0000510b2f696e6465782e68746d6c"), 48));
}

namespace {

std::vector<uint8_t> take(QpackDecoder& d) { return d.take_instructions(); }

}  // namespace

TEST_CASE("QPACK decoder follows the RFC 9204 B.2-B.5 dynamic table examples", "[qpack]") {
  // The examples use a 220-byte table: MaxEntries 6.
  QpackDecoder d(220, 16);

  // B.2: Set Dynamic Table Capacity, two inserts with static name
  // references, delivered in pieces split inside a string.
  const auto enc = hex("3fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d706c652f70617468");
  REQUIRE(d.on_encoder_stream(Bytes(enc).first(7)));
  CHECK(d.insert_count() == 0);
  REQUIRE(d.on_encoder_stream(Bytes(enc).subspan(7)));
  CHECK(d.insert_count() == 2);
  CHECK(d.table().size() == 106);
  auto s4 = d.decode(4, hex("03811011"), 4096);
  REQUIRE(s4);
  REQUIRE(*s4);
  CHECK(**s4 == std::vector<Header>{{":authority", "www.example.com"}, {":path", "/sample/path"}});
  CHECK(to_hex(take(d)) == "84");  // Section Acknowledgment, stream 4

  // B.3: Insert With Literal Name, acknowledged by Insert Count Increment 1.
  REQUIRE(d.on_encoder_stream(hex("4a637573746f6d2d6b65790c637573746f6d2d76616c7565")));
  CHECK(d.table().size() == 160);
  CHECK(to_hex(take(d)) == "01");

  // B.4: the section on stream 8 needs the duplicate, which is delayed: the
  // stream blocks, then is cancelled.
  const auto s8_block = hex("050080c181");
  auto s8 = d.decode(8, s8_block, 4096);
  REQUIRE(s8);
  CHECK_FALSE(*s8);
  CHECK(d.blocked_streams() == 1);
  d.cancel_stream(8);
  CHECK(d.blocked_streams() == 0);
  CHECK(to_hex(take(d)) == "48");
  REQUIRE(d.on_encoder_stream(hex("02")));
  CHECK(d.table().size() == 217);
  CHECK(to_hex(take(d)) == "01");
  // The same section on another stream now decodes.
  auto s12 = d.decode(12, s8_block, 4096);
  REQUIRE(s12);
  REQUIRE(*s12);
  CHECK(**s12 == std::vector<Header>{{":authority", "www.example.com"}, {":path", "/"}, {"custom-key", "custom-value"}});
  CHECK(to_hex(take(d)) == "8c");

  // B.5: an insert with a dynamic name reference evicts entry 0.
  REQUIRE(d.on_encoder_stream(hex("810d637573746f6d2d76616c756532")));
  CHECK(d.table().size() == 215);
  CHECK(d.table().get(0) == nullptr);
  REQUIRE(d.table().get(4));
  CHECK(*d.table().get(4) == Header{"custom-key", "custom-value2"});
}

TEST_CASE("QPACK decoder rejects invalid instructions and references", "[qpack]") {
  auto fresh = [] {
    QpackDecoder d(220, 1);
    REQUIRE(d.on_encoder_stream(hex("3fbd01c00f7777772e6578616d706c652e636f6d")));  // capacity 220, one entry
    return d;
  };
  {
    QpackDecoder d = fresh();
    CHECK_FALSE(d.on_encoder_stream(hex("3fbe01")));  // capacity 221 > 220
  }
  {
    QpackDecoder small(32, 1);
    REQUIRE(small.on_encoder_stream(hex("3f01")));  // capacity 32
    CHECK_FALSE(small.on_encoder_stream(hex("c10161")));  // :path=a is 38 bytes
  }
  {
    QpackDecoder d = fresh();
    CHECK_FALSE(d.on_encoder_stream(hex("8100")));  // dynamic name reference beyond the table
  }
  {
    QpackDecoder d = fresh();
    CHECK_FALSE(d.on_encoder_stream(hex("01")));  // duplicate of relative index 1: none
  }
  const struct {
    const char* block;
    const char* why;
  } bad[] = {
      {"020081", "reference at the Required Insert Count"},
      {"0d00", "encoded insert count beyond 2 * MaxEntries"},
      {"0281", "Delta Base not below the Required Insert Count with sign 1"},
      {"020011", "post-base reference at the Required Insert Count"},
      {"000080", "dynamic reference with Required Insert Count 0"},
  };
  for (const auto& c : bad) {
    INFO(c.why);
    QpackDecoder d = fresh();
    CHECK_FALSE(d.decode(0, hex(c.block), 4096));
  }
  // One blocked stream is allowed, a second is QPACK_DECOMPRESSION_FAILED.
  QpackDecoder d = fresh();
  auto a = d.decode(0, hex("0300"), 4096);  // RIC 2: not yet
  REQUIRE(a);
  CHECK_FALSE(*a);
  CHECK_FALSE(d.decode(4, hex("0300"), 4096));
}

TEST_CASE("QPACK encoder inserts repeated fields and the decoder follows", "[qpack]") {
  QpackEncoder e(4096);
  QpackDecoder d(4096, 16);
  e.configure(4096, 16);
  REQUIRE(d.on_encoder_stream(e.take_instructions()));
  CHECK(d.table().capacity() == 4096);

  const std::vector<Header> response = {
      {":status", "200"}, {"server", "cq-server"}, {"content-type", "text/html; charset=utf-8"},
      {"content-length", "1234"}, {"x-frame-options", "DENY"}};
  std::vector<size_t> sizes;
  for (uint64_t id = 0; id < 16; id += 4) {
    std::vector<uint8_t> block;
    REQUIRE(e.encode(id, response, block));
    sizes.push_back(block.size());
    REQUIRE(d.on_encoder_stream(e.take_instructions()));
    auto decoded = d.decode(id, block, 4096);
    REQUIRE(decoded);
    REQUIRE(*decoded);
    CHECK(**decoded == response);
    REQUIRE(e.on_decoder_stream(d.take_instructions()));
  }
  // First time: literals. Second: inserted and referenced. Later: one-byte
  // references for everything but content-length, which is never inserted.
  CHECK(sizes[1] < sizes[0]);
  CHECK(sizes[3] <= sizes[1]);
  CHECK(e.table().find("content-length", std::nullopt) == std::nullopt);
  CHECK(e.known_received_count() == e.table().insert_count());
  CHECK(e.blocking_streams() == 0);
}

TEST_CASE("QPACK encoder respects SETTINGS_QPACK_BLOCKED_STREAMS = 0", "[qpack]") {
  QpackEncoder e(4096);
  e.configure(4096, 0);
  const std::vector<Header> h = {{"server", "cq-server"}};
  std::vector<uint8_t> b0, b1, b2;
  REQUIRE(e.encode(0, h, b0));
  REQUIRE(e.encode(4, h, b1));  // inserted, but referencing it could block
  CHECK(b1[0] == 0x00);         // Required Insert Count 0
  CHECK(e.table().insert_count() == 1);
  REQUIRE(e.on_decoder_stream(hex("01")));  // Insert Count Increment 1
  REQUIRE(e.encode(8, h, b2));
  CHECK(b2 == hex("020080"));  // RIC 1, Base 1, dynamic index 0
}

TEST_CASE("QPACK encoder never evicts entries the decoder may still need", "[qpack]") {
  // A small table, many distinct fields, and acknowledgments that lag: every
  // section must still decode when it arrives after its inserts.
  QpackEncoder e(256);
  QpackDecoder d(256, 4);
  e.configure(256, 4);
  REQUIRE(d.on_encoder_stream(e.take_instructions()));
  std::vector<std::vector<uint8_t>> acks;
  for (int i = 0; i < 400; ++i) {
    const uint64_t id = static_cast<uint64_t>(i) * 4;
    const std::vector<Header> h = {{"x-field-" + std::to_string(i % 7), "value-" + std::to_string(i % 3)},
                                   {"x-other", std::to_string(i % 5)}};
    std::vector<uint8_t> block;
    REQUIRE(e.encode(id, h, block));
    REQUIRE(d.on_encoder_stream(e.take_instructions()));
    auto decoded = d.decode(id, block, 4096);
    REQUIRE(decoded);
    REQUIRE(*decoded);
    CHECK(**decoded == h);
    acks.push_back(d.take_instructions());
    // Acknowledgments arrive three sections late.
    if (acks.size() > 3) {
      REQUIRE(e.on_decoder_stream(acks.front()));
      acks.erase(acks.begin());
    }
    CHECK(e.blocking_streams() <= 4);
  }
  CHECK(e.table().insert_count() > 10);
}

TEST_CASE("QPACK encoder rejects invalid decoder instructions", "[qpack]") {
  QpackEncoder e(4096);
  e.configure(4096, 16);
  CHECK_FALSE(e.on_decoder_stream(hex("84")));  // Section Acknowledgment for nothing
  QpackEncoder e2(4096);
  e2.configure(4096, 16);
  CHECK_FALSE(e2.on_decoder_stream(hex("00")));  // Insert Count Increment 0
  QpackEncoder e3(4096);
  e3.configure(4096, 16);
  CHECK_FALSE(e3.on_decoder_stream(hex("01")));  // beyond what was inserted
  QpackEncoder e4(4096);
  e4.configure(4096, 16);
  CHECK(e4.on_decoder_stream(hex("48")));  // Stream Cancellation is always fine
}
