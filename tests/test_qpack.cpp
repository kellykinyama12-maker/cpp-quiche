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
  for (uint64_t v : {0ull, 30ull, 31ull, 127ull, 128ull, 1337ull, 1ull << 40, kMaxVarint}) {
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
