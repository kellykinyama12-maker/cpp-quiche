#include <catch2/catch_test_macros.hpp>

#include "cq/bytes.h"
#include "test_util.h"

using namespace cq;
using cq::test::hex;

TEST_CASE("varint decodes RFC 9000 appendix A.1 examples", "[bytes]") {
  struct Case {
    const char* hex;
    uint64_t value;
  };
  const Case cases[] = {
      {"c2197c5eff14e88c", 151288809941952652ull},
      {"9d7f3e7d", 494878333},
      {"7bbd", 15293},
      {"25", 37},
      {"4025", 37},
  };
  for (const auto& c : cases) {
    const auto b = hex(c.hex);
    Reader r(b);
    auto v = r.varint();
    REQUIRE(v);
    CHECK(*v == c.value);
    CHECK(r.remaining() == 0);
  }
}

TEST_CASE("varint encodes minimally and round-trips at boundaries", "[bytes]") {
  const uint64_t values[] = {0, 63, 64, 16383, 16384, 1073741823, 1073741824, kMaxVarint};
  for (uint64_t v : values) {
    uint8_t buf[8];
    Writer w(buf);
    REQUIRE(w.varint(v));
    CHECK(w.offset() == varint_len(v));
    Reader r(w.written());
    CHECK(*r.varint() == v);
  }
  uint8_t buf[8];
  Writer w(buf);
  CHECK(w.varint(kMaxVarint + 1).error() == Error::InvalidVarint);
  CHECK(varint_len(kMaxVarint + 1) == 0);
}

TEST_CASE("varint_with_len rejects values that do not fit", "[bytes]") {
  uint8_t buf[8];
  Writer w(buf);
  CHECK(w.varint_with_len(16383, 2));
  CHECK(w.varint_with_len(16384, 2).error() == Error::InvalidVarint);
  CHECK(w.varint_with_len(1, 3).error() == Error::InvalidVarint);
  Reader r(w.written());
  CHECK(*r.varint() == 16383);
}

TEST_CASE("reader reports truncation without consuming", "[bytes]") {
  const auto b = hex("c2197c");
  Reader r(b);
  CHECK(r.varint().error() == Error::BufferTooShort);
  CHECK(r.offset() == 0);
  CHECK(r.u32().error() == Error::BufferTooShort);
  CHECK(*r.u16() == 0xc219);
  CHECK(r.bytes(2).error() == Error::BufferTooShort);
  CHECK(r.bytes_varint_len().error() == Error::BufferTooShort);  // 0x7c starts a 2-byte varint
}

TEST_CASE("writer reports a full buffer", "[bytes]") {
  uint8_t buf[3];
  Writer w(buf);
  CHECK(w.u16(0x0102));
  CHECK(w.u16(0x0304).error() == Error::BufferTooShort);
  CHECK(w.u8(0x05));
  CHECK(w.u8(0x06).error() == Error::BufferTooShort);
}
