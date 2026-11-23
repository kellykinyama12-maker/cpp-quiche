#include "cq/h3/qpack.h"

#include <algorithm>
#include <array>
#include <optional>

namespace cq::h3 {

namespace {

struct HuffmanCode {
  uint8_t bits;
  uint32_t code;
};

#include "tables.inc"

constexpr size_t kEos = 256;

// Decoding table: for each code length, (code, symbol) pairs sorted by code.
struct Decoder {
  std::array<std::vector<std::pair<uint32_t, uint16_t>>, 31> by_len;
  Decoder() {
    for (size_t sym = 0; sym < 257; ++sym) by_len[kHuffmanCodes[sym].bits].emplace_back(kHuffmanCodes[sym].code, sym);
    for (auto& v : by_len) std::sort(v.begin(), v.end());
  }
};

const Decoder& decoder() {
  static const Decoder d;
  return d;
}

constexpr uint8_t lower(uint8_t c) noexcept { return c >= 'A' && c <= 'Z' ? static_cast<uint8_t>(c | 0x20) : c; }

// RFC 9204 section 4.5.6 and following: first-byte patterns.
constexpr uint8_t kIndexed = 0x80;              // 1Txxxxxx
constexpr uint8_t kLiteralNameRef = 0x40;       // 01NTxxxx
constexpr uint8_t kLiteralLiteralName = 0x20;   // 001NHxxx
constexpr uint8_t kStaticIndexed = 0x40;
constexpr uint8_t kStaticNameRef = 0x10;

Status encode_string(Writer& w, std::string_view s, uint8_t first, unsigned prefix_bits) {
  const size_t huff = huffman_encoded_len(s);
  const uint8_t h_bit = static_cast<uint8_t>(1u << prefix_bits);
  if (huff < s.size()) {
    CQ_CHECK(encode_prefix_int(w, huff, first | h_bit, prefix_bits));
    return huffman_encode(s, w);
  }
  CQ_CHECK(encode_prefix_int(w, s.size(), first, prefix_bits));
  return w.bytes(Bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size()));
}

Result<std::string> decode_string(Reader& r, unsigned prefix_bits, size_t max_len) {
  CQ_TRY(const uint8_t first, r.peek_u8());
  const bool huffman = (first & (1u << prefix_bits)) != 0;
  CQ_TRY(const uint64_t len, decode_prefix_int(r, prefix_bits));
  if (len > r.remaining()) return fail(Error::InvalidFrame);
  CQ_TRY(const Bytes raw, r.bytes(static_cast<size_t>(len)));
  std::string out;
  if (huffman) {
    CQ_CHECK(huffman_decode(raw, out, max_len));
  } else {
    if (raw.size() > max_len) return fail(Error::InvalidFrame);
    out.assign(raw.begin(), raw.end());
  }
  return out;
}

// Full match first, else the first name match.
struct StaticMatch {
  size_t index;
  bool full;
};
std::optional<StaticMatch> find_static(std::string_view name, std::string_view value) noexcept {
  std::optional<StaticMatch> name_only;
  for (size_t i = 0; i < std::size(kStaticTable); ++i) {
    if (kStaticTable[i].name != name) continue;
    if (kStaticTable[i].value == value) return StaticMatch{i, true};
    if (!name_only) name_only = StaticMatch{i, false};
  }
  return name_only;
}

}  // namespace

std::span<const StaticEntry> static_table() noexcept { return kStaticTable; }

size_t huffman_encoded_len(std::string_view s) noexcept {
  size_t bits = 0;
  for (char c : s) bits += kHuffmanCodes[static_cast<uint8_t>(c)].bits;
  return (bits + 7) / 8;
}

Status huffman_encode(std::string_view s, Writer& w) noexcept {
  uint64_t acc = 0;
  unsigned nbits = 0;
  for (char c : s) {
    const HuffmanCode& hc = kHuffmanCodes[static_cast<uint8_t>(c)];
    acc = (acc << hc.bits) | hc.code;
    nbits += hc.bits;
    while (nbits >= 8) {
      nbits -= 8;
      CQ_CHECK(w.u8(static_cast<uint8_t>(acc >> nbits)));
    }
    acc &= (uint64_t{1} << nbits) - 1;
  }
  if (nbits) {
    // Pad with the most significant bits of EOS (all ones).
    CQ_CHECK(w.u8(static_cast<uint8_t>((acc << (8 - nbits)) | ((1u << (8 - nbits)) - 1))));
  }
  return {};
}

Status huffman_decode(Bytes in, std::string& out, size_t max_len) noexcept {
  const Decoder& d = decoder();
  uint32_t code = 0;
  unsigned len = 0;
  const size_t start = out.size();
  for (uint8_t byte : in) {
    for (int bit = 7; bit >= 0; --bit) {
      code = (code << 1) | ((byte >> bit) & 1u);
      ++len;
      if (len > 30) return fail(Error::InvalidFrame);
      const auto& table = d.by_len[len];
      const auto it = std::lower_bound(table.begin(), table.end(), std::pair<uint32_t, uint16_t>{code, 0});
      if (it == table.end() || it->first != code) continue;
      if (it->second == kEos) return fail(Error::InvalidFrame);  // RFC 7541 section 5.2
      if (out.size() - start >= max_len) return fail(Error::InvalidFrame);
      out.push_back(static_cast<char>(it->second));
      code = 0;
      len = 0;
    }
  }
  // Padding: fewer than 8 bits, all ones (a prefix of EOS).
  if (len > 7 || code != (1u << len) - 1) return fail(Error::InvalidFrame);
  return {};
}

Status encode_prefix_int(Writer& w, uint64_t v, uint8_t first, unsigned prefix_bits) noexcept {
  const uint64_t max = (uint64_t{1} << prefix_bits) - 1;
  if (v < max) return w.u8(static_cast<uint8_t>(first | v));
  CQ_CHECK(w.u8(static_cast<uint8_t>(first | max)));
  v -= max;
  while (v >= 128) {
    CQ_CHECK(w.u8(static_cast<uint8_t>(0x80 | (v & 0x7f))));
    v >>= 7;
  }
  return w.u8(static_cast<uint8_t>(v));
}

Result<uint64_t> decode_prefix_int(Reader& r, unsigned prefix_bits) noexcept {
  const uint64_t max = (uint64_t{1} << prefix_bits) - 1;
  CQ_TRY(const uint8_t first, r.u8());
  uint64_t v = first & max;
  if (v < max) return v;
  // At most 62-bit values: bound the continuation bytes (dart_quiche loops
  // without a limit).
  for (unsigned shift = 0; shift <= 56; shift += 7) {
    CQ_TRY(const uint8_t b, r.u8());
    v += uint64_t{b & 0x7fu} << shift;
    if ((b & 0x80) == 0) {
      if (v > kMaxVarint) return fail(Error::InvalidFrame);
      return v;
    }
  }
  return fail(Error::InvalidFrame);
}

size_t field_section_max_len(std::span<const Header> headers) noexcept {
  size_t n = 2;
  for (const Header& h : headers) n += 2 * 10 + h.name.size() + h.value.size();
  return n;
}

Status encode_field_section(std::span<const Header> headers, Writer& w) noexcept {
  // Required Insert Count 0, Delta Base 0.
  CQ_CHECK(w.u8(0));
  CQ_CHECK(w.u8(0));
  for (const Header& h : headers) {
    std::string name = h.name;
    for (char& c : name) c = static_cast<char>(lower(static_cast<uint8_t>(c)));
    const auto m = find_static(name, h.value);
    if (m && m->full) {
      CQ_CHECK(encode_prefix_int(w, m->index, kIndexed | kStaticIndexed, 6));
    } else if (m) {
      CQ_CHECK(encode_prefix_int(w, m->index, kLiteralNameRef | kStaticNameRef, 4));
      CQ_CHECK(encode_string(w, h.value, 0, 7));
    } else {
      CQ_CHECK(encode_string(w, name, kLiteralLiteralName, 3));
      CQ_CHECK(encode_string(w, h.value, 0, 7));
    }
  }
  return {};
}

Result<std::vector<Header>> decode_field_section(Bytes in, size_t max_size) {
  Reader r(in);
  CQ_TRY(const uint64_t required_insert_count, decode_prefix_int(r, 8));
  CQ_TRY(const uint64_t delta_base, decode_prefix_int(r, 7));
  (void)delta_base;
  if (required_insert_count != 0) return fail(Error::InvalidFrame);

  std::vector<Header> out;
  size_t left = max_size;
  auto charge = [&](const Header& h) -> Status {
    const size_t size = h.name.size() + h.value.size() + 32;
    if (size > left) return fail(Error::ExcessiveLoad);
    left -= size;
    return {};
  };
  while (r.remaining() != 0) {
    CQ_TRY(const uint8_t first, r.peek_u8());
    Header h;
    if (first & kIndexed) {
      if ((first & kStaticIndexed) == 0) return fail(Error::InvalidFrame);  // dynamic
      CQ_TRY(const uint64_t idx, decode_prefix_int(r, 6));
      if (idx >= std::size(kStaticTable)) return fail(Error::InvalidFrame);
      h.name = kStaticTable[idx].name;
      h.value = kStaticTable[idx].value;
    } else if (first & kLiteralNameRef) {
      if ((first & kStaticNameRef) == 0) return fail(Error::InvalidFrame);
      CQ_TRY(const uint64_t idx, decode_prefix_int(r, 4));
      if (idx >= std::size(kStaticTable)) return fail(Error::InvalidFrame);
      h.name = kStaticTable[idx].name;
      CQ_TRY(h.value, decode_string(r, 7, left));
    } else if (first & kLiteralLiteralName) {
      CQ_TRY(h.name, decode_string(r, 3, left));
      CQ_TRY(h.value, decode_string(r, 7, left));
    } else {
      // Post-base indexed and post-base name reference: dynamic table only.
      return fail(Error::InvalidFrame);
    }
    CQ_CHECK(charge(h));
    out.push_back(std::move(h));
  }
  return out;
}

}  // namespace cq::h3
