#pragma once

// QPACK field-section coding (RFC 9204) with the HPACK Huffman code
// (RFC 7541 Appendix B). Port of dart_quiche `qpack.dart` and `huffman.dart`
// without the dynamic table: this endpoint advertises
// SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0, so the peer may only use the static
// table and literals, and no encoder or decoder stream is needed
// (RFC 9204 sections 3.2.3 and 4.2). See PORTING.md.

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "cq/bytes.h"
#include "cq/error.h"

namespace cq::h3 {

struct Header {
  std::string name;
  std::string value;
  friend bool operator==(const Header&, const Header&) = default;
};

// HPACK Huffman code. huffman_encoded_len() is the encoded size in bytes.
size_t huffman_encoded_len(std::string_view s) noexcept;
Status huffman_encode(std::string_view s, Writer& w) noexcept;
// Error::InvalidFrame for an invalid code, EOS, or padding that is longer
// than 7 bits or not all ones. Appends to `out`; at most `max_len` bytes.
Status huffman_decode(Bytes in, std::string& out, size_t max_len) noexcept;

// QPACK prefix integers (RFC 9204 section 4.1.1). `first` holds the bits
// above the prefix. Values are limited to 2^62 - 1.
Status encode_prefix_int(Writer& w, uint64_t v, uint8_t first, unsigned prefix_bits) noexcept;
Result<uint64_t> decode_prefix_int(Reader& r, unsigned prefix_bits) noexcept;

// `index` is the RFC 9204 Appendix A index (0-98).
struct StaticEntry {
  std::string_view name;
  std::string_view value;
};
std::span<const StaticEntry> static_table() noexcept;

// Encodes a field section using the static table and literals only
// (Required Insert Count 0). Names are written lower-case. Strings are
// Huffman-coded when that is shorter.
Status encode_field_section(std::span<const Header> headers, Writer& w) noexcept;
size_t field_section_max_len(std::span<const Header> headers) noexcept;

// Decodes a field section. A dynamic-table reference or a non-zero Required
// Insert Count is QPACK_DECOMPRESSION_FAILED (Error::InvalidFrame here): the
// dynamic table capacity advertised is zero. `max_size` bounds the sum of
// name and value lengths plus 32 per field (RFC 9114 section 4.2.2).
Result<std::vector<Header>> decode_field_section(Bytes in, size_t max_size);

}  // namespace cq::h3
