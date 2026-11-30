#pragma once

// QPACK field-section coding (RFC 9204) with the HPACK Huffman code
// (RFC 7541 Appendix B). Port of dart_quiche `qpack.dart` and `huffman.dart`.
//
// The free functions encode and decode with the static table only. The
// dynamic table is in QpackDecoder (the peer's encoder stream feeds it) and
// QpackEncoder (this endpoint's inserts). See PORTING.md for how they
// differ from the Dart code (D27).

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#include "cq/bytes.h"
#include "cq/error.h"

namespace cq::h3 {

struct Header {
  std::string name;
  std::string value;
  friend bool operator==(const Header&, const Header&) = default;
};

// A field to send, referring to storage the caller keeps for the call.
struct HeaderRef {
  std::string_view name;
  std::string_view value;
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

// Decodes a field section that uses the static table only. A dynamic-table
// reference or a non-zero Required Insert Count is QPACK_DECOMPRESSION_FAILED
// (Error::InvalidFrame here). `max_size` bounds the sum of name and value
// lengths plus 32 per field (RFC 9114 section 4.2.2): Error::ExcessiveLoad.
Result<std::vector<Header>> decode_field_section(Bytes in, size_t max_size);

// Dynamic table (RFC 9204 section 3.2). Entries are numbered by absolute
// index: 0 is the first entry ever inserted.
class DynamicTable {
 public:
  static uint64_t entry_size(std::string_view name, std::string_view value) noexcept {
    return name.size() + value.size() + 32;
  }
  uint64_t capacity() const noexcept { return capacity_; }
  uint64_t size() const noexcept { return size_; }
  // Total insertions so far; the next entry gets this absolute index.
  uint64_t insert_count() const noexcept { return dropped_ + entries_.size(); }
  // Absolute index of the oldest entry still in the table.
  uint64_t first_index() const noexcept { return dropped_; }
  // nullptr when `abs` was evicted or not inserted yet.
  const Header* get(uint64_t abs) const noexcept;
  // Inserts, evicting the oldest entries. Error::InvalidFrame when the entry
  // is larger than the capacity.
  Status insert(std::string name, std::string value);
  // Error::InvalidFrame when evicting would need an entry at or above
  // `evict_limit`.
  Status set_capacity(uint64_t capacity, uint64_t evict_limit = UINT64_MAX);
  // Whether `size` bytes fit after evicting only entries below `evict_limit`.
  bool fits(uint64_t size, uint64_t evict_limit) const noexcept;
  // Newest entry with this name and, if given, value.
  std::optional<uint64_t> find(std::string_view name, std::optional<std::string_view> value) const noexcept;

 private:
  std::deque<Header> entries_;  // oldest first
  uint64_t dropped_ = 0;
  uint64_t size_ = 0;
  uint64_t capacity_ = 0;
};

// The decoder side of the dynamic table: decodes the peer's field sections
// and writes decoder-stream instructions (RFC 9204 sections 2.2 and 4.4).
class QpackDecoder {
 public:
  // `max_capacity` and `max_blocked` are this endpoint's
  // SETTINGS_QPACK_MAX_TABLE_CAPACITY and SETTINGS_QPACK_BLOCKED_STREAMS.
  QpackDecoder(uint64_t max_capacity, uint64_t max_blocked) noexcept
      : max_capacity_(max_capacity), max_blocked_(max_blocked) {}

  // Bytes from the peer's encoder stream; an instruction may be split
  // across calls. Error::InvalidFrame is QPACK_ENCODER_STREAM_ERROR.
  Status on_encoder_stream(Bytes data);

  // Decodes a field section received on `stream_id`. nullopt: the section
  // needs inserts not received yet and the stream is now blocked; call again
  // with the same bytes once insert_count() grows. Error::InvalidFrame is
  // QPACK_DECOMPRESSION_FAILED (including too many blocked streams);
  // Error::ExcessiveLoad means the section exceeds `max_size`.
  Result<std::optional<std::vector<Header>>> decode(uint64_t stream_id, Bytes in, size_t max_size);

  // The stream was reset or abandoned (RFC 9204 section 4.4.2).
  void cancel_stream(uint64_t stream_id);

  // Pending decoder-stream bytes: Section Acknowledgments, Stream
  // Cancellations, then an Insert Count Increment up to insert_count().
  std::vector<uint8_t> take_instructions();

  uint64_t insert_count() const noexcept { return table_.insert_count(); }
  const DynamicTable& table() const noexcept { return table_; }
  size_t blocked_streams() const noexcept { return blocked_.size(); }

 private:
  Result<size_t> parse_instruction(Bytes in);
  Result<uint64_t> required_insert_count(uint64_t encoded) const;

  DynamicTable table_;
  uint64_t max_capacity_;
  uint64_t max_blocked_;
  std::set<uint64_t> blocked_;
  std::vector<uint8_t> pending_;  // partial encoder instruction
  std::vector<uint8_t> out_;
  uint64_t acknowledged_ = 0;  // Known Received Count as told to the encoder
};

// The encoder side: inserts header fields that are worth keeping and
// references them in later field sections (RFC 9204 section 2.1).
class QpackEncoder {
 public:
  // `max_capacity` limits the table this endpoint keeps for the peer.
  explicit QpackEncoder(uint64_t max_capacity = 4096) noexcept : max_capacity_(max_capacity) {}

  // From the peer's SETTINGS. The table capacity becomes the smaller of the
  // two limits; a Set Dynamic Table Capacity instruction is queued when it
  // is not zero. Call at most once.
  void configure(uint64_t peer_max_capacity, uint64_t peer_blocked_streams);

  // Encodes a field section for `stream_id` into `out`, possibly queueing
  // insert instructions. Names are written lower-case.
  Status encode(uint64_t stream_id, std::span<const Header> headers, std::vector<uint8_t>& out);
  Status encode(uint64_t stream_id, std::span<const HeaderRef> headers, std::vector<uint8_t>& out);

  // Bytes from the peer's decoder stream; split instructions are kept.
  // Error::InvalidFrame is QPACK_DECODER_STREAM_ERROR.
  Status on_decoder_stream(Bytes data);

  // Pending encoder-stream bytes.
  std::vector<uint8_t> take_instructions();

  const DynamicTable& table() const noexcept { return table_; }
  uint64_t known_received_count() const noexcept { return known_received_; }
  // Streams with an unacknowledged field section the peer may not be able
  // to decode yet.
  size_t blocking_streams() const noexcept;

 private:
  struct Section {
    uint64_t stream_id;
    uint64_t required_insert_count;
    uint64_t min_ref;  // lowest absolute index referenced
  };
  Result<size_t> parse_instruction(Bytes in);
  // Entries below this index are acknowledged and unreferenced: evictable.
  uint64_t evict_limit() const noexcept;
  bool may_block(uint64_t stream_id) const noexcept;
  uint64_t draining_index() const noexcept;
  bool seen_before(std::string_view name, std::string_view value);

  static constexpr size_t kMaxSeen = 256;
  DynamicTable table_;
  uint64_t max_capacity_;
  uint64_t peer_max_capacity_ = 0;
  uint64_t peer_blocked_ = 0;
  uint64_t known_received_ = 0;
  // Unacknowledged field sections that reference the table, oldest first.
  // One per response in flight, so a flat scan beats per-stream nodes.
  std::vector<Section> unacked_;
  std::unordered_set<std::string> seen_;
  std::vector<uint8_t> pending_;
  std::vector<uint8_t> out_;
};

}  // namespace cq::h3
