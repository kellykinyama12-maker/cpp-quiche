#include "cq/h3/qpack.h"

#include <algorithm>
#include <array>
#include <deque>
#include <optional>
#include <unordered_map>
#include <vector>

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
constexpr uint8_t kIndexedPostBase = 0x10;      // 0001xxxx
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
  // Entries by name, built once (the table has 99 entries, a few names repeat).
  static const auto index = [] {
    std::unordered_map<std::string_view, std::vector<uint8_t>> m;
    for (size_t i = 0; i < std::size(kStaticTable); ++i) m[kStaticTable[i].name].push_back(static_cast<uint8_t>(i));
    return m;
  }();
  const auto it = index.find(name);
  if (it == index.end()) return std::nullopt;
  for (uint8_t i : it->second) {
    if (kStaticTable[i].value == value) return StaticMatch{i, true};
  }
  return StaticMatch{it->second.front(), false};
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

// Field line representations (RFC 9204 section 4.5). `table` is null when
// only the static table may be used; dynamic references must be below
// `required_insert_count`.
static Result<std::vector<Header>> decode_lines(Reader& r, const DynamicTable* table,
                                                uint64_t required_insert_count, uint64_t base, size_t max_size);

Result<std::vector<Header>> decode_field_section(Bytes in, size_t max_size) {
  Reader r(in);
  CQ_TRY(const uint64_t required_insert_count, decode_prefix_int(r, 8));
  CQ_TRY(const uint8_t sign, r.peek_u8());
  CQ_TRY(const uint64_t delta_base, decode_prefix_int(r, 7));
  (void)delta_base;
  if (required_insert_count != 0) return fail(Error::InvalidFrame);
  // RFC 9204 section 4.5.1.2: a negative Base is invalid.
  if (sign & 0x80) return fail(Error::InvalidFrame);
  return decode_lines(r, nullptr, 0, 0, max_size);
}

static Result<std::vector<Header>> decode_lines(Reader& r, const DynamicTable* table,
                                                uint64_t required_insert_count, uint64_t base, size_t max_size) {
  std::vector<Header> out;
  size_t left = max_size;
  auto charge = [&](const Header& h) -> Status {
    const size_t size = h.name.size() + h.value.size() + 32;
    if (size > left) return fail(Error::ExcessiveLoad);
    left -= size;
    return {};
  };
  auto dynamic = [&](uint64_t abs) -> Result<const Header*> {
    if (!table || abs >= required_insert_count) return fail(Error::InvalidFrame);
    const Header* e = table->get(abs);
    if (!e) return fail(Error::InvalidFrame);
    return e;
  };
  auto relative = [&](uint64_t idx) -> Result<const Header*> {
    if (idx >= base) return fail(Error::InvalidFrame);
    return dynamic(base - 1 - idx);
  };
  auto post_base = [&](uint64_t idx) -> Result<const Header*> {
    if (idx >= kMaxVarint - base) return fail(Error::InvalidFrame);
    return dynamic(base + idx);
  };
  while (r.remaining() != 0) {
    CQ_TRY(const uint8_t first, r.peek_u8());
    Header h;
    if (first & kIndexed) {
      CQ_TRY(const uint64_t idx, decode_prefix_int(r, 6));
      if (first & kStaticIndexed) {
        if (idx >= std::size(kStaticTable)) return fail(Error::InvalidFrame);
        h.name = kStaticTable[idx].name;
        h.value = kStaticTable[idx].value;
      } else {
        CQ_TRY(const Header* e, relative(idx));
        h = *e;
      }
    } else if (first & kLiteralNameRef) {
      CQ_TRY(const uint64_t idx, decode_prefix_int(r, 4));
      if (first & kStaticNameRef) {
        if (idx >= std::size(kStaticTable)) return fail(Error::InvalidFrame);
        h.name = kStaticTable[idx].name;
      } else {
        CQ_TRY(const Header* e, relative(idx));
        h.name = e->name;
      }
      CQ_TRY(h.value, decode_string(r, 7, left));
    } else if (first & kLiteralLiteralName) {
      CQ_TRY(h.name, decode_string(r, 3, left));
      CQ_TRY(h.value, decode_string(r, 7, left));
    } else if (first & kIndexedPostBase) {
      CQ_TRY(const uint64_t idx, decode_prefix_int(r, 4));
      CQ_TRY(const Header* e, post_base(idx));
      h = *e;
    } else {
      // Literal with post-base name reference: 0000Nxxx.
      CQ_TRY(const uint64_t idx, decode_prefix_int(r, 3));
      CQ_TRY(const Header* e, post_base(idx));
      h.name = e->name;
      CQ_TRY(h.value, decode_string(r, 7, left));
    }
    CQ_CHECK(charge(h));
    out.push_back(std::move(h));
  }
  return out;
}

// ---- Dynamic table ----------------------------------------------------------------------

namespace {

void append_prefix_int(std::vector<uint8_t>& out, uint64_t v, uint8_t first, unsigned prefix_bits) {
  std::array<uint8_t, 16> buf{};
  Writer w(buf);
  (void)encode_prefix_int(w, v, first, prefix_bits);
  out.insert(out.end(), buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(w.offset()));
}

void append_string(std::vector<uint8_t>& out, std::string_view s, uint8_t first, unsigned prefix_bits) {
  std::vector<uint8_t> buf(s.size() + 16);
  Writer w(buf);
  (void)encode_string(w, s, first, prefix_bits);
  out.insert(out.end(), buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(w.offset()));
}

// A string inside an encoder-stream instruction. Error::BufferTooShort when
// it has not all arrived yet; Error::InvalidFrame when it decodes to more
// than `limit` bytes (no entry can be larger than the table capacity).
Result<std::string> read_instruction_string(Reader& r, unsigned prefix_bits, uint64_t limit) {
  CQ_TRY(const uint8_t first, r.peek_u8());
  const bool huffman = (first & (1u << prefix_bits)) != 0;
  CQ_TRY(const uint64_t len, decode_prefix_int(r, prefix_bits));
  // A Huffman code is at most 30 bits per byte.
  const uint64_t max_encoded = huffman ? limit * 30 / 8 + 1 : limit;
  if (len > max_encoded) return fail(Error::InvalidFrame);
  CQ_TRY(const Bytes raw, r.bytes(static_cast<size_t>(len)));
  std::string out;
  if (huffman) {
    CQ_CHECK(huffman_decode(raw, out, static_cast<size_t>(limit)));
  } else {
    out.assign(raw.begin(), raw.end());
  }
  return out;
}

// Applies `parse` to each complete instruction in `pending` + `data`, keeping
// a split instruction for the next call.
template <class Parse>
Status consume_instructions(std::vector<uint8_t>& pending, Bytes data, size_t max_pending, Parse parse) {
  pending.insert(pending.end(), data.begin(), data.end());
  size_t off = 0;
  Status st;
  while (off < pending.size()) {
    auto n = parse(Bytes(pending).subspan(off));
    if (!n) {
      if (n.error() != Error::BufferTooShort) st = fail(Error::InvalidFrame);
      break;
    }
    off += *n;
  }
  pending.erase(pending.begin(), pending.begin() + static_cast<std::ptrdiff_t>(off));
  if (st && pending.size() > max_pending) st = fail(Error::InvalidFrame);
  return st;
}

// Field names that change on almost every response, or are sensitive, are
// never inserted (RFC 9204 section 7.1.3).
bool worth_inserting(std::string_view name) noexcept {
  static constexpr std::string_view kSkip[] = {
      "content-length", "date", "etag", "last-modified", "expires", "age", "set-cookie",
      "cookie", "authorization", "proxy-authorization", "content-range", "location",
  };
  return std::find(std::begin(kSkip), std::end(kSkip), name) == std::end(kSkip);
}

}  // namespace

const Header* DynamicTable::get(uint64_t abs) const noexcept {
  if (abs < dropped_ || abs - dropped_ >= entries_.size()) return nullptr;
  return &entries_[static_cast<size_t>(abs - dropped_)];
}

Status DynamicTable::insert(std::string name, std::string value) {
  const uint64_t size = entry_size(name, value);
  if (size > capacity_) return fail(Error::InvalidFrame);
  while (size_ + size > capacity_) {
    size_ -= entry_size(entries_.front().name, entries_.front().value);
    entries_.pop_front();
    ++dropped_;
  }
  size_ += size;
  entries_.push_back(Header{std::move(name), std::move(value)});
  return {};
}

bool DynamicTable::fits(uint64_t size, uint64_t evict_limit) const noexcept {
  if (size > capacity_) return false;
  uint64_t used = size_;
  uint64_t abs = dropped_;
  for (auto it = entries_.begin(); used + size > capacity_; ++it, ++abs) {
    if (it == entries_.end() || abs >= evict_limit) return false;
    used -= entry_size(it->name, it->value);
  }
  return true;
}

Status DynamicTable::set_capacity(uint64_t capacity, uint64_t evict_limit) {
  uint64_t used = size_;
  uint64_t abs = dropped_;
  for (auto it = entries_.begin(); used > capacity; ++it, ++abs) {
    if (abs >= evict_limit) return fail(Error::InvalidFrame);
    used -= entry_size(it->name, it->value);
  }
  capacity_ = capacity;
  while (size_ > capacity_) {
    size_ -= entry_size(entries_.front().name, entries_.front().value);
    entries_.pop_front();
    ++dropped_;
  }
  return {};
}

std::optional<uint64_t> DynamicTable::find(std::string_view name,
                                           std::optional<std::string_view> value) const noexcept {
  for (size_t i = entries_.size(); i-- > 0;) {
    const Header& e = entries_[i];
    if (e.name == name && (!value || e.value == *value)) return dropped_ + i;
  }
  return std::nullopt;
}

// ---- QpackDecoder -----------------------------------------------------------------------

Status QpackDecoder::on_encoder_stream(Bytes data) {
  // One instruction holds at most two strings of up to 30/8 bytes per
  // table byte, plus prefix integers.
  const size_t max_pending = static_cast<size_t>(std::min<uint64_t>(max_capacity_, 1u << 24) * 8 + 64);
  return consume_instructions(pending_, data, max_pending, [this](Bytes in) { return parse_instruction(in); });
}

Result<size_t> QpackDecoder::parse_instruction(Bytes in) {
  // RFC 9204 section 4.3.
  Reader r(in);
  CQ_TRY(const uint8_t first, r.peek_u8());
  const uint64_t limit = table_.capacity();
  if (first & 0x80) {
    // Insert with Name Reference: 1Txxxxxx.
    CQ_TRY(const uint64_t idx, decode_prefix_int(r, 6));
    std::string name;
    if (first & 0x40) {
      if (idx >= std::size(kStaticTable)) return fail(Error::InvalidFrame);
      name = kStaticTable[idx].name;
    } else {
      // Relative to the insert count (section 3.2.5).
      if (idx >= table_.insert_count()) return fail(Error::InvalidFrame);
      const Header* e = table_.get(table_.insert_count() - 1 - idx);
      if (!e) return fail(Error::InvalidFrame);
      name = e->name;
    }
    CQ_TRY(std::string value, read_instruction_string(r, 7, limit));
    CQ_CHECK(table_.insert(std::move(name), std::move(value)));
  } else if (first & 0x40) {
    // Insert with Literal Name: 01Hxxxxx.
    CQ_TRY(std::string name, read_instruction_string(r, 5, limit));
    CQ_TRY(std::string value, read_instruction_string(r, 7, limit));
    CQ_CHECK(table_.insert(std::move(name), std::move(value)));
  } else if (first & 0x20) {
    // Set Dynamic Table Capacity: 001xxxxx.
    CQ_TRY(const uint64_t capacity, decode_prefix_int(r, 5));
    if (capacity > max_capacity_) return fail(Error::InvalidFrame);
    CQ_CHECK(table_.set_capacity(capacity));
  } else {
    // Duplicate: 000xxxxx.
    CQ_TRY(const uint64_t idx, decode_prefix_int(r, 5));
    if (idx >= table_.insert_count()) return fail(Error::InvalidFrame);
    const Header* e = table_.get(table_.insert_count() - 1 - idx);
    if (!e) return fail(Error::InvalidFrame);
    Header copy = *e;
    CQ_CHECK(table_.insert(std::move(copy.name), std::move(copy.value)));
  }
  return r.offset();
}

Result<uint64_t> QpackDecoder::required_insert_count(uint64_t encoded) const {
  // RFC 9204 section 4.5.1.1. MaxEntries comes from the advertised maximum,
  // not the current capacity.
  if (encoded == 0) return uint64_t{0};
  const uint64_t max_entries = max_capacity_ / 32;
  const uint64_t full_range = 2 * max_entries;
  if (encoded > full_range) return fail(Error::InvalidFrame);
  const uint64_t max_value = table_.insert_count() + max_entries;
  const uint64_t max_wrapped = (max_value / full_range) * full_range;
  uint64_t ric = max_wrapped + encoded - 1;
  if (ric > max_value) {
    if (ric <= full_range) return fail(Error::InvalidFrame);
    ric -= full_range;
  }
  if (ric == 0) return fail(Error::InvalidFrame);
  return ric;
}

Result<std::optional<std::vector<Header>>> QpackDecoder::decode(uint64_t stream_id, Bytes in, size_t max_size) {
  auto malformed = [](Error e) { return fail(e == Error::ExcessiveLoad ? e : Error::InvalidFrame); };
  Reader r(in);
  auto encoded = decode_prefix_int(r, 8);
  if (!encoded) return malformed(encoded.error());
  CQ_TRY(const uint64_t ric, required_insert_count(*encoded));
  auto sign = r.peek_u8();
  if (!sign) return malformed(sign.error());
  auto delta = decode_prefix_int(r, 7);
  if (!delta) return malformed(delta.error());
  uint64_t base = 0;
  if (*sign & 0x80) {
    // Section 4.5.1.2: Base must not be negative.
    if (ric <= *delta) return fail(Error::InvalidFrame);
    base = ric - *delta - 1;
  } else {
    if (*delta > kMaxVarint - ric) return fail(Error::InvalidFrame);
    base = ric + *delta;
  }
  if (ric > table_.insert_count()) {
    // Blocked (section 2.2.1), up to the advertised number of streams.
    if (!blocked_.contains(stream_id)) {
      if (blocked_.size() >= max_blocked_) return fail(Error::InvalidFrame);
      blocked_.insert(stream_id);
    }
    return std::optional<std::vector<Header>>{};
  }
  blocked_.erase(stream_id);
  auto lines = decode_lines(r, &table_, ric, base, max_size);
  if (!lines) return malformed(lines.error());
  if (ric > 0) {
    // Section Acknowledgment (section 4.4.1).
    append_prefix_int(out_, stream_id, 0x80, 7);
    acknowledged_ = std::max(acknowledged_, ric);
  }
  return std::optional<std::vector<Header>>(std::move(*lines));
}

void QpackDecoder::cancel_stream(uint64_t stream_id) {
  blocked_.erase(stream_id);
  // With no dynamic table the encoder cannot have referenced it.
  if (max_capacity_ == 0) return;
  append_prefix_int(out_, stream_id, 0x40, 6);
}

std::vector<uint8_t> QpackDecoder::take_instructions() {
  if (table_.insert_count() > acknowledged_) {
    append_prefix_int(out_, table_.insert_count() - acknowledged_, 0x00, 6);
    acknowledged_ = table_.insert_count();
  }
  std::vector<uint8_t> v;
  v.swap(out_);
  return v;
}

// ---- QpackEncoder -----------------------------------------------------------------------

void QpackEncoder::configure(uint64_t peer_max_capacity, uint64_t peer_blocked_streams) {
  peer_max_capacity_ = peer_max_capacity;
  peer_blocked_ = peer_blocked_streams;
  const uint64_t capacity = std::min(max_capacity_, peer_max_capacity);
  if (capacity == 0) return;
  (void)table_.set_capacity(capacity);
  append_prefix_int(out_, capacity, 0x20, 5);
}

uint64_t QpackEncoder::draining_index() const noexcept {
  // RFC 9204 section 2.1.1.1: once the table is three-quarters full, the
  // oldest quarter (by size) is no longer referenced, so its entries become
  // evictable as acknowledgments arrive.
  const uint64_t capacity = table_.capacity();
  if (table_.size() <= capacity / 4 * 3) return table_.first_index();
  uint64_t acc = 0;
  uint64_t abs = table_.first_index();
  for (; abs < table_.insert_count() && acc < capacity / 4; ++abs) {
    const Header* e = table_.get(abs);
    acc += DynamicTable::entry_size(e->name, e->value);
  }
  return abs;
}

uint64_t QpackEncoder::evict_limit() const noexcept {
  // RFC 9204 section 2.1.1: only acknowledged entries that no
  // unacknowledged field section references may be evicted.
  uint64_t limit = known_received_;
  for (const auto& [id, sections] : unacked_) {
    for (const Section& s : sections) limit = std::min(limit, s.min_ref);
  }
  return limit;
}

size_t QpackEncoder::blocking_streams() const noexcept {
  size_t n = 0;
  for (const auto& [id, sections] : unacked_) {
    for (const Section& s : sections) {
      if (s.required_insert_count > known_received_) {
        ++n;
        break;
      }
    }
  }
  return n;
}

bool QpackEncoder::may_block(uint64_t stream_id) const noexcept {
  // Section 2.1.2: at most SETTINGS_QPACK_BLOCKED_STREAMS streams may be
  // blocked at once; a stream that already may block costs nothing more.
  if (peer_blocked_ == 0) return false;
  if (auto it = unacked_.find(stream_id); it != unacked_.end()) {
    for (const Section& s : it->second) {
      if (s.required_insert_count > known_received_) return true;
    }
  }
  return blocking_streams() < peer_blocked_;
}

bool QpackEncoder::seen_before(std::string_view name, std::string_view value) {
  // A field is inserted the second time it is encoded, so values that change
  // on every response do not churn the table. The record is bounded.
  std::string key;
  key.reserve(name.size() + 1 + value.size());
  key.append(name).push_back('\0');
  key.append(value);
  if (seen_.erase(key)) return true;
  if (seen_.size() >= kMaxSeen) seen_.clear();
  seen_.insert(std::move(key));
  return false;
}

Status QpackEncoder::encode(uint64_t stream_id, std::span<const Header> headers, std::vector<uint8_t>& out) {
  std::vector<HeaderRef> refs;
  refs.reserve(headers.size());
  for (const Header& h : headers) refs.push_back({h.name, h.value});
  return encode(stream_id, refs, out);
}

Status QpackEncoder::encode(uint64_t stream_id, std::span<const HeaderRef> headers, std::vector<uint8_t>& out) {
  enum class Kind : uint8_t { StaticIndexed, StaticName, DynamicIndexed, DynamicName, Literal };
  struct Rep {
    Kind kind;
    uint64_t index;
    std::string_view name;
    std::string_view value;
  };
  std::vector<Rep> reps;
  reps.reserve(headers.size());
  // Lower-cased copies of names that had upper case (rare: HTTP/3 field
  // names are lower case). Reserved once, so views into it stay valid.
  std::vector<std::string> lowered;
  uint64_t ric = 0;
  uint64_t min_ref = UINT64_MAX;
  bool blocking = false;
  const bool use_table = table_.capacity() >= 32 && peer_max_capacity_ >= 32;
  // Whether this section may reference `abs`; records the reference.
  auto reference = [&](uint64_t abs) {
    if (abs >= known_received_ && !blocking) {
      if (!may_block(stream_id)) return false;
      blocking = true;
    }
    ric = std::max(ric, abs + 1);
    min_ref = std::min(min_ref, abs);
    return true;
  };
  for (const HeaderRef& h : headers) {
    std::string_view name = h.name;
    if (std::any_of(name.begin(), name.end(), [](char c) { return c >= 'A' && c <= 'Z'; })) {
      if (lowered.empty()) lowered.reserve(headers.size());
      std::string& l = lowered.emplace_back(h.name);
      for (char& c : l) c = static_cast<char>(lower(static_cast<uint8_t>(c)));
      name = l;
    }
    const auto m = find_static(name, h.value);
    if (m && m->full) {
      reps.push_back({Kind::StaticIndexed, m->index, {}, {}});
      continue;
    }
    if (use_table) {
      const uint64_t drain = draining_index();
      if (auto abs = table_.find(name, h.value)) {
        if (*abs >= drain && reference(*abs)) {
          reps.push_back({Kind::DynamicIndexed, *abs, {}, {}});
          continue;
        }
        // A draining entry is copied to the head when there is room.
        const uint64_t size = DynamicTable::entry_size(name, h.value);
        if (*abs < drain && table_.fits(size, std::min(evict_limit(), min_ref)) && *abs >= table_.first_index()) {
          append_prefix_int(out_, table_.insert_count() - 1 - *abs, 0x00, 5);  // Duplicate
          CQ_CHECK(table_.insert(std::string(name), std::string(h.value)));
          const uint64_t dup = table_.insert_count() - 1;
          if (reference(dup)) {
            reps.push_back({Kind::DynamicIndexed, dup, {}, {}});
            continue;
          }
        }
      }
      const uint64_t size = DynamicTable::entry_size(name, h.value);
      // Entries referenced earlier in this section must stay too.
      const uint64_t limit = std::min(evict_limit(), min_ref);
      if (!table_.find(name, h.value) && worth_inserting(name) && size <= table_.capacity() / 4 &&
          seen_before(name, h.value) && table_.fits(size, limit)) {
        if (m) {
          append_prefix_int(out_, m->index, 0xc0, 6);  // Insert with static name reference
        } else {
          append_string(out_, name, 0x40, 5);  // Insert with literal name
        }
        append_string(out_, h.value, 0x00, 7);
        CQ_CHECK(table_.insert(std::string(name), std::string(h.value)));
        const uint64_t abs = table_.insert_count() - 1;
        if (reference(abs)) {
          reps.push_back({Kind::DynamicIndexed, abs, {}, {}});
          continue;
        }
      }
    }
    if (m) {
      reps.push_back({Kind::StaticName, m->index, {}, h.value});
      continue;
    }
    if (use_table) {
      if (auto abs = table_.find(name, std::nullopt); abs && *abs >= draining_index() && reference(*abs)) {
        reps.push_back({Kind::DynamicName, *abs, {}, h.value});
        continue;
      }
    }
    reps.push_back({Kind::Literal, 0, name, h.value});
  }

  // Prefix (section 4.5.1): Base = Required Insert Count, Delta Base 0.
  if (ric == 0) {
    append_prefix_int(out, 0, 0, 8);
  } else {
    const uint64_t max_entries = peer_max_capacity_ / 32;
    append_prefix_int(out, ric % (2 * max_entries) + 1, 0, 8);
  }
  append_prefix_int(out, 0, 0, 7);
  const uint64_t base = ric;
  for (const Rep& rep : reps) {
    switch (rep.kind) {
      case Kind::StaticIndexed: append_prefix_int(out, rep.index, kIndexed | kStaticIndexed, 6); break;
      case Kind::StaticName:
        append_prefix_int(out, rep.index, kLiteralNameRef | kStaticNameRef, 4);
        append_string(out, rep.value, 0, 7);
        break;
      case Kind::DynamicIndexed: append_prefix_int(out, base - 1 - rep.index, kIndexed, 6); break;
      case Kind::DynamicName:
        append_prefix_int(out, base - 1 - rep.index, kLiteralNameRef, 4);
        append_string(out, rep.value, 0, 7);
        break;
      case Kind::Literal:
        append_string(out, rep.name, kLiteralLiteralName, 3);
        append_string(out, rep.value, 0, 7);
        break;
    }
  }
  if (ric > 0) unacked_[stream_id].push_back(Section{ric, min_ref});
  return {};
}

Status QpackEncoder::on_decoder_stream(Bytes data) {
  return consume_instructions(pending_, data, 16, [this](Bytes in) { return parse_instruction(in); });
}

Result<size_t> QpackEncoder::parse_instruction(Bytes in) {
  // RFC 9204 section 4.4.
  Reader r(in);
  CQ_TRY(const uint8_t first, r.peek_u8());
  if (first & 0x80) {
    // Section Acknowledgment: the oldest unacknowledged section on the stream.
    CQ_TRY(const uint64_t id, decode_prefix_int(r, 7));
    auto it = unacked_.find(id);
    if (it == unacked_.end()) return fail(Error::InvalidFrame);
    known_received_ = std::max(known_received_, it->second.front().required_insert_count);
    it->second.pop_front();
    if (it->second.empty()) unacked_.erase(it);
  } else if (first & 0x40) {
    // Stream Cancellation.
    CQ_TRY(const uint64_t id, decode_prefix_int(r, 6));
    unacked_.erase(id);
  } else {
    // Insert Count Increment.
    CQ_TRY(const uint64_t increment, decode_prefix_int(r, 6));
    if (increment == 0 || increment > table_.insert_count() - known_received_) return fail(Error::InvalidFrame);
    known_received_ += increment;
  }
  return r.offset();
}

std::vector<uint8_t> QpackEncoder::take_instructions() {
  std::vector<uint8_t> v;
  v.swap(out_);
  return v;
}

}  // namespace cq::h3
