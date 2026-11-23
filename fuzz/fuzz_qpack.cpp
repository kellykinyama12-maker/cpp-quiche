// Fuzzes QPACK field-section decoding, the dynamic table and the HPACK
// Huffman code. The first byte selects the mode (low two bits):
//   0: decode_field_section(); a decoded section must re-encode and decode
//      to the same fields (names compare lower-case, as encoded).
//   1: huffman_decode(); the result must Huffman-encode and decode back.
//   2: QpackDecoder: records of [kind][len][bytes] feed the encoder stream
//      (odd kind) or decode a field section on stream (kind >> 1) * 4. The
//      table must stay within its capacity and the blocked-stream limit.
//   3: QpackEncoder to QpackDecoder: the input becomes header lists encoded
//      with a small table; acknowledgments lag by a fuzzer-chosen amount.
//      Every section must decode to its input fields.

#include <cstdint>
#include <cstdlib>
#include <deque>
#include <string>
#include <vector>

#include "cq/h3/qpack.h"

using namespace cq;
using namespace cq::h3;

namespace {

[[noreturn]] void bug() { std::abort(); }

void lower_names(std::vector<Header>& fields) {
  for (Header& h : fields) {
    for (char& c : h.name) {
      if (c >= 'A' && c <= 'Z') c = static_cast<char>(c | 0x20);
    }
  }
}

void fuzz_decoder(Bytes in) {
  QpackDecoder d(512, 3);
  size_t off = 0;
  while (off + 2 <= in.size()) {
    const uint8_t kind = in[off];
    const size_t len = std::min<size_t>(in[off + 1], in.size() - off - 2);
    const Bytes chunk = in.subspan(off + 2, len);
    off += 2 + len;
    if (kind & 1) {
      if (!d.on_encoder_stream(chunk)) return;
    } else {
      auto r = d.decode(static_cast<uint64_t>(kind >> 1) * 4, chunk, 4096);
      if (!r && r.error() != Error::InvalidFrame && r.error() != Error::ExcessiveLoad) bug();
      if (!r) return;
    }
    if (d.table().size() > d.table().capacity() || d.table().capacity() > 512) bug();
    if (d.blocked_streams() > 3) bug();
    if (kind & 2) (void)d.take_instructions();
  }
}

void fuzz_round_trip(Bytes in) {
  if (in.empty()) return;
  QpackEncoder e(160);
  QpackDecoder d(160, 2);
  e.configure(160, 2);
  if (!d.on_encoder_stream(e.take_instructions())) bug();
  const size_t lag = in[0] % 5;
  std::deque<std::vector<uint8_t>> acks;
  size_t off = 1;
  uint64_t stream = 0;
  while (off < in.size()) {
    // Each list: [count] then per field [name byte][value len][value bytes];
    // names come from a small set so fields repeat.
    std::vector<Header> fields;
    const size_t count = in[off++] % 6;
    for (size_t i = 0; i < count && off < in.size(); ++i) {
      static const char* const kNames[] = {"server", "content-type", "x-a", "x-b", "cache-control", "Vary"};
      Header h{kNames[in[off] % 6], {}};
      ++off;
      if (off < in.size()) {
        const size_t len = std::min<size_t>(in[off] % 24, in.size() - off - 1);
        h.value.assign(reinterpret_cast<const char*>(in.data() + off + 1), len);
        off += 1 + len;
      }
      fields.push_back(std::move(h));
    }
    std::vector<uint8_t> block;
    if (!e.encode(stream, fields, block)) bug();
    if (!d.on_encoder_stream(e.take_instructions())) bug();
    auto r = d.decode(stream, block, 1 << 16);
    if (!r || !*r) bug();  // inserts were delivered first, so never blocked
    lower_names(fields);
    if (**r != fields) bug();
    acks.push_back(d.take_instructions());
    while (acks.size() > lag) {
      if (!e.on_decoder_stream(acks.front())) bug();
      acks.pop_front();
    }
    if (e.blocking_streams() > 2 || e.table().size() > e.table().capacity()) bug();
    stream += 4;
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;
  const Bytes in(data + 1, size - 1);
  if ((data[0] & 3) == 2) {
    fuzz_decoder(in);
    return 0;
  }
  if ((data[0] & 3) == 3) {
    fuzz_round_trip(in);
    return 0;
  }
  if ((data[0] & 1) == 0) {
    auto fields = decode_field_section(in, 1 << 16);
    if (!fields) return 0;
    lower_names(*fields);
    std::vector<uint8_t> buf(field_section_max_len(*fields));
    Writer w(buf);
    if (!encode_field_section(*fields, w)) bug();
    auto again = decode_field_section(w.written(), 1 << 17);
    if (!again || *again != *fields) bug();
    return 0;
  }
  std::string text;
  if (!huffman_decode(in, text, 1 << 16)) return 0;
  std::vector<uint8_t> buf(text.size() * 4 + 8);
  Writer w(buf);
  if (!huffman_encode(text, w) || w.offset() != huffman_encoded_len(text)) bug();
  std::string back;
  if (!huffman_decode(w.written(), back, 1 << 16) || back != text) bug();
  return 0;
}
