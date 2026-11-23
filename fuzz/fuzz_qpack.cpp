// Fuzzes QPACK field-section decoding and the HPACK Huffman code. The first
// byte selects the mode:
//   even: decode_field_section(); a decoded section must re-encode and decode
//         to the same fields (names compare lower-case, as encoded).
//   odd:  huffman_decode(); the result must Huffman-encode and decode back.

#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "cq/h3/qpack.h"

using namespace cq;
using namespace cq::h3;

namespace {

[[noreturn]] void bug() { std::abort(); }

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;
  const Bytes in(data + 1, size - 1);
  if ((data[0] & 1) == 0) {
    auto fields = decode_field_section(in, 1 << 16);
    if (!fields) return 0;
    for (Header& h : *fields) {
      for (char& c : h.name) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c | 0x20);
      }
    }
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
