// Fuzzes CRYPTO stream reassembly. The input is a sequence of
// (offset: u16, length: u8, bytes) operations applied to a HandshakeReader
// and mirrored into a reference buffer. Every message returned must match the
// reference stream at the read offset.

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "cq/tls/handshake_reader.h"

using namespace cq;
using namespace cq::tls;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  HandshakeReader reader(4096, 2048);
  // Reference: the stream content is defined by the first write to each byte
  // position, matching the reader's duplicate handling for consistent input.
  std::vector<int> ref((1 << 16) + 256, -1);
  size_t i = 0;
  while (i + 3 <= size) {
    const uint64_t offset = (uint64_t{data[i]} << 8) | data[i + 1];
    const size_t len = data[i + 2];
    i += 3;
    if (i + len > size) break;
    const Bytes chunk(data + i, len);
    i += len;
    // Keep the input self-consistent: overlapping bytes repeat earlier values.
    std::vector<uint8_t> fixed(chunk.begin(), chunk.end());
    for (size_t k = 0; k < len; ++k) {
      int& r = ref[offset + k];
      if (r >= 0) fixed[k] = static_cast<uint8_t>(r);
    }
    if (!reader.add(offset, fixed)) return 0;
    for (size_t k = 0; k < len; ++k) ref[offset + k] = fixed[k];
    for (;;) {
      const uint64_t at = reader.read_offset();
      auto m = reader.next();
      if (!m) return 0;
      if (!m->has_value()) break;
      const Bytes raw = (*m)->raw;
      if (raw.size() < kHeaderLen || (*m)->body.size() != raw.size() - kHeaderLen) std::abort();
      for (size_t k = 0; k < raw.size(); ++k) {
        if (ref[at + k] != raw[k]) std::abort();
      }
      if (reader.read_offset() != at + raw.size()) std::abort();
    }
  }
  return 0;
}
