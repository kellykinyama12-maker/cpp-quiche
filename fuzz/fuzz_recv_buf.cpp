// Fuzzes STREAM reassembly. The input is a sequence of operations applied to
// a RecvBuf and mirrored into a reference model:
//   op & 3 == 0: write  (offset: u16, len: u8, fin: op bit 2, bytes)
//   op & 3 == 1: read   (max: u8)
//   op & 3 == 2: reset  (final_size: u16)
//   op & 3 == 3: shutdown
// Every byte read must equal the first byte written at that offset, reads
// must be in order, and errors must match the RFC 9000 final-size and
// flow-control rules.

#include <cstdint>
#include <cstdlib>
#include <optional>
#include <vector>

#include "cq/stream/recv_buf.h"

using namespace cq;
using namespace cq::stream;

namespace {

constexpr uint64_t kMaxData = 40000;

[[noreturn]] void bug() { std::abort(); }

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  RecvBuf r(kMaxData, kMaxData);
  std::vector<int> ref(kMaxData + 256, -1);
  uint64_t highest = 0;
  uint64_t read_off = 0;
  std::optional<uint64_t> fin;
  bool reset = false;
  bool drained = false;
  std::vector<uint8_t> out(256);

  size_t i = 0;
  while (i < size) {
    const uint8_t op = data[i++];
    switch (op & 3) {
      case 0: {
        if (i + 3 > size) return 0;
        const uint64_t off = (uint64_t{data[i]} << 8) | data[i + 1];
        const size_t len = data[i + 2];
        i += 3;
        if (i + len > size) return 0;
        const Bytes chunk(data + i, len);
        i += len;
        const bool is_fin = (op & 4) != 0;
        const uint64_t end = off + len;
        auto res = r.write(off, chunk, is_fin);
        Error expected{};
        bool ok = true;
        if (end > kMaxData) {
          ok = false;
          expected = Error::FlowControl;
        } else if (fin && (end > *fin || (is_fin && end != *fin))) {
          ok = false;
          expected = Error::FinalSize;
        } else if (is_fin && end < highest) {
          ok = false;
          expected = Error::FinalSize;
        }
        if (!ok) {
          if (res || res.error() != expected) bug();
          break;
        }
        if (!res) {
          if (res.error() != Error::ExcessiveLoad) bug();
          return 0;
        }
        if (*res != (end > highest ? end - highest : 0) && !(fin && len == 0)) bug();
        if (end > highest) highest = end;
        if (is_fin) fin = end;
        if (!reset && !drained) {
          for (size_t k = 0; k < len; ++k) {
            int& b = ref[off + k];
            if (b < 0) b = chunk[k];
          }
        }
        break;
      }
      case 1: {
        if (i >= size) return 0;
        const size_t max = data[i++];
        auto res = r.read(std::span(out).first(max));
        if (!res) {
          if (res.error() == Error::StreamReset) {
            if (!reset) bug();
          } else if (res.error() != Error::Done) {
            bug();
          }
          break;
        }
        if (reset) bug();
        if (drained) {
          // After shutdown only a late FIN is reported, with no data.
          if (res->len != 0 || !res->fin) bug();
          read_off = r.off();
          break;
        }
        for (size_t k = 0; k < res->len; ++k) {
          if (ref[read_off + k] != out[k]) bug();
        }
        read_off += res->len;
        if (r.off() != read_off) bug();
        if (res->fin != (fin && *fin == read_off)) bug();
        break;
      }
      case 2: {
        if (i + 2 > size) return 0;
        const uint64_t final_size = (uint64_t{data[i]} << 8) | data[i + 1];
        i += 2;
        auto res = r.reset(7, final_size);
        const bool bad = (fin && *fin != final_size) || final_size < highest;
        if (bad) {
          if (res || res.error() != Error::FinalSize) bug();
          break;
        }
        if (final_size > kMaxData) {
          if (res || res.error() != Error::FlowControl) bug();
          break;
        }
        if (!res) bug();
        reset = true;
        fin = final_size;
        highest = final_size;
        if (!r.is_fin()) bug();
        break;
      }
      default: {
        auto res = r.shutdown();
        if (drained) {
          if (res || res.error() != Error::Done) bug();
        } else {
          if (!res) bug();
          drained = true;
        }
        break;
      }
    }
    if (r.max_off() != highest) bug();
  }
  return 0;
}
