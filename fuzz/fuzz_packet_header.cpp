#include <cstdint>
#include <cstdlib>

#include "cq/wire/packet.h"

using namespace cq;
using namespace cq::wire;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;
  const size_t short_dcid_len = data[0] % (kMaxCidLen + 1);
  const Bytes pkt(data + 1, size - 1);
  auto h = parse_header(pkt, short_dcid_len);
  if (!h) return 0;
  // Every span must lie inside the input.
  auto inside = [&](Bytes b) {
    return b.empty() || (b.data() >= pkt.data() && b.data() + b.size() <= pkt.data() + pkt.size());
  };
  if (!inside(h->token) || !inside(h->versions)) std::abort();
  if (h->pn_offset > pkt.size()) std::abort();
  if (h->length != 0 && h->pn_offset + h->length > pkt.size()) std::abort();
  return 0;
}
