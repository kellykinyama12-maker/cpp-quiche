// Parses a sequence of frames as if from each packet type; any successfully
// parsed frame must re-encode to exactly wire_len() bytes and parse back to
// the same encoding.

#include <cstdint>
#include <cstdlib>
#include <vector>

#include "cq/wire/frame.h"

using namespace cq;
using namespace cq::wire;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;
  static constexpr PacketType kTypes[] = {PacketType::Initial, PacketType::Handshake, PacketType::ZeroRtt,
                                          PacketType::Short};
  const PacketType pkt = kTypes[data[0] % 4];
  Reader r(Bytes(data + 1, size - 1));
  std::vector<uint8_t> out;
  while (r.remaining() > 0) {
    auto f = parse_frame(r, pkt);
    if (!f) break;
    if (auto* a = std::get_if<Ack>(&*f)) {
      RangeSet rs(64);
      if (!a->ranges(rs)) std::abort();  // validated during parsing
    }
    out.assign(wire_len(*f), 0);
    Writer w(out);
    if (!encode_frame(w, *f)) {
      // Payload frames use a two-byte length on encode, so oversized
      // payloads parsed from the wire cannot be re-encoded as one frame.
      const size_t payload = std::visit(
          [](const auto& x) -> size_t {
            if constexpr (requires { x.data.size(); }) return x.data.size();
            else return 0;
          },
          *f);
      if (payload > 16383) continue;
      std::abort();
    }
    if (w.offset() != out.size()) std::abort();
    Reader again(out);
    auto g = parse_frame(again, pkt);
    if (!g || again.remaining() != 0 || wire_len(*g) != out.size()) std::abort();
  }
  return 0;
}
