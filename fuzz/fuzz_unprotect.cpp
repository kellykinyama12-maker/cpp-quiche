// Feeds arbitrary datagrams through header parsing, header-protection
// removal and AEAD open with the RFC 9001 Initial keys. Nothing may crash or
// read out of bounds; authentication must simply fail.

#include <cstdint>
#include <cstdlib>
#include <vector>

#include "cq/crypto/packet_protection.h"

using namespace cq;
using namespace cq::crypto;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static constexpr uint8_t kDcid[] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
  static const auto v1 = derive_initial_keys(kVersion1, kDcid, true);
  static const auto v2 = derive_initial_keys(kVersion2, kDcid, true);
  if (!v1 || !v2) std::abort();

  std::vector<uint8_t> pkt(data, data + size);
  MutBytes rest(pkt);
  // Walk coalesced packets.
  while (!rest.empty()) {
    auto hdr = wire::parse_header(rest, 8);
    if (!hdr) return 0;
    if (hdr->type == wire::PacketType::Retry || hdr->type == wire::PacketType::VersionNegotiation) return 0;
    const InitialKeys& keys = hdr->version == kVersion2 ? *v2 : *v1;
    if (!unprotect_header(rest, *hdr, keys.open.hp, 0)) return 0;
    auto plain = open_payload(rest, *hdr, keys.open.packet);
    (void)plain;
    if (hdr->type == wire::PacketType::Short) return 0;
    rest = rest.subspan(hdr->pn_offset + static_cast<size_t>(hdr->length));
  }
  return 0;
}
