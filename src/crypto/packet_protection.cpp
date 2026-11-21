#include "cq/crypto/packet_protection.h"

#include <cstring>
#include <vector>

namespace cq::crypto {

namespace {

struct Labels {
  std::string_view key, iv, hp, ku;
};

Result<Labels> labels_for(uint32_t version) noexcept {
  if (version == kVersion1) return Labels{"quic key", "quic iv", "quic hp", "quic ku"};
  if (version == kVersion2) return Labels{"quicv2 key", "quicv2 iv", "quicv2 hp", "quicv2 ku"};
  return fail(Error::InvalidVersion);
}

// RFC 9001 section 5.2 and RFC 9369 section 3.3.1.
constexpr uint8_t kSaltV1[] = {0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
                               0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a};
constexpr uint8_t kSaltV2[] = {0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
                               0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9};

// RFC 9001 section 5.8 and RFC 9369 section 3.3.3.
constexpr uint8_t kRetryKeyV1[] = {0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
                                   0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e};
constexpr uint8_t kRetryNonceV1[] = {0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb};
constexpr uint8_t kRetryKeyV2[] = {0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2,
                                   0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92};
constexpr uint8_t kRetryNonceV2[] = {0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a};

bool is_long(const wire::Header& h) noexcept { return h.type != wire::PacketType::Short; }

void apply_mask(MutBytes pkt, size_t pn_offset, size_t pn_len, bool long_header,
                const std::array<uint8_t, kHpMaskLen>& mask) noexcept {
  pkt[0] ^= mask[0] & (long_header ? 0x0f : 0x1f);
  for (size_t i = 0; i < pn_len; ++i) pkt[pn_offset + i] ^= mask[1 + i];
}

const PacketKey* retry_key(uint32_t version) noexcept {
  static const Result<PacketKey> v1 = PacketKey::create(Algorithm::Aes128Gcm, kRetryKeyV1, kRetryNonceV1);
  static const Result<PacketKey> v2 = PacketKey::create(Algorithm::Aes128Gcm, kRetryKeyV2, kRetryNonceV2);
  const Result<PacketKey>& k = version == kVersion2 ? v2 : v1;
  return k ? &*k : nullptr;
}

}  // namespace

KeyMaterial::~KeyMaterial() {
  secure_zero(key);
  secure_zero(iv);
  secure_zero(hp);
}

Result<KeyMaterial> derive_key_material(Algorithm a, uint32_t version, Bytes secret) noexcept {
  CQ_TRY(const Labels l, labels_for(version));
  const Hash h = hash_of(a);
  KeyMaterial m;
  m.algorithm = a;
  CQ_CHECK(hkdf_expand_label(h, secret, l.key, {}, MutBytes(m.key.data(), key_len(a))));
  CQ_CHECK(hkdf_expand_label(h, secret, l.iv, {}, m.iv));
  CQ_CHECK(hkdf_expand_label(h, secret, l.hp, {}, MutBytes(m.hp.data(), key_len(a))));
  return m;
}

Result<Secret> next_secret(Algorithm a, uint32_t version, Bytes secret) noexcept {
  CQ_TRY(const Labels l, labels_for(version));
  const Hash h = hash_of(a);
  Secret out;
  CQ_CHECK(hkdf_expand_label(h, secret, l.ku, {}, out.resize(hash_len(h))));
  return out;
}

Result<InitialSecrets> initial_secrets(uint32_t version, Bytes client_dcid) noexcept {
  Bytes salt;
  if (version == kVersion1) {
    salt = kSaltV1;
  } else if (version == kVersion2) {
    salt = kSaltV2;
  } else {
    return fail(Error::InvalidVersion);
  }
  Secret initial;
  CQ_CHECK(hkdf_extract(Hash::Sha256, salt, client_dcid, initial));
  InitialSecrets s;
  CQ_CHECK(hkdf_expand_label(Hash::Sha256, initial.bytes(), "client in", {}, s.client.resize(32)));
  CQ_CHECK(hkdf_expand_label(Hash::Sha256, initial.bytes(), "server in", {}, s.server.resize(32)));
  return s;
}

Result<DirectionalKeys> DirectionalKeys::from(const KeyMaterial& m) noexcept {
  const size_t n = m.key_size();
  CQ_TRY(auto pk, PacketKey::create(m.algorithm, Bytes(m.key.data(), n), m.iv));
  CQ_TRY(auto hk, HeaderProtectionKey::create(m.algorithm, Bytes(m.hp.data(), n)));
  return DirectionalKeys{std::move(pk), std::move(hk)};
}

Result<InitialKeys> derive_initial_keys(uint32_t version, Bytes client_dcid, bool is_server) noexcept {
  CQ_TRY(const InitialSecrets s, initial_secrets(version, client_dcid));
  CQ_TRY(const KeyMaterial client, derive_key_material(Algorithm::Aes128Gcm, version, s.client.bytes()));
  CQ_TRY(const KeyMaterial server, derive_key_material(Algorithm::Aes128Gcm, version, s.server.bytes()));
  CQ_TRY(auto ck, DirectionalKeys::from(client));
  CQ_TRY(auto sk, DirectionalKeys::from(server));
  if (is_server) return InitialKeys{std::move(sk), std::move(ck)};
  return InitialKeys{std::move(ck), std::move(sk)};
}

Status unprotect_header(MutBytes pkt, wire::Header& hdr, const HeaderProtectionKey& hp,
                        uint64_t largest_pn) noexcept {
  if (hdr.type == wire::PacketType::Retry || hdr.type == wire::PacketType::VersionNegotiation)
    return fail(Error::InvalidPacket);
  const bool long_header = is_long(hdr);
  const size_t end = long_header ? hdr.pn_offset + static_cast<size_t>(hdr.length) : pkt.size();
  if (end > pkt.size() || hdr.pn_offset + 4 + wire::kSampleLen > end) return fail(Error::InvalidPacket);

  CQ_TRY(const auto mask, hp.mask(Bytes(pkt.data() + hdr.pn_offset + 4, wire::kSampleLen)));
  pkt[0] ^= mask[0] & (long_header ? 0x0f : 0x1f);
  const size_t pn_len = (pkt[0] & wire::kPktNumMask) + 1;
  uint64_t truncated = 0;
  for (size_t i = 0; i < pn_len; ++i) {
    pkt[hdr.pn_offset + i] ^= mask[1 + i];
    truncated = (truncated << 8) | pkt[hdr.pn_offset + i];
  }
  hdr.pkt_num_len = pn_len;
  hdr.pkt_num = wire::decode_pkt_num(largest_pn, truncated, pn_len);
  hdr.key_phase = !long_header && (pkt[0] & wire::kKeyPhaseBit) != 0;
  return {};
}

Result<MutBytes> open_payload(MutBytes pkt, const wire::Header& hdr, const PacketKey& key) noexcept {
  const size_t header_len = hdr.pn_offset + hdr.pkt_num_len;
  const size_t end = is_long(hdr) ? hdr.pn_offset + static_cast<size_t>(hdr.length) : pkt.size();
  if (hdr.pkt_num_len == 0 || end > pkt.size() || end < header_len + kTagLen) return fail(Error::InvalidPacket);
  return key.open_in_place(hdr.pkt_num, Bytes(pkt.data(), header_len),
                           MutBytes(pkt.data() + header_len, end - header_len));
}

Result<size_t> protect_packet(MutBytes pkt, size_t header_len, size_t pn_len, uint64_t pn, size_t payload_len,
                              const PacketKey& key, const HeaderProtectionKey& hp) noexcept {
  if (pn_len < 1 || pn_len > wire::kMaxPktNumLen || header_len < 1 + pn_len) return fail(Error::InvalidPacket);
  const size_t total = header_len + payload_len + kTagLen;
  if (total > pkt.size()) return fail(Error::BufferTooShort);
  const size_t pn_offset = header_len - pn_len;
  if (pn_offset + 4 + wire::kSampleLen > total) return fail(Error::BufferTooShort);

  CQ_CHECK(key.seal_in_place(pn, Bytes(pkt.data(), header_len), MutBytes(pkt.data() + header_len, payload_len),
                             MutBytes(pkt.data() + header_len + payload_len, kTagLen)));
  CQ_TRY(const auto mask, hp.mask(Bytes(pkt.data() + pn_offset + 4, wire::kSampleLen)));
  apply_mask(pkt, pn_offset, pn_len, (pkt[0] & wire::kFormBit) != 0, mask);
  return total;
}

Result<std::array<uint8_t, wire::kRetryTagLen>> retry_integrity_tag(uint32_t version, Bytes odcid,
                                                                     Bytes retry_without_tag) noexcept {
  if (!version_is_supported(version)) return fail(Error::InvalidVersion);
  if (odcid.size() > kMaxCidLen) return fail(Error::InvalidPacket);
  const PacketKey* key = retry_key(version);
  if (!key) return fail(Error::CryptoFail);

  // Retry Pseudo-Packet: ODCID Length || ODCID || Retry packet without tag.
  uint8_t stack_buf[1600];
  std::vector<uint8_t> heap_buf;
  const size_t len = 1 + odcid.size() + retry_without_tag.size();
  uint8_t* pseudo = stack_buf;
  if (len > sizeof(stack_buf)) {
    heap_buf.resize(len);
    pseudo = heap_buf.data();
  }
  pseudo[0] = static_cast<uint8_t>(odcid.size());
  if (!odcid.empty()) std::memcpy(pseudo + 1, odcid.data(), odcid.size());
  if (!retry_without_tag.empty()) std::memcpy(pseudo + 1 + odcid.size(), retry_without_tag.data(), retry_without_tag.size());

  std::array<uint8_t, wire::kRetryTagLen> tag{};
  uint8_t empty[1];
  CQ_CHECK(key->seal_in_place(0, Bytes(pseudo, len), MutBytes(empty, 0), tag));
  return tag;
}

Status verify_retry(uint32_t version, Bytes odcid, Bytes retry_packet) noexcept {
  if (retry_packet.size() < wire::kRetryTagLen) return fail(Error::InvalidPacket);
  const size_t body = retry_packet.size() - wire::kRetryTagLen;
  CQ_TRY(const auto tag, retry_integrity_tag(version, odcid, retry_packet.first(body)));
  if (!constant_time_equal(tag, retry_packet.subspan(body))) return fail(Error::CryptoFail);
  return {};
}

Result<size_t> write_retry(uint32_t version, Bytes dcid, Bytes scid, Bytes odcid, Bytes token,
                           MutBytes out) noexcept {
  wire::Header h;
  h.type = wire::PacketType::Retry;
  h.version = version;
  CQ_TRY(h.dcid, ConnectionId::from(dcid));
  CQ_TRY(h.scid, ConnectionId::from(scid));
  h.token = token;
  Writer w(out);
  CQ_CHECK(wire::write_header(w, h));
  CQ_TRY(const auto tag, retry_integrity_tag(version, odcid, w.written()));
  CQ_CHECK(w.bytes(tag));
  return w.offset();
}

}  // namespace cq::crypto
