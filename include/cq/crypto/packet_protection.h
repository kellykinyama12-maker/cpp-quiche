#pragma once

// QUIC packet protection: key derivation, Initial keys, key update, header
// and payload protection, and Retry integrity (RFC 9001, RFC 9369).
// Port of dart_quiche `crypto.dart`, `handshake_keys.dart` and the
// protection helpers in `packet.dart`.

#include <array>
#include <cstddef>
#include <cstdint>

#include "cq/crypto/crypto.h"
#include "cq/wire/packet.h"

namespace cq::crypto {

// Raw key, IV and header-protection key derived from a traffic secret.
struct KeyMaterial {
  Algorithm algorithm = Algorithm::Aes128Gcm;
  std::array<uint8_t, kMaxKeyLen> key{};
  std::array<uint8_t, kNonceLen> iv{};
  std::array<uint8_t, kMaxKeyLen> hp{};
  size_t key_size() const noexcept { return key_len(algorithm); }
  ~KeyMaterial();
};

Result<KeyMaterial> derive_key_material(Algorithm a, uint32_t version, Bytes secret) noexcept;
// Secret for the next key phase ("quic ku" / "quicv2 ku").
Result<Secret> next_secret(Algorithm a, uint32_t version, Bytes secret) noexcept;

struct InitialSecrets {
  Secret client;
  Secret server;
};
Result<InitialSecrets> initial_secrets(uint32_t version, Bytes client_dcid) noexcept;

// Packet key plus header-protection key for one direction.
struct DirectionalKeys {
  PacketKey packet;
  HeaderProtectionKey hp;
  static Result<DirectionalKeys> from(const KeyMaterial& m) noexcept;
};

struct InitialKeys {
  DirectionalKeys seal;  // keys for packets this endpoint sends
  DirectionalKeys open;  // keys for packets this endpoint receives
};
Result<InitialKeys> derive_initial_keys(uint32_t version, Bytes client_dcid, bool is_server) noexcept;

// Removes header protection in place. `hdr` must come from
// wire::parse_header on the same bytes; on success its pkt_num (expanded with
// `largest_pn`), pkt_num_len and key_phase are set.
Status unprotect_header(MutBytes pkt, wire::Header& hdr, const HeaderProtectionKey& hp,
                        uint64_t largest_pn) noexcept;

// Decrypts the payload of a packet whose header protection was removed.
// The payload ends at pn_offset + length for long headers and at the end of
// `pkt` for short headers. Returns the plaintext (aliasing `pkt`).
Result<MutBytes> open_payload(MutBytes pkt, const wire::Header& hdr, const PacketKey& key) noexcept;

// Encrypts and header-protects a packet in place. `pkt` holds `header_len`
// bytes of header (ending with the `pn_len`-byte packet number) followed by
// `payload_len` plaintext bytes and at least kTagLen spare bytes. Returns
// the protected packet length.
Result<size_t> protect_packet(MutBytes pkt, size_t header_len, size_t pn_len, uint64_t pn, size_t payload_len,
                              const PacketKey& key, const HeaderProtectionKey& hp) noexcept;

Result<std::array<uint8_t, wire::kRetryTagLen>> retry_integrity_tag(uint32_t version, Bytes odcid,
                                                                     Bytes retry_without_tag) noexcept;
// Verifies the trailing tag of a complete Retry packet.
Status verify_retry(uint32_t version, Bytes odcid, Bytes retry_packet) noexcept;
// Writes a Retry packet: `dcid` is the client's SCID, `scid` the server's new
// CID and `odcid` the client's original DCID.
Result<size_t> write_retry(uint32_t version, Bytes dcid, Bytes scid, Bytes odcid, Bytes token,
                           MutBytes out) noexcept;

}  // namespace cq::crypto
