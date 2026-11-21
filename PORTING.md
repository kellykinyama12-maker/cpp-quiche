# Porting log: dart_quiche to cpp-quiche

Reference: `dart-quiche` at `a4599c5` (the same tree is vendored in
`dart-apache/third_party/dart_quiche`). The Dart code is read-only for this
port.

Each entry records an intentional difference from the Dart behavior. Anything
not listed here should match Dart semantics. A mismatch that is not listed is
a bug.

## Wire layer

| Area | dart_quiche | cpp-quiche | Reason |
|---|---|---|---|
| Long header Length | Read later by `Connection.recv` | `parse_header` reads and bounds-checks the Length and sets `pn_offset` | Split coalesced datagrams without copying; reject truncated packets early |
| Unknown-version CIDs | Any length up to 255 | Up to 20 bytes; longer is `InvalidVersion` | CIDs are stored inline. Version negotiation still works because `write_version_negotiation` takes raw spans |
| Version Negotiation list | Partial trailing version fails with `BufferTooShort` | Same rejection, reported as `InvalidPacket` | Malformed packet rather than a short read |
| `RangeSet` | Unbounded | Bounded capacity, evicts the smallest ranges | DoS resistance; matches Rust quiche |
| CONNECTION_CLOSE (0x1c) in 0-RTT | Rejected | Accepted | RFC 9000 section 12.4, table 3 |
| Frames in Retry/VN packet types | Initial rules apply (ACK, CRYPTO, 0x1c accepted) | No frames allowed | These packets carry no frames |
| MAX_STREAMS / STREAMS_BLOCKED | No limit check | Value > 2^60 is `InvalidFrame` | RFC 9000 sections 19.11 and 19.14 |
| NEW_CONNECTION_ID | No ordering check | `retire_prior_to > seq` is `InvalidFrame` | RFC 9000 section 19.15 |
| CRYPTO | No bound | `offset + len > 2^62 - 1` is `InvalidFrame` | RFC 9000 section 19.6 |
| ACK parse | Builds a `RangeSet` | Keeps encoded ranges as a span; `Ack::ranges()` decodes on demand; range count is bounded by the remaining bytes | No allocation on parse; no peer-controlled loop length |
| Frame payloads | Copied into `Uint8List` | Spans that alias the packet buffer | Zero-copy |
| Transport param CIDs | Any length | Over 20 bytes is `InvalidTransportParam` | RFC 9000 section 18.2 |
| `stateless_reset_token` | 16 bytes or more; extra bytes ignored | Exactly 16 bytes | RFC 9000 section 18.2 |
| Integer transport params | Trailing bytes ignored | Trailing bytes are `InvalidTransportParam` | Strict TLV |
| `disable_active_migration` | Any value accepted | Must be empty | RFC 9000 section 18.2 |
| Unknown transport params | Optionally stored (`trackUnknownCapacity`) | Ignored (duplicates still rejected) | Not yet needed; add when an API consumer exists |

## Crypto

| Area | dart_quiche | cpp-quiche | Reason |
|---|---|---|---|
| Primitives | Dart `pointycastle` and `crypto` packages | AWS-LC through `cq/crypto/crypto.h` | Vetted, constant-time, assembly-accelerated |
| Secrets | GC-managed lists | `Secret`/`KeyMaterial` are zeroized on destruction | Key hygiene |
| Retry tag compare | Constant-time XOR loop | `CRYPTO_memcmp` | Same property, provider primitive |
| ServerHello random | Built from `DateTime.now()` (defect D1) | `crypto::random_bytes`; tests can inject a `RandomSource` | Security fix; the Dart defect is reported, not changed here |
| Signatures, X.509 | `pointycastle`, own DER parser (`cert_utils.dart`) | AWS-LC EVP and X509 (`cq/crypto/signature.h`) | Vetted parsing and constant-time signing |

## TLS 1.3 (`cq/tls/`)

| Area | dart_quiche | cpp-quiche | Reason |
|---|---|---|---|
| CRYPTO reassembly | Parses whatever bytes are contiguous into a 4096-byte scratch buffer (D6) | `HandshakeReader` yields only complete messages; bounded buffer gives `CryptoBufferExceeded` | RFC 9000 sections 7.5 and 19.6 |
| Server cipher suites | 0x1301 only (`buildServerHelloFromClientHello`) | 0x1301, 0x1302, 0x1303 in configurable server preference order | The client side already supported all three |
| ALPN | Server echoes its configured protocol; client does not enforce (D7) | Server selects by its preference; no overlap or a missing extension is `no_application_protocol`; client rejects an unoffered or missing protocol | RFC 9001 section 8.1, RFC 7301 |
| Missing `quic_transport_parameters` | Ignored (null check) | `missing_extension` on both sides | RFC 9001 section 8.2 |
| Non-empty `legacy_session_id` | Accepted; ServerHello echoes empty | `illegal_parameter` | RFC 9001 section 8.4 (the RFC suggests PROTOCOL_VIOLATION; an alert keeps the session API alert-only) |
| No X25519 key share | `StateError` | `handshake_failure` (HelloRetryRequest not implemented; same as Dart) | HRR deferred |
| Application secrets | Installed first from a placeholder transcript, then re-derived (D8) | Derived once, after the server Finished | RFC 8446 section 7.1 |
| Messages across a key change | Not checked | `unexpected_message` | RFC 8446 section 5.1 |
| Errors | `StateError`/`FormatException` | `Error::TlsAlert` plus `Session::alert()`, sent as CRYPTO_ERROR 0x100 + alert | RFC 9001 section 4.8 |
| Client certificate checks | Built in: CertificateVerify, hostname, validity, optional `TrustStore` chain | CertificateVerify built in; chain, hostname and validity go through a mandatory `CertificateVerifier` callback | No silent default trust policy; built-in WebPKI validation is planned |
| Debug output | `print` of the certificate hash per handshake (D3) | None | Hot path, information leak |

Not yet ported in TLS: PSK resumption and 0-RTT (`resumption.dart`,
`ticket_store.dart`), issuing NewSessionTicket (the client accepts and
ignores tickets), HelloRetryRequest, secp256r1 key exchange, client
authentication, and built-in chain validation.

## Connection packet skeleton (Q7, partial)

The initial server-side `cq::Connection` slice handles coalesced Initial and
Handshake packets, packet-number tracking, CRYPTO frame delivery, and
immediate ACK-only replies. Initial datagrams below 1200 bytes are rejected.
0-RTT, short-header packets, stream frames, recovery, anti-amplification,
Retry, migration, and client connections are not implemented yet; unsupported
packet types or frames return an explicit error.

## Not yet ported

The rest of the connection state machine, recovery, congestion control,
streams and flow control, path validation, HTTP/3, and QPACK. See doc 24
phases Q5-Q10.
