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

## Connection (Q7, partial)

`cq::Connection` is server-side. It handles coalesced Initial and Handshake
packets, then 1-RTT packets with streams and flow control.

| Area | dart_quiche | cpp-quiche | Reason |
|---|---|---|---|
| Stream table | Private `Map<int, Stream>` (D9) | `StreamMap` with limits, initiator rule and collected IDs | RFC 9000 sections 2.1, 4.6 |
| Frames for a collected stream | Recreate the stream (D9) | Ignored | Late retransmissions are normal |
| Connection receive limit | Not checked (D10) | Sum of highest received offsets is checked against MAX_DATA; `FLOW_CONTROL_ERROR` past it | RFC 9000 section 4.1 |
| Connection send credit | Every emitted byte counted, retransmissions too (D11) | Only growth of each stream's highest sent offset | RFC 9000 section 4.1 |
| Frames for a stream that cannot exist | Accepted | `STREAM_STATE_ERROR`: STREAM/RESET_STREAM on our uni stream, STOP_SENDING/MAX_STREAM_DATA on the peer's uni stream, any frame for a server stream never opened | RFC 9000 sections 19.4-19.10 |
| Stream collection | When both halves are done | Also waits until the application saw the FIN or reset, and any queued RESET_STREAM/STOP_SENDING was sent | The application must observe the end of every stream |
| Lost control frames | Only lost CRYPTO and STREAM data are requeued (`send`, loss loop) | HANDSHAKE_DONE, MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS, RESET_STREAM and STOP_SENDING are requeued by `on_packet_lost`, with current values | RFC 9000 section 13.3 |
| HANDSHAKE_DONE, NEW_TOKEN from a client | HANDSHAKE_DONE ignored by the server; NEW_TOKEN stored whatever the role | `PROTOCOL_VIOLATION` | RFC 9000 sections 19.7, 19.20 |
| NEW_CONNECTION_ID | Stored; RETIRE_CONNECTION_ID queued for `retire_prior_to` | Ignored; only the handshake CID is used | CID rotation lands with migration |
| Datagram size | Up to `maxSendUdpPayload` (1500) with PMTU discovery | 1200 bytes by default; with `enable_pmtud(ceiling)`, DPLPMTUD (RFC 8899) probes {ceiling, 1452, 1400, 1280} with PING+PADDING packets once the handshake is confirmed, never above the peer's `max_udp_payload_size` | Probe losses are not congestion signals; three or more consecutive PTOs fall back to 1200 (black hole) |
| 1-RTT frame errors | Exceptions | Frames are applied as parsed; any error is a connection error | Error recovery is not needed after a fatal error |
| TLS integration | `TlsServerDriver.poll` over the connection | `Connection::accept()` owns a `TlsServer`; CRYPTO data is handed to TLS packet by packet, so 1-RTT data coalesced behind the client Finished sees the completed handshake | Ordering within a datagram |
| Server CRYPTO send | Per-epoch `SendBuf` CRYPTO streams | Same, retransmitted from Recovery losses and PTO probes | |
| Initial padding | `padTo1200` helper | The server's ack-eliciting Initial packet is padded itself, so the Handshake flight goes in the next datagram | Simple and correct (RFC 9000 section 14.1); one extra datagram per handshake |
| Anti-amplification | Checked before building a packet (D17) | Datagram size capped at the remaining 3x allowance | RFC 9000 section 8.1 |
| Connection-ID transport parameters | Not checked (D18) | Client `initial_source_connection_id` must match its Initial SCID, else `TRANSPORT_PARAMETER_ERROR` | RFC 9000 section 7.3 |
| Key discard | Initial at handshake completion, Handshake never, recovery not told (D19) | Initial on the first Handshake packet, Handshake on confirmation, both through `Recovery::discard_space` | RFC 9001 section 4.9 |
| Client Initial DCID | Original DCID | Original DCID or the server's SCID (the client switches after the server's first Initial) | RFC 9000 section 7.2 |
| Trailing data in a datagram | Each remainder is tried as a packet; decrypt failures skipped | After the first valid packet, data with a fixed bit of 0, an unparsable header or another CID is ignored (aioquic pads Initial datagrams with zeros after the packet) | RFC 9000 sections 12.2 and 17.2 |
| 1-RTT before the client Finished | Processed (D20) | Dropped until the handshake completes; the client retransmits. A 1-RTT packet coalesced after the Handshake packet carrying the Finished is processed, since packets in a datagram are handled in order (Chromium sends its first request that way) | RFC 9001 section 5.7, RFC 9000 section 12.2 |
| Fatal errors | Exceptions; `close()` queues one CONNECTION_CLOSE at the highest keyed epoch, then drains | Frame, TLS and transport-parameter errors queue CONNECTION_CLOSE at the highest level the peer can read (TLS alerts as `0x100 + alert`); after it is sent `recv` returns `Done` | RFC 9000 section 10.2 |
| Packet checks after decryption | None (D24) | Nonzero reserved bits, a packet with no frames, an ACK of an unsent packet and any RETIRE_CONNECTION_ID (only sequence 0 is issued) are PROTOCOL_VIOLATION | RFC 9000 sections 12.4, 13.1, 17.2, 17.3.1, 19.16 |
| 1-RTT CRYPTO data | Scanned for NewSessionTicket; other messages skipped (D25) | Handed to TLS; the server rejects every post-handshake message with unexpected_message | RFC 9001 section 6 |

Initial datagrams below 1200 bytes are rejected. `Connection::server()` (no
TLS) leaves key lifetimes and address validation to the caller, for tests.
Not implemented yet: key update, 0-RTT, Retry, migration, idle timeout,
closing-state retransmission and client connections.

## Recovery and congestion control (`cq/recovery/`, Q6)

| Area | dart_quiche | cpp-quiche | Reason |
|---|---|---|---|
| Congestion window | Computed, never enforced (D14) | Each 1-RTT packet is limited to `cwnd_available()`; ACK-only when full; probes exempt | RFC 9002 section 7 |
| ACK Delay | Raw field value (D15) | Scaled by the peer's `ack_delay_exponent` | RFC 9000 section 19.3 |
| Clock | `DateTime.now()` (D16) | Caller-supplied `steady_clock` times | Monotonic, testable |
| Application PTO | Armed once 1-RTT keys exist | Armed only after the handshake is confirmed | RFC 9002 section 6.2.1 |
| Anti-deadlock PTO with nothing in flight | When the peer has not verified our address | Never (server only; the client always validates the server) | RFC 9002 section 6.2.2.1 |
| Slow-start growth | `maxDatagramSize` per acknowledged packet | Bytes acknowledged | RFC 9002 section 7.3.1 |
| App-limited | `bytesInFlight + sent < cwnd` after each packet | Less than one datagram of room left counts as window-limited | A burst ending a few bytes short of the window still grows it |
| Tracked packets | All packets, including ACK-only, kept until an RTT after ack/loss | Ack-eliciting packets only, dropped when acked or lost | No spurious-loss detection yet |
| Spurious-loss adaptation | Packet threshold up to 20, time threshold 5/4 on reordering | Fixed 3 packets and 9/8 RTT | Not ported yet |
| min_rtt | Windowed minimum over 300 s | Minimum over the connection | Allowed by RFC 9002 section 5.2 |
| Congestion controllers | Reno, CUBIC, HyStart++, PRR, BBR2, pacer | NewReno only | CUBIC, pacing and BBR are later work |
| Persistent congestion | Not implemented | Not implemented | RFC 9002 section 7.6, both pending |

## Streams and flow control (`cq/stream/`, Q5)

| Area | dart_quiche | cpp-quiche | Reason |
|---|---|---|---|
| Receive storage | `SplayTreeMap` of per-frame `RangeBuf` chunks, split on overlap | One contiguous buffer from the read offset plus a `RangeSet` of received ranges; only gaps are copied | Fewer allocations; overlap handling is a range lookup |
| Receive fragments | Unbounded | At most 1024 disjoint ranges past the read offset, then `ExcessiveLoad` | A peer sending every other byte cannot grow the chunk tree without bound |
| Receive after reset | Zero-length FIN buffer queued; `emit` throws `streamReset` | `read` returns `StreamReset` once, then `Done`; RESET_STREAM past the stream limit is `FlowControl` | Same signal, no buffered sentinel; the Dart code did not check the limit on reset |
| Send storage | List of up to 4096-byte `RangeBuf` chunks with per-chunk emit cursors | One buffer from the acknowledged offset; lost ranges in a `RangeSet` | Retransmission marks a range instead of rewinding chunk cursors |
| Retransmission | Rewinds cursors over the whole range | Marks only bytes not acknowledged since the frame was sent | Avoids resending data acked by a later ACK |
| FIN delivery | Implied by the offset of the last emitted byte | Tracked separately (sent, acked); a lost FIN-only frame is resent | Fixes D12; the stream completes only once the FIN is acknowledged |
| Write after a truncated FIN | `write` returns bytes accepted and drops the FIN | Same | Matches Dart and Rust quiche |
| Stream table | `StreamMap` exists but the connection uses its own map (D9, D13) | `StreamMap` is the only table; limits, initiator rule and collected IDs enforced | RFC 9000 sections 2.1 and 4.6 |
| Collected IDs | `HashSet<int>` (unbounded) | `RangeSet` per stream type, merged as streams finish | Bounded memory for long connections |
| Peer stream credit | Refilled from the highest ID seen (`connection.dart`) | Grows by one per collected peer stream (`StreamMap` semantics) | Bounds concurrency, not just total streams |
| Scheduling | Sorted ID list per packet, priorities ignored (D13) | Ordered sets by urgency, then non-incremental by ID, then incremental round-robin | RFC 9218 priorities; O(log n) per change |
| MAX_DATA next value | `consumed + window` | Never lower than the current limit, capped at 2^62-1 | A shrinking window must not lower an advertised limit |

## HTTP/3 and QPACK (`cq/h3/`, Q8)

| Area | dart_quiche | cpp-quiche | Reason |
|---|---|---|---|
| QPACK dynamic table, decoding requests | Mirror table; Insert Count Increments only; blocked sections fail (BLOCKED_STREAMS 0 advertised); MaxEntries from the current capacity (D27) | Advertises 4096 bytes and 16 blocked streams when the client allows our encoder and decoder streams. Split instructions are buffered. Blocked sections wait unread (their data stays in flow control). Section Acknowledgment, Stream Cancellation and Insert Count Increment are sent | RFC 9204 sections 2.2, 4.3, 4.4 |
| QPACK dynamic table, encoding responses | Inserts after two uses, evicts freely, ignores BLOCKED_STREAMS and acknowledgments (D27) | Inserts a field the second time it is used, except volatile or sensitive names (`content-length`, `date`, `set-cookie`, ...) and entries over a quarter of the table. Evicts only acknowledged, unreferenced entries, keeps a draining index (Duplicate for busy old entries), blocks at most the peer's BLOCKED_STREAMS, MaxEntries from SETTINGS. Table is the smaller of 4096 bytes and the client's limit | RFC 9204 section 2.1 |
| Huffman decoding | 5,000-line generated nibble state machine | Code table from the same source (`tools/gen_h3_tables.py`), decoded per code length | Small table; checked against RFC 7541 Appendix C |
| Prefix integers | Unbounded continuation loop | At most 62 bits | Malformed input cannot shift past 64 bits |
| Stream and frame rules | Not enforced (D21) | RFC 9114 and RFC 9204 connection errors | Protocol correctness |
| Request validation | None (D22) | Pseudo-header, case and connection-specific rules; http and https need a non-empty `:authority` or `Host`; H3_MESSAGE_ERROR / H3_REQUEST_INCOMPLETE stream errors | RFC 9114 sections 4.1.2-4.3 |
| Stream reading | Eager, 128 KiB per stream per poll (D23) | Frame headers and HEADERS only; bodies through `recv_body` | Flow control stays meaningful |
| Header size limit | 1 MiB, not advertised | `SETTINGS_MAX_FIELD_SECTION_SIZE` (64 KiB default), advertised; larger HEADERS reset with H3_EXCESSIVE_LOAD | RFC 9114 section 4.2.2 |
| Response body | Each `sendData` frames and buffers the whole chunk | `send_body` accepts what stream credit allows, as one DATA frame | Back-pressure (doc 23) |
| Unknown uni stream types | Buffered | STOP_SENDING with H3_STREAM_CREATION_ERROR, data discarded | RFC 9114 section 6.2 |
| GOAWAY, MAX_PUSH_ID, CANCEL_PUSH from a client | Surfaced as events, unvalidated (D26) | Exactly one varint (else H3_FRAME_ERROR); MAX_PUSH_ID may not decrease, GOAWAY may not increase, CANCEL_PUSH must be within MAX_PUSH_ID (else H3_ID_ERROR); no push is sent; the first GOAWAY is a `GoAway` event | RFC 9114 sections 5.2, 7.1, 7.2.3, 7.2.7 |
| Server GOAWAY and shutdown | `sendGoAway(id)` writes the frame only (D28) | `goaway()` validates and records the ID (default: the first stream not received). Later requests are reset with H3_REQUEST_REJECTED once the GOAWAY is acknowledged. `drained()` waits for the GOAWAY, every request below the ID and their responses to be acknowledged; `close()` sends H3_NO_ERROR. `cq_server` closes drained connections 500 ms later, since Chromium drops unconsumed responses on close | RFC 9114 section 5.2 |
| QPACK decoder stream | Parsed and dropped (D26, D27) | Section Acknowledgment, Stream Cancellation and Insert Count Increment checked against the encoder's state; anything invalid is QPACK_DECODER_STREAM_ERROR | RFC 9204 section 4.4 |
| PRIORITY_UPDATE, extended CONNECT, HTTP datagrams, WebTransport | Surfaced as events; extended CONNECT, datagrams and WebTransport supported | PRIORITY_UPDATE ignored; the rest not yet | Q9 and later |

## Not yet ported

The rest of the connection state machine (see above), CUBIC/BBR and pacing,
path validation, and WebTransport. See doc 24 phases Q7-Q10.
