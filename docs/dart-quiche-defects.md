# Defects found in dart_quiche during the C++ port

These defects were found while reading `dart-quiche` (commit `a4599c5`, the
HEAD of the standalone repository beside dart-apache) to port it to
`cpp-quiche`. The copy vendored in dart-apache (`third_party/dart_quiche`,
from dart-apache commit `0ba3d5d`) has a byte-identical `lib/`, so the line
numbers apply to it too. The port does not modify Dart code; the defects
were later fixed in dart-quiche itself (see [Fix status](#fix-status)). Each
entry gives the location, the evidence, the impact, a
suggested fix, and how `cpp-quiche` handles it. Wording reviewed against the
RFCs by the dart_quiche maintainers
([reply](../../dart-apache/docs/dart-quiche-defects-reply.md),
[response](dart-quiche-defects-response.md)).

Intentional behavior differences that are not defects are listed in
[PORTING.md](../PORTING.md).

| # | Severity | Area | Summary |
|---|---|---|---|
| D1 | High | TLS | ServerHello random comes from the clock, not a CSPRNG |
| D2 | Low | TLS | A second, unused ServerHello is built with a different random and cipher suite |
| D3 | Low | TLS | Library code prints certificate hashes on every handshake |
| D4 | Low | Frames | CONNECTION_CLOSE (0x1c) is rejected in 0-RTT packets |
| D5 | Latent | Frames | Retry and Version Negotiation packet types fall through to the Initial frame rules |
| D6 | Medium | TLS driver | A ClientHello split across Initial packets is parsed before it is complete |
| D7 | Medium | TLS | The server does not negotiate ALPN; it echoes its configured protocol |
| D8 | Latent | TLS driver | 1-RTT keys are first installed from a placeholder transcript |
| D9 | High | Connection | Peer stream limits are not enforced, and collected streams are recreated by late frames |
| D10 | High | Connection | The connection-level receive limit (MAX_DATA) is never checked |
| D11 | Medium | Connection | Retransmitted bytes are charged against the connection send credit again |
| D12 | Medium | Streams | A FIN-only write on an idle or fully acknowledged stream is never sent |
| D13 | Low | Connection | The stream scheduler sorts every stream per packet and ignores priorities |
| D14 | High | Recovery | The congestion window is computed but never limits sending |
| D15 | Medium | Recovery | ACK Delay is used raw, ignoring `ack_delay_exponent` |
| D16 | Low | Recovery | RTT and loss timers use the wall clock (`DateTime.now()`) |
| D17 | Low | Connection | The anti-amplification check can be overrun by one datagram |
| D18 | Medium | Connection | Connection-ID transport parameters are never validated |
| D19 | Medium | Connection | Initial keys are discarded late, Handshake keys never, and recovery is not told |
| D20 | Medium | Connection | The server processes 1-RTT packets before the client Finished is verified |
| D21 | Medium | HTTP/3 | Stream and frame rules of RFC 9114 are not enforced |
| D22 | Medium | HTTP/3 | Request headers are not validated (pseudo-headers, case, connection-specific fields) |
| D23 | Medium | HTTP/3 | Stream data is read eagerly, so flow control no longer limits buffered bodies |
| D24 | Low | Connection | Reserved header bits, empty packets, ACKs of unsent packets and RETIRE_CONNECTION_ID are not checked |
| D25 | Medium | TLS driver | A TLS KeyUpdate (or any post-handshake message) in 1-RTT is skipped instead of failing the connection |
| D26 | Low | HTTP/3 | Push-ID frames and QPACK decoder-stream instructions are not validated |
| D27 | High | QPACK | The dynamic table breaks RFC 9204 synchronization: unsafe eviction, ignored blocked-stream limit, wrong MaxEntries, no acknowledgments, split instructions fail |
| D28 | Medium | HTTP/3 | `sendGoAway` does not stop the server processing requests at or above the GOAWAY ID |
| D29 | Medium | HTTP/3 | Control and QPACK streams are not prioritized, so responses overtake SETTINGS and the inserts they reference |

## Fix status

All 29 are fixed in dart-quiche on branch `fix/cpp-port-defects`, each
with regression tests that fail without the fix (706 tests pass). The
vendored copies (dart-apache `0a3f14a`, the dart-apache-prefix worktree and
moqt_dart) are synced to dart-quiche `f3ff6fe`.

| # | Commits |
|---|---|
| D1 | `909b4e8` |
| D2, D3, D4, D5 | `48d8166` |
| D6, D7 | `5a44909` |
| D8 | `4b1be49` |
| D9 | `2ba2fba`, `c30aa27`, `eb5a70f`, `4e293d2` |
| D10 | `e60fd0f`, `a891fc0`, `4d4fe28`, `eb5a70f` |
| D11 | `7f7b94c`, `58466b0` |
| D12 | `a20b3ac` |
| D13 | `2866f68` (urgency), `d5b6b60` (incremental flag, flushable-only ordering) |
| D14 | `7f7b94c`, `28156fd` |
| D15 | `f7278f8` |
| D16 | `63d45e6` (`quicNow()`: embedders should compare deadlines with it) |
| D17 | `56c9767` |
| D18 | `8bb8d3e` |
| D19 | `7cb6028` |
| D20 | `cc5860c`, `b6e3b24` (HANDSHAKE_DONE after the client Finished) |
| D21, D22, D23 | `c581c47`, `b6e3b24` (interim responses, frames larger than the read cap) |
| D24 | `a24315c` |
| D25 | `ede3a90` |
| D26 | `29259dd` |
| D27 | `f06519a`, `b96d7a0`, `8038246`, `f5f1186`, `643b78d`, `6e9535f`, `fa2e364` |
| D28 | `253e909` |
| D29 | `2866f68` |

Found while fixing:

- **Client Initials were not padded** (RFC 9000 section 14.1); embedders
  padded datagrams themselves. Once D17 stopped the overrun, an unpadded
  Initial no longer bought a whole server flight. `Connection` now pads
  ack-eliciting client Initial packets (`56c9767`).
- **A retired peer CID stayed in use.** After `retire_prior_to` or
  `retirePeerConnectionId`, the client kept sending to the retired CID,
  including the packet carrying RETIRE_CONNECTION_ID (sections 5.1.2,
  19.16). Fixed with D24 (`a24315c`).
- **The private key was printed.** Certificate generation wrote the
  private key PEM to stdout, along with other output D3 did not list.
  Every print outside demo `main()` functions was removed (`48d8166`).
- **Not fixed:** `H3Connection.sendRequest` and `sendResponse` write only
  as much of `body` as the stream's flow-control window allows (256 KiB
  by default) and silently drop the rest. Callers must write larger bodies
  with `streamSend` as credit arrives.

## D1. ServerHello random comes from the clock

**Location:** `lib/src/_pdq/handshake/server_hello.dart`, function
`buildServerHelloFromClientHello`, lines 267-270.

```dart
final serverRandom = Uint8List(32);
for (int i = 0; i < 32; i++) {
  serverRandom[i] = DateTime.now().microsecondsSinceEpoch >> (i % 8);
}
```

**Evidence that it reaches the wire:** `lib/src/tls_driver.dart:131` calls
`tls.acceptClientHello(chBytes)`, which calls
`buildServerHelloFromClientHello` (`lib/src/tls_handshake.dart:185`). The
returned `sh.bytes` are written to the Initial crypto stream
(`tls_driver.dart:133-137`) and used in the handshake transcript.

**Impact:**
- RFC 8446 section 4.1.3 and Appendix C.1 require the random to come from a
  secure random number generator.
- The value is a handful of shifted copies of one timestamp; the pattern
  repeats every 8 bytes. An observer can predict it to within a few bits.
- Session keys stay secret because they come from the ephemeral X25519
  exchange. However, the random's uniqueness and unpredictability guarantees
  are lost.

**Suggested fix:** fill the random from `Random.secure()`, or accept an
injected RNG so tests stay deterministic.

**cpp-quiche:** the ServerHello random must come from `cq::crypto::random_bytes`.
This will be covered by a test in Q3.

## D2. A second ServerHello is built and never sent

**Location:** `lib/src/_pdq/handshake/tls_server_builder.dart`, function
`buildServerHandshakeArtifacts`, lines 539-545. It is called from
`TlsServerHandshake.buildHandshakeFlight` (`lib/src/tls_handshake.dart:195-229`).

`buildHandshakeFlight` generates a fresh `Random.secure()` value and passes it
on. `buildServerHandshakeArtifacts` uses it to build a new ServerHello with a
hard-coded `tlsAes128GcmSha256` cipher suite and stores it in
`ServerHandshakeArtifacts.serverHello`. Nothing reads that field; the driver
sends the D1 ServerHello instead.

**Impact:** no wire effect. The doc comment "`[serverRandom]` defaults to a
fresh 32-byte secure random value" is misleading, because that random never
reaches the peer. The hard-coded cipher suite could disagree with the
negotiated one if the field is ever used.

**Suggested fix:** delete the second ServerHello and the `serverRandom`
parameter, or reuse the ServerHello that is actually sent.

**cpp-quiche:** each handshake builds exactly one ServerHello.

## D3. Certificate hashes printed on every handshake

**Location:** `lib/src/_pdq/handshake/tls_server_builder.dart`, lines 568-573
(two `print` calls in `buildServerHandshakeArtifacts`).

**Impact:** each server handshake writes two lines to stdout. This adds
synchronous I/O and log noise on the handshake hot path, and the output cannot
be turned off.

**Suggested fix:** remove the calls, or route them through the qlog/logging
hooks.

**cpp-quiche:** the library has no stdout output; diagnostics will go through
qlog.

## D4. CONNECTION_CLOSE (0x1c) rejected in 0-RTT

**Location:** `lib/src/frame.dart`, `_isAllowedInPacket` (line 218), called from
the frame parser at line 208.

The 0-RTT branch returns `false` for `ConnectionCloseFrame`, which is the
transport variant (0x1c). `ApplicationCloseFrame` (0x1d) is a separate class
and is accepted.

**Impact:** RFC 9000 section 12.4 and Table 3 allow 0x1c in every packet
number space, including 0-RTT. A client that closes with a transport error in
0-RTT gets a protocol violation instead.

**Suggested fix:** remove `ConnectionCloseFrame` from the 0-RTT deny list.

**cpp-quiche:** follows Table 3 (`frame_allowed_in` in `src/wire/frame.cpp`).

## D5. Retry and Version Negotiation use the Initial frame rules

**Location:** `lib/src/frame.dart`, `_isAllowedInPacket`.

Any packet type other than 0-RTT and short header accepts ACK, CRYPTO, and
CONNECTION_CLOSE frames. This includes Retry and Version Negotiation, which
carry no frames.

**Impact:** latent. The current receive path does not parse frames from those
packet types, but a future caller could.

**Suggested fix:** return `false` for `PacketType.retry` and
`PacketType.versionNegotiation`.

**cpp-quiche:** no frames are allowed in those packet types.

## D6. A ClientHello split across Initial packets is parsed early

**Location:** `lib/src/tls_driver.dart`, `TlsServerDriver.poll`, lines 121-131.
The client Finished path at lines 241-251 has the same pattern.

The driver calls `recv.ready()`, which is true as soon as any contiguous bytes
are available (`recv_buf.dart:53-56`). It then emits at most 4096 bytes into a
scratch buffer and parses the result as a complete ClientHello. Nothing checks
the 24-bit handshake length against the number of bytes received.

**Impact:** a ClientHello larger than one Initial packet (about 1200 bytes)
can be split across packets. Current Chrome and Firefox builds do this
because they offer an `X25519MLKEM768` key share. If the first packet arrives
alone, the driver parses a truncated message and throws. The bytes it already
emitted are consumed, so the handshake cannot recover. A ClientHello over
4096 bytes always fails.

**Suggested fix:** buffer CRYPTO bytes per epoch, and only parse a handshake
message once its 4-byte header and full body are available.

**cpp-quiche:** `tls::HandshakeReader` reassembles complete messages and
enforces a per-message size limit before parsing.

## D7. ALPN is not negotiated

**Location:** `lib/src/tls_driver.dart`, `TlsServerDriver.alpn` (documented at
lines 63-68). It is passed unchanged to `buildHandshakeFlight`.

The server places its configured protocol in EncryptedExtensions whether or
not the client offered it, and accepts a ClientHello with no ALPN extension.

**Impact:** RFC 7301 section 3.2 requires a `no_application_protocol` alert
when there is no overlap. RFC 9001 section 8.1 makes ALPN mandatory for QUIC.
A client that offered only `h3-29` would be told it got `h3`.

**Suggested fix:** select the first server-preferred protocol present in the
client's list; otherwise fail with TLS alert 120 (QUIC error `0x0178`).

**cpp-quiche:** the server selects from its preference list and fails the
handshake with `no_application_protocol` when nothing matches.

## D8. 1-RTT keys installed from a placeholder transcript

**Location:** `lib/src/tls_driver.dart`, lines 151-162.

After the ServerHello, the driver derives application secrets with the
ServerHello transcript standing in for the server-Finished transcript,
installs them, and runs `processBufferedPackets()`. The correct keys are
installed later, at lines 215-228.

**Impact:** latent. A client cannot send 1-RTT data before it sees the server
Finished, and the server does not send 1-RTT data in that window. Any 1-RTT
packet processed in between would fail to decrypt. The wrong-key window is a
hazard for future changes.

**Suggested fix:** derive and install application keys only after the server
Finished is built.

**cpp-quiche:** application secrets are derived once, from the transcript
through the server Finished.

## D9. Stream limits are not enforced; collected streams come back

**Location:** `lib/src/connection.dart`, `_getOrCreateStream` (lines
1727-1770), called for every inbound STREAM and RESET_STREAM frame (lines
815-827). `_collectCompletedStreams` (lines 1781-1792) and the MAX_STREAMS
refill in `send` (lines 1162-1169).

`StreamMap` in `stream.dart` implements `streamLimit` checks and a
collected-ID set, but nothing constructs it. The connection keeps its own
`Map<int, Stream>`, which:

- creates a stream for any ID the peer names, without comparing it to the
  advertised `initial_max_streams_*` / MAX_STREAMS value;
- does not check that a peer-referenced stream is one the peer may open
  (a client can send STREAM frames for server-initiated IDs);
- refills MAX_STREAMS from the highest ID seen (`_peerBidiOpened + 128`),
  not from streams that have finished;
- forgets collected streams entirely, so a late or retransmitted frame for a
  finished stream creates a fresh one.

**Impact:** RFC 9000 sections 4.6 and 19.8 require STREAM_LIMIT_ERROR and
STREAM_STATE_ERROR. A peer can open an unbounded number of concurrent
streams, each with a 16 MiB receive window, which is a memory exhaustion
vector. A recreated stream can deliver duplicate data to the application as
a new request.

**Suggested fix:** route stream creation through `StreamMap.getOrCreate` and
`StreamMap.collect`, and grant MAX_STREAMS credit from collection.

**cpp-quiche:** `stream::StreamMap` enforces both limits and the initiator
rule, and keeps collected IDs as ranges per stream type so they are never
recreated. Credit grows by one per collected peer stream.

## D10. Connection receive limit not enforced

**Location:** `lib/src/connection.dart`. `_localFc` (lines 129-133) is only
fed by `streamRecv` (line 1899) and read by the MAX_DATA update in `send`
(lines 1154-1158). Inbound STREAM data (line 816) is never compared with
`_localFc.maxData`.

**Impact:** RFC 9000 section 4.1 requires FLOW_CONTROL_ERROR when the sum
of the highest offsets received on all streams exceeds MAX_DATA. Together
with D9, a peer can make the server buffer up to 16 MiB per stream on any
number of streams.

**Suggested fix:** sum the growth of each stream's highest received offset
(the `maxDataDelta` RecvBuf already computes for resets) and close with
FLOW_CONTROL_ERROR past the limit.

**cpp-quiche:** `Connection::charge_rx` adds each stream's growth in highest
received offset and fails with `FlowControl` past MAX_DATA. Data discarded after
STOP_SENDING and the unread part of a reset stream return their credit.

## D11. Retransmissions consume connection send credit again

**Location:** `lib/src/connection.dart`, `_sentTotal` (lines 117-123,
incremented at line 1260 for every emitted STREAM frame).

The comment on `_sentTotal` notes that retransmitted offsets are counted
again. RFC 9000 section 4.1 counts the highest offset sent on each stream,
not bytes on the wire.

**Impact:** on a lossy path each retransmission lowers the remaining
connection credit. Once `_sentTotal` reaches the peer's MAX_DATA the sender
stops even though the peer considers credit available, and the peer has no
reason to send more. The connection can stall until the peer's own
heuristic raises MAX_DATA.

**Suggested fix:** charge only growth past each stream's highest sent
offset.

**cpp-quiche:** the connection charges only growth of `SendBuf::emit_off()`;
retransmissions do not move it and are sent even when credit is used up.
Covered by the "only new bytes against the peer's MAX_DATA (D11)" test.

## D12. FIN-only write lost on an idle stream

**Location:** `lib/src/send_buf.dart`, `SendBuf.write`, lines 118-120.

```dart
if (ackOff() >= maxOffWanted) {
  return data.length; // Treat as a successful no-op write.
}
```

For `write(empty, fin: true)` on a fresh stream, or after everything written
has been acknowledged, `ackOff() == _off == maxOffWanted`. The method
returns before adding the zero-length FIN buffer at lines 122-128.
`_finOff` is set, but `Stream.isFlushable()` requires a non-empty `_data`, so
the stream is never scheduled and the FIN is never sent.

**Impact:** a stream closed with an empty FIN after its data was
acknowledged never completes on the peer. HTTP/3 request bodies are not
affected (`_writeData` always frames a DATA header), but raw stream users
are: `WebTransportSession` uni and bidi writes (`webtransport.dart` lines
379 and 403) pass the caller's data straight through.

**Suggested fix:** drop the early return, or skip it when `fin` is set.

**cpp-quiche:** `SendBuf` tracks FIN delivery separately from data
(`fin_sent_`, `fin_acked_`), so a FIN-only write is emitted, retransmitted
if lost, and must be acknowledged before the stream completes. Covered by
the "FIN-only write on an idle stream (D12)" test.

## D13. Scheduler sorts per packet and ignores priority

**Location:** `lib/src/connection.dart`, stage 3 of the packet builder,
lines 1213-1266.

Each `send()` copies and sorts every stream ID (`_streams.keys.toList()
..sort()`) and walks all of them to find flushable ones. The urgency and
incremental flags in `StreamPriorityKey` are never consulted, because the
connection does not use `StreamMap`.

**Impact:** CPU cost per packet is O(n log n) in the number of open streams,
including idle ones. HTTP/3 priorities (RFC 9218) have no effect.

**Suggested fix:** keep a set of flushable streams ordered by priority, as
`StreamMap` already does.

**cpp-quiche:** `StreamMap` keeps readable, writable and flushable sets
ordered by urgency, then non-incremental streams by ID, then incremental
streams round-robin (`rotate_flushable` moves a stream behind its peers
after its turn).

## D14. Congestion window never limits sending

**Location:** `lib/src/connection.dart`, `send` and the packet builder
(lines 1100-1480). `LegacyRecovery.cwndAvailable()` (`legacy_recovery.dart`
line 453) is only called from `path.dart` line 240 to decide whether a PMTU
probe fits.

The connection registers every packet with `recovery.onPacketSent` and feeds
ACKs to `recovery.onAckReceived`, so Reno computes a window, but `send` never
compares bytes in flight with it. The only throttle is the optional token
bucket pacer, which defaults to an unlimited rate (lines 373-382).

**Impact:** RFC 9002 section 7 requires that a sender not exceed the
congestion window. The Dart server sends as fast as flow control allows,
whatever the loss rate: on a congested path it keeps filling queues, and
losses only cause more retransmissions. This is also unfair to other flows.

**Suggested fix:** in `send`, stop adding ack-eliciting frames once
`recovery.bytesInFlight() + packet size > cwnd`, except for PTO probes and
when entering recovery (the two exceptions RFC 9002 section 7 allows), and
keep sending ACK-only packets.

**cpp-quiche:** `Connection::write_application` limits each packet to
`Recovery::cwnd_available()`; when that leaves no useful room it sends
ACK-only packets. PTO probes are always allowed; the optional extra packet
on entering recovery (RFC 9002 section 7.3.2, a MAY) is not used. Covered by
the "no more than the congestion window allows (D14)" test.

## D15. ACK Delay used without the exponent

**Location:** `lib/src/connection.dart` line 2438:

```dart
recovery.onAckReceived(
  peerSentAckRanges: ack.ranges,
  ackDelayUs: ack.ackDelay,
```

`ack.ackDelay` is the raw varint from the frame (`frame.dart` line 984).
RFC 9000 section 19.3 defines it in units of 2^`ack_delay_exponent`
microseconds; the exponent defaults to 3 and is parsed into
`TransportParams.ackDelayExponent`, but never applied.

**Impact:** with the default exponent the peer's ACK delay is read 8 times
too small, so RTT samples are not adjusted for it (RFC 9002 section 5.3).
Smoothed RTT and the PTO come out high by up to the peer's ACK delay,
typically up to 25 ms.

**Suggested fix:** pass `ack.ackDelay << peerParams.ackDelayExponent`.

**cpp-quiche:** `on_application_ack` scales by the peer's exponent. Values
above 20 are invalid (RFC 9000 section 18.2) and are rejected as
TRANSPORT_PARAMETER_ERROR when the transport parameters are parsed
(`src/wire/transport_params.cpp`); the `min(…, 20)` at the ACK is only a
second guard. Covered by the "scales ACK Delay (D15)" test.

## D16. Recovery runs on the wall clock

**Location:** `lib/src/connection.dart`, every recovery call site (for example
lines 1465-1478 and 2436-2442), and `rtt.dart` / `legacy_recovery.dart`,
which take `DateTime` values.

`DateTime.now()` is the wall clock. It can jump forwards or backwards when
the system time is adjusted (NTP steps, manual changes, VM resume).

**Impact:** a backward jump produces zero or negative RTT samples (clamped
by `_satSub`) and delays loss detection; a forward jump fires every PTO and
loss timer at once and declares in-flight packets lost. Tests cannot inject
time, which is the testability issue already noted in doc 24.

**Suggested fix:** use `Stopwatch` or another monotonic source, passed in as a
`now` parameter.

**cpp-quiche:** all times are `std::chrono::steady_clock::time_point` values
passed in by the caller (`recv`, `send`, `on_timeout`), so tests drive time
explicitly.

## D17. Anti-amplification limit overrun by a datagram

**Location:** `lib/src/connection.dart`, `send`, lines 1057-1067.

```dart
if (isServer && !_addressValidated &&
    _bytesSent >= kMaxAmplificationFactor * _bytesReceived) {
  return null;
}
```

The check runs before the packet is built, and the packet is not limited to
the remaining allowance. With 3599 of 3600 allowed bytes sent, the next
datagram can still be a full 1200 bytes.

**Impact:** RFC 9000 section 8.1 says a server MUST NOT send more than three
times the bytes received before the address is validated. The overrun is at
most one datagram per send, so the amplification factor approaches 4 for a
single-Initial attack.

**Suggested fix:** cap the datagram size at `3 * bytesReceived - bytesSent`.

**cpp-quiche:** `Connection::send` limits the datagram to the remaining
allowance. The handshake test checks the bound, and `fuzz_connection_initial`
asserts it after every datagram.

## D18. Connection-ID transport parameters not validated

**Location:** `lib/src/transport_params.dart` parses
`initial_source_connection_id` (line 211) and
`original_destination_connection_id`; `lib/src/tls_driver.dart` and
`connection.dart` never compare them with the connection IDs in the packet
headers. `originalDestinationConnectionId` (connection.dart line 547) is only
a getter.

**Impact:** RFC 9000 section 7.3 requires both endpoints to check that
`initial_source_connection_id` matches the Source Connection ID of the
peer's first Initial, and the client to check `original_destination_connection_id`,
closing with TRANSPORT_PARAMETER_ERROR otherwise. Without the check an
attacker that can inject or modify packets can change connection IDs during
the handshake without detection; this check is what authenticates them.

**Suggested fix:** compare after the handshake completes and close with
`TRANSPORT_PARAMETER_ERROR` (0x08) on mismatch or absence.

**cpp-quiche:** the server checks the client's `initial_source_connection_id`
once TLS completes; covered by the "initial_source_connection_id is wrong"
test. (The client side is not ported yet.)

## D19. Key discard is late and leaves recovery state behind

**Location:** `lib/src/tls_driver.dart` lines 286 and 769 call
`conn.spaces.dropEpochState(Epoch.initial)` (`pkt_num_space_map.dart` lines
31-34) after the client Finished is verified. Nothing drops the Handshake
epoch, and `LegacyRecovery.onPktNumSpaceDiscarded`
(`legacy_recovery.dart` line 419) has no caller.

**Impact:**

- RFC 9001 section 4.9.1: a server MUST discard Initial keys when it first
  processes a Handshake packet. Dart keeps them until the handshake
  completes, so forged Initial packets keep being processed meanwhile.
- RFC 9001 section 4.9.2: Handshake keys are discarded when the handshake is
  confirmed. Dart keeps them for the life of the connection.
- Recovery is never told, so Initial packets still counted in flight stay in
  `bytesInFlight` and keep an Initial PTO armed for a space that can no
  longer send (`send` returns null once `cryptoSeal` is cleared).

**Suggested fix:** drop Initial state on the first Handshake packet, drop
Handshake state on confirmation, and call `onPktNumSpaceDiscarded` each time.

**cpp-quiche:** `discard_initial` runs on the first Handshake packet and
`discard_handshake` at confirmation; both call
`Recovery::discard_space`, and later packets for those spaces are dropped.

## D20. 1-RTT packets processed before the client Finished

**Location:** `lib/src/connection.dart`, `recv`, lines 668-700: a packet is
decrypted whenever `spaces.crypto(epoch).cryptoOpen` is set. The server
installs 1-RTT keys when it builds its own Finished (`tls_driver.dart`
lines 215-228, after the placeholder keys of D8), before the client Finished
arrives, and nothing checks that the handshake is complete.

**Impact:** RFC 9001 section 5.7 says a server MUST NOT process 1-RTT packets
before the handshake completes: until the client Finished is verified the
server has no proof that the client holds the handshake keys or saw the same
transcript. Dart acts on STREAM data from such a client, for example
starting an HTTP/3 request. In cpp-quiche the same mistake surfaced in
interop under 30% loss: with the client Finished lost, aioquic's 1-RTT
request arrived first and was rejected.

**Suggested fix:** buffer or drop 1-RTT packets on the server until the
handshake completes.

**cpp-quiche:** the server drops 1-RTT packets until the handshake completes;
the client retransmits them. Covered by the "1-RTT packets that arrive
before the client Finished" test.

## D21. HTTP/3 stream and frame rules not enforced

**Location:** `lib/src/h3_connection.dart`, `_parseUniStreams` (lines
779-923) and `_parseRequestStreams` (lines 925-1010). No HTTP/3 error code
(`H3Error` in `h3_error.dart`) is ever raised by the connection.

- The first control-stream frame is consumed and `_settingsParsed` is set
  whether or not it is SETTINGS (lines 838-878), so a missing SETTINGS goes
  unnoticed (RFC 9114 section 6.2.1: H3_MISSING_SETTINGS).
- A second SETTINGS, DATA/HEADERS on the control stream, and the reserved
  HTTP/2 frame types are skipped instead of H3_FRAME_UNEXPECTED (section
  7.2.8).
- SETTINGS on a request stream is ignored (line 990) and DATA before HEADERS
  is delivered as a data event (line 988); both are H3_FRAME_UNEXPECTED.
- Duplicate control or QPACK streams, a client push stream, and closing a
  critical stream are not detected (H3_STREAM_CREATION_ERROR,
  H3_CLOSED_CRITICAL_STREAM).
- HTTP/2 setting identifiers are not rejected (H3_SETTINGS_ERROR, a MUST in
  section 7.2.4.1).
- Duplicate setting identifiers are not rejected. Section 7.2.4 forbids
  sending them but only allows (MAY) the receiver to treat them as
  H3_SETTINGS_ERROR; cpp-quiche chooses to.

**Impact:** a peer that violates the protocol keeps a working connection
instead of being closed, and state machines downstream see sequences they
were not designed for (for example body data with no request).

**Suggested fix:** map each of these cases to the RFC 9114 error and close
the connection with it.

**cpp-quiche:** `h3::ServerConnection` closes the connection with the RFC
9114 or RFC 9204 code for each case; covered by the "connection errors
follow RFC 9114 and RFC 9204" test.

## D22. Request headers not validated

**Location:** `lib/src/h3_connection.dart`, `_parseRequestStreams` line
982: decoded headers are delivered as they are.

**Impact:** RFC 9114 section 4.1.2 says malformed requests MUST be treated as
a stream error (H3_MESSAGE_ERROR). Dart forwards requests with upper-case
field names, pseudo-headers after regular fields or in trailers, duplicate
or unknown pseudo-headers, missing `:method`/`:scheme`/`:path` (CONNECT
omits `:scheme` and `:path`, section 4.4), http and
https requests with neither `:authority` nor `Host` (or with them empty,
section 4.3.1), and connection-specific fields (`connection`,
`transfer-encoding`, ..., and `te` with any value other than `trailers`,
section 4.2). A
server or proxy built on it (dart-apache) then has to get these right
itself; mismatches between layers are the usual source of request
smuggling.

**Suggested fix:** validate per RFC 9114 sections 4.2 and 4.3 before
emitting the headers event, and reset the stream with H3_MESSAGE_ERROR.

**cpp-quiche:** `ServerConnection::validate_request` applies those rules and
resets the stream (RESET_STREAM and STOP_SENDING with H3_MESSAGE_ERROR); a
stream that ends before HEADERS gets H3_REQUEST_INCOMPLETE. Covered by the
"malformed requests" test.

## D23. Eager reads defeat flow control

**Location:** `lib/src/h3_connection.dart` lines 750-776: every `poll` reads
up to 16 x 8 KiB from each readable stream into the stream's `_buf`, whatever
the application has consumed, and DATA payloads are copied into events.
Header blocks are decoded with a fixed 1 MiB limit (line 982) rather than
the `SETTINGS_MAX_FIELD_SECTION_SIZE` the server advertises.

**Impact:** reading a QUIC stream returns its flow-control credit, so the
peer may keep sending as long as Dart keeps polling. Request bodies the
application has not consumed accumulate in memory, up to the peer's sending
rate, on every stream at once. The poll loop also visits every stream the
connection has ever seen.

**Suggested fix:** parse frame headers from the stream incrementally and
let the application read DATA payloads directly, so unread bytes stay in
the QUIC receive buffer and flow control applies.

**cpp-quiche:** `ServerConnection` reads only frame headers and HEADERS
payloads itself (bounded by the advertised field-section size);
`recv_body` reads DATA payloads straight from the QUIC stream. Only
readable streams are visited.

## D24. Packet and frame checks missing

Found by running [h3spec](https://github.com/kazu-yamamoto/h3spec) against
cpp-quiche, which had the same gaps; Dart was then checked by reading the
code.

**Location:** `lib/src/packet.dart` `decryptHdr` (lines 585-611) and
`lib/src/connection.dart` packet processing (lines 695-830) and frame
handling (line 923).

- The reserved bits (0x0c in long headers, 0x18 in short headers) are never
  checked after header protection is removed. RFC 9000 sections 17.2 and
  17.3.1 make nonzero values a PROTOCOL_VIOLATION (MUST).
- A packet whose payload holds no frames is accepted; section 12.4 makes it a
  PROTOCOL_VIOLATION (MUST).
- `_onAckFrame` (line 2416) does not check that acknowledged packet numbers
  were sent; section 13.1 says an endpoint SHOULD treat that as a
  PROTOCOL_VIOLATION if it can detect it. With qlog enabled it also expands
  every acknowledged range into a list, so one ACK frame claiming a range of
  2^62 packets makes the loop effectively unbounded.
- RETIRE_CONNECTION_ID removes the sequence number from the local pool
  without checking that it was issued (section 19.16: PROTOCOL_VIOLATION,
  MUST) or that it is not the CID the packet was sent to (section 19.16:
  the receiver MAY treat it as a PROTOCOL_VIOLATION).

**Impact:** low for the first three, since the packets are authenticated;
they are conformance failures that h3spec reports. The qlog expansion is a
denial of service when qlog is on.

**Suggested fix:** check the reserved bits and the frame count after
decryption, validate ACK ranges against the sent packet numbers, and
validate RETIRE_CONNECTION_ID against the issued sequence numbers.

**cpp-quiche:** treats all of them as PROTOCOL_VIOLATION, including the
SHOULD and MAY cases; covered by the "rejects reserved bits, empty packets,
unsent ACKs and RETIRE_CONNECTION_ID" test.

## D25. TLS KeyUpdate in 1-RTT is skipped

**Location:** `lib/src/tls_driver.dart` lines 776-800: after the handshake,
application-level CRYPTO data is scanned for NewSessionTicket, and every
other handshake message type is skipped, as the comment says, "so a future
KeyUpdate (0x18) ... wouldn't break us".

**Impact:** RFC 9001 section 6 forbids the TLS KeyUpdate message in QUIC and
requires a connection error of type 0x010a (unexpected_message). A server
also has no reason to accept any post-handshake message from a client.
Skipping them hides peer bugs and keeps unexpected state alive.

**Suggested fix:** on a server, fail the connection with unexpected_message
for any 1-RTT CRYPTO data; on a client, accept only NewSessionTicket.

**cpp-quiche:** `TlsServer` already rejected post-handshake messages, but
1-RTT CRYPTO data was queued and never handed to TLS, so nothing happened.
1-RTT packets now drive TLS as long-header packets do; covered by the
"unexpected_message on a TLS KeyUpdate in 1-RTT" test.

## D26. Push-ID frames and decoder-stream instructions not validated

**Location:** `lib/src/h3_frame.dart` lines 64-77 and
`lib/src/h3_connection.dart` lines 907-912; `lib/src/qpack.dart`
`decoderStream` (lines 116-135).

- CANCEL_PUSH, GOAWAY and MAX_PUSH_ID read one varint and ignore any bytes
  after it (RFC 9114 section 7.1: H3_FRAME_ERROR).
- A MAX_PUSH_ID lower than the previous one, a GOAWAY higher than the
  previous one, and a CANCEL_PUSH for a push ID the client never allowed
  are delivered as events (sections 7.2.7, 5.2 and 7.2.3: H3_ID_ERROR).
- Decoder-stream instructions are parsed and dropped, so an Insert Count
  Increment of 0, or one beyond what the encoder inserted, is accepted (RFC
  9204 section 4.4.3: QPACK_DECODER_STREAM_ERROR).

**Impact:** low; these are conformance failures (h3spec checks each one).

**Suggested fix:** check the payload length and the ID ordering on the
control stream, and validate decoder-stream instructions against the
encoder's state.

**cpp-quiche:** `on_control_frame` and `on_decoder_stream` raise those
errors. Decoder-stream instructions are checked against the encoder's
state (D27). Covered by the "connection errors follow RFC 9114 and RFC
9204" test.

## D27. QPACK dynamic table out of sync with the peer

**Location:** `lib/src/qpack.dart` (`QpackEncoder.encode` lines 141-245,
`QpackEncoder.decoderStream` lines 116-135, `QpackDecoder` lines 347-567,
`_DynamicTable` lines 577-674) and `lib/src/h3_connection.dart` lines
858-872 and 934-945.

- **Unsafe eviction (encoder).** `_DynamicTable.insert` evicts the oldest
  entries whenever a new one needs room. Nothing checks whether the decoder
  has acknowledged them or whether a field section still in flight refers to
  them. RFC 9204 section 2.1.1 forbids both: the peer may then decode a
  response against an entry it has already evicted, a
  QPACK_DECOMPRESSION_FAILED connection error.
- **Blocked-stream limit ignored (encoder).** `encode` inserts fields and
  references them in the same field section, so the section blocks until the
  encoder stream arrives. This happens even when the peer's
  SETTINGS_QPACK_BLOCKED_STREAMS is 0, which RFC 9204 section 2.1.2 forbids.
  aioquic and Chrome advertise non-zero limits, so this shows up with
  clients that allow none.
- **Wrong MaxEntries (both).** The Required Insert Count is encoded and
  decoded modulo `2 * capacity / 32` using the *current* table capacity.
  Section 4.5.1.1 uses the maximum capacity from SETTINGS. Whenever the two
  differ (Dart sets its encoder capacity to the smaller of both endpoints'
  limits), the peer reconstructs a different Required Insert Count.
- **No acknowledgments (decoder).** The decoder sends Insert Count
  Increments but never Section Acknowledgment (section 4.4.1, a MUST) or
  Stream Cancellation (section 4.4.2). The peer's encoder can never evict an
  entry it has referenced, so its table fills and compression stops.
- **Decoder-stream input dropped (encoder).** `decoderStream` parses and
  discards instructions, so the encoder never learns what the peer has
  received (D26 covers the missing validation).
- **Split instructions fail.** `h3_connection.dart` passes the encoder- and
  decoder-stream bytes read so far to `control()`/`decoderStream()` and then
  clears the buffer. An instruction split across QUIC packets makes
  `decodeInt`/`getBytes` throw `BufferTooShortError` after the earlier
  instructions were applied, and the rest is lost.
- **Reference checks (decoder).** Dynamic references are only checked to be
  present in the table, not to be below the Required Insert Count (section
  2.2.3), and a negative Base (sign bit with Delta Base >= Required Insert
  Count) is not rejected (section 4.5.1.2).

**Impact:** with a peer that uses the dynamic table, headers can be decoded
against the wrong entries or fail with a connection error. The failure
depends on timing (eviction order, packet boundaries, loss), so it is
intermittent in production.

**Suggested fix:** track unacknowledged field sections per stream with
their lowest referenced entry; evict only entries below both the Known
Received Count and those references; respect the peer's blocked-stream
limit; compute MaxEntries from SETTINGS; buffer split instructions; emit
Section Acknowledgment and Stream Cancellation.

**cpp-quiche:** `QpackEncoder` and `QpackDecoder` (in `cq/h3/qpack.h`) do
all of this. The encoder also keeps a draining index (section 2.1.1.1), so
that busy entries do not stop eviction, and inserts a field the second time
it is used. Covered by the RFC 9204 Appendix B tests, an eviction test with
delayed acknowledgments, `fuzz_qpack` modes 2 and 3, and interop: Edge's
encoder inserts into our table, and pylsqpack decodes our responses at 30%
loss.

## D28. GOAWAY does not stop request processing

**Location:** `lib/src/h3_connection.dart` `sendGoAway` (lines 553-559)
writes a GOAWAY frame with the given ID and keeps no state.

**Impact:** RFC 9114 section 5.2: a server's GOAWAY tells the client that
requests on streams at or above the ID were not and will not be processed,
so the client retries them on another connection. Dart keeps delivering
those requests to the application, so a retried request (a POST, say) can
run twice. The ID is also not checked to be a client bidirectional stream
ID or to not increase. Nothing tells the application when the connection
has drained.

**Suggested fix:** remember the GOAWAY ID, reset later request streams with
H3_REQUEST_REJECTED, validate the ID, and report when every request below it
is complete.

**cpp-quiche:** `ServerConnection::goaway` validates and records the ID.
Later request streams are reset with H3_REQUEST_REJECTED, but only after the
GOAWAY is acknowledged, because Chromium treats a rejection that arrives
first as a failure rather than a retry. `drained()` is true once every
request below the ID is done and its response acknowledged. Covered by the
GOAWAY tests and the aioquic `h3-goaway`/`h3-shutdown` and Edge
`goaway-every-4-requests` interop runs.

## D29. Response data can overtake SETTINGS and QPACK instructions

**Location:** `lib/src/stream.dart` (streams default to urgency 3,
incremental, scheduled in creation order) and `lib/src/h3_connection.dart`,
which never raises the priority of its control and QPACK encoder/decoder
streams. Found by code review: the C++ port inherited the same scheduling and
the failure was reproduced against cpp-quiche, not against Dart.

**Impact:** a client's first requests usually arrive in the same flight as
the handshake completes, so their streams exist before the server opens its
control and QPACK streams. With equal priority and creation order, the
first responses are sent before SETTINGS and before the encoder instructions
they reference. That is legal (the client blocks on QPACK), but it costs at
least a packet of latency, and some clients mishandle it. h2load (nghttp2
1.71 / nghttp3 1.19) counted every response stream that ended while still
QPACK-blocked as failed: 3 of every 8 requests on a new connection with 8
concurrent streams. Once Dart's dynamic table works (D27), the same happens
there.

**Suggested fix:** give the control and QPACK streams the highest urgency, so
they always go out first.

**cpp-quiche:** `Connection::stream_priority`; `ServerConnection` gives its
control and QPACK streams urgency 0. Covered by the "HTTP/3 sends control and
QPACK streams ahead of response data" test, and h2load runs 100,000 requests
over 32 connections × 16 streams without a failure.

## Related plan items

Ambient `DateTime.now()` and `Random()` calls make Dart transcripts
non-deterministic. That is a testability problem rather than a defect, and it
is tracked in
[24-cpp-quic-port-plan.md](../../dart-apache/docs/24-cpp-quic-port-plan.md)
section 2.
