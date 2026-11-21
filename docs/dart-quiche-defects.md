# Defects found in dart_quiche during the C++ port

These defects were found while reading `dart-quiche` (commit `a4599c5`) to
port it to `cpp-quiche`. None of them have been fixed here: the port does not
modify Dart code. Each entry gives the location, the evidence, the impact, a
suggested fix, and how `cpp-quiche` handles it.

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
  are lost, and so is any future TLS 1.2 downgrade sentinel.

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

## Related plan items

Ambient `DateTime.now()` and `Random()` calls make Dart transcripts
non-deterministic. That is a testability problem rather than a defect, and it
is tracked in
[24-cpp-quic-port-plan.md](../../dart-apache/docs/24-cpp-quic-port-plan.md)
section 2.
