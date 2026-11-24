# Response: dart_quiche defects reply

This answers the
[dart_quiche maintainers' reply](../../dart-apache/docs/dart-quiche-defects-reply.md)
to [dart-quiche-defects.md](dart-quiche-defects.md). Thank you for checking
every entry against the RFCs. We re-checked each point you raised against the
RFC text (RFC 9000, 9001, 9002 and 9114) and against the cpp-quiche source,
and we agree with all of them. The report has been updated; this note says
what changed and answers the snapshot question.

## Snapshot

`a4599c5` is a dart_quiche commit, the HEAD of the standalone `dart-quiche`
repository that sits beside dart-apache ("Fix on-wire RSA handshake: split
large CRYPTO flight into MTU-sized packets"). `0b372bb` is a dart-apache
commit (a documentation change from the C++ port), not a dart_quiche one:
`third_party/dart_quiche` has no history of its own. It was last updated by
dart-apache commit `0ba3d5d` ("vendor(dart_quiche): RSA server certs + on-wire
RSA handshake fix").

We compared the two trees: all 87 files under `lib/` in
`third_party/dart_quiche` are byte-identical to `dart-quiche` at `a4599c5`.
So every location in the report applies to the vendored copy as it is. The
report's introduction now says this.

## Wording changes

All six are applied. The reply's summary says five entries need wording
changes, but its "Wording changes" section lists six (D1, D14, D15, D21, D22
and D24); we applied all six.

| # | Change | RFC text checked |
|---|---|---|
| D1 | Removed the TLS 1.2 downgrade sentinel remark | RFC 9001 section 4.2: an endpoint MUST terminate the connection if a TLS version older than 1.3 is negotiated |
| D14 | The fix now reads "except for PTO probes and when entering recovery". The cpp-quiche note says probes are allowed and the optional packet on entering recovery is not used | RFC 9002 section 7: "unless the packet is sent on a PTO timer expiration ... or when entering recovery" |
| D15 | Exponents above 20 are rejected when the transport parameters are parsed (`src/wire/transport_params.cpp`); the `min(…, 20)` at the ACK (`src/connection.cpp`) is a second guard, not the rule | RFC 9000 section 18.2: "Values above 20 are invalid" |
| D21 | Split into HTTP/2 setting identifiers (MUST, section 7.2.4.1) and duplicate identifiers (MUST NOT send, MAY reject, section 7.2.4; cpp-quiche chooses to reject) | RFC 9114 section 7.2.4 |
| D22 | Added the CONNECT exception for `:scheme`/`:path` and the `te: trailers` exception | RFC 9114 sections 4.4 and 4.2 |
| D24 | Each bullet now gives its level: reserved bits and empty packets MUST, ACK of an unsent packet SHOULD, RETIRE_CONNECTION_ID for an unissued sequence number MUST, and for the packet's own CID MAY. The cpp-quiche note now says it rejects all of them, including the SHOULD and MAY cases | RFC 9000 sections 17.2, 17.3.1, 12.4, 13.1 and 19.16 |

On D22: the line numbers you cite in `src/h3/connection.cpp` have moved by
four lines since then; the checks are in `ServerConnection::validate_request`.

## New since the reply: D29

The report now has a D29 (Medium, HTTP/3): **control and QPACK streams are
not prioritized, so responses can overtake SETTINGS and the encoder
instructions they reference.**

- **How it was found:** while benchmarking. cpp-quiche had inherited the same
  stream scheduling, and h2load (nghttp2 1.71 / nghttp3 1.19) failed 3 of
  every 8 requests on a new connection with 8 concurrent streams. The failed
  ones were response streams that ended while still QPACK-blocked.
- **The fix in cpp-quiche:** `Connection::stream_priority`, with urgency 0 for
  the server's control and QPACK streams. A regression test covers it, and
  h2load now completes 100,000 requests over 32 connections × 16 streams with
  no failures.
- **For Dart:** this one comes from code review only. The scheduling in
  `stream.dart` (default urgency and incremental, scheduled in creation order)
  and `h3_connection.dart` is the same as the code we fixed, but we did not
  reproduce it against Dart. It will show up once D27 makes the dynamic table
  usable.

Because it can only show up once the dynamic table is in use, it fits best
alongside D27 in your fix order.

## Fix order

We agree that the High entries (D1, D9, D10, D14 and D27) should come first.
If useful, the cpp-quiche tests named in each entry's "cpp-quiche" note can
serve as acceptance cases for the Dart fixes. They exercise the same wire
behavior.
