# cpp-quiche

A C++23 port of the Dart QUIC stack `dart_quiche`, written as a sans-I/O
library. The plan is in `../dart-apache/docs/24-cpp-quic-port-plan.md`. This
library is the QUIC/HTTP/3 core of the C++ dart-apache port described in doc 23.

The Dart sources are the semantic reference and are never modified. The tests
use the RFC vectors instead (RFC 9000, RFC 9001 and RFC 9369 Appendix A, and the
RFC 8448 TLS 1.3 traces).

## Status (sprints 1-12)

| Area | Header | Notes |
|---|---|---|
| Errors, varints, reader/writer | `cq/error.h`, `cq/bytes.h` | `std::expected` results; no exceptions or allocations on parse paths |
| Range set, connection IDs, versions | `cq/ranges.h`, `cq/cid.h` | Bounded `RangeSet` with eviction |
| Packet headers, packet numbers, VN | `cq/wire/packet.h` | QUIC v1 and v2 type mapping |
| Frames (RFC 9000 and DATAGRAM) | `cq/wire/frame.h` | Zero-copy `std::variant`; packet-type rules from RFC 9000 table 3 |
| Transport parameters | `cq/wire/transport_params.h` | |
| Crypto provider | `cq/crypto/crypto.h` | AWS-LC (AES-GCM, ChaCha20-Poly1305, HKDF, AES-ECB/ChaCha20 HP) |
| Packet protection, Initial keys, key update, Retry | `cq/crypto/packet_protection.h` | RFC 9001 and RFC 9369 Appendix A vectors pass |
| Signatures, X25519, transcript hash | `cq/crypto/signature.h`, `cq/crypto/crypto.h` | ECDSA P-256 and RSA-PSS tested (P-384 implemented, untested); self-signed test certificates |
| TLS 1.3 handshake (sprint 2) | `cq/tls/server.h`, `cq/tls/client.h` | Sans-I/O; full 1-RTT handshake; RFC 8448 section 3 trace passes byte for byte |
| CRYPTO stream reassembly | `cq/tls/handshake_reader.h` | Complete messages only, bounded buffering |
| QUIC connection (sprints 3, 5, 7) | `cq/connection.h` | Server-side: `accept()` runs the TLS 1.3 handshake (CRYPTO send/retransmit, key install and discard, transport-parameter validation, anti-amplification, Initial padding, CONNECTION_CLOSE on errors); 1-RTT packets with STREAM, RESET_STREAM, STOP_SENDING, MAX_*, HANDSHAKE_DONE, PATH_RESPONSE; connection flow control |
| Streams and flow control (sprint 4) | `cq/stream/*.h` | `RecvBuf`, `SendBuf`, `FlowControl`, `StreamMap`: reassembly, retransmission, FIN/reset, stream limits, priority scheduling |
| Loss detection and congestion control (sprint 6) | `cq/recovery/recovery.h` | RFC 9002 RTT estimation, packet/time-threshold loss, PTO with probes, NewReno; drives the connection through `recv`/`send`/`on_timeout` |
| UDP server and interop (sprints 8, 10-12) | `apps/cq_server.cpp` | hq-interop and HTTP/3 server (Winsock/POSIX); interoperates with aioquic and Microsoft Edge, including 30% packet loss; passes all 85 h3spec conformance cases; GOAWAY after `--max-requests`, graceful shutdown on SIGINT/SIGTERM |
| HTTP/3 and QPACK (sprints 9, 12) | `cq/h3/connection.h`, `cq/h3/qpack.h` | Sans-I/O HTTP/3 server: control stream and SETTINGS, request streams with back-pressured bodies, RFC 9114/9204 errors, GOAWAY and draining; QPACK with Huffman and the dynamic table in both directions (blocked streams, acknowledgments, safe eviction) |

Next: curl/quiche interop, then plugging `cq::h3` into the C++ dart-apache
server (doc 23).

## Interop

`cq_server` serves HTTP/3 (ALPN `h3`) and hq-interop (HTTP/0.9 over QUIC,
the QUIC interop runner's protocol). `tools/interop_aioquic.py` runs an
independent client, aioquic, against it: handshake, a 1 MB transfer, 20
concurrent streams, Version Negotiation, ChaCha20, and over HTTP/3 a GET, a
1 MB response, 20 concurrent requests, a POST body, and 30 requests with a
4096-byte QPACK dynamic table on both sides (pylsqpack decodes our
dynamic-table responses). With `--loss`, the same transfers go through a
proxy that drops that fraction of datagrams in each direction; the HTTP/3
lossy runs use the dynamic table. With `--server` it also checks GOAWAY:
`h3-goaway` (`cq_server --max-requests 3` sends GOAWAY 12, finishes the
requests and closes with H3_NO_ERROR) and `h3-shutdown` (`--max-seconds 2`
drains an open connection the same way and exits).

```powershell
python -m venv build\interop-venv
build\interop-venv\Scripts\python.exe -m pip install aioquic
build\interop-venv\Scripts\python.exe tools\interop_aioquic.py --server build\mingw-release\cq_server.exe --loss 0.1
```

Configure with `-DCQ_INTEROP_PYTHON=<that python>` to run it as the
`interop_aioquic` ctest entry. `cq_server --dump DIR` writes each datagram
that `recv` rejects to DIR.

`tools/interop_edge.py` (standard library only) runs headless Microsoft
Edge, Chromium's QUIC stack, against `cq_server`. It pins the server's fresh
certificate (`cq_server --cert-out FILE` plus
`--ignore-certificate-errors-spki-list`) and forces QUIC with
`--origin-to-force-quic-on`, so nothing can fall back to TCP. A page served
by `cq_server` fetches a small file, 1 MB, 20 files in parallel and a 100 kB
POST, checks the content and that every resource used `h3`. Edge's net-log
for the localhost sessions is then checked for errors. The page also loads
from a `cq_server --max-requests 4`, so Edge moves to a new connection after
every GOAWAY. Those fetches run one at a time: when a GOAWAY lands in a
burst, Chromium can fail a fetch it had just bound to that connection
without sending it. With `--loss`, the page also runs through a dropping
proxy. Chrome's encoder uses our dynamic table (`cq_server` logs the QPACK
insert counts per connection).

```powershell
build\interop-venv\Scripts\python.exe tools\interop_edge.py --server build\mingw-release\cq_server.exe --loss 0.1
```

Configure with `-DCQ_INTEROP_EDGE=<path to msedge.exe>` to run it as the
`interop_edge` ctest entry (it uses `CQ_INTEROP_PYTHON` if set, otherwise
any Python 3).

`tools/interop_h3spec.py` runs [h3spec](https://github.com/kazu-yamamoto/h3spec)
v0.1.15, 85 HTTP/3, QPACK, QUIC and TLS conformance cases that each send one
protocol violation and expect the RFC error code. h3spec ships Linux and
macOS binaries only, so on Windows the script runs it in WSL (it downloads
the binary there on first use) against `cq_server` on the host. The 0-RTT
case is skipped. All 85 cases pass.

```powershell
build\interop-venv\Scripts\python.exe tools\interop_h3spec.py --server build\mingw-release\cq_server.exe --wsl-distro Ubuntu-24.04
```

Configure with `"-DCQ_INTEROP_H3SPEC_WSL=Ubuntu-24.04"` (or
`-DCQ_INTEROP_H3SPEC=<h3spec binary>` outside Windows) for the
`interop_h3spec` ctest entry.

## Build (Windows, WinLibs MinGW GCC)

Requires `gcc`/`g++` 14 or later, CMake 3.25+, Ninja, NASM, and git, all on PATH.
WinLibs ships NASM and Ninja.

```powershell
powershell -ExecutionPolicy Bypass -File tools\fetch-deps.ps1
cmake --preset mingw-release
cmake --build --preset mingw-release
ctest --preset mingw-release
```

Use `mingw-debug` for a debug build. Add `-DCQ_WERROR=ON` to fail on warnings.

## Build (Linux)

```sh
tools/fetch-deps.sh
cmake --preset linux-release && cmake --build --preset linux-release && ctest --preset linux-release
cmake --preset linux-asan    && cmake --build --preset linux-asan    && ctest --preset linux-asan
cmake --preset linux-fuzz    && cmake --build --preset linux-fuzz
./build/linux-fuzz/fuzz_frame fuzz/corpus/fuzz_frame
```

## Fuzzing

`fuzz/fuzz_*.cpp` are libFuzzer targets. With clang on Linux they link
`-fsanitize=fuzzer`. On other toolchains they link `fuzz/standalone_main.cpp`,
which replays the corpus and runs a bounded random/mutation loop. On those
toolchains ctest runs each target as `*_smoke`.

```powershell
build\mingw-release\fuzz_unprotect.exe --iterations=1000000 --seed=42 fuzz\corpus\fuzz_unprotect
```

Set `CQ_FUZZ_DUMP=path` to have the standalone driver write each input to
`path` before running it; after a crash the file holds the failing input.

## Regenerating checked-in data

- `tests/vectors/rfc_packet_vectors.inc`:
  `python tools/extract_rfc_vectors.py rfc9001.txt rfc9369.txt tests/vectors/rfc_packet_vectors.inc`
  (inputs from https://www.rfc-editor.org/rfc/).
- `tests/vectors/rfc8448_vectors.inc`:
  `python tools/extract_rfc8448_vectors.py rfc8448.txt tests/vectors/rfc8448_vectors.inc`.
- `src/h3/tables.inc` (Huffman code, QPACK static table):
  `python tools/gen_h3_tables.py ../dart-quiche/lib/src src/h3/tables.inc`.
- `fuzz/corpus/`: `python tools/make_fuzz_corpus.py`.

## Layout

```
include/cq/        public headers (no third-party includes)
src/core|wire|crypto|tls|stream|recovery|h3/
apps/              cq_server (UDP HTTP/3 and hq-interop server)
tests/             Catch2 tests and RFC vectors
fuzz/              fuzz targets, standalone driver, seed corpus
tools/             dependency fetch and generators
third_party/       fetched: aws-lc v1.73.0, catch2 v3.16.1 (git-ignored)
```

`PORTING.md` lists every intentional behavior difference from dart_quiche.
`docs/dart-quiche-defects.md` lists defects found in dart_quiche during the
port (left unfixed, since the port does not change Dart code).
