#!/usr/bin/env python3
"""hq-interop client on aioquic, for interop tests against cq_server.

Usage: python tools/interop_aioquic.py [--port 4433] [--host 127.0.0.1] [--loss 0.1]
                                       [--server build/mingw-release/cq_server.exe]

With --server, the script starts that cq_server on a free port and stops it
afterwards (used by the interop_aioquic ctest entry).

With --loss, the cases also run through an in-process UDP proxy that drops
that fraction of datagrams in each direction (seeded, so runs repeat).

Needs `pip install aioquic`. Each case opens a connection, sends
"GET /path\\r\\n" on client bidirectional streams and checks the bodies cq_server
generates (/N returns N bytes of 'a'..'z'). Exits non-zero on the first
failure.
"""
import argparse
import asyncio
import random
import socket
import subprocess
import ssl
import sys
import time

from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted, StreamDataReceived
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, MAX_FIELD_SECTION_SIZE, H3Connection, Setting
from aioquic.h3.events import DataReceived, GoAwayReceived, HeadersReceived
from aioquic.tls import CipherSuite
import pylsqpack


def expected(n: int) -> bytes:
    return bytes((ord("a") + i % 26) for i in range(n))


class HqClient(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._waiters = {}
        self._bodies = {}
        self.alpn = None

    async def get(self, path: str) -> bytes:
        stream_id = self._quic.get_next_available_stream_id()
        self._bodies[stream_id] = bytearray()
        waiter = self._loop.create_future()
        self._waiters[stream_id] = waiter
        self._quic.send_stream_data(stream_id, f"GET {path}\r\n".encode(), end_stream=True)
        self.transmit()
        return await asyncio.wait_for(waiter, timeout=30)

    def quic_event_received(self, event):
        if isinstance(event, HandshakeCompleted):
            self.alpn = event.alpn_protocol
        elif isinstance(event, StreamDataReceived):
            self._bodies[event.stream_id] += event.data
            if event.end_stream:
                waiter = self._waiters.pop(event.stream_id)
                if not waiter.done():
                    waiter.set_result(bytes(self._bodies.pop(event.stream_id)))
        elif isinstance(event, ConnectionTerminated):
            for w in self._waiters.values():
                if not w.done():
                    w.set_exception(ConnectionError(f"terminated: 0x{event.error_code:x} {event.reason_phrase}"))


class TableH3Connection(H3Connection):
    """aioquic with a 4096-byte QPACK dynamic table and 16 blocked streams, so
    cq_server's encoder feeds pylsqpack's decoder (and the other way round)."""

    def __init__(self, quic):
        super().__init__(quic)
        self._max_table_capacity = 4096
        self._blocked_streams = 16
        self._decoder = pylsqpack.Decoder(4096, 16, max_field_section_size=MAX_FIELD_SECTION_SIZE)

    def _get_local_settings(self):
        settings = super()._get_local_settings()
        settings[Setting.QPACK_MAX_TABLE_CAPACITY] = 4096
        settings[Setting.QPACK_BLOCKED_STREAMS] = 16
        return settings


class H3Client(QuicConnectionProtocol):
    connection_class = H3Connection

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._h3 = self.connection_class(self._quic)
        self._waiters = {}
        self._responses = {}
        self.goaway_ids = []
        self.close_code = None
        self.terminated = self._loop.create_future()

    async def get(self, path: str, method: str = "GET", body: bytes = b"") -> bytes:
        stream_id = self._quic.get_next_available_stream_id()
        headers = [(b":method", method.encode()), (b":scheme", b"https"), (b":authority", b"localhost"),
                   (b":path", path.encode()), (b"user-agent", b"aioquic-interop")]
        self._h3.send_headers(stream_id, headers, end_stream=not body)
        if body:
            self._h3.send_data(stream_id, body, end_stream=True)
        self._responses[stream_id] = {"headers": None, "body": bytearray()}
        waiter = self._loop.create_future()
        self._waiters[stream_id] = waiter
        self.transmit()
        await asyncio.wait_for(waiter, timeout=30)
        r = self._responses.pop(stream_id)
        status = dict(r["headers"]).get(b":status")
        if status != b"200":
            raise AssertionError(f"{path}: status {status}")
        length = dict(r["headers"]).get(b"content-length")
        if length is not None and int(length) != len(r["body"]):
            raise AssertionError(f"{path}: content-length {length} but {len(r['body'])} bytes")
        return bytes(r["body"])

    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated):
            self.close_code = event.error_code
            if not self.terminated.done():
                self.terminated.set_result(None)
            for w in self._waiters.values():
                if not w.done():
                    w.set_exception(ConnectionError(f"terminated: 0x{event.error_code:x} {event.reason_phrase}"))
            return
        for ev in self._h3.handle_event(event):
            if isinstance(ev, GoAwayReceived):
                self.goaway_ids.append(ev.stream_id)
                continue
            r = self._responses.get(ev.stream_id)
            if r is None:
                continue
            if isinstance(ev, HeadersReceived):
                r["headers"] = ev.headers
            elif isinstance(ev, DataReceived):
                r["body"] += ev.data
            if getattr(ev, "stream_ended", False):
                w = self._waiters.pop(ev.stream_id)
                if not w.done():
                    w.set_result(None)


class H3TableClient(H3Client):
    connection_class = TableH3Connection


def config(alpn="hq-interop", **kw) -> QuicConfiguration:
    c = QuicConfiguration(is_client=True, alpn_protocols=[alpn], server_name="localhost", **kw)
    c.verify_mode = ssl.CERT_NONE
    return c


async def run_case(name, host, port, paths, cfg=None, h3=False, post_body=b"", qpack_table=False):
    start = time.monotonic()
    cfg = cfg or config(H3_ALPN[0] if h3 else "hq-interop")
    protocol = (H3TableClient if qpack_table else H3Client) if h3 else HqClient
    async with connect(host, port, configuration=cfg, create_protocol=protocol) as client:
        if h3:
            bodies = await asyncio.gather(*(client.get(p, "POST" if post_body else "GET", post_body) for p in paths))
        else:
            bodies = await asyncio.gather(*(client.get(p) for p in paths))
        for p, body in zip(paths, bodies):
            want = expected(int(p[1:])) if p[1:].isdigit() else b"hello from cpp-quiche\n"
            if body != want:
                raise AssertionError(f"{name}: {p} returned {len(body)} bytes, want {len(want)}")
        if not h3:
            assert client.alpn == "hq-interop", client.alpn
    total = sum(len(b) for b in bodies)
    print(f"PASS {name}: {len(paths)} stream(s), {total} bytes in {time.monotonic() - start:.2f}s")


class LossyProxy(asyncio.DatagramProtocol):
    """Forwards client datagrams to the server and back, dropping some."""

    def __init__(self, server, loss, seed):
        self.server = server
        self.loss = loss
        self.rng = random.Random(seed)
        self.client_addr = None
        self.upstream = None
        self.dropped = 0

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.client_addr = addr
        if self.rng.random() < self.loss:
            self.dropped += 1
            return
        self.upstream.sendto(data)

    def from_server(self, data):
        if self.rng.random() < self.loss:
            self.dropped += 1
            return
        self.transport.sendto(data, self.client_addr)


class Upstream(asyncio.DatagramProtocol):
    def __init__(self, proxy):
        self.proxy = proxy

    def datagram_received(self, data, addr):
        self.proxy.from_server(data)


async def start_proxy(host, port, loss, seed):
    loop = asyncio.get_running_loop()
    proxy = LossyProxy((host, port), loss, seed)
    transport, _ = await loop.create_datagram_endpoint(lambda: proxy, local_addr=("127.0.0.1", 0))
    upstream, _ = await loop.create_datagram_endpoint(lambda: Upstream(proxy), remote_addr=(host, port))
    proxy.upstream = upstream
    return proxy, transport, upstream


async def run_goaway_case(name, host, port, requests, server=None):
    """After `requests` requests (cq_server --max-requests), or at shutdown
    (--max-seconds), the server sends GOAWAY, finishes the requests it kept and
    closes with H3_NO_ERROR (RFC 9114 section 5.2)."""
    start = time.monotonic()
    async with connect(host, port, configuration=config(H3_ALPN[0]), create_protocol=H3Client) as client:
        bodies = await asyncio.gather(*(client.get(f"/{1000 * (i + 1)}") for i in range(requests)))
        for i, body in enumerate(bodies):
            if body != expected(1000 * (i + 1)):
                raise AssertionError(f"{name}: request {i} returned {len(body)} bytes")
        await asyncio.wait_for(client.terminated, timeout=15)
        if client.goaway_ids != [4 * requests]:
            raise AssertionError(f"{name}: GOAWAY IDs {client.goaway_ids}, want [{4 * requests}]")
        if client.close_code != 0x100:
            raise AssertionError(f"{name}: closed with 0x{client.close_code:x}, want H3_NO_ERROR")
    if server is not None:
        # A shutting-down server exits once its connections are closed.
        for _ in range(100):
            if server.poll() is not None:
                break
            await asyncio.sleep(0.1)
        if server.poll() is None:
            raise AssertionError(f"{name}: server did not exit after draining")
    print(f"PASS {name}: {requests} request(s), GOAWAY {client.goaway_ids[0]}, H3_NO_ERROR "
          f"in {time.monotonic() - start:.2f}s")


def start_server(path, *extra):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen([path, "--port", str(port), *extra], stderr=subprocess.DEVNULL)
    return proc, port


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=4433)
    ap.add_argument("--loss", type=float, default=0.0)
    ap.add_argument("--server")
    args = ap.parse_args()
    h, p = args.host, args.port
    servers = []
    if args.server:
        server, p = start_server(args.server, "--max-seconds", "600")
        servers.append(server)
        await asyncio.sleep(0.5)
    try:
        await run_all(h, p, args.loss)
        if args.server:
            goaway_server, gp = start_server(args.server, "--max-seconds", "600", "--max-requests", "3")
            servers.append(goaway_server)
            await asyncio.sleep(0.5)
            await run_goaway_case("h3-goaway", h, gp, 3)
            shutdown_server, sp = start_server(args.server, "--max-seconds", "2", "--grace-seconds", "5")
            servers.append(shutdown_server)
            await asyncio.sleep(0.5)
            await run_goaway_case("h3-shutdown", h, sp, 1, server=shutdown_server)
    finally:
        for server in servers:
            server.kill()
            server.wait()


async def run_all(h, p, loss):
    await run_case("handshake", h, p, ["/hello"])
    await run_case("transfer-1MB", h, p, ["/1000000"])
    await run_case("multiplexing", h, p, [f"/{1000 * (i + 1)}" for i in range(20)])
    # aioquic starts with an unsupported version first, forcing Version Negotiation.
    await run_case("version-negotiation", h, p, ["/5000"], config(supported_versions=[0x1A2A3A4A, 0x00000001]))
    await run_case("chacha20", h, p, ["/20000"], config(cipher_suites=[CipherSuite.CHACHA20_POLY1305_SHA256]))
    await run_case("h3-get", h, p, ["/hello"], h3=True)
    await run_case("h3-transfer-1MB", h, p, ["/1000000"], h3=True)
    await run_case("h3-multiplexing", h, p, [f"/{1000 * (i + 1)}" for i in range(20)], h3=True)
    await run_case("h3-post", h, p, ["/1000"], h3=True, post_body=b"x" * 50000)
    await run_case("h3-qpack-dynamic-table", h, p, [f"/{1000 * (i + 1)}" for i in range(30)], h3=True,
                   qpack_table=True)
    if loss > 0:
        for seed in (1, 2, 3):
            proxy, t1, t2 = await start_proxy(h, p, loss, seed)
            port = t1.get_extra_info("sockname")[1]
            await run_case(f"lossy-{int(loss * 100)}%-seed{seed}", "127.0.0.1", port,
                           ["/hello", "/300000", "/50000"])
            await run_case(f"h3-lossy-{int(loss * 100)}%-seed{seed}", "127.0.0.1", port,
                           ["/hello", "/300000", "/50000"] + [f"/{100 * i}" for i in range(1, 11)], h3=True,
                           qpack_table=True)
            print(f"     proxy dropped {proxy.dropped} datagrams")
            t1.close()
            t2.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception as e:  # noqa: BLE001
        print(f"FAIL: {type(e).__name__}: {e}")
        sys.exit(1)
