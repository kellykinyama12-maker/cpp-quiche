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
from aioquic.tls import CipherSuite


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


def config(**kw) -> QuicConfiguration:
    c = QuicConfiguration(is_client=True, alpn_protocols=["hq-interop"], server_name="localhost", **kw)
    c.verify_mode = ssl.CERT_NONE
    return c


async def run_case(name, host, port, paths, cfg=None):
    start = time.monotonic()
    async with connect(host, port, configuration=cfg or config(), create_protocol=HqClient) as client:
        bodies = await asyncio.gather(*(client.get(p) for p in paths))
        for p, body in zip(paths, bodies):
            want = expected(int(p[1:])) if p[1:].isdigit() else b"hello from cpp-quiche\n"
            if body != want:
                raise AssertionError(f"{name}: {p} returned {len(body)} bytes, want {len(want)}")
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


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=4433)
    ap.add_argument("--loss", type=float, default=0.0)
    ap.add_argument("--server")
    args = ap.parse_args()
    h, p = args.host, args.port
    server = None
    if args.server:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            p = s.getsockname()[1]
        server = subprocess.Popen([args.server, "--port", str(p), "--max-seconds", "600"], stderr=subprocess.DEVNULL)
        await asyncio.sleep(0.5)
    try:
        await run_all(h, p, args.loss)
    finally:
        if server:
            server.kill()
            server.wait()


async def run_all(h, p, loss):
    await run_case("handshake", h, p, ["/hello"])
    await run_case("transfer-1MB", h, p, ["/1000000"])
    await run_case("multiplexing", h, p, [f"/{1000 * (i + 1)}" for i in range(20)])
    # aioquic starts with an unsupported version first, forcing Version Negotiation.
    await run_case("version-negotiation", h, p, ["/5000"], config(supported_versions=[0x1A2A3A4A, 0x00000001]))
    await run_case("chacha20", h, p, ["/20000"], config(cipher_suites=[CipherSuite.CHACHA20_POLY1305_SHA256]))
    if loss > 0:
        for seed in (1, 2, 3):
            proxy, t1, t2 = await start_proxy(h, p, loss, seed)
            port = t1.get_extra_info("sockname")[1]
            await run_case(f"lossy-{int(loss * 100)}%-seed{seed}", "127.0.0.1", port,
                           ["/hello", "/300000", "/50000"])
            print(f"     proxy dropped {proxy.dropped} datagrams")
            t1.close()
            t2.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception as e:  # noqa: BLE001
        print(f"FAIL: {type(e).__name__}: {e}")
        sys.exit(1)
