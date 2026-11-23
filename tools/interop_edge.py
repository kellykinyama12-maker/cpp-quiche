#!/usr/bin/env python3
"""HTTP/3 interop with Microsoft Edge (Chromium's QUIC stack) against cq_server.

Usage: python tools/interop_edge.py --server build/mingw-release/cq_server.exe
                                    [--edge PATH] [--loss 0.1] [--keep]

Starts cq_server on a free port with a temporary --root, pins its fresh
self-signed certificate with --ignore-certificate-errors-spki-list, and runs
headless Edge with --origin-to-force-quic-on, so every request must use h3
(nothing listens on TCP). A test page served by cq_server fetches the other
files and writes a JSON verdict into the DOM, which --dump-dom returns:

  get           small text file
  transfer-1MB  1,000,000 bytes, content checked
  multiplexing  20 parallel fetches, content checked
  post          100 kB request body (cq_server drains it)
  protocol      every resource reports nextHopProtocol "h3"

With --loss, the page also runs through a UDP proxy that drops that fraction
of datagrams in each direction (seeded). Edge's net-log is checked for QUIC
or HTTP/3 errors on the sessions to localhost (Edge's background sessions to
other hosts are skipped), other than its own shutdown
(QUIC_CONNECTION_CANCELLED).

Standard library only. Exits non-zero on the first failure.
"""
import argparse
import base64
import hashlib
import json
import os
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

DEFAULT_EDGE = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    "/usr/bin/microsoft-edge",
]

PAGE = """<!doctype html>
<html><head><title>cq edge interop</title></head><body>pending
<script>
function pattern(n) {
  const b = new Uint8Array(n);
  for (let i = 0; i < n; ++i) b[i] = 97 + (i % 26);
  return b;
}
function same(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; ++i) if (a[i] !== b[i]) return false;
  return true;
}
async function bytes(url, init) {
  const r = await fetch(url, Object.assign({cache: "no-store"}, init || {}));
  if (r.status !== 200) throw new Error(url + " status " + r.status);
  return new Uint8Array(await r.arrayBuffer());
}
async function run() {
  const out = {};
  // Headless --virtual-time-budget fakes the clock, so no timings here.
  const t = async (name, f) => {
    try { await f(); out[name] = "ok"; }
    catch (e) { out[name] = "FAIL " + e; }
  };
  await t("get", async () => {
    const s = new TextDecoder().decode(await bytes("/hello.txt"));
    if (s !== "hello from cpp-quiche\\n") throw new Error("body " + JSON.stringify(s));
  });
  await t("transfer-1MB", async () => {
    if (!same(await bytes("/1mb.bin"), pattern(1000000))) throw new Error("content mismatch");
  });
  await t("multiplexing", async () => {
    // ?sequential: one fetch at a time (the GOAWAY run; see main()).
    if (location.search.includes("sequential")) {
      for (let i = 0; i < 20; ++i) {
        if (!same(await bytes("/m" + i + ".bin"), pattern(1000 * (i + 1)))) throw new Error("m" + i);
      }
      return;
    }
    const got = await Promise.all([...Array(20).keys()].map(i => bytes("/m" + i + ".bin")));
    got.forEach((b, i) => { if (!same(b, pattern(1000 * (i + 1)))) throw new Error("m" + i); });
  });
  await t("post", async () => {
    const s = new TextDecoder().decode(await bytes("/hello.txt", {method: "POST", body: "x".repeat(100000)}));
    if (s !== "hello from cpp-quiche\\n") throw new Error("body " + JSON.stringify(s));
  });
  await t("protocol", async () => {
    const bad = performance.getEntriesByType("resource").filter(e => e.nextHopProtocol !== "h3");
    if (bad.length) throw new Error(bad.map(e => e.name + "=" + e.nextHopProtocol).join(","));
    if (performance.getEntriesByType("navigation")[0].nextHopProtocol !== "h3") throw new Error("navigation");
  });
  document.body.textContent = "RESULT " + JSON.stringify(out);
}
run();
</script></body></html>
"""


def pattern(n: int) -> bytes:
    return bytes((ord("a") + i % 26) for i in range(n))


def der_tlv(buf: bytes, pos: int):
    """Returns (tag, content_start, end) of the DER element at pos."""
    tag = buf[pos]
    length = buf[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(buf[pos:pos + count], "big")
        pos += count
    return tag, pos, pos + length


def spki_pin(cert: bytes) -> str:
    """base64(SHA-256(subjectPublicKeyInfo)) of a DER X.509 certificate."""
    _, cert_body, _ = der_tlv(cert, 0)
    _, pos, _ = der_tlv(cert, cert_body)  # tbsCertificate
    if cert[pos] == 0xA0:  # [0] version
        pos = der_tlv(cert, pos)[2]
    for _ in range(5):  # serial, signature, issuer, validity, subject
        pos = der_tlv(cert, pos)[2]
    end = der_tlv(cert, pos)[2]
    return base64.b64encode(hashlib.sha256(cert[pos:end]).digest()).decode()


class LossyProxy:
    """UDP proxy that drops a seeded fraction of datagrams each way. Each client
    address gets its own upstream socket, so several connections work."""

    def __init__(self, server_port: int, loss: float, seed: int):
        self.server = ("127.0.0.1", server_port)
        self.loss = loss
        self.rng = random.Random(seed)
        self.lock = threading.Lock()
        self.dropped = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.upstreams = {}
        self.running = True
        threading.Thread(target=self._from_clients, daemon=True).start()

    def _drop(self) -> bool:
        with self.lock:
            if self.rng.random() < self.loss:
                self.dropped += 1
                return True
        return False

    def _from_clients(self):
        self.sock.settimeout(0.2)
        while self.running:
            try:
                data, addr = self.sock.recvfrom(65535)
            except (socket.timeout, ConnectionResetError):
                continue
            except OSError:
                return
            up = self.upstreams.get(addr)
            if up is None:
                up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                up.connect(self.server)
                self.upstreams[addr] = up
                threading.Thread(target=self._from_server, args=(up, addr), daemon=True).start()
            if not self._drop():
                up.send(data)

    def _from_server(self, up, addr):
        up.settimeout(0.2)
        while self.running:
            try:
                data = up.recv(65535)
            except (socket.timeout, ConnectionResetError):
                continue
            except OSError:
                return
            if not self._drop():
                self.sock.sendto(data, addr)

    def close(self):
        self.running = False
        time.sleep(0.3)
        self.sock.close()
        for up in self.upstreams.values():
            up.close()


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def netlog_problems(path: str, port: int):
    """QUIC/HTTP3 errors in an Edge net-log for sessions to localhost:port
    (Edge's own background sessions are skipped), ignoring Edge's shutdown."""
    with open(path, encoding="utf-8") as f:
        raw = f.read().rstrip()
    if not raw.endswith("}"):  # Truncated when the browser is killed.
        raw = raw.rstrip(",") + "]}"
    log = json.loads(raw)
    names = {v: k for k, v in log["constants"]["logEventTypes"].items()}
    ours = {e["source"]["id"] for e in log["events"]
            if names.get(e["type"]) == "QUIC_SESSION" and e.get("params", {}).get("host") == "localhost"
            and int(e["params"].get("port", port)) == port}
    problems, lost = [], 0
    for e in log["events"]:
        if e["source"]["id"] not in ours:
            continue
        name = names.get(e["type"], str(e["type"]))
        p = e.get("params", {})
        if name == "QUIC_SESSION_PACKET_LOST":
            lost += 1
        elif name in ("QUIC_SESSION_CLOSED", "QUIC_SESSION_CONNECTION_CLOSE_FRAME_RECEIVED"):
            # 70: QUIC_CONNECTION_CANCELLED (Edge exiting); wire 0x100: H3_NO_ERROR (our graceful close).
            if p.get("quic_error") not in (None, 0, 70) and p.get("quic_wire_error") != 0x100:
                problems.append(f"{name} {json.dumps(p)}")
        elif name in ("QUIC_SESSION_RST_STREAM_FRAME_RECEIVED", "QUIC_SESSION_STOP_SENDING_FRAME_RECEIVED"):
            # H3_REQUEST_REJECTED follows our GOAWAY (the client retries those);
            # STOP_SENDING with H3_NO_ERROR ends an unread request body once
            # the response is complete (RFC 9114 section 4.1.1).
            code = p.get("ietf_error_code")
            if code != 0x10B and not (code == 0x100 and name == "QUIC_SESSION_STOP_SENDING_FRAME_RECEIVED"):
                problems.append(f"{name} {json.dumps(p)}")
        elif name == "HTTP3_UNKNOWN_FRAME_RECEIVED":
            problems.append(f"{name} {json.dumps(p)}")
    return problems, (lost if ours else None)


def run_edge(edge: str, port: int, pin: str, work: str, name: str, timeout: float, query: str = ""):
    profile = os.path.join(work, f"profile-{name}")
    netlog = os.path.join(work, f"netlog-{name}.json")
    args = [
        edge, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
        "--disable-background-networking", "--disable-component-update", "--disable-sync",
        f"--user-data-dir={profile}", "--enable-quic", f"--origin-to-force-quic-on=localhost:{port}",
        f"--ignore-certificate-errors-spki-list={pin}", "--host-resolver-rules=MAP localhost 127.0.0.1",
        f"--log-net-log={netlog}", "--virtual-time-budget=60000", "--dump-dom",
        f"https://localhost:{port}/index.html{query}",
    ]
    start = time.monotonic()
    r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    elapsed = time.monotonic() - start
    marker = r.stdout.find("RESULT ")
    if marker < 0:
        raise RuntimeError(f"{name}: no verdict in DOM (exit {r.returncode}): {r.stdout[:300]!r} {r.stderr[-300:]!r}")
    verdict = json.loads(r.stdout[marker + 7:].split("<", 1)[0])
    failed = {k: v for k, v in verdict.items() if not v.startswith("ok")}
    problems, lost = netlog_problems(netlog, port)
    if lost is None:
        raise RuntimeError(f"{name}: no QUIC session to localhost:{port} in the net-log")
    print(f"{'FAIL' if failed or problems else 'PASS'} {name}: {elapsed:.1f}s, Edge saw {lost} lost packet(s)")
    for k, v in verdict.items():
        print(f"     {k}: {v}")
    for p in problems:
        print(f"     net-log: {p}")
    return not failed and not problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", required=True)
    ap.add_argument("--edge")
    ap.add_argument("--loss", type=float, default=0.0)
    ap.add_argument("--keep", action="store_true", help="keep the work directory (net-logs, server log)")
    args = ap.parse_args()
    edge = args.edge or next((p for p in DEFAULT_EDGE if os.path.exists(p)), None)
    if not edge:
        print("FAIL: Edge not found; pass --edge")
        return 1

    work = tempfile.mkdtemp(prefix="cq_edge_")
    root = os.path.join(work, "root")
    os.makedirs(root)
    with open(os.path.join(root, "index.html"), "w", encoding="utf-8") as f:
        f.write(PAGE)
    with open(os.path.join(root, "hello.txt"), "wb") as f:
        f.write(b"hello from cpp-quiche\n")
    with open(os.path.join(root, "1mb.bin"), "wb") as f:
        f.write(pattern(1000000))
    for i in range(20):
        with open(os.path.join(root, f"m{i}.bin"), "wb") as f:
            f.write(pattern(1000 * (i + 1)))

    servers = []

    def start_server(name, *extra):
        port = free_udp_port()
        cert = os.path.join(work, f"cert-{name}.der")
        log = open(os.path.join(work, f"server-{name}.log"), "w")
        proc = subprocess.Popen([args.server, "--port", str(port), "--root", root, "--cert-out", cert,
                                 "--max-seconds", "900", *extra], stderr=log)
        servers.append((proc, log))
        for _ in range(50):
            if os.path.exists(cert) and os.path.getsize(cert) > 0:
                break
            time.sleep(0.1)
        time.sleep(0.2)
        with open(cert, "rb") as f:
            return port, spki_pin(f.read())

    ok = True
    proxies = []
    try:
        port, pin = start_server("main")
        ok = run_edge(edge, port, pin, work, "direct", 120)
        if ok:
            # GOAWAY after every 4 requests: Edge moves to new connections
            # (RFC 9114 section 5.2). Fetches go one at a time: when a GOAWAY
            # lands in a burst, Chromium can fail a fetch it had just bound to
            # that connection (ERR_CONNECTION_CLOSED) without sending it.
            gport, gpin = start_server("goaway", "--max-requests", "4")
            ok = run_edge(edge, gport, gpin, work, "goaway-every-4-requests", 120, "?sequential")
        if ok and args.loss > 0:
            for seed in (1, 2, 3):
                proxy = LossyProxy(port, args.loss, seed)
                proxies.append(proxy)
                ok = run_edge(edge, proxy.port, pin, work, f"lossy-{int(args.loss * 100)}%-seed{seed}", 300)
                print(f"     proxy dropped {proxy.dropped} datagrams")
                proxy.close()
                if not ok:
                    break
    except Exception as e:  # noqa: BLE001
        print(f"FAIL: {type(e).__name__}: {e}")
        ok = False
    finally:
        for proxy in proxies:
            proxy.running = False
        for proc, log in servers:
            proc.kill()
            proc.wait()
            log.close()
        if args.keep or not ok:
            print(f"work directory: {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
