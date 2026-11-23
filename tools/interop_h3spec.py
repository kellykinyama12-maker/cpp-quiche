#!/usr/bin/env python3
"""Runs h3spec (HTTP/3 and QUIC conformance checks) against cq_server.

Usage: python tools/interop_h3spec.py --server build/mingw-release/cq_server.exe
                                      [--wsl-distro Ubuntu-24.04] [--h3spec PATH]

h3spec (https://github.com/kazu-yamamoto/h3spec) publishes Linux and macOS
binaries only. On Windows the script runs the Linux binary in WSL, downloading
the pinned release into ~/.cache/cq-h3spec there on first use, and connects to
cq_server on the Windows host through the WSL gateway address. Elsewhere, pass
--h3spec with the path to a local binary.

The 0-RTT case is skipped (cq_server does not offer 0-RTT). The first case is
run once as a warm-up, since the first datagram from a fresh WSL network can
be lost. Exits non-zero unless every case passes.

Standard library only.
"""
import argparse
import os
import re
import socket
import subprocess
import sys
import time

H3SPEC_VERSION = "v0.1.15"
H3SPEC_URL = f"https://github.com/kazu-yamamoto/h3spec/releases/download/{H3SPEC_VERSION}/h3spec-linux-x86_64"
WARM_UP = "large offset"


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("0.0.0.0", 0))
        return s.getsockname()[1]


def wsl(distro: str, script: str, timeout: float) -> subprocess.CompletedProcess:
    return subprocess.run(["wsl.exe", "-d", distro, "-e", "bash", "-c", script], capture_output=True,
                          timeout=timeout, encoding="utf-8", errors="replace")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", required=True)
    ap.add_argument("--wsl-distro", default="Ubuntu-24.04")
    ap.add_argument("--h3spec", help="local h3spec binary (instead of WSL)")
    ap.add_argument("--host", help="address h3spec connects to (default: WSL gateway, or 127.0.0.1)")
    args = ap.parse_args()

    use_wsl = args.h3spec is None
    if use_wsl and os.name != "nt":
        print("FAIL: pass --h3spec outside Windows")
        return 1

    if use_wsl:
        cache = "$HOME/.cache/cq-h3spec"
        binary = f"{cache}/h3spec-{H3SPEC_VERSION}"
        r = wsl(args.wsl_distro,
                f"mkdir -p {cache} && (test -x {binary} || (curl -fsSL -o {binary}.tmp {H3SPEC_URL} && "
                f"chmod +x {binary}.tmp && mv {binary}.tmp {binary})) && ip route | awk '/^default/ {{print $3}}'",
                300)
        if r.returncode != 0:
            print(f"FAIL: preparing h3spec in WSL ({args.wsl_distro}): {r.stdout} {r.stderr}")
            return 1
        host = args.host or r.stdout.strip().splitlines()[-1]
    else:
        binary = args.h3spec
        host = args.host or "127.0.0.1"

    port = free_udp_port()
    server = subprocess.Popen([args.server, "--port", str(port), "--max-seconds", "600"],
                              stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.5)

        def run(extra: str, timeout: float) -> str:
            cmd = f"{binary} -n {extra} {host} {port} 2>&1"
            if use_wsl:
                return wsl(args.wsl_distro, cmd, timeout).stdout
            return subprocess.run(cmd, shell=True, capture_output=True, timeout=timeout, encoding="utf-8",
                                  errors="replace").stdout

        run(f"-m '{WARM_UP}'", 60)
        out = run("-s 0-RTT", 300)
    finally:
        server.kill()
        server.wait()

    summary = re.search(r"(\d+) examples?, (\d+) failures?(?:, (\d+) pending)?", out)
    if not summary:
        print(f"FAIL: no h3spec summary in output:\n{out[-2000:]}")
        return 1
    examples, failures = int(summary.group(1)), int(summary.group(2))
    pending = int(summary.group(3) or 0)
    for line in out.splitlines():
        if "\u2718" in line or "PENDING" in line or "\u2010]" in line:
            print(line.rstrip())
    if failures:
        print(out[out.find("Failures:"):].rstrip())
    verdict = "PASS" if failures == 0 and pending == 0 else "FAIL"
    print(f"{verdict} h3spec {H3SPEC_VERSION}: {examples} cases, {failures} failed, {pending} pending")
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
