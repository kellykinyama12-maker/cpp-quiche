#!/usr/bin/env python3
"""Writes seed corpora for the fuzz targets from the RFC vectors.

Usage: python tools/make_fuzz_corpus.py
Each fuzz target reads a one-byte selector before its input (see fuzz/*.cpp).
"""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
INC = ROOT / "tests" / "vectors" / "rfc_packet_vectors.inc"
INC_8448 = ROOT / "tests" / "vectors" / "rfc8448_vectors.inc"


def vectors(path=INC):
    text = path.read_text(encoding="utf-8")
    out = {}
    for m in re.finditer(r"std::string_view (\w+) =((?:\s*\"[0-9a-f]*\")+);", text):
        out[m.group(1)] = bytes.fromhex("".join(re.findall(r"\"([0-9a-f]*)\"", m.group(2))))
    return out


def write(target, name, data):
    d = ROOT / "fuzz" / "corpus" / target
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_bytes(data)


def main():
    v = vectors()
    for ver in ("v1", "v2"):
        write("fuzz_unprotect", f"{ver}_client_initial", v[f"{ver}_client_protected"])
        write("fuzz_unprotect", f"{ver}_server_initial", v[f"{ver}_server_protected"])
        write("fuzz_unprotect", f"{ver}_coalesced", v[f"{ver}_server_protected"] + v[f"{ver}_server_protected"])
        for name in ("client_protected", "server_protected", "retry"):
            write("fuzz_packet_header", f"{ver}_{name}", b"\x00" + v[f"{ver}_{name}"])
        write("fuzz_frame", f"{ver}_client_crypto", b"\x00" + v[f"{ver}_client_crypto_frame"])
        write("fuzz_frame", f"{ver}_server_payload", b"\x00" + v[f"{ver}_server_payload"])
    write("fuzz_packet_header", "short", b"\x08" + bytes.fromhex("41a1a2a3a4a5a6a7a8000102030405060708090a0b0c0d0e0f"))
    write("fuzz_packet_header", "vn", b"\x00" + bytes.fromhex("8000000000040102030404a1a2a3a4000000016b3343cf"))
    write("fuzz_frame", "mixed_1rtt", b"\x03" + bytes.fromhex(
        "01" "0305000102010203" "0f040040020102" "314001aa" "1c0a080000" "1d0100" "1e"
        "18020110a1a2a3a4a5a6a7a8a9aab0b1b2b3b4b5" "000102030405060708090a0b0c0d0e0f"
        "1a0102030405060708" "1b0102030405060708" "120a" "1305" "1601" "1702"))
    # Client transport params (selector bit 0 = 1: local endpoint is the server).
    write("fuzz_transport_params", "client", b"\x01" + bytes.fromhex(
        "0408ffffffffffffffff" "05048000ffff" "07048000ffff" "0801100104800075300901100f088394c8f03e515708"
        "06048000ffff"))
    write("fuzz_transport_params", "server", b"\x00" + bytes.fromhex(
        "0008010203040506070802100000000000000000000000000000000001048000753003024580"
        "0e0104" "0f04a1a2a3a4" "1002b1b2" "20027fff"))

    # TLS messages (RFC 8448): selector, then the message body (no header).
    t = vectors(INC_8448)
    for sel, name in enumerate(("client_hello", "server_hello", "encrypted_extensions", "certificate",
                                "certificate_verify")):
        write("fuzz_tls_messages", name, bytes([sel]) + t[name][4:])
    write("fuzz_tls_messages", "server_client_hello", b"\x05" + t["client_hello"])

    # Reassembly: the RFC 8448 server flight, delivered in two overlapping,
    # out-of-order chunks: (offset u16, length u8, bytes).
    flight = (t["encrypted_extensions"] + t["certificate"])[:300]
    ops = b""
    for off, ln in ((100, 200), (0, 120), (90, 30)):
        ops += off.to_bytes(2, "big") + bytes([ln]) + flight[off:off + ln]
    write("fuzz_handshake_reader", "rfc8448_flight", ops)

    # STREAM reassembly: out-of-order writes, a FIN, interleaved reads.
    stream = bytes(range(200))
    ops = b""
    for off, ln in ((100, 100), (0, 120), (50, 20)):
        fin = 4 if off + ln == 200 else 0
        ops += bytes([0 | fin]) + off.to_bytes(2, "big") + bytes([ln]) + stream[off:off + ln]
        ops += b"\x01\x40"
    write("fuzz_recv_buf", "reorder_fin", ops + b"\x01\xff\x01\xff")
    write("fuzz_recv_buf", "reset", b"\x00\x00\x00\x10" + stream[:16] + b"\x01\x08" + b"\x02\x00\x40\x01\x10")
    write("fuzz_recv_buf", "shutdown", b"\x00\x00\x00\x10" + stream[:16] + b"\x03" + b"\x04\x00\x10\x00\x01\x10")

    # 1-RTT frames: a mode byte (0 raw streams, 1 HTTP/3), then packets of
    # (len u8, plaintext frames).
    def pkt(frames):
        return bytes([len(frames)]) + frames
    stream0 = bytes.fromhex("0f000005") + b"hello"          # STREAM id 0, off 0, len 5, FIN
    stream4 = bytes.fromhex("0e04004040") + bytes(range(64))  # STREAM id 4, off 0, len 64
    write("fuzz_connection_frames", "streams", b"\x00" + pkt(stream0) + pkt(stream4) + pkt(bytes.fromhex("01")))
    write("fuzz_connection_frames", "control", b"\x00" + pkt(bytes.fromhex(
        "0500" "09"        # STOP_SENDING 0, 9
        "040005" "05"      # RESET_STREAM 4, 5, final 5
        "104fa0"           # MAX_DATA 4000
        "12" "0a"          # MAX_STREAMS bidi 10
        "1a0102030405060708")) + pkt(bytes.fromhex("0200000000")))  # PATH_CHALLENGE; ACK 0
    # HTTP/3: client control stream 2 (type 0, SETTINGS), a GET on stream 0
    # (QPACK static: :method GET, :scheme https, :path /), and a POST with DATA.
    control = bytes([0x00, 0x04, 0x03, 0x06, 0x44, 0x00])     # SETTINGS {0x06: 1024}
    get = bytes([0x01, 0x05, 0x00, 0x00, 0xd1, 0xd7, 0xc1])  # HEADERS: GET https /
    post = bytes([0x01, 0x05, 0x00, 0x00, 0xd4, 0xd7, 0xc1]) + bytes([0x00, 0x03]) + b"abc"
    def stream(sid, data, fin):
        return bytes([0x0f if fin else 0x0e, sid, 0x00, 0x40 | (len(data) >> 8), len(data) & 0xff]) + data
    write("fuzz_connection_frames", "h3_get", b"\x01" + pkt(stream(2, control, False)) + pkt(stream(0, get, True)) +
          pkt(stream(4, post, True)) + pkt(bytes.fromhex("0200000000")))

    # QPACK: selector 0 = field section (RFC 9204 B.1, and a literal-name
    # section), 1 = Huffman string (RFC 7541 C.4.1).
    write("fuzz_qpack", "rfc9204_b1", b"\x00" + bytes.fromhex("0000510b2f696e6465782e68746d6c"))
    write("fuzz_qpack", "literals", b"\x00" + bytes.fromhex("0000d9" "5f1d03313233" "2a82a8eb83a8eb10649cbf"))
    write("fuzz_qpack", "huffman", b"\x01" + bytes.fromhex("f1e3c2e5f23a6ba0ab90f4ff"))
    # Selector 2: decoder records [kind][len][bytes]: the RFC 9204 B.2
    # encoder stream and stream 4 section, then a blocked section, a
    # Duplicate, and the section again.
    b2_enc = bytes.fromhex("3fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d706c652f70617468")
    dec = bytes([1, len(b2_enc)]) + b2_enc + bytes([2, 4]) + bytes.fromhex("03811011")
    dec += bytes([4, 5]) + bytes.fromhex("050080c181") + bytes([1, 1, 0x00]) + bytes([1, 1, 0x00])
    dec += bytes([4, 5]) + bytes.fromhex("050080c181")
    write("fuzz_qpack", "dynamic_decoder", b"\x02" + dec)
    # Selector 3: lag 2, then header lists [count][name][len][value]...
    lists = b""
    for i in range(12):
        lists += bytes([3, 0, 9]) + b"cq-server" + bytes([1, 9]) + b"text/html" + bytes([2, 1]) + bytes([0x30 + i % 4])
    write("fuzz_qpack", "round_trip", b"\x03" + bytes([2]) + lists)

    # Client Initial plaintext for accept(): (len u16, frames). The RFC 9001
    # client Initial CRYPTO frame carries a real ClientHello (no ALPN or QUIC
    # transport parameters, so the server answers with an alert), split in two
    # out-of-order frames, then an ACK of the server's first packet.
    ch = v["v1_client_crypto_frame"]
    def init_pkt(frames):
        return len(frames).to_bytes(2, "big") + frames
    write("fuzz_connection_initial", "client_hello", init_pkt(ch))
    body = ch[4:]  # CRYPTO type, offset 0, 2-byte length
    first, second = body[:100], body[100:]
    second_frame = bytes([0x06, 0x40, 0x64, 0x40 | (len(second) >> 8), len(second) & 0xff]) + second
    first_frame = bytes([0x06, 0x00, 0x40, 0x64]) + first
    write("fuzz_connection_initial", "split", init_pkt(second_frame) + init_pkt(first_frame) +
          init_pkt(bytes.fromhex("0200000000")))


if __name__ == "__main__":
    main()
