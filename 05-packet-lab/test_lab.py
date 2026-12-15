import socket
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lab


def build_frame(sport, dport, payload, proto=6, ethertype=b"\x08\x00"):
    eth = b"\x00" * 12 + ethertype
    ip = bytearray(20)
    ip[0] = 0x45
    ip[9] = proto
    tcp = bytearray(20)
    tcp[0:4] = struct.pack("!HH", sport, dport)
    tcp[12] = 5 << 4
    return eth + bytes(ip) + bytes(tcp) + payload


def test_parse_tcp_frame_extracts_ports_and_payload():
    assert lab.parse_tcp_frame(build_frame(1234, 80, b"hello")) == (1234, 80, b"hello")


def test_parse_ignores_non_tcp_and_non_ipv4_and_truncated():
    assert lab.parse_tcp_frame(build_frame(1, 2, b"x", proto=17)) is None
    assert lab.parse_tcp_frame(build_frame(1, 2, b"x", ethertype=b"\x86\xdd")) is None
    assert lab.parse_tcp_frame(b"\x00" * 20) is None


def test_looks_like_tls():
    assert lab.looks_like_tls(b"\x16\x03\x01\x02\x00")
    assert not lab.looks_like_tls(b"POST /login HTTP/1.1")


def test_pcap_header_and_record(tmp_path):
    f = build_frame(1, 2, b"abc")
    p = tmp_path / "x.pcap"
    lab.write_pcap(p, [(1700000000.5, f)])
    raw = p.read_bytes()
    magic, vmaj, vmin, _, _, snap, link = struct.unpack("<IHHiIII", raw[:24])
    assert (magic, vmaj, vmin, link) == (0xA1B2C3D4, 2, 4, 1)
    sec, usec, caplen, origlen = struct.unpack("<IIII", raw[24:40])
    assert (sec, usec, caplen, origlen) == (1700000000, 500000, len(f), len(f))
    assert raw[40:] == f


def can_capture():
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        s.close()
        return True
    except (PermissionError, AttributeError, OSError):
        return False


@pytest.mark.skipif(not can_capture(), reason="needs root and Linux AF_PACKET")
def test_end_to_end_http_leaks_https_does_not(tmp_path):
    res = lab.run_lab(tmp_path)
    assert res["statuses"] == (200, 200)
    assert res["http"]["password_visible"] is True
    assert res["https"]["password_visible"] is False
    assert res["https"]["tls_records"] is True
    assert (tmp_path / "http.pcap").stat().st_size > 24
