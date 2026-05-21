"""
tests/test_dpi.py - Unit and integration tests for the Python DPI engine.

Run with:  python -m pytest tests/ -v
"""

import struct
import sys
import os
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.types          import FiveTuple, AppType, classify_sni
from src.packet_parser  import parse
from src.sni_extractor  import extract_sni, extract_http_host, extract_dns_name
from src.connection_tracker import ConnectionTracker
from src.rule_manager   import RuleManager
from src.pcap_io        import PcapReader, PcapWriter, RawPacket
from src.engine         import DPIEngine
from src import print_report  # ensure Stats.print_report is patched


# ─── Helpers ────────────────────────────────────────────────────────────────

def _eth(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff", etype=0x0800):
    s = bytes.fromhex(src.replace(":", ""))
    d = bytes.fromhex(dst.replace(":", ""))
    return d + s + struct.pack(">H", etype)


def _ipv4(src="192.168.1.1", dst="10.0.0.1", proto=6, payload_len=20):
    s = bytes(int(x) for x in src.split("."))
    d = bytes(int(x) for x in dst.split("."))
    total = 20 + payload_len
    return struct.pack(">BBHHHBBH", 0x45, 0, total, 1, 0x4000, 64, proto, 0) + s + d


def _tcp(sport=12345, dport=443, flags=0x18, data_offset_words=5):
    do = (data_offset_words << 4)
    return struct.pack(">HHIIBBHHH", sport, dport, 0, 0, do, flags, 65535, 0, 0)


def _udp(sport=54321, dport=53, payload_len=0):
    return struct.pack(">HHHH", sport, dport, 8 + payload_len, 0)


def _tls_client_hello(sni: str) -> bytes:
    sni_b = sni.encode()
    sni_entry = struct.pack(">BH", 0, len(sni_b)) + sni_b
    sni_list  = struct.pack(">H", len(sni_entry)) + sni_entry
    sni_ext   = struct.pack(">HH", 0x0000, len(sni_list)) + sni_list

    exts      = struct.pack(">H", len(sni_ext)) + sni_ext

    ch_body   = (struct.pack(">H", 0x0303) +       # version
                 bytes(32) +                         # random
                 struct.pack("B", 0) +               # session id len
                 struct.pack(">HH", 2, 0x1301) +     # cipher suites
                 struct.pack("BB", 1, 0) +            # compression
                 exts)

    hs = struct.pack("B", 1) + struct.pack(">I", len(ch_body))[1:] + ch_body
    rec = struct.pack("B", 0x16) + struct.pack(">HH", 0x0301, len(hs)) + hs
    return rec


def _dns_query(domain: str) -> bytes:
    txid  = struct.pack(">H", 0xABCD)
    flags = struct.pack(">H", 0x0100)
    qd    = struct.pack(">HHHH", 1, 0, 0, 0)
    q     = b""
    for label in domain.split("."):
        q += struct.pack("B", len(label)) + label.encode()
    q += struct.pack("BHH", 0, 1, 1)
    return txid + flags + qd + q


def make_pcap(packets: list[bytes]) -> Path:
    tmp = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False)
    tmp.close()
    with PcapWriter(tmp.name) as w:
        for i, data in enumerate(packets):
            w.write(RawPacket(1700000000 + i, 0, len(data), data))
    return Path(tmp.name)


# ─── Types ──────────────────────────────────────────────────────────────────

class TestClassifySNI:
    def test_youtube(self):
        assert classify_sni("www.youtube.com") == AppType.YOUTUBE

    def test_googlevideo(self):
        assert classify_sni("r3---sn-abc.googlevideo.com") == AppType.YOUTUBE

    def test_facebook(self):
        assert classify_sni("www.facebook.com") == AppType.FACEBOOK

    def test_instagram(self):
        assert classify_sni("www.instagram.com") == AppType.INSTAGRAM

    def test_tiktok(self):
        assert classify_sni("www.tiktok.com") == AppType.TIKTOK

    def test_unknown_returns_https(self):
        assert classify_sni("www.obscure-site.io") == AppType.HTTPS

    def test_case_insensitive(self):
        assert classify_sni("YOUTUBE.COM") == AppType.YOUTUBE


class TestFiveTuple:
    def test_reversed(self):
        ft = FiveTuple("1.2.3.4", "5.6.7.8", 1234, 443, 6)
        rev = ft.reversed()
        assert rev.src_ip == "5.6.7.8"
        assert rev.dst_port == 1234


# ─── SNI extractor ──────────────────────────────────────────────────────────

class TestExtractSNI:
    def test_basic_sni(self):
        ch = _tls_client_hello("www.youtube.com")
        assert extract_sni(ch) == "www.youtube.com"

    def test_no_sni_short_payload(self):
        assert extract_sni(b"\x16\x03\x01") is None

    def test_not_tls(self):
        assert extract_sni(b"GET / HTTP/1.1\r\n") is None

    def test_various_snis(self):
        for domain in ["github.com", "discord.com", "api.twitter.com"]:
            ch = _tls_client_hello(domain)
            assert extract_sni(ch) == domain, f"Failed for {domain}"


class TestExtractHTTPHost:
    def test_basic(self):
        req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        assert extract_http_host(req) == "example.com"

    def test_strips_port(self):
        req = b"POST /api HTTP/1.1\r\nHost: example.com:8080\r\n\r\n"
        assert extract_http_host(req) == "example.com"

    def test_not_http(self):
        assert extract_http_host(b"\x16\x03\x01\x00\x10") is None

    def test_no_host(self):
        req = b"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n"
        assert extract_http_host(req) is None


class TestExtractDNS:
    def test_basic(self):
        q = _dns_query("www.google.com")
        assert extract_dns_name(q) == "www.google.com"

    def test_short(self):
        assert extract_dns_name(b"\x00" * 5) is None


# ─── Packet parser ──────────────────────────────────────────────────────────

class TestPacketParser:
    def _make_tcp_pkt(self, sport=54321, dport=443, payload=b""):
        eth = _eth()
        ip  = _ipv4(payload_len=20 + len(payload))
        tcp = _tcp(sport=sport, dport=dport)
        return eth + ip + tcp + payload

    def _make_udp_pkt(self, sport=54321, dport=53, payload=b""):
        eth = _eth()
        ip  = _ipv4(proto=17, payload_len=8 + len(payload))
        udp = _udp(sport=sport, dport=dport, payload_len=len(payload))
        return eth + ip + udp + payload

    def test_tcp_parsed(self):
        data = self._make_tcp_pkt()
        pkt  = parse(data)
        assert pkt is not None
        assert pkt.has_tcp
        assert pkt.dst_port == 443

    def test_udp_dns(self):
        payload = _dns_query("test.com")
        data    = self._make_udp_pkt(dport=53, payload=payload)
        pkt     = parse(data)
        assert pkt is not None
        assert pkt.has_udp
        assert pkt.is_dns

    def test_ip_addresses(self):
        data = self._make_tcp_pkt()
        pkt  = parse(data)
        assert pkt.src_ip == "192.168.1.1"
        assert pkt.dst_ip == "10.0.0.1"

    def test_too_short(self):
        assert parse(b"\x00" * 10) is None


# ─── Connection tracker ──────────────────────────────────────────────────────

class TestConnectionTracker:
    def _make_pkt(self, src="1.2.3.4", dst="5.6.7.8",
                  sport=1000, dport=443):
        eth = _eth()
        ip  = _ipv4(src=src, dst=dst)
        tcp = _tcp(sport=sport, dport=dport)
        data = eth + ip + tcp
        return parse(data)

    def test_same_flow_both_directions(self):
        tracker = ConnectionTracker()
        p1 = self._make_pkt("1.1.1.1", "2.2.2.2", 1234, 443)
        p2 = self._make_pkt("2.2.2.2", "1.1.1.1", 443, 1234)
        f1 = tracker.get_or_create(p1)
        f2 = tracker.get_or_create(p2)
        assert f1 is f2

    def test_different_flows(self):
        tracker = ConnectionTracker()
        p1 = self._make_pkt("1.1.1.1", "2.2.2.2", 1111, 443)
        p2 = self._make_pkt("1.1.1.1", "3.3.3.3", 2222, 443)
        f1 = tracker.get_or_create(p1)
        f2 = tracker.get_or_create(p2)
        assert f1 is not f2

    def test_mark_blocked_propagates(self):
        tracker = ConnectionTracker()
        p1 = self._make_pkt()
        tracker.mark_blocked(p1)
        f = tracker.get(p1)
        assert f is not None and f.blocked


# ─── Rule manager ────────────────────────────────────────────────────────────

class TestRuleManager:
    def _pkt(self, src_ip="1.2.3.4", app=AppType.UNKNOWN, sni=None,
             dport=443):
        from src.types import ParsedPacket
        p = ParsedPacket()
        p.src_ip   = src_ip
        p.dst_ip   = "5.6.7.8"
        p.src_port = 12345
        p.dst_port = dport
        p.protocol = 6
        p.app      = app
        p.sni      = sni
        return p

    def test_block_ip(self):
        r = RuleManager()
        r.block_ip("1.2.3.4")
        assert r.should_block(self._pkt(src_ip="1.2.3.4"))
        assert not r.should_block(self._pkt(src_ip="9.9.9.9"))

    def test_block_app(self):
        r = RuleManager()
        r.block_app("YouTube")
        assert r.should_block(self._pkt(app=AppType.YOUTUBE))
        assert not r.should_block(self._pkt(app=AppType.GITHUB))

    def test_block_domain(self):
        r = RuleManager()
        r.block_domain("tiktok")
        assert r.should_block(self._pkt(sni="www.tiktok.com"))
        assert not r.should_block(self._pkt(sni="www.google.com"))

    def test_block_port(self):
        r = RuleManager()
        r.block_port(6881)
        assert r.should_block(self._pkt(dport=6881))
        assert not r.should_block(self._pkt(dport=443))

    def test_block_cidr(self):
        r = RuleManager()
        r.block_cidr("192.168.0.0/16")
        assert r.should_block(self._pkt(src_ip="192.168.1.50"))
        assert not r.should_block(self._pkt(src_ip="10.0.0.1"))

    def test_allow_overrides_block(self):
        r = RuleManager()
        r.block_ip("1.2.3.4")
        r.allow_ip("1.2.3.4")
        assert not r.should_block(self._pkt(src_ip="1.2.3.4"))

    def test_invalid_app_raises(self):
        r = RuleManager()
        try:
            r.block_app("NONEXISTENT_APP_XYZ")
            assert False, "Should have raised"
        except ValueError:
            pass


# ─── Integration test ────────────────────────────────────────────────────────

class TestIntegration:
    def _youtube_packet(self):
        sni_payload = _tls_client_hello("www.youtube.com")
        eth = _eth()
        ip  = _ipv4(src="192.168.1.100", dst="142.250.185.110",
                    payload_len=20 + len(sni_payload))
        tcp = _tcp(sport=54321, dport=443)
        return eth + ip + tcp + sni_payload

    def _github_packet(self):
        sni_payload = _tls_client_hello("github.com")
        eth = _eth()
        ip  = _ipv4(src="192.168.1.100", dst="140.82.114.4",
                    payload_len=20 + len(sni_payload))
        tcp = _tcp(sport=54322, dport=443)
        return eth + ip + tcp + sni_payload

    def test_block_youtube_passes_github(self):
        pcap_in  = make_pcap([self._youtube_packet(), self._github_packet()])
        pcap_out = Path(tempfile.mktemp(suffix=".pcap"))
        try:
            engine = DPIEngine(progress=False)
            engine.rules.block_app("YouTube")
            stats = engine.run(pcap_in, pcap_out, show_progress=False)

            assert stats.total_packets == 2
            assert stats.dropped  == 1
            assert stats.forwarded == 1
        finally:
            pcap_in.unlink(missing_ok=True)
            pcap_out.unlink(missing_ok=True)

    def test_pcap_roundtrip(self):
        """Packets written to output PCAP are readable again."""
        pkts = [self._github_packet(), self._github_packet()]
        pcap_in  = make_pcap(pkts)
        pcap_out = Path(tempfile.mktemp(suffix=".pcap"))
        try:
            engine = DPIEngine(progress=False)
            engine.run(pcap_in, pcap_out, show_progress=False)
            with PcapReader(pcap_out) as r:
                out_pkts = list(r)
            assert len(out_pkts) == 2
        finally:
            pcap_in.unlink(missing_ok=True)
            pcap_out.unlink(missing_ok=True)

    def test_export_json(self):
        import json
        pcap_in  = make_pcap([self._github_packet()])
        pcap_out = Path(tempfile.mktemp(suffix=".pcap"))
        json_out = Path(tempfile.mktemp(suffix=".json"))
        try:
            engine = DPIEngine(progress=False)
            engine.run(pcap_in, pcap_out, show_progress=False)
            engine.export_flows_json(json_out)
            data = json.loads(json_out.read_text())
            assert isinstance(data, list)
            assert len(data) > 0
            assert "sni" in data[0]
        finally:
            for p in (pcap_in, pcap_out, json_out):
                p.unlink(missing_ok=True)


if __name__ == "__main__":
    import pytest
    sys.exit(pytest.main([__file__, "-v"]))
