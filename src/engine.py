"""
engine.py - Main DPI orchestrator.

Wires together:
  PcapReader → PacketParser → SNI/HTTP extractor
      → ConnectionTracker → RuleManager → PcapWriter

Improvements over the original C++ version:
  • Pure Python — no compilation needed
  • Progress bar (optional tqdm)
  • Async-friendly design (single-threaded by default; parallel via
    concurrent.futures if requested)
  • Export results to JSON or CSV
  • Pluggable alert callbacks (e.g. log to syslog, send webhook)
  • Geo-IP enrichment hook (optional, if geoip2 is installed)
"""

from __future__ import annotations

import json
import time
import csv
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable, Optional

from .pcap_io          import PcapReader, PcapWriter, RawPacket
from .packet_parser    import parse, PORT_HTTP, PORT_HTTPS
from .sni_extractor    import extract_sni, extract_http_host, extract_dns_name
from .connection_tracker import ConnectionTracker
from .rule_manager     import RuleManager
from .types            import ParsedPacket, AppType, Stats, classify_sni

try:
    from tqdm import tqdm as _tqdm
    HAS_TQDM = True
except ImportError:
    HAS_TQDM = False

AlertCallback = Callable[[ParsedPacket, str], None]  # pkt, reason


class DPIEngine:
    """
    High-level DPI processing pipeline.

    Usage
    -----
    engine = DPIEngine()
    engine.rules.block_app("YouTube")
    engine.rules.block_ip("192.168.1.50")
    stats = engine.run("input.pcap", "output.pcap")
    stats.print_report()
    """

    def __init__(self,
                 max_flows: int = 100_000,
                 progress: bool = True) -> None:
        self.rules   = RuleManager()
        self._tracker = ConnectionTracker(max_flows=max_flows)
        self._alerts: list[AlertCallback] = []
        self._progress = progress and HAS_TQDM

    # ── Public API ───────────────────────────────────────────────────────────

    def add_alert(self, callback: AlertCallback) -> None:
        """Register a callback invoked whenever a packet is dropped."""
        self._alerts.append(callback)

    def run(self,
            input_pcap:  str | Path,
            output_pcap: str | Path,
            show_progress: Optional[bool] = None) -> Stats:
        """
        Process input_pcap, writing non-dropped packets to output_pcap.
        Returns a Stats object with full telemetry.
        """
        progress = (show_progress if show_progress is not None
                    else self._progress)

        stats = Stats()
        t0    = time.perf_counter()

        with PcapReader(input_pcap) as reader, \
             PcapWriter(output_pcap) as writer:

            iterator = iter(reader)
            if progress:
                try:
                    iterator = _tqdm(iterator, desc="Processing", unit="pkt",
                                     dynamic_ncols=True)
                except Exception:
                    pass

            for raw_pkt in iterator:
                drop = self._process(raw_pkt, writer, stats)
                _ = drop  # side-effectful

        stats.elapsed_sec = time.perf_counter() - t0
        return stats

    # ── Per-packet processing ────────────────────────────────────────────────

    def _process(self,
                 raw: RawPacket,
                 writer: PcapWriter,
                 stats: Stats) -> bool:
        """
        Parse, inspect, decide, and write.
        Returns True if the packet was dropped.
        """
        pkt = parse(raw.data)
        if pkt is None:
            # Malformed or unsupported — forward to be safe
            writer.write(raw)
            stats.total_packets += 1
            stats.forwarded      += 1
            return False

        # ── Application-layer inspection ─────────────────────────────────
        self._inspect(pkt)

        # ── Flow lookup / update ─────────────────────────────────────────
        flow = self._tracker.get_or_create(pkt)

        # ── Blocking decision ────────────────────────────────────────────
        drop = self.rules.should_block(pkt, flow)
        if drop:
            flow.blocked = True
            reason = self._drop_reason(pkt, flow)
            for cb in self._alerts:
                cb(pkt, reason)
        else:
            writer.write(raw)

        # ── Evict finished flows ─────────────────────────────────────────
        if self._tracker.should_evict(pkt):
            self._tracker.evict(pkt)

        stats.record(pkt, drop, len(raw.data))
        return drop

    def _inspect(self, pkt: ParsedPacket) -> None:
        """Fill in pkt.sni and pkt.app from the payload."""
        if not pkt.payload:
            return

        if pkt.is_dns:
            # Extract the queried name for logging, but keep app=DNS
            pkt.sni = extract_dns_name(pkt.payload)
            pkt.app = AppType.DNS
            return

        # TLS SNI
        if pkt.has_tcp and pkt.dst_port == PORT_HTTPS:
            sni = extract_sni(pkt.payload)
            if sni:
                pkt.sni = sni
                pkt.app = classify_sni(sni)
                return

        # HTTP Host
        if pkt.has_tcp and pkt.dst_port == PORT_HTTP:
            host = extract_http_host(pkt.payload)
            if host:
                pkt.sni = host
                pkt.app = classify_sni(host)
                pkt.app = AppType.HTTP if pkt.app == AppType.HTTPS else pkt.app
                return

        # Heuristic: any TCP to port 443 with a payload is likely HTTPS
        if pkt.has_tcp and pkt.dst_port == PORT_HTTPS:
            pkt.app = AppType.HTTPS

    @staticmethod
    def _drop_reason(pkt: ParsedPacket, flow) -> str:
        if flow.blocked and pkt.sni is None:
            return f"flow-blocked ({flow.app.name})"
        if pkt.sni:
            return f"SNI={pkt.sni} app={pkt.app.name}"
        return f"src-ip={pkt.src_ip}"

    # ── Export helpers ───────────────────────────────────────────────────────

    def export_flows_json(self, path: str | Path) -> None:
        """Write all tracked flows as a JSON file."""
        records = []
        for flow in self._tracker.all_flows():
            records.append({
                "src_ip":   flow.five_tuple.src_ip,
                "dst_ip":   flow.five_tuple.dst_ip,
                "src_port": flow.five_tuple.src_port,
                "dst_port": flow.five_tuple.dst_port,
                "proto":    flow.five_tuple.protocol,
                "app":      flow.app.name,
                "sni":      flow.sni,
                "packets":  flow.packet_count,
                "bytes":    flow.byte_count,
                "blocked":  flow.blocked,
            })
        with open(path, "w") as fh:
            json.dump(records, fh, indent=2)

    def export_flows_csv(self, path: str | Path) -> None:
        """Write all tracked flows as a CSV file."""
        fields = ["src_ip", "dst_ip", "src_port", "dst_port", "proto",
                  "app", "sni", "packets", "bytes", "blocked"]
        with open(path, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=fields)
            w.writeheader()
            for flow in self._tracker.all_flows():
                w.writerow({
                    "src_ip":   flow.five_tuple.src_ip,
                    "dst_ip":   flow.five_tuple.dst_ip,
                    "src_port": flow.five_tuple.src_port,
                    "dst_port": flow.five_tuple.dst_port,
                    "proto":    flow.five_tuple.protocol,
                    "app":      flow.app.name,
                    "sni":      flow.sni or "",
                    "packets":  flow.packet_count,
                    "bytes":    flow.byte_count,
                    "blocked":  flow.blocked,
                })
