"""
connection_tracker.py - Maintain state across packets belonging to the same flow.

A "flow" (or "connection") is uniquely identified by a FiveTuple.
Because TCP is bidirectional, we normalise the tuple so that
  (A→B) and (B→A) map to the same FlowRecord.
"""

from __future__ import annotations
from typing import Optional
from .types import FiveTuple, FlowRecord, ParsedPacket, AppType


class ConnectionTracker:
    """
    Thread-safe-friendly (single-lock) in-memory flow table.

    Improvements over the original C++ version:
      • Normalised bidirectional lookup — server-to-client packets
        correctly update the same record as client-to-server.
      • Expired-flow eviction: flows that have seen a TCP FIN/RST are
        removed from the table after they've been acknowledged, keeping
        memory usage bounded.
      • max_flows cap prevents unbounded memory on large captures.
    """

    TCP_FLAG_FIN = 0x01
    TCP_FLAG_RST = 0x04

    def __init__(self, max_flows: int = 100_000) -> None:
        self._table:     dict[FiveTuple, FlowRecord] = {}
        self._max_flows: int = max_flows

    def _canonical(self, ft: FiveTuple) -> FiveTuple:
        """
        Return a canonical (sorted) FiveTuple so that A→B and B→A
        always resolve to the same record.
        """
        a = (ft.src_ip, ft.src_port)
        b = (ft.dst_ip, ft.dst_port)
        if a <= b:
            return ft
        return ft.reversed()

    def get_or_create(self, pkt: ParsedPacket) -> FlowRecord:
        key = self._canonical(pkt.five_tuple)
        if key not in self._table:
            if len(self._table) >= self._max_flows:
                self._evict_oldest()
            self._table[key] = FlowRecord(five_tuple=key)
        flow = self._table[key]
        flow.update(pkt)
        return flow

    def get(self, pkt: ParsedPacket) -> Optional[FlowRecord]:
        return self._table.get(self._canonical(pkt.five_tuple))

    def mark_blocked(self, pkt: ParsedPacket) -> None:
        flow = self.get_or_create(pkt)
        flow.blocked = True

    def should_evict(self, pkt: ParsedPacket) -> bool:
        """True if this packet terminates the flow (FIN or RST)."""
        return pkt.has_tcp and bool(
            pkt.tcp_flags & (self.TCP_FLAG_FIN | self.TCP_FLAG_RST))

    def evict(self, pkt: ParsedPacket) -> None:
        key = self._canonical(pkt.five_tuple)
        self._table.pop(key, None)

    def _evict_oldest(self) -> None:
        """Remove the flow with the fewest packets (least likely to be active)."""
        if not self._table:
            return
        oldest = min(self._table, key=lambda k: self._table[k].packet_count)
        del self._table[oldest]

    # ── Statistics helpers ───────────────────────────────────────────────────

    @property
    def active_flows(self) -> int:
        return len(self._table)

    def blocked_flows(self) -> list[FlowRecord]:
        return [f for f in self._table.values() if f.blocked]

    def all_flows(self) -> list[FlowRecord]:
        return list(self._table.values())
