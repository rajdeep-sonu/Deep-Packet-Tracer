"""
types.py - Core data structures for the DPI engine.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Optional


class AppType(Enum):
    UNKNOWN   = auto()
    HTTPS     = auto()
    HTTP      = auto()
    DNS       = auto()
    GOOGLE    = auto()
    YOUTUBE   = auto()
    FACEBOOK  = auto()
    INSTAGRAM = auto()
    TWITTER   = auto()
    AMAZON    = auto()
    NETFLIX   = auto()
    GITHUB    = auto()
    DISCORD   = auto()
    ZOOM      = auto()
    TELEGRAM  = auto()
    TIKTOK    = auto()
    SPOTIFY   = auto()
    CLOUDFLARE= auto()
    MICROSOFT = auto()
    APPLE     = auto()
    TWITCH    = auto()
    REDDIT    = auto()
    LINKEDIN  = auto()
    WHATSAPP  = auto()
    SNAPCHAT  = auto()
    PINTEREST = auto()


# Map SNI substrings → AppType  (order matters: more specific first)
SNI_APP_MAP: list[tuple[str, AppType]] = [
    ("youtube",      AppType.YOUTUBE),
    ("googlevideo",  AppType.YOUTUBE),
    ("ytimg",        AppType.YOUTUBE),
    ("instagram",    AppType.INSTAGRAM),
    ("facebook",     AppType.FACEBOOK),
    ("fbcdn",        AppType.FACEBOOK),
    ("whatsapp",     AppType.WHATSAPP),
    ("twitter",      AppType.TWITTER),
    ("twimg",        AppType.TWITTER),
    ("t.co",         AppType.TWITTER),
    ("netflix",      AppType.NETFLIX),
    ("nflxvideo",    AppType.NETFLIX),
    ("amazon",       AppType.AMAZON),
    ("amazonaws",    AppType.AMAZON),
    ("discord",      AppType.DISCORD),
    ("zoom.us",      AppType.ZOOM),
    ("telegram",     AppType.TELEGRAM),
    ("tiktok",       AppType.TIKTOK),
    ("spotify",      AppType.SPOTIFY),
    ("cloudflare",   AppType.CLOUDFLARE),
    ("microsoft",    AppType.MICROSOFT),
    ("office365",    AppType.MICROSOFT),
    ("live.com",     AppType.MICROSOFT),
    ("apple",        AppType.APPLE),
    ("icloud",       AppType.APPLE),
    ("github",       AppType.GITHUB),
    ("twitch",       AppType.TWITCH),
    ("reddit",       AppType.REDDIT),
    ("redd.it",      AppType.REDDIT),
    ("linkedin",     AppType.LINKEDIN),
    ("snapchat",     AppType.SNAPCHAT),
    ("pinterest",    AppType.PINTEREST),
    ("google",       AppType.GOOGLE),
    ("googleapis",   AppType.GOOGLE),
    ("gstatic",      AppType.GOOGLE),
    ("goog",         AppType.GOOGLE),
]


def classify_sni(sni: str) -> AppType:
    """Classify an SNI/Host string into an AppType."""
    lower = sni.lower()
    for fragment, app in SNI_APP_MAP:
        if fragment in lower:
            return app
    return AppType.HTTPS  # encrypted but unrecognised


@dataclass(frozen=True)
class FiveTuple:
    """Uniquely identifies a TCP/UDP flow."""
    src_ip:   str
    dst_ip:   str
    src_port: int
    dst_port: int
    protocol: int   # 6=TCP, 17=UDP

    def reversed(self) -> "FiveTuple":
        return FiveTuple(self.dst_ip, self.src_ip,
                         self.dst_port, self.src_port, self.protocol)


@dataclass
class ParsedPacket:
    """All fields extracted from a single raw packet."""
    # Ethernet
    src_mac:  str = ""
    dst_mac:  str = ""
    ethertype: int = 0

    # IP
    src_ip:   str = ""
    dst_ip:   str = ""
    protocol: int = 0        # 6=TCP, 17=UDP
    ip_ttl:   int = 0
    ip_total_len: int = 0

    # Transport
    src_port: int = 0
    dst_port: int = 0
    tcp_flags: int = 0       # only for TCP
    has_tcp:  bool = False
    has_udp:  bool = False

    # Application
    payload: bytes = b""
    sni:     Optional[str] = None   # TLS SNI or HTTP Host
    app:     AppType = AppType.UNKNOWN

    # Classification result
    is_dns:  bool = False

    @property
    def five_tuple(self) -> FiveTuple:
        return FiveTuple(self.src_ip, self.dst_ip,
                         self.src_port, self.dst_port, self.protocol)


@dataclass
class FlowRecord:
    """Stateful record for an ongoing TCP/UDP connection."""
    five_tuple: FiveTuple
    app:        AppType = AppType.UNKNOWN
    sni:        Optional[str] = None
    blocked:    bool = False
    packet_count: int = 0
    byte_count:   int = 0

    def update(self, pkt: ParsedPacket) -> None:
        self.packet_count += 1
        self.byte_count   += len(pkt.payload)
        if pkt.sni and self.sni is None:
            self.sni = pkt.sni
        if pkt.app != AppType.UNKNOWN and self.app in (AppType.UNKNOWN, AppType.HTTPS):
            self.app = pkt.app


@dataclass
class Stats:
    """Aggregate processing statistics."""
    total_packets:    int = 0
    total_bytes:      int = 0
    forwarded:        int = 0
    dropped:          int = 0
    tcp_packets:      int = 0
    udp_packets:      int = 0
    app_counts:       dict = field(default_factory=dict)
    detected_domains: dict = field(default_factory=dict)   # sni → AppType

    def record(self, pkt: ParsedPacket, dropped: bool, raw_len: int) -> None:
        self.total_packets += 1
        self.total_bytes   += raw_len
        if dropped:
            self.dropped += 1
        else:
            self.forwarded += 1
        if pkt.has_tcp:
            self.tcp_packets += 1
        if pkt.has_udp:
            self.udp_packets += 1
        app_name = pkt.app.name
        self.app_counts[app_name] = self.app_counts.get(app_name, 0) + 1
        if pkt.sni:
            self.detected_domains[pkt.sni] = pkt.app
