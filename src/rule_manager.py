"""
rule_manager.py - Manage and evaluate blocking rules.

Rule types:
  - IP-based:     block a source IP address
  - App-based:    block a classified application (e.g. YOUTUBE)
  - Domain-based: block any SNI/Host containing a substring
  - Port-based:   block a destination port
  - CIDR-based:   block a source subnet (e.g. 192.168.1.0/24)
"""

from __future__ import annotations
import ipaddress
from typing import Optional
from .types import ParsedPacket, AppType, FlowRecord


class RuleManager:
    def __init__(self) -> None:
        self._blocked_ips:      set[str]     = set()
        self._blocked_apps:     set[AppType] = set()
        self._blocked_domains:  list[str]    = []   # substring match
        self._blocked_ports:    set[int]     = set()
        self._blocked_cidrs:    list[ipaddress.IPv4Network] = []
        self._allowed_ips:      set[str]     = set()   # whitelist overrides

    # ── Rule loading ────────────────────────────────────────────────────────

    def block_ip(self, ip: str) -> None:
        self._blocked_ips.add(ip)

    def block_app(self, name: str) -> None:
        """Accept app name as string (case-insensitive)."""
        try:
            self._blocked_apps.add(AppType[name.upper()])
        except KeyError:
            raise ValueError(f"Unknown app type: '{name}'. "
                             f"Valid: {[a.name for a in AppType]}")

    def block_domain(self, substring: str) -> None:
        self._blocked_domains.append(substring.lower())

    def block_port(self, port: int) -> None:
        self._blocked_ports.add(port)

    def block_cidr(self, cidr: str) -> None:
        self._blocked_cidrs.append(
            ipaddress.IPv4Network(cidr, strict=False))

    def allow_ip(self, ip: str) -> None:
        """Whitelist — overrides any block rules."""
        self._allowed_ips.add(ip)

    def load_rules_file(self, path: str) -> None:
        """
        Load rules from a plain text file.
        Syntax (one per line):
          block-ip 1.2.3.4
          block-app YouTube
          block-domain tiktok
          block-port 6881
          block-cidr 10.0.0.0/8
          allow-ip 192.168.1.1
          # this is a comment
        """
        with open(path) as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(None, 1)
                if len(parts) != 2:
                    continue
                cmd, val = parts[0].lower(), parts[1].strip()
                if cmd == "block-ip":
                    self.block_ip(val)
                elif cmd == "block-app":
                    self.block_app(val)
                elif cmd == "block-domain":
                    self.block_domain(val)
                elif cmd == "block-port":
                    self.block_port(int(val))
                elif cmd == "block-cidr":
                    self.block_cidr(val)
                elif cmd == "allow-ip":
                    self.allow_ip(val)

    # ── Decision ────────────────────────────────────────────────────────────

    def should_block(self,
                     pkt: ParsedPacket,
                     flow: Optional[FlowRecord] = None) -> bool:
        """
        Return True if this packet should be dropped.
        Checks whitelist first, then each block rule category.
        """
        # Whitelist always wins
        if pkt.src_ip in self._allowed_ips:
            return False

        # 1. Source IP exact match
        if pkt.src_ip in self._blocked_ips:
            return True

        # 2. Source IP CIDR match
        if self._blocked_cidrs:
            try:
                src_addr = ipaddress.IPv4Address(pkt.src_ip)
                if any(src_addr in net for net in self._blocked_cidrs):
                    return True
            except ValueError:
                pass

        # 3. Destination port
        if pkt.dst_port in self._blocked_ports:
            return True

        # 4. App-based (from this packet or the flow record)
        app = pkt.app
        if flow and flow.app != AppType.UNKNOWN:
            app = flow.app
        if app in self._blocked_apps:
            return True

        # 5. Domain/SNI substring
        sni = pkt.sni or (flow.sni if flow else None)
        if sni:
            sni_lower = sni.lower()
            if any(frag in sni_lower for frag in self._blocked_domains):
                return True

        # 6. Flow already marked blocked (carry-over)
        if flow and flow.blocked:
            return True

        return False

    # ── Introspection ────────────────────────────────────────────────────────

    def summary(self) -> str:
        lines: list[str] = []
        for ip in sorted(self._blocked_ips):
            lines.append(f"  [IP]     {ip}")
        for cidr in self._blocked_cidrs:
            lines.append(f"  [CIDR]   {cidr}")
        for app in self._blocked_apps:
            lines.append(f"  [APP]    {app.name}")
        for d in self._blocked_domains:
            lines.append(f"  [DOMAIN] {d}")
        for p in sorted(self._blocked_ports):
            lines.append(f"  [PORT]   {p}")
        for ip in sorted(self._allowed_ips):
            lines.append(f"  [ALLOW]  {ip}")
        return "\n".join(lines) if lines else "  (no rules)"
