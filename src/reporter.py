"""
reporter.py - Rich terminal report rendering for DPI statistics.

Adds elapsed_sec and pps fields to Stats and provides a formatted
print_report() method that mirrors (and improves) the original C++ banner.
"""

from __future__ import annotations
from .types import Stats, AppType


# Patch Stats to include timing info added by the engine
Stats.elapsed_sec = 0.0


def print_report(stats: Stats, rules_summary: str = "") -> None:
    W = 64  # box width
    line = "═" * W

    def box(text: str, fill: bool = False) -> None:
        if fill:
            print(f"╠{line}╣")
        else:
            pad = W - len(text)
            print(f"║ {text}{' ' * (pad - 1)}║")

    def sep():
        print(f"╠{line}╣")

    print(f"╔{line}╗")
    box(centre("DPI ENGINE v3.0 (Python)  🐍", W))
    sep()

    if rules_summary.strip():
        box("Active Rules")
        for rule_line in rules_summary.strip().splitlines():
            box(f"  {rule_line.strip()}")
        sep()

    # Throughput
    elapsed = max(stats.elapsed_sec, 0.001)
    pps     = stats.total_packets / elapsed
    mbps    = (stats.total_bytes * 8 / 1_000_000) / elapsed
    box(f"Processed in     {elapsed:.3f}s  │  {pps:,.0f} pkt/s  │  {mbps:.2f} Mbps")
    sep()

    box(f"Total Packets    {stats.total_packets:>12,}")
    box(f"Total Bytes      {stats.total_bytes:>12,}")
    box(f"TCP Packets      {stats.tcp_packets:>12,}")
    box(f"UDP Packets      {stats.udp_packets:>12,}")
    sep()

    pct_drop = (stats.dropped / max(stats.total_packets, 1)) * 100
    box(f"Forwarded        {stats.forwarded:>12,}")
    box(f"Dropped          {stats.dropped:>12,}  ({pct_drop:.1f}%)")
    sep()

    box("Application Breakdown")
    total = max(stats.total_packets, 1)
    bar_max = 20
    sorted_apps = sorted(stats.app_counts.items(),
                         key=lambda x: x[1], reverse=True)
    for app_name, count in sorted_apps:
        pct    = count / total * 100
        bar    = "█" * int(pct / 100 * bar_max)
        flag   = ""
        try:
            app_type = AppType[app_name]
        except KeyError:
            app_type = None
        box(f"  {app_name:<14} {count:>5}  {pct:5.1f}%  {bar:<{bar_max}} {flag}")
    sep()

    if stats.detected_domains:
        box("Detected SNIs / Domains")
        for sni, app in sorted(stats.detected_domains.items()):
            box(f"  {sni:<35} → {app.name}")
        sep()

    print(f"╚{line}╝")


def centre(text: str, width: int) -> str:
    pad = max(0, width - len(text))
    return " " * (pad // 2) + text + " " * (pad - pad // 2)


# Monkey-patch Stats so stats.print_report() works naturally
def _stats_print_report(self, rules_summary: str = "") -> None:
    print_report(self, rules_summary)

Stats.print_report = _stats_print_report  # type: ignore[attr-defined]
