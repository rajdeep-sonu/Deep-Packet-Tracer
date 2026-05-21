#!/usr/bin/env python3
"""
dpi_engine.py - Command-line interface for the Python DPI Engine.

Usage examples
--------------
# Basic run
python dpi_engine.py input.pcap output.pcap

# Block YouTube and TikTok
python dpi_engine.py input.pcap output.pcap --block-app YouTube --block-app TikTok

# Block a source IP and an entire subnet
python dpi_engine.py input.pcap output.pcap --block-ip 192.168.1.50 --block-cidr 10.0.0.0/8

# Block by domain substring
python dpi_engine.py input.pcap output.pcap --block-domain facebook

# Load rules from a file
python dpi_engine.py input.pcap output.pcap --rules rules.txt

# Export flow table to JSON and CSV
python dpi_engine.py input.pcap output.pcap --export-json flows.json --export-csv flows.csv

# Dry-run (no output PCAP written, just the report)
python dpi_engine.py input.pcap /dev/null --block-app TikTok
"""

import argparse
import sys
from pathlib import Path

# Allow running as a script from the project root
sys.path.insert(0, str(Path(__file__).parent))

from src import DPIEngine
from src.reporter import print_report   # patches Stats.print_report


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dpi_engine",
        description="Python Deep Packet Inspection Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("input",  help="Input PCAP file")
    p.add_argument("output", help="Output (filtered) PCAP file")

    block = p.add_argument_group("Blocking rules")
    block.add_argument("--block-ip",     metavar="IP",      action="append",
                       dest="block_ips",     default=[],
                       help="Block source IP address (repeatable)")
    block.add_argument("--block-cidr",   metavar="CIDR",    action="append",
                       dest="block_cidrs",   default=[],
                       help="Block source subnet, e.g. 10.0.0.0/8 (repeatable)")
    block.add_argument("--block-app",    metavar="APP",     action="append",
                       dest="block_apps",    default=[],
                       help="Block application by name, e.g. YouTube (repeatable)")
    block.add_argument("--block-domain", metavar="DOMAIN",  action="append",
                       dest="block_domains", default=[],
                       help="Block any SNI containing DOMAIN (repeatable)")
    block.add_argument("--block-port",   metavar="PORT",    action="append",
                       dest="block_ports",   default=[], type=int,
                       help="Block destination port (repeatable)")
    block.add_argument("--allow-ip",     metavar="IP",      action="append",
                       dest="allow_ips",     default=[],
                       help="Whitelist source IP (overrides block rules)")
    block.add_argument("--rules",        metavar="FILE",
                       help="Load rules from a text file")

    out = p.add_argument_group("Output")
    out.add_argument("--export-json", metavar="FILE",
                     help="Export flow table to JSON")
    out.add_argument("--export-csv",  metavar="FILE",
                     help="Export flow table to CSV")
    out.add_argument("--no-progress", action="store_true",
                     help="Disable progress bar")
    out.add_argument("--max-flows",   type=int, default=100_000,
                     metavar="N",
                     help="Maximum concurrent flows to track (default 100000)")
    return p


def main() -> int:
    parser = build_parser()
    args   = parser.parse_args()

    engine = DPIEngine(max_flows=args.max_flows,
                       progress=not args.no_progress)
    rules  = engine.rules

    # ── Load rules ────────────────────────────────────────────────────────
    if args.rules:
        print(f"[Rules] Loading from {args.rules}")
        rules.load_rules_file(args.rules)

    for ip   in args.block_ips:     rules.block_ip(ip)
    for cidr in args.block_cidrs:   rules.block_cidr(cidr)
    for app  in args.block_apps:
        try:
            rules.block_app(app)
        except ValueError as e:
            print(f"[Error] {e}", file=sys.stderr)
            return 1
    for dom  in args.block_domains: rules.block_domain(dom)
    for port in args.block_ports:   rules.block_port(port)
    for ip   in args.allow_ips:     rules.allow_ip(ip)

    rules_summary = rules.summary()
    print("[Rules]\n" + rules_summary)

    # ── Run ───────────────────────────────────────────────────────────────
    print(f"\n[Reader] Processing {args.input} → {args.output}")
    try:
        stats = engine.run(args.input, args.output)
    except FileNotFoundError as e:
        print(f"[Error] {e}", file=sys.stderr)
        return 1
    except ValueError as e:
        print(f"[Error] {e}", file=sys.stderr)
        return 1

    # ── Report ────────────────────────────────────────────────────────────
    print()
    stats.print_report(rules_summary)

    # ── Optional exports ──────────────────────────────────────────────────
    if args.export_json:
        engine.export_flows_json(args.export_json)
        print(f"\n[Export] Flows written to {args.export_json}")
    if args.export_csv:
        engine.export_flows_csv(args.export_csv)
        print(f"[Export] Flows written to {args.export_csv}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
