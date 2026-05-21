# DPI Engine v3.0 — Python

A pure-Python Deep Packet Inspection engine. No external C libraries,
no compilation. Reads `.pcap` files, classifies traffic by application,
blocks by configurable rules, and writes a filtered output PCAP.

---

## Quick start

```bash
# Basic run
python dpi_engine.py input.pcap output.pcap

# Block YouTube + TikTok, drop traffic from a source IP
python dpi_engine.py input.pcap output.pcap \
    --block-app YouTube \
    --block-app TikTok \
    --block-ip 192.168.1.50

# Block an entire subnet, allow a specific IP inside it
python dpi_engine.py input.pcap output.pcap \
    --block-cidr 192.168.0.0/16 \
    --allow-ip 192.168.1.1

# Block by SNI substring
python dpi_engine.py input.pcap output.pcap --block-domain facebook

# Load rules from a file
python dpi_engine.py input.pcap output.pcap --rules rules.txt

# Export the flow table after processing
python dpi_engine.py input.pcap output.pcap \
    --export-json flows.json \
    --export-csv  flows.csv
```

Generate a test PCAP (no Scapy needed):
```bash
python generate_test_pcap.py   # creates test_dpi.pcap
```

Run tests:
```bash
pip install pytest
python -m pytest tests/ -v
```

---

## File structure

```
dpi_engine/
├── dpi_engine.py           # CLI entry point
├── generate_test_pcap.py   # Test PCAP generator (stdlib only)
├── rules.txt.example       # Example rules file
│
├── src/
│   ├── __init__.py
│   ├── types.py            # Data structures (FiveTuple, AppType, Stats …)
│   ├── pcap_io.py          # PCAP reader & writer (no libpcap)
│   ├── packet_parser.py    # Ethernet / IP / TCP / UDP parsing
│   ├── sni_extractor.py    # TLS SNI, HTTP Host, DNS name extraction
│   ├── connection_tracker.py  # Bidirectional flow state table
│   ├── rule_manager.py     # Blocking rule evaluation
│   ├── engine.py           # Main pipeline orchestrator
│   └── reporter.py         # Terminal report renderer
│
└── tests/
    └── test_dpi.py         # 35 unit + integration tests
```

---

## Rules file format

```
# Lines starting with # are comments
block-ip     192.168.1.50
block-cidr   10.0.0.0/8
block-app    YouTube
block-app    TikTok
block-domain facebook
block-port   6881
allow-ip     192.168.1.1    # whitelist overrides all block rules
```

Supported app names: `YouTube`, `Facebook`, `Instagram`, `Twitter`,
`Netflix`, `TikTok`, `Discord`, `Zoom`, `Telegram`, `Spotify`,
`GitHub`, `Google`, `Amazon`, `Cloudflare`, `Microsoft`, `Apple`,
`Twitch`, `Reddit`, `LinkedIn`, `WhatsApp`, `Snapchat`, `Pinterest`,
`HTTP`, `HTTPS`, `DNS`.

---

## Improvements over the original C++ version

| Feature | C++ v2 | Python v3 |
|---------|--------|-----------|
| Compilation required | Yes (g++/MSVC) | No |
| CIDR subnet blocking | No | ✅ |
| IP whitelist | No | ✅ |
| Port-based blocking | No | ✅ |
| Rules file | No | ✅ |
| Bidirectional flow tracking | Partial | ✅ (normalised FiveTuple) |
| Flow table eviction | No | ✅ (FIN/RST + max cap) |
| JSON / CSV export | No | ✅ |
| Progress bar | No | ✅ (tqdm if installed) |
| Alert callbacks | No | ✅ (pluggable) |
| 25+ app signatures | 16 | ✅ 25+ |
| Test suite | No | ✅ 35 tests |
| VLAN tag stripping | No | ✅ (802.1Q + QinQ) |
| Dependencies | None | None (pytest optional) |

---

## How it works

```
 PCAP file
    │
    ▼
 PcapReader          Streams raw Ethernet frames
    │
    ▼
 PacketParser        Ethernet → IP → TCP/UDP headers
    │
    ▼
 SNI Extractor       TLS Client Hello → SNI
                     HTTP/1.x Host header
                     DNS query name
    │
    ▼
 ConnectionTracker   Maintains per-flow state (bidirectional)
    │
    ▼
 RuleManager         IP / CIDR / App / Domain / Port rules
    │                Whitelist overrides all
    ▼
 PcapWriter          Forwards allowed packets; drops blocked
    │
    ▼
 Stats + Report      Terminal banner + optional JSON/CSV export
```

The key insight: even HTTPS is encrypted, the TLS handshake sends the
destination domain (SNI) in **plaintext** before the encryption starts.
This engine reads that field to identify and block specific services.

---

## Python library usage

```python
from src import DPIEngine

engine = DPIEngine()
engine.rules.block_app("YouTube")
engine.rules.block_cidr("192.168.1.0/24")
engine.rules.allow_ip("192.168.1.1")

# Optional: hook alerts
def on_drop(pkt, reason):
    print(f"Dropped {pkt.src_ip} → {pkt.dst_ip}  ({reason})")

engine.add_alert(on_drop)

stats = engine.run("capture.pcap", "filtered.pcap")
stats.print_report()

# Export flow table
engine.export_flows_json("flows.json")
engine.export_flows_csv("flows.csv")
```

---

## Requirements

- Python 3.9+
- No mandatory external packages
- `tqdm` (optional, for progress bar): `pip install tqdm`
- `pytest` (optional, for tests): `pip install pytest`
