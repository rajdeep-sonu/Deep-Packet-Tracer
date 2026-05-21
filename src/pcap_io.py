"""
pcap_io.py - Read and write libpcap (.pcap) files without external deps.

PCAP global header  (24 bytes):
  magic_number   u32   0xa1b2c3d4  (little-endian)
  version_major  u16
  version_minor  u16
  thiszone       i32   UTC offset (usually 0)
  sigfigs        u32   accuracy of timestamps (usually 0)
  snaplen        u32   max packet size
  network        u32   link-layer type (1 = Ethernet)

Per-packet record header (16 bytes):
  ts_sec         u32
  ts_usec        u32
  incl_len       u32   bytes saved
  orig_len       u32   original bytes on wire
"""

import struct
from dataclasses import dataclass
from typing import Iterator, Optional
from pathlib import Path


PCAP_MAGIC_LE = 0xa1b2c3d4   # little-endian timestamps
PCAP_MAGIC_BE = 0xd4c3b2a1   # big-endian timestamps
GLOBAL_HDR_FMT = "IHHiIII"   # 24 bytes
PKT_HDR_FMT    = "IIII"       # 16 bytes
GLOBAL_HDR_LEN = struct.calcsize(GLOBAL_HDR_FMT)
PKT_HDR_LEN    = struct.calcsize(PKT_HDR_FMT)


@dataclass
class RawPacket:
    ts_sec:   int
    ts_usec:  int
    orig_len: int
    data:     bytes

    @property
    def timestamp(self) -> float:
        return self.ts_sec + self.ts_usec / 1_000_000


class PcapReader:
    """Stream packets from a .pcap file."""

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._fh = None
        self._endian: str = "<"
        self.snaplen: int = 0
        self.network: int = 0

    def open(self) -> "PcapReader":
        self._fh = open(self._path, "rb")
        raw = self._fh.read(GLOBAL_HDR_LEN)
        if len(raw) < GLOBAL_HDR_LEN:
            raise ValueError(f"File too short to be a valid PCAP: {self._path}")
        magic = struct.unpack_from("<I", raw)[0]
        if magic == PCAP_MAGIC_LE:
            self._endian = "<"
        elif magic == PCAP_MAGIC_BE:
            self._endian = ">"
        else:
            raise ValueError(f"Not a PCAP file (bad magic: 0x{magic:08x})")
        fmt = self._endian + GLOBAL_HDR_FMT[1:]  # skip 'I' already read
        # re-unpack the whole header
        fields = struct.unpack(self._endian + GLOBAL_HDR_FMT, raw)
        # fields: magic, vmaj, vmin, tz, sigfigs, snaplen, network
        self.snaplen = fields[5]
        self.network = fields[6]
        if self.network != 1:
            raise ValueError(f"Unsupported link-layer type {self.network} (only Ethernet=1 supported)")
        return self

    def __enter__(self) -> "PcapReader":
        return self.open()

    def __exit__(self, *_) -> None:
        self.close()

    def close(self) -> None:
        if self._fh:
            self._fh.close()
            self._fh = None

    def __iter__(self) -> Iterator[RawPacket]:
        if self._fh is None:
            raise RuntimeError("PcapReader is not open — call open() first")
        while True:
            hdr_raw = self._fh.read(PKT_HDR_LEN)
            if not hdr_raw:
                break
            if len(hdr_raw) < PKT_HDR_LEN:
                break
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(
                self._endian + PKT_HDR_FMT, hdr_raw)
            data = self._fh.read(incl_len)
            if len(data) < incl_len:
                break
            yield RawPacket(ts_sec, ts_usec, orig_len, data)


class PcapWriter:
    """Write packets to a .pcap file."""

    def __init__(self, path: str | Path, snaplen: int = 65535) -> None:
        self._path = Path(path)
        self._fh = None
        self._snaplen = snaplen

    def open(self) -> "PcapWriter":
        self._fh = open(self._path, "wb")
        hdr = struct.pack(
            "<" + GLOBAL_HDR_FMT,
            PCAP_MAGIC_LE, 2, 4, 0, 0, self._snaplen, 1)
        self._fh.write(hdr)
        return self

    def __enter__(self) -> "PcapWriter":
        return self.open()

    def __exit__(self, *_) -> None:
        self.close()

    def write(self, pkt: RawPacket) -> None:
        if self._fh is None:
            raise RuntimeError("PcapWriter is not open")
        data = pkt.data[:self._snaplen]
        rec = struct.pack("<" + PKT_HDR_FMT,
                          pkt.ts_sec, pkt.ts_usec, len(data), pkt.orig_len)
        self._fh.write(rec + data)

    def close(self) -> None:
        if self._fh:
            self._fh.flush()
            self._fh.close()
            self._fh = None
