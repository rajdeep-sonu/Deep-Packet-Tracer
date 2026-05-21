"""
packet_parser.py - Parse raw Ethernet frames into structured ParsedPacket objects.

Supports:
  - Ethernet II (EtherType-based)
  - 802.1Q VLAN tags (single and double)
  - IPv4
  - TCP and UDP transport layers
  - Payload extraction for application-layer inspection
"""

import struct
from typing import Optional
from .types import ParsedPacket, AppType


# EtherType values
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_QINQ = 0x88A8

# IP protocol numbers
PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ICMP = 1

# Well-known ports
PORT_DNS   = 53
PORT_HTTP  = 80
PORT_HTTPS = 443


def _mac_str(raw: bytes, offset: int) -> str:
    b = raw[offset:offset + 6]
    return ":".join(f"{x:02x}" for x in b)


def _ip_str(raw: bytes, offset: int) -> str:
    b = raw[offset:offset + 4]
    return ".".join(str(x) for x in b)


def parse(data: bytes) -> Optional[ParsedPacket]:
    """
    Parse a raw Ethernet frame.
    Returns None if the packet is malformed or unsupported.
    """
    if len(data) < 14:
        return None

    pkt = ParsedPacket()
    offset = 0

    # --- Ethernet header ---
    pkt.dst_mac  = _mac_str(data, 0)
    pkt.src_mac  = _mac_str(data, 6)
    ethertype    = struct.unpack_from(">H", data, 12)[0]
    offset = 14

    # Strip VLAN tags (802.1Q and QinQ)
    while ethertype in (ETHERTYPE_VLAN, ETHERTYPE_QINQ):
        if len(data) < offset + 4:
            return None
        ethertype = struct.unpack_from(">H", data, offset + 2)[0]
        offset += 4

    pkt.ethertype = ethertype

    # --- Network layer ---
    if ethertype == ETHERTYPE_IPV4:
        if not _parse_ipv4(data, offset, pkt):
            return None
    else:
        # IPv6 and others: partial support — return with what we have
        return pkt

    return pkt


def _parse_ipv4(data: bytes, offset: int, pkt: ParsedPacket) -> bool:
    if len(data) < offset + 20:
        return False

    version_ihl = data[offset]
    ihl = (version_ihl & 0x0F) * 4      # header length in bytes
    if ihl < 20:
        return False

    pkt.ip_total_len = struct.unpack_from(">H", data, offset + 2)[0]
    pkt.protocol     = data[offset + 9]
    pkt.ip_ttl       = data[offset + 8]
    pkt.src_ip       = _ip_str(data, offset + 12)
    pkt.dst_ip       = _ip_str(data, offset + 16)

    transport_offset = offset + ihl
    payload_start    = transport_offset  # updated below

    if pkt.protocol == PROTO_TCP:
        if not _parse_tcp(data, transport_offset, pkt):
            return False
        tcp_data_offset = (data[transport_offset + 12] >> 4) * 4
        payload_start = transport_offset + tcp_data_offset
        pkt.has_tcp = True

    elif pkt.protocol == PROTO_UDP:
        if not _parse_udp(data, transport_offset, pkt):
            return False
        payload_start = transport_offset + 8
        pkt.has_udp = True
        if pkt.dst_port == PORT_DNS or pkt.src_port == PORT_DNS:
            pkt.is_dns = True
            pkt.app = AppType.DNS

    pkt.payload = data[payload_start:]
    return True


def _parse_tcp(data: bytes, offset: int, pkt: ParsedPacket) -> bool:
    if len(data) < offset + 20:
        return False
    pkt.src_port  = struct.unpack_from(">H", data, offset)[0]
    pkt.dst_port  = struct.unpack_from(">H", data, offset + 2)[0]
    pkt.tcp_flags = data[offset + 13]
    return True


def _parse_udp(data: bytes, offset: int, pkt: ParsedPacket) -> bool:
    if len(data) < offset + 8:
        return False
    pkt.src_port = struct.unpack_from(">H", data, offset)[0]
    pkt.dst_port = struct.unpack_from(">H", data, offset + 2)[0]
    return True
