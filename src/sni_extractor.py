"""
sni_extractor.py - Extract application identifiers from packet payloads.

Supports:
  - TLS Client Hello SNI (RFC 6066) — works even for TLS 1.3
  - HTTP/1.x Host header
  - DNS query name extraction
"""

from __future__ import annotations
import struct
from typing import Optional


# TLS record types
TLS_HANDSHAKE     = 0x16
TLS_HANDSHAKE_CH  = 0x01    # ClientHello
TLS_EXT_SNI       = 0x0000
TLS_EXT_SNI_HOST  = 0x00    # host_name type

# Minimum sizes
TLS_RECORD_HDR    = 5       # type(1) + version(2) + length(2)
TLS_HANDSHAKE_HDR = 4       # type(1) + length(3)
TLS_CH_FIXED      = 34      # version(2) + random(32)


def extract_sni(payload: bytes) -> Optional[str]:
    """
    Try to pull a Server Name (SNI) from a TLS Client Hello.
    Returns None if the payload is not a Client Hello or SNI is absent.
    """
    if len(payload) < TLS_RECORD_HDR:
        return None

    # TLS record header
    record_type = payload[0]
    if record_type != TLS_HANDSHAKE:
        return None

    # Record layer length
    record_len = struct.unpack_from(">H", payload, 3)[0]
    if len(payload) < TLS_RECORD_HDR + record_len:
        return None

    # Handshake header
    hs_start = TLS_RECORD_HDR
    if len(payload) < hs_start + TLS_HANDSHAKE_HDR:
        return None

    hs_type = payload[hs_start]
    if hs_type != TLS_HANDSHAKE_CH:
        return None

    # 3-byte handshake body length
    hs_len = (payload[hs_start + 1] << 16 |
              payload[hs_start + 2] << 8  |
              payload[hs_start + 3])

    hs_body_start = hs_start + TLS_HANDSHAKE_HDR
    hs_body = payload[hs_body_start: hs_body_start + hs_len]

    if len(hs_body) < TLS_CH_FIXED:
        return None

    offset = TLS_CH_FIXED  # skip version + random

    # Session ID
    if offset >= len(hs_body):
        return None
    sid_len = hs_body[offset]
    offset += 1 + sid_len

    # Cipher suites
    if offset + 2 > len(hs_body):
        return None
    cs_len = struct.unpack_from(">H", hs_body, offset)[0]
    offset += 2 + cs_len

    # Compression methods
    if offset >= len(hs_body):
        return None
    cm_len = hs_body[offset]
    offset += 1 + cm_len

    # Extensions
    if offset + 2 > len(hs_body):
        return None
    ext_total_len = struct.unpack_from(">H", hs_body, offset)[0]
    offset += 2

    ext_end = offset + ext_total_len
    while offset + 4 <= ext_end and offset + 4 <= len(hs_body):
        ext_type   = struct.unpack_from(">H", hs_body, offset)[0]
        ext_len    = struct.unpack_from(">H", hs_body, offset + 2)[0]
        ext_data   = hs_body[offset + 4: offset + 4 + ext_len]
        offset    += 4 + ext_len

        if ext_type != TLS_EXT_SNI:
            continue

        # SNI extension body: list_len(2) + [name_type(1) + name_len(2) + name]
        if len(ext_data) < 5:
            continue
        # list_len = struct.unpack_from(">H", ext_data, 0)[0]
        name_type = ext_data[2]
        if name_type != TLS_EXT_SNI_HOST:
            continue
        name_len = struct.unpack_from(">H", ext_data, 3)[0]
        if 5 + name_len > len(ext_data):
            continue
        sni = ext_data[5: 5 + name_len]
        try:
            return sni.decode("ascii")
        except UnicodeDecodeError:
            return None

    return None


def extract_http_host(payload: bytes) -> Optional[str]:
    """
    Extract the Host header value from an HTTP/1.x request.
    Returns None if not an HTTP request or no Host header present.
    """
    try:
        text = payload.decode("latin-1")
    except Exception:
        return None

    # Quick sanity: must start with an HTTP method
    http_methods = ("GET ", "POST ", "PUT ", "DELETE ", "HEAD ",
                    "OPTIONS ", "PATCH ", "CONNECT ")
    if not any(text.startswith(m) for m in http_methods):
        return None

    for line in text.split("\r\n")[1:]:
        if not line:
            break
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        if key.strip().lower() == "host":
            host = value.strip()
            # Strip port if present
            if ":" in host:
                host = host.rsplit(":", 1)[0]
            return host

    return None


def extract_dns_name(payload: bytes) -> Optional[str]:
    """
    Extract the first queried domain name from a DNS query.
    Returns None if parsing fails.
    """
    # DNS header is 12 bytes; need at least one question
    if len(payload) < 13:
        return None

    qdcount = struct.unpack_from(">H", payload, 4)[0]
    if qdcount == 0:
        return None

    labels: list[str] = []
    offset = 12   # start of question section

    while offset < len(payload):
        length = payload[offset]
        if length == 0:
            break
        if (length & 0xC0) == 0xC0:   # compression pointer — skip
            break
        offset += 1
        if offset + length > len(payload):
            return None
        try:
            labels.append(payload[offset: offset + length].decode("ascii"))
        except UnicodeDecodeError:
            return None
        offset += length

    return ".".join(labels) if labels else None
