from __future__ import annotations

import collections
import datetime as dt
import ipaddress
import math
import re
import statistics
import struct
from dataclasses import dataclass
from typing import Any


class CaptureFormatError(ValueError):
    """Raised when a capture cannot be parsed as PCAP or PCAPNG."""


PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\x3c\x4d": (">", True),
}

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IPV4 = 228
LINKTYPE_IPV6 = 229

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
ETHERTYPE_IPV6 = 0x86DD
VLAN_ETHERTYPES = {0x8100, 0x88A8, 0x9100}

IP_PROTOCOLS = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    89: "OSPF",
}

TCP_FLAG_BITS = [
    (0x100, "NS"),
    (0x080, "CWR"),
    (0x040, "ECE"),
    (0x020, "URG"),
    (0x010, "ACK"),
    (0x008, "PSH"),
    (0x004, "RST"),
    (0x002, "SYN"),
    (0x001, "FIN"),
]

HTTP_METHODS = {
    b"GET",
    b"POST",
    b"PUT",
    b"DELETE",
    b"PATCH",
    b"HEAD",
    b"OPTIONS",
    b"TRACE",
    b"CONNECT",
}

RISK_PORTS = {
    20: ("FTP data", "medium"),
    21: ("FTP", "medium"),
    23: ("Telnet", "high"),
    25: ("SMTP", "medium"),
    110: ("POP3", "medium"),
    143: ("IMAP", "medium"),
    389: ("LDAP", "medium"),
    445: ("SMB", "high"),
    1433: ("MSSQL", "medium"),
    1521: ("Oracle DB", "medium"),
    3306: ("MySQL", "medium"),
    3389: ("RDP", "high"),
    5432: ("PostgreSQL", "medium"),
    5900: ("VNC", "high"),
    5985: ("WinRM", "high"),
    6379: ("Redis", "high"),
    9200: ("Elasticsearch", "high"),
    27017: ("MongoDB", "high"),
}

CLEARTEXT_PORTS = {
    20: "FTP data",
    21: "FTP",
    23: "Telnet",
    25: "SMTP",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    389: "LDAP",
}

SUSPICIOUS_TLDS = {
    "biz",
    "click",
    "club",
    "country",
    "gq",
    "info",
    "loan",
    "men",
    "party",
    "pw",
    "review",
    "ru",
    "stream",
    "tk",
    "top",
    "work",
    "xyz",
}

MITRE = {
    "port_scan": "T1046 Network Service Discovery",
    "dns_tunnel": "T1071.004 Application Layer Protocol: DNS",
    "cleartext_secret": "T1040 Network Sniffing / Credential Exposure",
    "beacon": "T1071 Application Layer Protocol",
    "exfiltration": "T1041 Exfiltration Over C2 Channel",
    "risky_service": "T1021 Remote Services",
    "arp_spoof": "T1557 Adversary-in-the-Middle",
    "nxdomain": "T1568 Dynamic Resolution",
    "suspicious_client": "T1105 Ingress Tool Transfer",
    "weak_encryption": "T1040 Network Sniffing / Weak Transport Protection",
}

WEAK_TLS_VERSIONS = {"SSL 3.0", "TLS 1.0", "TLS 1.1"}

WEAK_CIPHER_SUITES = {
    0x0000: "TLS_NULL_WITH_NULL_NULL",
    0x0001: "TLS_RSA_WITH_NULL_MD5",
    0x0002: "TLS_RSA_WITH_NULL_SHA",
    0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
    0x0004: "TLS_RSA_WITH_RC4_128_MD5",
    0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x0009: "TLS_RSA_WITH_DES_CBC_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0011: "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA",
    0x0012: "TLS_DHE_DSS_WITH_DES_CBC_SHA",
    0x0015: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x0016: "TLS_DHE_RSA_WITH_DES_CBC_SHA",
}

DETECTION_BASIS = [
    {
        "name": "Port scan / reconnaissance",
        "category": "port_scan",
        "logic": "Many TCP SYN probes from one source to many destination ports or many ICMP probes to different hosts.",
        "scoring": "Medium by default because authorized Nmap scans can look identical in a packet capture.",
    },
    {
        "name": "Cleartext credentials and secrets",
        "category": "cleartext_secret",
        "logic": "Payload contains markers such as Basic Auth, password fields, API keys, tokens, secrets, or private key strings.",
        "scoring": "Critical because credentials are visible to anyone who can read the capture.",
    },
    {
        "name": "Weak or missing encryption",
        "category": "weak_encryption",
        "logic": "HTTP and legacy plaintext services are marked, and TLS ClientHello packets are checked for SSL/TLS 1.0/1.1 and weak offered ciphers.",
        "scoring": "Low to medium unless credentials or sensitive payloads are also present.",
    },
    {
        "name": "DNS tunneling indicators",
        "category": "dns_tunnel",
        "logic": "Long high-entropy DNS names, many labels, suspicious TLDs, or high NXDOMAIN volume.",
        "scoring": "Medium or high depending on entropy and volume.",
    },
    {
        "name": "Risky service exposure",
        "category": "risky_service",
        "logic": "Real non-probe sessions to services such as SMB, RDP, VNC, Redis, MongoDB, or Elasticsearch.",
        "scoring": "SYN-only Nmap probes are excluded so scans do not create one high alert per port.",
    },
    {
        "name": "Beaconing and exfiltration patterns",
        "category": "beacon",
        "logic": "Repeated flows with regular timing or large outbound transfers from internal to public addresses.",
        "scoring": "Medium to high because these patterns often need host/process correlation.",
    },
    {
        "name": "ARP spoofing",
        "category": "arp_spoof",
        "logic": "The same IP address is observed with multiple MAC addresses.",
        "scoring": "High because it can indicate man-in-the-middle behavior.",
    },
]


@dataclass
class RawPacket:
    number: int
    timestamp: float | None
    captured_length: int
    original_length: int
    link_type: int
    data: bytes


def analyze_capture(data: bytes, filename: str = "capture.pcap") -> dict[str, Any]:
    """Parse and analyze PCAP/PCAPNG bytes."""

    if not data:
        raise CaptureFormatError("The uploaded file is empty.")

    raw_packets, capture_meta = _read_capture(data)
    decoded = [_decode_packet(packet) for packet in raw_packets]
    report = _build_report(decoded, capture_meta, filename)
    return report


def _read_capture(data: bytes) -> tuple[list[RawPacket], dict[str, Any]]:
    if data[:4] in PCAP_MAGIC:
        return _read_pcap(data)
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        return _read_pcapng(data)
    raise CaptureFormatError("Unsupported capture format. Upload a classic PCAP or PCAPNG file.")


def _read_pcap(data: bytes) -> tuple[list[RawPacket], dict[str, Any]]:
    if len(data) < 24:
        raise CaptureFormatError("PCAP global header is incomplete.")

    endian, nanosecond = PCAP_MAGIC[data[:4]]
    try:
        version_major, version_minor, _zone, _sigfigs, snaplen, link_type = struct.unpack_from(
            endian + "HHIIII", data, 4
        )
    except struct.error as exc:
        raise CaptureFormatError("PCAP global header is invalid.") from exc

    packets: list[RawPacket] = []
    offset = 24
    number = 1
    malformed_records = 0
    divisor = 1_000_000_000 if nanosecond else 1_000_000

    while offset + 16 <= len(data):
        try:
            ts_sec, ts_frac, incl_len, orig_len = struct.unpack_from(endian + "IIII", data, offset)
        except struct.error:
            malformed_records += 1
            break

        offset += 16
        if incl_len < 0 or offset + incl_len > len(data):
            malformed_records += 1
            break

        payload = data[offset : offset + incl_len]
        offset += incl_len
        timestamp = ts_sec + (ts_frac / divisor)
        packets.append(RawPacket(number, timestamp, incl_len, orig_len, link_type, payload))
        number += 1

    meta = {
        "format": "PCAP",
        "version": f"{version_major}.{version_minor}",
        "snaplen": snaplen,
        "link_type": link_type,
        "timestamp_resolution": "nanosecond" if nanosecond else "microsecond",
        "malformed_records": malformed_records,
    }
    return packets, meta


def _read_pcapng(data: bytes) -> tuple[list[RawPacket], dict[str, Any]]:
    offset = 0
    endian = "<"
    interfaces: list[dict[str, Any]] = []
    packets: list[RawPacket] = []
    malformed_blocks = 0
    section_count = 0

    while offset + 12 <= len(data):
        little_type = int.from_bytes(data[offset : offset + 4], "little")
        big_type = int.from_bytes(data[offset : offset + 4], "big")

        if little_type == 0x0A0D0D0A or big_type == 0x0A0D0D0A:
            if offset + 12 > len(data):
                malformed_blocks += 1
                break
            bom = data[offset + 8 : offset + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                malformed_blocks += 1
                break
            block_type = 0x0A0D0D0A
            interfaces = []
            section_count += 1
        else:
            try:
                block_type = struct.unpack_from(endian + "I", data, offset)[0]
            except struct.error:
                malformed_blocks += 1
                break

        try:
            block_len = struct.unpack_from(endian + "I", data, offset + 4)[0]
        except struct.error:
            malformed_blocks += 1
            break

        if block_len < 12 or offset + block_len > len(data):
            malformed_blocks += 1
            break

        body_start = offset + 8
        body_end = offset + block_len - 4

        if block_type == 0x00000001 and body_end - body_start >= 8:
            link_type, _reserved, snaplen = struct.unpack_from(endian + "HHI", data, body_start)
            options = _parse_pcapng_options(data[body_start + 8 : body_end], endian)
            ts_resolution = _pcapng_ts_resolution(options.get(9, [b"\x06"])[0])
            interfaces.append({"link_type": link_type, "snaplen": snaplen, "ts_resolution": ts_resolution})

        elif block_type == 0x00000006 and body_end - body_start >= 20:
            iface_id, ts_high, ts_low, cap_len, orig_len = struct.unpack_from(
                endian + "IIIII", data, body_start
            )
            packet_start = body_start + 20
            packet_end = packet_start + cap_len
            if packet_end <= body_end and iface_id < len(interfaces):
                iface = interfaces[iface_id]
                ticks = (ts_high << 32) | ts_low
                timestamp = ticks * iface["ts_resolution"]
                packets.append(
                    RawPacket(
                        len(packets) + 1,
                        timestamp,
                        cap_len,
                        orig_len,
                        iface["link_type"],
                        data[packet_start:packet_end],
                    )
                )
            else:
                malformed_blocks += 1

        elif block_type == 0x00000003 and body_end - body_start >= 4:
            orig_len = struct.unpack_from(endian + "I", data, body_start)[0]
            packet_start = body_start + 4
            cap_len = min(orig_len, body_end - packet_start)
            link_type = interfaces[0]["link_type"] if interfaces else LINKTYPE_ETHERNET
            packets.append(
                RawPacket(
                    len(packets) + 1,
                    None,
                    cap_len,
                    orig_len,
                    link_type,
                    data[packet_start : packet_start + cap_len],
                )
            )

        offset += block_len

    meta = {
        "format": "PCAPNG",
        "version": "1.0",
        "interfaces": len(interfaces),
        "sections": section_count,
        "malformed_records": malformed_blocks,
    }
    return packets, meta


def _parse_pcapng_options(raw: bytes, endian: str) -> dict[int, list[bytes]]:
    options: dict[int, list[bytes]] = collections.defaultdict(list)
    offset = 0
    while offset + 4 <= len(raw):
        code, length = struct.unpack_from(endian + "HH", raw, offset)
        offset += 4
        if code == 0:
            break
        value = raw[offset : offset + length]
        options[code].append(value)
        offset += length
        offset += (-offset) % 4
    return options


def _pcapng_ts_resolution(value: bytes) -> float:
    if not value:
        return 1e-6
    resolution = value[0]
    if resolution & 0x80:
        return 2 ** -(resolution & 0x7F)
    return 10 ** -resolution


def _decode_packet(packet: RawPacket) -> dict[str, Any]:
    decoded: dict[str, Any] = {
        "number": packet.number,
        "timestamp": packet.timestamp,
        "length": packet.original_length,
        "captured_length": packet.captured_length,
        "link_type": packet.link_type,
        "src_mac": None,
        "dst_mac": None,
        "src_ip": None,
        "dst_ip": None,
        "src_port": None,
        "dst_port": None,
        "network_protocol": None,
        "transport_protocol": None,
        "application_protocol": None,
        "info": "Frame",
        "tcp_flags": [],
        "dns": None,
        "http": None,
        "tls": None,
        "arp": None,
        "icmp": None,
        "payload_markers": [],
        "parse_warnings": [],
    }

    payload = packet.data
    ethertype: int | None = None

    if packet.link_type == LINKTYPE_ETHERNET:
        if len(payload) < 14:
            decoded["parse_warnings"].append("Ethernet header is truncated.")
            return decoded
        decoded["dst_mac"] = _format_mac(payload[0:6])
        decoded["src_mac"] = _format_mac(payload[6:12])
        ethertype = struct.unpack("!H", payload[12:14])[0]
        offset = 14
        while ethertype in VLAN_ETHERTYPES and len(payload) >= offset + 4:
            ethertype = struct.unpack("!H", payload[offset + 2 : offset + 4])[0]
            offset += 4
        layer3 = payload[offset:]

    elif packet.link_type == LINKTYPE_LINUX_SLL:
        if len(payload) < 16:
            decoded["parse_warnings"].append("Linux cooked header is truncated.")
            return decoded
        ethertype = struct.unpack("!H", payload[14:16])[0]
        layer3 = payload[16:]

    elif packet.link_type in {LINKTYPE_RAW, LINKTYPE_IPV4, LINKTYPE_IPV6}:
        version = payload[0] >> 4 if payload else 0
        ethertype = ETHERTYPE_IPV6 if version == 6 else ETHERTYPE_IPV4
        layer3 = payload

    else:
        decoded["parse_warnings"].append(f"Unsupported link type {packet.link_type}.")
        return decoded

    if ethertype == ETHERTYPE_IPV4:
        _decode_ipv4(layer3, decoded)
    elif ethertype == ETHERTYPE_IPV6:
        _decode_ipv6(layer3, decoded)
    elif ethertype == ETHERTYPE_ARP:
        _decode_arp(layer3, decoded)
    else:
        decoded["network_protocol"] = f"ETHERTYPE_0x{ethertype:04x}" if ethertype is not None else "UNKNOWN"
        decoded["info"] = decoded["network_protocol"]

    return decoded


def _decode_ipv4(data: bytes, decoded: dict[str, Any]) -> None:
    if len(data) < 20:
        decoded["parse_warnings"].append("IPv4 header is truncated.")
        return

    version = data[0] >> 4
    ihl = (data[0] & 0x0F) * 4
    if version != 4 or ihl < 20 or len(data) < ihl:
        decoded["parse_warnings"].append("IPv4 header length is invalid.")
        return

    total_length = struct.unpack("!H", data[2:4])[0]
    total_length = min(total_length or len(data), len(data))
    proto_num = data[9]
    flags_frag = struct.unpack("!H", data[6:8])[0]
    flags = flags_frag >> 13
    fragment_offset = flags_frag & 0x1FFF

    decoded["network_protocol"] = "IPv4"
    decoded["src_ip"] = str(ipaddress.IPv4Address(data[12:16]))
    decoded["dst_ip"] = str(ipaddress.IPv4Address(data[16:20]))
    decoded["ttl"] = data[8]
    decoded["ip_id"] = struct.unpack("!H", data[4:6])[0]
    decoded["fragmented"] = bool(flags & 0x1 or fragment_offset)
    decoded["transport_protocol"] = IP_PROTOCOLS.get(proto_num, f"IP_PROTO_{proto_num}")
    transport_payload = data[ihl:total_length]

    _decode_transport(proto_num, transport_payload, decoded)


def _decode_ipv6(data: bytes, decoded: dict[str, Any]) -> None:
    if len(data) < 40:
        decoded["parse_warnings"].append("IPv6 header is truncated.")
        return

    version = data[0] >> 4
    if version != 6:
        decoded["parse_warnings"].append("IPv6 header version is invalid.")
        return

    next_header = data[6]
    offset = 40
    extension_headers = {0, 43, 44, 50, 51, 60}
    while next_header in extension_headers and offset + 8 <= len(data):
        if next_header == 44:
            next_header = data[offset]
            offset += 8
            break
        header_len = (data[offset + 1] + 1) * 8
        next_header = data[offset]
        offset += header_len

    decoded["network_protocol"] = "IPv6"
    decoded["src_ip"] = str(ipaddress.IPv6Address(data[8:24]))
    decoded["dst_ip"] = str(ipaddress.IPv6Address(data[24:40]))
    decoded["ttl"] = data[7]
    decoded["transport_protocol"] = IP_PROTOCOLS.get(next_header, f"IP_PROTO_{next_header}")

    _decode_transport(next_header, data[offset:], decoded)


def _decode_transport(proto_num: int, data: bytes, decoded: dict[str, Any]) -> None:
    if proto_num == 6:
        _decode_tcp(data, decoded)
    elif proto_num == 17:
        _decode_udp(data, decoded)
    elif proto_num in {1, 58}:
        _decode_icmp(data, decoded, ipv6=proto_num == 58)
    else:
        decoded["info"] = f"{decoded.get('src_ip')} -> {decoded.get('dst_ip')} {decoded['transport_protocol']}"


def _decode_tcp(data: bytes, decoded: dict[str, Any]) -> None:
    if len(data) < 20:
        decoded["parse_warnings"].append("TCP header is truncated.")
        return

    src_port, dst_port, seq, ack = struct.unpack("!HHII", data[:12])
    data_offset = (data[12] >> 4) * 4
    if data_offset < 20 or len(data) < data_offset:
        decoded["parse_warnings"].append("TCP data offset is invalid.")
        return

    flags_value = ((data[12] & 0x01) << 8) | data[13]
    flags = [name for bit, name in TCP_FLAG_BITS if flags_value & bit]
    payload = data[data_offset:]

    decoded["src_port"] = src_port
    decoded["dst_port"] = dst_port
    decoded["transport_protocol"] = "TCP"
    decoded["tcp_flags"] = flags
    decoded["tcp_seq"] = seq
    decoded["tcp_ack"] = ack
    decoded["payload_length"] = len(payload)
    decoded["info"] = f"{decoded.get('src_ip')}:{src_port} -> {decoded.get('dst_ip')}:{dst_port} TCP {'/'.join(flags) or 'NOFLAGS'}"

    _classify_tcp_application(payload, decoded)


def _decode_udp(data: bytes, decoded: dict[str, Any]) -> None:
    if len(data) < 8:
        decoded["parse_warnings"].append("UDP header is truncated.")
        return

    src_port, dst_port, length, _checksum = struct.unpack("!HHHH", data[:8])
    payload = data[8 : min(length, len(data))] if length else data[8:]

    decoded["src_port"] = src_port
    decoded["dst_port"] = dst_port
    decoded["transport_protocol"] = "UDP"
    decoded["payload_length"] = len(payload)
    decoded["info"] = f"{decoded.get('src_ip')}:{src_port} -> {decoded.get('dst_ip')}:{dst_port} UDP"

    if src_port == 53 or dst_port == 53:
        dns = _parse_dns(payload)
        if dns:
            decoded["dns"] = dns
            decoded["application_protocol"] = "DNS"
            direction = "response" if dns["is_response"] else "query"
            name = dns["queries"][0]["name"] if dns["queries"] else "DNS"
            decoded["info"] = f"DNS {direction}: {name}"
    elif src_port == 443 or dst_port == 443:
        decoded["application_protocol"] = "QUIC/HTTPS"
    elif src_port == 123 or dst_port == 123:
        decoded["application_protocol"] = "NTP"
    elif src_port == 1900 or dst_port == 1900:
        decoded["application_protocol"] = "SSDP"


def _decode_icmp(data: bytes, decoded: dict[str, Any], ipv6: bool = False) -> None:
    if len(data) < 4:
        decoded["parse_warnings"].append("ICMP header is truncated.")
        return

    icmp_type, code = data[0], data[1]
    decoded["transport_protocol"] = "ICMPv6" if ipv6 else "ICMP"
    decoded["icmp"] = {"type": icmp_type, "code": code}
    decoded["info"] = f"{decoded.get('src_ip')} -> {decoded.get('dst_ip')} {decoded['transport_protocol']} type {icmp_type}"


def _decode_arp(data: bytes, decoded: dict[str, Any]) -> None:
    if len(data) < 28:
        decoded["parse_warnings"].append("ARP packet is truncated.")
        return

    htype, ptype, hlen, plen, oper = struct.unpack("!HHBBH", data[:8])
    if htype != 1 or ptype != ETHERTYPE_IPV4 or hlen != 6 or plen != 4:
        decoded["network_protocol"] = "ARP"
        decoded["info"] = "ARP"
        return

    sender_mac = _format_mac(data[8:14])
    sender_ip = str(ipaddress.IPv4Address(data[14:18]))
    target_mac = _format_mac(data[18:24])
    target_ip = str(ipaddress.IPv4Address(data[24:28]))

    decoded["network_protocol"] = "ARP"
    decoded["src_ip"] = sender_ip
    decoded["dst_ip"] = target_ip
    decoded["arp"] = {
        "operation": "request" if oper == 1 else "reply" if oper == 2 else str(oper),
        "sender_mac": sender_mac,
        "sender_ip": sender_ip,
        "target_mac": target_mac,
        "target_ip": target_ip,
    }
    decoded["info"] = f"ARP {decoded['arp']['operation']} {sender_ip} -> {target_ip}"


def _classify_tcp_application(payload: bytes, decoded: dict[str, Any]) -> None:
    src_port = decoded.get("src_port") or 0
    dst_port = decoded.get("dst_port") or 0
    first_token = payload.split(None, 1)[0].upper() if payload else b""

    if payload.startswith(b"SSH-") or src_port == 22 or dst_port == 22:
        if payload.startswith(b"SSH-") or payload:
            decoded["application_protocol"] = "SSH"
        if payload.startswith(b"SSH-"):
            decoded["info"] = "SSH banner"

    http = _parse_http(payload)
    if http:
        decoded["http"] = http
        decoded["application_protocol"] = "HTTP"
        if http["type"] == "request":
            decoded["info"] = f"HTTP {http.get('method')} {http.get('host', '')}{http.get('path', '')}".strip()
        else:
            decoded["info"] = f"HTTP {http.get('status_code')} {http.get('reason', '')}".strip()

    elif first_token in HTTP_METHODS or payload.startswith(b"HTTP/"):
        decoded["application_protocol"] = "HTTP"

    tls = _parse_tls_client_hello(payload)
    if tls:
        decoded["tls"] = tls
        decoded["application_protocol"] = "TLS"
        decoded["info"] = f"TLS ClientHello SNI={tls.get('sni') or 'missing'}"
    elif payload and (src_port in {443, 8443} or dst_port in {443, 8443}):
        decoded["application_protocol"] = decoded.get("application_protocol") or "TLS"

    dns_payload = payload[2:] if len(payload) > 2 and (src_port == 53 or dst_port == 53) else payload
    if src_port == 53 or dst_port == 53:
        dns = _parse_dns(dns_payload)
        if dns:
            decoded["dns"] = dns
            decoded["application_protocol"] = "DNS"
            direction = "response" if dns["is_response"] else "query"
            name = dns["queries"][0]["name"] if dns["queries"] else "DNS"
            decoded["info"] = f"DNS/TCP {direction}: {name}"

    markers = _find_payload_markers(payload)
    if markers:
        decoded["payload_markers"] = markers


def _parse_dns(payload: bytes) -> dict[str, Any] | None:
    if len(payload) < 12:
        return None

    try:
        txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", payload[:12])
    except struct.error:
        return None

    if qdcount > 50 or ancount > 200:
        return None

    offset = 12
    queries = []
    answers = []

    for _ in range(qdcount):
        parsed = _read_dns_name(payload, offset)
        if not parsed:
            return None
        name, offset = parsed
        if offset + 4 > len(payload):
            return None
        qtype, qclass = struct.unpack("!HH", payload[offset : offset + 4])
        offset += 4
        queries.append({"name": name, "type": _dns_type_name(qtype), "class": qclass})

    for _ in range(ancount):
        parsed = _read_dns_name(payload, offset)
        if not parsed:
            return None
        name, offset = parsed
        if offset + 10 > len(payload):
            return None
        atype, aclass, ttl, rdlength = struct.unpack("!HHIH", payload[offset : offset + 10])
        offset += 10
        rdata = payload[offset : offset + rdlength]
        offset += rdlength
        value = _decode_dns_rdata(payload, atype, rdata, offset - rdlength)
        answers.append(
            {
                "name": name,
                "type": _dns_type_name(atype),
                "class": aclass,
                "ttl": ttl,
                "value": value,
            }
        )

    return {
        "txid": txid,
        "flags": flags,
        "is_response": bool(flags & 0x8000),
        "rcode": flags & 0x000F,
        "queries": queries,
        "answers": answers,
        "authority_count": nscount,
        "additional_count": arcount,
    }


def _read_dns_name(payload: bytes, offset: int) -> tuple[str, int] | None:
    labels: list[str] = []
    jumped = False
    original_offset = offset
    seen_offsets: set[int] = set()

    while offset < len(payload):
        if offset in seen_offsets:
            return None
        seen_offsets.add(offset)
        length = payload[offset]

        if length == 0:
            offset += 1
            break

        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(payload):
                return None
            pointer = ((length & 0x3F) << 8) | payload[offset + 1]
            if not jumped:
                original_offset = offset + 2
            offset = pointer
            jumped = True
            continue

        if length & 0xC0:
            return None

        offset += 1
        label = payload[offset : offset + length]
        if len(label) != length:
            return None
        labels.append(label.decode("ascii", errors="replace"))
        offset += length

    name = ".".join(labels) if labels else "."
    return name, original_offset if jumped else offset


def _decode_dns_rdata(payload: bytes, atype: int, rdata: bytes, rdata_offset: int) -> str:
    try:
        if atype == 1 and len(rdata) == 4:
            return str(ipaddress.IPv4Address(rdata))
        if atype == 28 and len(rdata) == 16:
            return str(ipaddress.IPv6Address(rdata))
        if atype in {2, 5, 12}:
            parsed = _read_dns_name(payload, rdata_offset)
            return parsed[0] if parsed else rdata.hex()
        if atype == 16:
            return rdata.decode("utf-8", errors="replace")
    except ValueError:
        pass
    return rdata.hex()


def _dns_type_name(qtype: int) -> str:
    names = {
        1: "A",
        2: "NS",
        5: "CNAME",
        6: "SOA",
        12: "PTR",
        15: "MX",
        16: "TXT",
        28: "AAAA",
        33: "SRV",
        65: "HTTPS",
        255: "ANY",
    }
    return names.get(qtype, str(qtype))


def _parse_http(payload: bytes) -> dict[str, Any] | None:
    if not payload:
        return None
    header_end = payload.find(b"\r\n\r\n")
    if header_end == -1:
        header_end = payload.find(b"\n\n")
    if header_end == -1:
        header_block = payload[:4096]
    else:
        header_block = payload[:header_end]

    try:
        text = header_block.decode("iso-8859-1")
    except UnicodeDecodeError:
        return None

    lines = re.split(r"\r?\n", text)
    if not lines or not lines[0]:
        return None

    first = lines[0]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()

    parts = first.split()
    if len(parts) >= 3 and parts[0].upper().encode("ascii", errors="ignore") in HTTP_METHODS:
        return {
            "type": "request",
            "method": parts[0].upper(),
            "path": parts[1],
            "version": parts[2],
            "host": headers.get("host", ""),
            "user_agent": headers.get("user-agent", ""),
            "content_type": headers.get("content-type", ""),
            "authorization": _redact_auth(headers.get("authorization", "")),
        }

    if len(parts) >= 2 and parts[0].startswith("HTTP/"):
        status_code = parts[1] if parts[1].isdigit() else ""
        return {
            "type": "response",
            "version": parts[0],
            "status_code": int(status_code) if status_code else None,
            "reason": " ".join(parts[2:]) if len(parts) > 2 else "",
            "server": headers.get("server", ""),
            "content_type": headers.get("content-type", ""),
        }

    return None


def _parse_tls_client_hello(payload: bytes) -> dict[str, Any] | None:
    if len(payload) < 9 or payload[0] != 0x16:
        return None
    record_version = _tls_version_name(payload[1], payload[2])
    record_length = struct.unpack("!H", payload[3:5])[0]
    if len(payload) < 5 + min(record_length, len(payload) - 5):
        return None
    if payload[5] != 0x01:
        return None

    handshake_length = int.from_bytes(payload[6:9], "big")
    body_start = 9
    body_end = min(body_start + handshake_length, len(payload))
    body = payload[body_start:body_end]
    if len(body) < 38:
        return None

    handshake_version = _tls_version_name(body[0], body[1])
    offset = 2 + 32
    if offset >= len(body):
        return None
    session_len = body[offset]
    offset += 1 + session_len
    if offset + 2 > len(body):
        return None
    cipher_len = struct.unpack("!H", body[offset : offset + 2])[0]
    cipher_bytes = body[offset + 2 : offset + 2 + cipher_len]
    cipher_suites = [
        struct.unpack("!H", cipher_bytes[index : index + 2])[0]
        for index in range(0, len(cipher_bytes) - 1, 2)
    ]
    offset += 2 + cipher_len
    if offset >= len(body):
        return None
    compression_len = body[offset]
    offset += 1 + compression_len
    if offset + 2 > len(body):
        return _tls_summary(record_version, handshake_version, cipher_suites, [], None, [])

    extensions_len = struct.unpack("!H", body[offset : offset + 2])[0]
    offset += 2
    end = min(offset + extensions_len, len(body))
    extensions: list[int] = []
    supported_versions: list[str] = []
    sni: str | None = None

    while offset + 4 <= end:
        ext_type, ext_len = struct.unpack("!HH", body[offset : offset + 4])
        offset += 4
        ext_data = body[offset : offset + ext_len]
        offset += ext_len
        extensions.append(ext_type)
        if ext_type == 0 and len(ext_data) >= 5:
            list_len = struct.unpack("!H", ext_data[:2])[0]
            pos = 2
            while pos + 3 <= min(2 + list_len, len(ext_data)):
                name_type = ext_data[pos]
                name_len = struct.unpack("!H", ext_data[pos + 1 : pos + 3])[0]
                pos += 3
                name_bytes = ext_data[pos : pos + name_len]
                pos += name_len
                if name_type == 0:
                    sni = _decode_tls_server_name(name_bytes)
                    break
        elif ext_type == 43 and len(ext_data) >= 3:
            version_len = ext_data[0]
            supported_versions = [
                _tls_version_name(ext_data[pos], ext_data[pos + 1])
                for pos in range(1, min(1 + version_len, len(ext_data) - 1), 2)
            ]

    return _tls_summary(record_version, handshake_version, cipher_suites, extensions, sni, supported_versions)


def _tls_summary(
    record_version: str,
    handshake_version: str,
    cipher_suites: list[int],
    extensions: list[int],
    sni: str | None,
    supported_versions: list[str],
) -> dict[str, Any]:
    weak_ciphers = [WEAK_CIPHER_SUITES[cipher] for cipher in cipher_suites if cipher in WEAK_CIPHER_SUITES]
    best_versions = supported_versions or [handshake_version]
    weak_versions = [version for version in best_versions if version in WEAK_TLS_VERSIONS]
    return {
        "record_version": record_version,
        "handshake_version": handshake_version,
        "supported_versions": supported_versions,
        "sni": sni,
        "extensions": extensions,
        "weak_ciphers": weak_ciphers[:8],
        "weak_versions": weak_versions,
    }


def _tls_version_name(major: int, minor: int) -> str:
    names = {
        (3, 0): "SSL 3.0",
        (3, 1): "TLS 1.0",
        (3, 2): "TLS 1.1",
        (3, 3): "TLS 1.2",
        (3, 4): "TLS 1.3",
    }
    return names.get((major, minor), f"{major}.{minor}")


def _decode_tls_server_name(name_bytes: bytes) -> str:
    try:
        return name_bytes.decode("idna")
    except UnicodeError:
        return name_bytes.decode("utf-8", errors="replace").strip("\x00")


def _find_payload_markers(payload: bytes) -> list[str]:
    if not payload:
        return []

    lowered = payload[:8192].lower()
    markers = []
    checks = [
        (b"authorization: basic", "basic-auth"),
        (b"password=", "password-field"),
        (b"passwd=", "password-field"),
        (b"pwd=", "password-field"),
        (b"api_key=", "api-key"),
        (b"apikey=", "api-key"),
        (b"token=", "token"),
        (b"secret=", "secret"),
        (b"private_key", "private-key"),
    ]
    for needle, name in checks:
        if needle in lowered and name not in markers:
            markers.append(name)
    return markers


def _build_report(packets: list[dict[str, Any]], capture_meta: dict[str, Any], filename: str) -> dict[str, Any]:
    timestamps = [p["timestamp"] for p in packets if p.get("timestamp") is not None]
    start_time = min(timestamps) if timestamps else None
    end_time = max(timestamps) if timestamps else None
    duration = (end_time - start_time) if start_time is not None and end_time is not None else 0.0

    protocols = collections.Counter()
    app_protocols = collections.Counter()
    ports = collections.Counter()
    host_stats: dict[str, dict[str, Any]] = {}
    flows: dict[tuple[Any, ...], dict[str, Any]] = {}
    dns_records: list[dict[str, Any]] = []
    http_records: list[dict[str, Any]] = []
    tls_records: list[dict[str, Any]] = []
    arp_observations: dict[str, set[str]] = collections.defaultdict(set)

    for packet in packets:
        protocols[packet.get("transport_protocol") or packet.get("network_protocol") or "Unknown"] += 1
        if packet.get("application_protocol"):
            app_protocols[packet["application_protocol"]] += 1

        src_ip = packet.get("src_ip")
        dst_ip = packet.get("dst_ip")
        src_port = packet.get("src_port")
        dst_port = packet.get("dst_port")
        length = int(packet.get("length") or 0)

        if src_ip:
            _ensure_host(host_stats, src_ip)["sent_packets"] += 1
            _ensure_host(host_stats, src_ip)["sent_bytes"] += length
        if dst_ip:
            _ensure_host(host_stats, dst_ip)["received_packets"] += 1
            _ensure_host(host_stats, dst_ip)["received_bytes"] += length

        if src_ip and src_port:
            host_stats[src_ip]["ports"].add(src_port)
        if dst_ip and dst_port:
            host_stats[dst_ip]["ports"].add(dst_port)
            ports[dst_port] += 1

        if src_ip and dst_ip and packet.get("transport_protocol") in {"TCP", "UDP"}:
            flow_key = _flow_key(packet)
            flow = flows.setdefault(
                flow_key,
                {
                    "transport": packet["transport_protocol"],
                    "endpoint_a": {"ip": flow_key[1], "port": flow_key[2]},
                    "endpoint_b": {"ip": flow_key[3], "port": flow_key[4]},
                    "initiator": {"ip": src_ip, "port": src_port},
                    "responder": {"ip": dst_ip, "port": dst_port},
                    "packets": 0,
                    "bytes": 0,
                    "payload_bytes": 0,
                    "a_to_b_bytes": 0,
                    "b_to_a_bytes": 0,
                    "first_seen": packet.get("timestamp"),
                    "last_seen": packet.get("timestamp"),
                    "timestamps": [],
                    "packet_numbers": [],
                    "tcp_flags": set(),
                    "application_protocols": set(),
                    "sni": set(),
                    "http_hosts": set(),
                },
            )
            flow["packets"] += 1
            flow["bytes"] += length
            flow["payload_bytes"] += int(packet.get("payload_length") or 0)
            flow["first_seen"] = _min_time(flow["first_seen"], packet.get("timestamp"))
            flow["last_seen"] = _max_time(flow["last_seen"], packet.get("timestamp"))
            if packet.get("timestamp") is not None:
                flow["timestamps"].append(packet["timestamp"])
            flow["packet_numbers"].append(packet["number"])
            if (src_ip, src_port) == (flow_key[1], flow_key[2]):
                flow["a_to_b_bytes"] += length
            else:
                flow["b_to_a_bytes"] += length
            flow["tcp_flags"].update(packet.get("tcp_flags") or [])
            if packet.get("application_protocol"):
                flow["application_protocols"].add(packet["application_protocol"])
            if (packet.get("tls") or {}).get("sni"):
                flow["sni"].add(packet["tls"]["sni"])
            if (packet.get("http") or {}).get("host"):
                flow["http_hosts"].add(packet["http"]["host"])

        if packet.get("dns"):
            dns = packet["dns"].copy()
            dns.update(
                {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "timestamp": packet.get("timestamp"),
                    "packet_number": packet["number"],
                }
            )
            dns_records.append(dns)
            for query in dns.get("queries", []):
                if src_ip:
                    host_stats[src_ip]["dns_queries"].append(query["name"])

        if packet.get("http"):
            http = packet["http"].copy()
            http.update(
                {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "packet_number": packet["number"],
                }
            )
            http_records.append(http)
            if src_ip and http.get("host"):
                host_stats[src_ip]["http_hosts"].add(http["host"])

        if packet.get("tls"):
            tls = packet["tls"].copy()
            tls.update(
                {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "packet_number": packet["number"],
                }
            )
            tls_records.append(tls)
            if src_ip and tls.get("sni"):
                host_stats[src_ip]["tls_sni"].add(tls["sni"])

        if packet.get("arp"):
            arp = packet["arp"]
            arp_observations[arp["sender_ip"]].add(arp["sender_mac"])

    flow_rows = [_flow_to_row(flow) for flow in flows.values()]
    host_rows = [_host_to_row(ip, values) for ip, values in host_stats.items()]
    dns_summary = _summarize_dns(dns_records)

    context = {
        "packets": packets,
        "flows": list(flows.values()),
        "flow_rows": flow_rows,
        "hosts": host_rows,
        "dns_records": dns_records,
        "http_records": http_records,
        "tls_records": tls_records,
        "arp_observations": arp_observations,
        "total_bytes": sum(int(p.get("length") or 0) for p in packets),
    }
    alerts = _generate_alerts(context)
    score = _risk_score(alerts)
    packet_rows = [
        _packet_to_row(packet, start_time, _packet_alerts(packet, alerts))
        for packet in _selected_packets_for_report(packets, alerts)
    ]

    report = {
        "metadata": {
            "filename": filename,
            "analyzed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "capture": capture_meta,
        },
        "summary": {
            "total_packets": len(packets),
            "total_bytes": context["total_bytes"],
            "duration_seconds": round(duration, 6),
            "first_packet_time": _format_timestamp(start_time),
            "last_packet_time": _format_timestamp(end_time),
            "protocols": dict(protocols.most_common()),
            "application_protocols": dict(app_protocols.most_common()),
            "top_ports": [{"port": port, "packets": count} for port, count in ports.most_common(12)],
            "risk_score": score,
            "risk_level": _risk_level(score),
        },
        "executive_summary": _executive_summary(score, alerts, len(packets), duration, protocols),
        "alerts": alerts,
        "detection_basis": DETECTION_BASIS,
        "mitre": _mitre_summary(alerts),
        "hosts": sorted(host_rows, key=lambda row: row["total_bytes"], reverse=True)[:100],
        "flows": sorted(flow_rows, key=lambda row: row["bytes"], reverse=True)[:200],
        "dns": dns_summary,
        "http": http_records[:200],
        "tls": tls_records[:200],
        "packets": packet_rows,
        "recommendations": _recommendations(alerts, score),
        "future_ready_features": [
            "Dependency-free PCAP/PCAPNG parser suitable for offline lab and SOC environments.",
            "Rule-based threat scoring that can be extended with Sigma/YARA-style network detections.",
            "MITRE ATT&CK mapping for analyst-ready reporting.",
            "Privacy-preserving browser dashboard: uploaded captures are processed locally by this server.",
            "Extensible hooks for AI triage, IOC enrichment, asset inventory, and SIEM export.",
        ],
    }
    return report


def _generate_alerts(context: dict[str, Any]) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    packets = context["packets"]
    flows = context["flows"]
    dns_records = context["dns_records"]
    http_records = context["http_records"]
    tls_records = context["tls_records"]
    arp_observations = context["arp_observations"]
    total_bytes = context["total_bytes"]

    scan_map: dict[tuple[str, str], set[int]] = collections.defaultdict(set)
    scan_packets: dict[tuple[str, str], list[int]] = collections.defaultdict(list)
    icmp_sweep: dict[str, set[str]] = collections.defaultdict(set)
    icmp_packets: dict[str, list[int]] = collections.defaultdict(list)
    marker_packets: list[dict[str, Any]] = []
    suspicious_clients: list[dict[str, Any]] = []

    for packet in packets:
        src_ip = packet.get("src_ip")
        dst_ip = packet.get("dst_ip")
        dst_port = packet.get("dst_port")
        if packet.get("transport_protocol") == "TCP" and src_ip and dst_ip and dst_port:
            flags = set(packet.get("tcp_flags") or [])
            if "SYN" in flags and "ACK" not in flags:
                scan_map[(src_ip, dst_ip)].add(dst_port)
                scan_packets[(src_ip, dst_ip)].append(packet["number"])
        if packet.get("transport_protocol") in {"ICMP", "ICMPv6"} and src_ip and dst_ip:
            icmp_sweep[src_ip].add(dst_ip)
            icmp_packets[src_ip].append(packet["number"])
        if packet.get("payload_markers"):
            marker_packets.append(packet)

    for (src_ip, dst_ip), ports in scan_map.items():
        if len(ports) >= 100:
            alerts.append(
                _alert(
                    "high",
                    "port_scan",
                    "Possible TCP port scan",
                    f"{src_ip} sent SYN probes to {len(ports)} ports on {dst_ip}.",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    reason=(
                        "Many SYN packets were sent without normal application data. This is usually reconnaissance, "
                        "such as Nmap, not proof of compromise by itself."
                    ),
                    evidence={
                        "ports": sorted(ports)[:80],
                        "unique_ports": len(ports),
                        "packet_numbers": scan_packets[(src_ip, dst_ip)][:80],
                    },
                )
            )
        elif len(ports) >= 12:
            alerts.append(
                _alert(
                    "medium",
                    "port_scan",
                    "Possible TCP port scan",
                    f"{src_ip} sent SYN probes to {len(ports)} ports on {dst_ip}.",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    reason=(
                        "This looks like service discovery. Authorized vulnerability scans and Nmap scans can trigger "
                        "this rule, so it is scored as medium unless paired with stronger evidence."
                    ),
                    evidence={
                        "ports": sorted(ports)[:50],
                        "unique_ports": len(ports),
                        "packet_numbers": scan_packets[(src_ip, dst_ip)][:50],
                    },
                )
            )
        elif len(ports) >= 6:
            alerts.append(
                _alert(
                    "low",
                    "port_scan",
                    "Reconnaissance pattern detected",
                    f"{src_ip} touched {len(ports)} destination ports on {dst_ip}.",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    reason="Several ports were probed by SYN packets, which is a light reconnaissance signal.",
                    evidence={
                        "ports": sorted(ports),
                        "unique_ports": len(ports),
                        "packet_numbers": scan_packets[(src_ip, dst_ip)][:30],
                    },
                )
            )

    for src_ip, destinations in icmp_sweep.items():
        if len(destinations) >= 10:
            alerts.append(
                _alert(
                    "medium",
                    "port_scan",
                    "Possible ICMP sweep",
                    f"{src_ip} sent ICMP traffic to {len(destinations)} unique hosts.",
                    src_ip=src_ip,
                    reason="One source reached many hosts with ICMP, which can indicate host discovery.",
                    evidence={"destinations": sorted(destinations)[:30], "packet_numbers": icmp_packets[src_ip][:50]},
                )
            )

    for packet in marker_packets[:20]:
        alerts.append(
            _alert(
                "critical",
                "cleartext_secret",
                "Credential or secret marker in cleartext traffic",
                f"Packet {packet['number']} contains {', '.join(packet['payload_markers'])} in application payload.",
                src_ip=packet.get("src_ip"),
                dst_ip=packet.get("dst_ip"),
                reason="Credential-like strings are visible in packet payload instead of being protected by encryption.",
                evidence={
                    "packet": packet["number"],
                    "packet_numbers": [packet["number"]],
                    "markers": packet["payload_markers"],
                    "application": packet.get("application_protocol"),
                },
            )
        )

    for record in dns_records:
        for query in record.get("queries", []):
            name = query["name"].strip(".").lower()
            if not name:
                continue
            entropy = _entropy(name)
            labels = name.split(".")
            tld = labels[-1] if labels else ""
            if len(name) >= 55 and entropy >= 3.5 and len(labels) >= 4:
                alerts.append(
                    _alert(
                        "high",
                        "dns_tunnel",
                        "Possible DNS tunneling query",
                        f"Long high-entropy DNS query observed: {name[:90]}",
                        src_ip=record.get("src_ip"),
                        dst_ip=record.get("dst_ip"),
                        reason="The domain is long, label-heavy, and high entropy, which is common in DNS tunneling or generated domains.",
                        evidence={
                            "query": name,
                            "entropy": round(entropy, 2),
                            "labels": len(labels),
                            "packet_numbers": [record.get("packet_number")],
                        },
                    )
                )
            elif tld in SUSPICIOUS_TLDS and len(name) > 20:
                alerts.append(
                    _alert(
                        "low",
                        "dns_tunnel",
                        "Suspicious DNS destination",
                        f"Query uses a commonly abused TLD: {name}",
                        src_ip=record.get("src_ip"),
                        dst_ip=record.get("dst_ip"),
                        reason="The queried top-level domain appears in the analyzer's commonly abused TLD list.",
                        evidence={"query": name, "tld": tld, "packet_numbers": [record.get("packet_number")]},
                    )
                )

    nxdomain_by_src: dict[str, list[str]] = collections.defaultdict(list)
    for record in dns_records:
        if record.get("is_response") and record.get("rcode") == 3:
            requester = record.get("dst_ip") or "unknown"
            for query in record.get("queries", []):
                nxdomain_by_src[requester].append(query["name"])
    for src_ip, names in nxdomain_by_src.items():
        if len(names) >= 8:
            alerts.append(
                _alert(
                    "medium",
                    "nxdomain",
                    "High NXDOMAIN volume",
                    f"{src_ip} received {len(names)} NXDOMAIN responses.",
                    src_ip=src_ip,
                    reason="Many failed DNS lookups can indicate generated-domain malware or misconfigured discovery tools.",
                    evidence={"sample_queries": names[:10], "count": len(names)},
                )
            )

    http_groups: dict[tuple[str | None, str | None, str], list[dict[str, Any]]] = collections.defaultdict(list)
    for http in http_records:
        if http.get("type") == "request":
            host = http.get("host") or http.get("dst_ip") or "unknown"
            http_groups[(http.get("src_ip"), http.get("dst_ip"), host)].append(http)

    for (src_ip, dst_ip, host), records in http_groups.items():
        sensitive = any(_looks_sensitive_http(http) for http in records)
        severity = "medium" if sensitive else "low"
        methods = sorted({str(http.get("method") or "HTTP") for http in records})
        packet_numbers = [http.get("packet_number") for http in records if http.get("packet_number") is not None]
        sample_path = next((http.get("path") for http in records if http.get("path")), "")
        alerts.append(
            _alert(
                severity,
                "weak_encryption",
                "Unencrypted HTTP request",
                f"{src_ip} sent {len(records)} HTTP request(s) to {host}.",
                src_ip=src_ip,
                dst_ip=dst_ip,
                reason="HTTP is cleartext. URLs, headers, cookies, and form fields can be read from the capture.",
                evidence={
                    "count": len(records),
                    "packet": packet_numbers[0] if packet_numbers else None,
                    "packet_numbers": packet_numbers[:50],
                    "host": host,
                    "sample_path": sample_path,
                    "methods": methods,
                },
            )
        )

    for tls in tls_records:
        weak_versions = tls.get("weak_versions") or []
        weak_ciphers = tls.get("weak_ciphers") or []
        if weak_versions or weak_ciphers:
            details = []
            if weak_versions:
                details.append(f"weak versions: {', '.join(weak_versions)}")
            if weak_ciphers:
                details.append(f"weak ciphers offered: {', '.join(weak_ciphers[:3])}")
            alerts.append(
                _alert(
                    "medium",
                    "weak_encryption",
                    "Weak TLS options offered",
                    f"{tls.get('src_ip')} offered {', '.join(details)}.",
                    src_ip=tls.get("src_ip"),
                    dst_ip=tls.get("dst_ip"),
                    reason="Legacy TLS versions or weak ciphers are easier to downgrade, intercept, or break than modern TLS.",
                    evidence={
                        "packet": tls.get("packet_number"),
                        "packet_numbers": [tls.get("packet_number")],
                        "sni": tls.get("sni"),
                        "weak_versions": weak_versions,
                        "weak_ciphers": weak_ciphers,
                    },
                )
            )

    for flow in flows:
        responder_port = flow["responder"].get("port")
        initiator = flow["initiator"].get("ip")
        responder = flow["responder"].get("ip")
        if responder_port in RISK_PORTS and not _is_probe_only_flow(flow):
            service, severity = RISK_PORTS[responder_port]
            alerts.append(
                _alert(
                    severity,
                    "risky_service",
                    f"Risky service traffic: {service}",
                    f"{initiator} communicated with {responder}:{responder_port} ({service}).",
                    src_ip=initiator,
                    dst_ip=responder,
                    reason=(
                        "The flow contains more than a bare probe to an administrative or commonly exposed service. "
                        "Validate whether this service should be reachable."
                    ),
                    evidence={
                        "port": responder_port,
                        "service": service,
                        "bytes": flow["bytes"],
                        "packet_numbers": flow.get("packet_numbers", [])[:50],
                    },
                )
            )

        if responder_port in CLEARTEXT_PORTS and responder_port != 80 and not _is_probe_only_flow(flow):
            service = CLEARTEXT_PORTS[responder_port]
            alerts.append(
                _alert(
                    "medium",
                    "weak_encryption",
                    f"Cleartext protocol observed: {service}",
                    f"{initiator} communicated with {responder}:{responder_port} using {service}.",
                    src_ip=initiator,
                    dst_ip=responder,
                    reason=f"{service} does not provide modern transport encryption by default.",
                    evidence={
                        "port": responder_port,
                        "service": service,
                        "packet_numbers": flow.get("packet_numbers", [])[:50],
                    },
                )
            )

        if _is_internal(initiator) and _is_global(responder):
            sent_bytes = flow["a_to_b_bytes"] if (flow["initiator"]["ip"], flow["initiator"]["port"]) == (
                flow["endpoint_a"]["ip"],
                flow["endpoint_a"]["port"],
            ) else flow["b_to_a_bytes"]
            threshold = max(2_000_000, int(total_bytes * 0.45))
            if sent_bytes >= threshold and sent_bytes > flow["bytes"] * 0.7:
                alerts.append(
                    _alert(
                        "high",
                        "exfiltration",
                        "Large outbound transfer to public network",
                        f"{initiator} sent {sent_bytes} bytes to {responder}:{responder_port}.",
                        src_ip=initiator,
                        dst_ip=responder,
                        reason="Most bytes in this public-network flow moved outbound from an internal host.",
                        evidence={
                            "sent_bytes": sent_bytes,
                            "flow_bytes": flow["bytes"],
                            "packet_numbers": flow.get("packet_numbers", [])[:50],
                        },
                    )
                )

        beacon = _beacon_score(flow)
        if beacon:
            alerts.append(
                _alert(
                    "medium",
                    "beacon",
                    "Periodic connection pattern",
                    f"{flow['initiator']['ip']} shows regular timing to {flow['responder']['ip']}:{flow['responder']['port']}.",
                    src_ip=flow["initiator"].get("ip"),
                    dst_ip=flow["responder"].get("ip"),
                    reason="Repeated connections occur at a stable interval, which can indicate polling or command-and-control beaconing.",
                    evidence={**beacon, "packet_numbers": flow.get("packet_numbers", [])[:50]},
                )
            )

    for http in http_records:
        ua = (http.get("user_agent") or "").lower()
        if any(token in ua for token in ["curl/", "wget/", "python-requests", "powershell"]):
            suspicious_clients.append(http)
    for http in suspicious_clients[:15]:
        alerts.append(
            _alert(
                "low",
                "suspicious_client",
                "Automation-style HTTP client",
                f"{http.get('src_ip')} used user agent {http.get('user_agent')!r}.",
                src_ip=http.get("src_ip"),
                dst_ip=http.get("dst_ip"),
                reason="Command-line and script user agents are often legitimate, but they are worth reviewing in user workstations.",
                evidence={
                    "host": http.get("host"),
                    "path": http.get("path"),
                    "user_agent": http.get("user_agent"),
                    "packet_numbers": [http.get("packet_number")],
                },
            )
        )

    for ip, macs in arp_observations.items():
        if len(macs) > 1:
            alerts.append(
                _alert(
                    "high",
                    "arp_spoof",
                    "Possible ARP spoofing",
                    f"IP address {ip} was observed with {len(macs)} different MAC addresses.",
                    src_ip=ip,
                    reason="One IP mapping to multiple MAC addresses can indicate ARP spoofing, failover, or duplicate addressing.",
                    evidence={
                        "mac_addresses": sorted(macs),
                        "packet_numbers": [
                            packet["number"]
                            for packet in packets
                            if (packet.get("arp") or {}).get("sender_ip") == ip
                        ][:50],
                    },
                )
            )

    return sorted(alerts, key=lambda alert: (_severity_rank(alert["severity"]), alert["title"]), reverse=True)


def _alert(
    severity: str,
    category: str,
    title: str,
    description: str,
    *,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    reason: str | None = None,
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    clean_evidence = _clean_evidence(evidence or {})
    return {
        "severity": severity,
        "category": category,
        "title": title,
        "description": description,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "mitre": MITRE.get(category),
        "reason": reason or description,
        "evidence": clean_evidence,
    }


def _risk_score(alerts: list[dict[str, Any]]) -> int:
    weights = {"critical": 35, "high": 20, "medium": 10, "low": 4}
    category_caps = {
        "cleartext_secret": 45,
        "exfiltration": 40,
        "arp_spoof": 25,
        "dns_tunnel": 24,
        "beacon": 18,
        "port_scan": 18,
        "risky_service": 18,
        "weak_encryption": 18,
        "nxdomain": 14,
        "suspicious_client": 6,
    }
    category_scores: collections.Counter[str] = collections.Counter()
    for alert in alerts:
        category_scores[alert["category"]] += weights.get(alert["severity"], 1)

    score = 0
    for category, value in category_scores.items():
        score += min(value, category_caps.get(category, 15))
    if any(alert["severity"] == "critical" for alert in alerts):
        score += 8
    if len(category_scores) >= 3:
        score += min(10, len(category_scores) * 2)
    return min(100, score)


def _risk_level(score: int) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    if score > 0:
        return "Low"
    return "Clean"


def _executive_summary(
    score: int,
    alerts: list[dict[str, Any]],
    packet_count: int,
    duration: float,
    protocols: collections.Counter[str],
) -> dict[str, Any]:
    critical_high = [a for a in alerts if a["severity"] in {"critical", "high"}]
    dominant_protocol = protocols.most_common(1)[0][0] if protocols else "unknown"
    if critical_high:
        lead = f"High-priority investigation required: {len(critical_high)} critical/high finding(s) were detected."
    elif alerts:
        lead = f"Moderate risk capture: {len(alerts)} behavioral finding(s) need review."
    else:
        lead = "No obvious high-risk behavior was detected by the built-in rules."

    return {
        "headline": lead,
        "risk_score": score,
        "risk_level": _risk_level(score),
        "capture_scope": f"{packet_count} packets across {duration:.2f} seconds; dominant protocol: {dominant_protocol}.",
        "top_findings": [a["title"] for a in alerts[:5]],
        "analyst_note": (
            "Use the alerts as triage leads, then validate with packet context, host ownership, and change windows."
        ),
    }


def _recommendations(alerts: list[dict[str, Any]], score: int) -> list[str]:
    categories = {alert["category"] for alert in alerts}
    recommendations = []
    if "cleartext_secret" in categories:
        recommendations.append("Rotate exposed credentials and enforce HTTPS/TLS for affected services.")
    if "port_scan" in categories:
        recommendations.append("Validate whether scanning hosts are authorized; isolate unknown sources and inspect endpoint logs.")
    if "dns_tunnel" in categories or "nxdomain" in categories:
        recommendations.append("Forward suspicious domains to DNS security tooling and review resolver logs for the same client.")
    if "beacon" in categories:
        recommendations.append("Correlate periodic flows with EDR process telemetry and known update schedules.")
    if "exfiltration" in categories:
        recommendations.append("Check DLP, proxy, and cloud storage logs for matching outbound transfer activity.")
    if "risky_service" in categories:
        recommendations.append("Restrict administrative and legacy services behind VPN, jump hosts, or zero-trust access policies.")
    if score >= 50:
        recommendations.append("Create an incident ticket with this report attached and preserve the original capture for evidence.")
    recommendations.append("Extend rules with organization-specific assets, allowlists, and known-good service baselines.")
    return recommendations


def _mitre_summary(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    counts: collections.Counter[str] = collections.Counter(alert["mitre"] for alert in alerts if alert.get("mitre"))
    return [{"technique": technique, "alerts": count} for technique, count in counts.most_common()]


def _clean_evidence(value: dict[str, Any]) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    for key, item in value.items():
        if isinstance(item, list):
            filtered = [entry for entry in item if entry is not None]
            clean[key] = filtered
        elif item is not None:
            clean[key] = item
    return clean


def _looks_sensitive_http(http: dict[str, Any]) -> bool:
    text = " ".join(
        str(http.get(field) or "").lower()
        for field in ("host", "path", "content_type", "authorization")
    )
    return any(token in text for token in ["login", "auth", "token", "password", "session", "cookie"])


def _is_probe_only_flow(flow: dict[str, Any]) -> bool:
    if flow.get("transport") != "TCP":
        return False
    flags = set(flow.get("tcp_flags") or [])
    if flow.get("payload_bytes", 0) > 0:
        return False
    if "PSH" in flags:
        return False
    return flow.get("packets", 0) <= 4 and "SYN" in flags


def _summarize_dns(records: list[dict[str, Any]]) -> dict[str, Any]:
    queries = []
    answers = []
    query_counter = collections.Counter()
    rcode_counter = collections.Counter()

    for record in records:
        rcode_counter[str(record.get("rcode", 0))] += 1
        for query in record.get("queries", []):
            row = {
                "name": query["name"],
                "type": query["type"],
                "src_ip": record.get("src_ip"),
                "dst_ip": record.get("dst_ip"),
                "is_response": record.get("is_response"),
                "rcode": record.get("rcode"),
            }
            queries.append(row)
            query_counter[query["name"].lower()] += 1
        for answer in record.get("answers", []):
            answers.append(answer)

    return {
        "queries": queries[:300],
        "answers": answers[:300],
        "top_queries": [{"name": name, "count": count} for name, count in query_counter.most_common(20)],
        "rcode_counts": dict(rcode_counter),
    }


def _beacon_score(flow: dict[str, Any]) -> dict[str, Any] | None:
    times = sorted(flow.get("timestamps") or [])
    if len(times) < 6:
        return None
    intervals = [b - a for a, b in zip(times, times[1:]) if b > a]
    if len(intervals) < 5:
        return None
    avg = statistics.mean(intervals)
    if avg < 5 or avg > 3600:
        return None
    stdev = statistics.pstdev(intervals)
    coeff = stdev / avg if avg else 0
    if coeff <= 0.2:
        return {
            "average_interval_seconds": round(avg, 3),
            "jitter_ratio": round(coeff, 3),
            "observations": len(times),
        }
    return None


def _flow_key(packet: dict[str, Any]) -> tuple[Any, ...]:
    transport = packet.get("transport_protocol")
    a = (packet.get("src_ip"), packet.get("src_port") or 0)
    b = (packet.get("dst_ip"), packet.get("dst_port") or 0)
    first, second = sorted([a, b], key=lambda value: (str(value[0]), int(value[1] or 0)))
    return (transport, first[0], first[1], second[0], second[1])


def _flow_to_row(flow: dict[str, Any]) -> dict[str, Any]:
    return {
        "transport": flow["transport"],
        "initiator": f"{flow['initiator']['ip']}:{flow['initiator']['port']}",
        "responder": f"{flow['responder']['ip']}:{flow['responder']['port']}",
        "packets": flow["packets"],
        "bytes": flow["bytes"],
        "payload_bytes": flow.get("payload_bytes", 0),
        "duration_seconds": round((_time_or_zero(flow["last_seen"]) - _time_or_zero(flow["first_seen"])), 6),
        "application_protocols": sorted(flow["application_protocols"]),
        "tcp_flags": sorted(flow["tcp_flags"]),
        "sni": sorted(flow["sni"]),
        "http_hosts": sorted(flow["http_hosts"]),
    }


def _selected_packets_for_report(packets: list[dict[str, Any]], alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    selected_numbers = {packet["number"] for packet in packets[:1000]}
    for alert in alerts:
        evidence = alert.get("evidence") or {}
        if evidence.get("packet"):
            selected_numbers.add(evidence["packet"])
        selected_numbers.update(evidence.get("packet_numbers") or [])

    selected_numbers = {number for number in selected_numbers if isinstance(number, int)}
    return [packet for packet in packets if packet["number"] in selected_numbers]


def _packet_alerts(packet: dict[str, Any], alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    packet_number = packet["number"]
    highlights: list[dict[str, Any]] = []
    for alert in alerts:
        evidence = alert.get("evidence") or {}
        evidence_packets = set(evidence.get("packet_numbers") or [])
        if evidence.get("packet") == packet_number or packet_number in evidence_packets:
            highlights.append(
                {
                    "severity": alert["severity"],
                    "category": alert["category"],
                    "title": alert["title"],
                    "why": alert.get("reason") or alert["description"],
                }
            )

    if packet.get("http") and not any(item["category"] == "weak_encryption" for item in highlights):
        highlights.append(
            {
                "severity": "low",
                "category": "weak_encryption",
                "title": "Cleartext HTTP packet",
                "why": "HTTP payload is readable in the capture.",
            }
        )

    tls = packet.get("tls") or {}
    if tls.get("weak_versions") or tls.get("weak_ciphers"):
        highlights.append(
            {
                "severity": "medium",
                "category": "weak_encryption",
                "title": "Weak TLS options",
                "why": "The TLS handshake offers legacy versions or weak cipher suites.",
            }
        )

    if packet.get("payload_markers") and not any(item["category"] == "cleartext_secret" for item in highlights):
        highlights.append(
            {
                "severity": "critical",
                "category": "cleartext_secret",
                "title": "Credential marker",
                "why": "Credential-like text is visible in the packet payload.",
            }
        )

    return _dedupe_highlights(highlights)


def _dedupe_highlights(highlights: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str]] = set()
    deduped = []
    for item in sorted(highlights, key=lambda entry: _severity_rank(entry["severity"]), reverse=True):
        key = (item["category"], item["title"])
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    return deduped


def _packet_to_row(packet: dict[str, Any], start_time: float | None, highlights: list[dict[str, Any]]) -> dict[str, Any]:
    timestamp = packet.get("timestamp")
    delta = None if timestamp is None or start_time is None else round(timestamp - start_time, 6)
    severity = highlights[0]["severity"] if highlights else ""
    return {
        "number": packet["number"],
        "time_delta": delta,
        "src": _endpoint(packet.get("src_ip"), packet.get("src_port")),
        "dst": _endpoint(packet.get("dst_ip"), packet.get("dst_port")),
        "protocol": packet.get("application_protocol")
        or packet.get("transport_protocol")
        or packet.get("network_protocol")
        or "Unknown",
        "length": packet.get("length"),
        "info": packet.get("info"),
        "severity": severity,
        "highlights": highlights,
        "why": "; ".join(item["title"] for item in highlights),
    }


def _host_to_row(ip: str, values: dict[str, Any]) -> dict[str, Any]:
    sent = values["sent_bytes"]
    received = values["received_bytes"]
    return {
        "ip": ip,
        "scope": "Internal" if _is_internal(ip) else "Public" if _is_global(ip) else "Special",
        "sent_packets": values["sent_packets"],
        "received_packets": values["received_packets"],
        "sent_bytes": sent,
        "received_bytes": received,
        "total_bytes": sent + received,
        "ports": sorted(values["ports"])[:25],
        "dns_queries": values["dns_queries"][:20],
        "http_hosts": sorted(values["http_hosts"])[:20],
        "tls_sni": sorted(values["tls_sni"])[:20],
    }


def _ensure_host(hosts: dict[str, dict[str, Any]], ip: str) -> dict[str, Any]:
    return hosts.setdefault(
        ip,
        {
            "sent_packets": 0,
            "received_packets": 0,
            "sent_bytes": 0,
            "received_bytes": 0,
            "ports": set(),
            "dns_queries": [],
            "http_hosts": set(),
            "tls_sni": set(),
        },
    )


def _format_mac(raw: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in raw)


def _endpoint(ip: str | None, port: int | None) -> str:
    if not ip:
        return "-"
    return f"{ip}:{port}" if port else ip


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = collections.Counter(value)
    total = len(value)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def _severity_rank(severity: str) -> int:
    return {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(severity, 0)


def _format_timestamp(timestamp: float | None) -> str | None:
    if timestamp is None:
        return None
    return dt.datetime.fromtimestamp(timestamp, tz=dt.timezone.utc).isoformat()


def _min_time(a: float | None, b: float | None) -> float | None:
    if a is None:
        return b
    if b is None:
        return a
    return min(a, b)


def _max_time(a: float | None, b: float | None) -> float | None:
    if a is None:
        return b
    if b is None:
        return a
    return max(a, b)


def _time_or_zero(value: float | None) -> float:
    return float(value or 0)


def _is_internal(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return bool(address.is_private or address.is_loopback or address.is_link_local)


def _is_global(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _redact_auth(value: str) -> str:
    if not value:
        return ""
    scheme = value.split(None, 1)[0] if value.split() else "auth"
    return f"{scheme} <redacted>"
