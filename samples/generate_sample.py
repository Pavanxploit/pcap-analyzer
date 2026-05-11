from __future__ import annotations

import struct
import time
from pathlib import Path


CLIENT_MAC = bytes.fromhex("001122334455")
GATEWAY_MAC = bytes.fromhex("aabbccddeeff")
SERVER_MAC = bytes.fromhex("66778899aabb")


def build_capture() -> bytes:
    base = int(time.time()) - 3600
    packets: list[tuple[int, int, bytes]] = []

    def add(offset: int, payload: bytes) -> None:
        packets.append((base + offset, (offset % 1000) * 1000, payload))

    client = "10.10.4.23"
    dns_server = "8.8.8.8"
    web_server = "93.184.216.34"
    scan_target = "10.10.4.50"
    beacon_server = "45.77.100.10"

    suspicious_domain = "a93f0b84c19d22e76a5510bfe88c91.stage.telemetry-drop.evil-example.xyz"
    add(1, udp_packet(client, dns_server, 53000, 53, dns_query(0x1001, suspicious_domain)))
    add(2, udp_packet(dns_server, client, 53, 53000, dns_response_nxdomain(0x1001, suspicious_domain)))

    http_payload = (
        b"POST /login HTTP/1.1\r\n"
        b"Host: portal.example\r\n"
        b"User-Agent: python-requests/2.31\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        b"Content-Length: 36\r\n"
        b"\r\n"
        b"username=admin&password=Spring2026!"
    )
    add(4, tcp_packet(client, web_server, 51514, 80, flags=0x18, payload=http_payload))

    scan_ports = [21, 22, 23, 80, 443, 445, 3389, 5900, 6379, 8080, 9200, 27017]
    for index, port in enumerate(scan_ports):
        add(10 + index, tcp_packet(client, scan_target, 40000 + index, port, flags=0x02))

    for index in range(7):
        add(60 + (index * 30), tcp_packet(client, beacon_server, 52000, 443, flags=0x18, payload=b"\x16\x03\x01\x00\x00"))

    add(300, arp_reply("10.10.4.1", "00:aa:bb:cc:dd:01", client, "00:11:22:33:44:55"))
    add(301, arp_reply("10.10.4.1", "00:aa:bb:cc:dd:02", client, "00:11:22:33:44:55"))

    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    body = bytearray()
    for ts_sec, ts_usec, frame in packets:
        body.extend(struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame)))
        body.extend(frame)
    return header + bytes(body)


def dns_query(txid: int, name: str) -> bytes:
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + dns_name(name) + struct.pack("!HH", 1, 1)


def dns_response_nxdomain(txid: int, name: str) -> bytes:
    return struct.pack("!HHHHHH", txid, 0x8183, 1, 0, 0, 0) + dns_name(name) + struct.pack("!HH", 1, 1)


def dns_name(name: str) -> bytes:
    output = bytearray()
    for label in name.strip(".").split("."):
        encoded = label.encode("ascii")
        output.append(len(encoded))
        output.extend(encoded)
    output.append(0)
    return bytes(output)


def udp_packet(src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
    udp = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload
    return ethernet_frame(ipv4_packet(src_ip, dst_ip, 17, udp))


def tcp_packet(src_ip: str, dst_ip: str, src_port: int, dst_port: int, flags: int, payload: bytes = b"") -> bytes:
    tcp = struct.pack("!HHIIBBHHH", src_port, dst_port, 1, 0, 5 << 4, flags, 8192, 0, 0) + payload
    return ethernet_frame(ipv4_packet(src_ip, dst_ip, 6, tcp))


def ipv4_packet(src_ip: str, dst_ip: str, protocol: int, payload: bytes) -> bytes:
    src = bytes(int(part) for part in src_ip.split("."))
    dst = bytes(int(part) for part in dst_ip.split("."))
    total_length = 20 + len(payload)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_length, 0x1234, 0x4000, 64, protocol, 0, src, dst)
    checksum = internet_checksum(header)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_length, 0x1234, 0x4000, 64, protocol, checksum, src, dst)
    return header + payload


def ethernet_frame(payload: bytes) -> bytes:
    return SERVER_MAC + CLIENT_MAC + struct.pack("!H", 0x0800) + payload


def arp_reply(sender_ip: str, sender_mac: str, target_ip: str, target_mac: str) -> bytes:
    sender_mac_bytes = bytes.fromhex(sender_mac.replace(":", ""))
    target_mac_bytes = bytes.fromhex(target_mac.replace(":", ""))
    sender_ip_bytes = bytes(int(part) for part in sender_ip.split("."))
    target_ip_bytes = bytes(int(part) for part in target_ip.split("."))
    arp = (
        struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2)
        + sender_mac_bytes
        + sender_ip_bytes
        + target_mac_bytes
        + target_ip_bytes
    )
    return b"\xff\xff\xff\xff\xff\xff" + sender_mac_bytes + struct.pack("!H", 0x0806) + arp


def internet_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def main() -> int:
    target = Path(__file__).with_name("suspicious_dns_http.pcap")
    target.write_bytes(build_capture())
    print(f"Wrote {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
