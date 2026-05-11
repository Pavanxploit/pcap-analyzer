from __future__ import annotations

import json
import struct
import unittest

from analyzer import analyze_capture
from samples.generate_sample import build_capture
from samples.generate_sample import tcp_packet


class AnalyzerTests(unittest.TestCase):
    def test_sample_capture_produces_security_findings(self) -> None:
        report = analyze_capture(build_capture(), filename="sample.pcap")

        self.assertGreater(report["summary"]["total_packets"], 10)
        self.assertGreaterEqual(report["summary"]["risk_score"], 50)

        categories = {alert["category"] for alert in report["alerts"]}
        self.assertIn("cleartext_secret", categories)
        self.assertIn("port_scan", categories)
        self.assertIn("dns_tunnel", categories)
        self.assertIn("arp_spoof", categories)

    def test_report_is_json_serializable(self) -> None:
        report = analyze_capture(build_capture(), filename="sample.pcap")
        encoded = json.dumps(report)
        self.assertIn("sample.pcap", encoded)

    def test_scan_only_capture_is_not_scored_as_critical(self) -> None:
        report = analyze_capture(build_scan_only_capture(), filename="scan-only.pcap")

        categories = {alert["category"] for alert in report["alerts"]}
        self.assertIn("port_scan", categories)
        self.assertNotIn("risky_service", categories)
        self.assertLess(report["summary"]["risk_score"], 50)
        self.assertNotEqual(report["summary"]["risk_level"], "Critical")


def build_scan_only_capture() -> bytes:
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    body = bytearray()
    ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3389, 5900, 6379, 9200, 27017]
    for index, port in enumerate(ports):
        frame = tcp_packet("10.10.4.23", "10.10.4.50", 41000 + index, port, flags=0x02)
        body.extend(struct.pack("<IIII", 1_762_789_000 + index, 0, len(frame), len(frame)))
        body.extend(frame)
    return header + bytes(body)


if __name__ == "__main__":
    unittest.main()
