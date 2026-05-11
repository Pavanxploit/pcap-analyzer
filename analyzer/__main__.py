from __future__ import annotations

import argparse
import json
from pathlib import Path

from .core import analyze_capture


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze a PCAP/PCAPNG capture.")
    parser.add_argument("capture", type=Path, help="Path to .pcap or .pcapng file")
    parser.add_argument("--json", action="store_true", help="Print full JSON report")
    parser.add_argument("--out", type=Path, help="Write JSON report to a file")
    args = parser.parse_args()

    data = args.capture.read_bytes()
    report = analyze_capture(data, filename=args.capture.name)

    if args.out:
        args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")

    if args.json or args.out is None:
        print(json.dumps(report if args.json else report["executive_summary"], indent=2))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
