from __future__ import annotations

import json
import mimetypes
import traceback
from email.parser import BytesParser
from email.policy import default
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

from analyzer import CaptureFormatError, analyze_capture


ROOT = Path(__file__).resolve().parent
WEB_ROOT = ROOT / "web"
MAX_UPLOAD_BYTES = 150 * 1024 * 1024


class AnalyzerHandler(BaseHTTPRequestHandler):
    server_version = "PcapAnalyzer/1.0"

    def do_GET(self) -> None:
        if self.path == "/api/health":
            self._send_json({"ok": True, "service": "Automated PCAP Analyzer"})
            return
        self._serve_static()

    def do_POST(self) -> None:
        if self.path != "/api/analyze":
            self.send_error(404, "Not found")
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error(400, "Invalid Content-Length")
            return

        if content_length <= 0:
            self._send_json({"error": "No capture file was uploaded."}, status=400)
            return
        if content_length > MAX_UPLOAD_BYTES:
            self._send_json({"error": "Capture is larger than the 150 MB safety limit."}, status=413)
            return

        body = self.rfile.read(content_length)
        try:
            filename, capture_bytes = self._extract_upload(body)
            report = analyze_capture(capture_bytes, filename=filename)
            self._send_json(report)
        except CaptureFormatError as exc:
            self._send_json({"error": str(exc)}, status=400)
        except Exception as exc:  # pragma: no cover - keeps UI useful during unexpected failures.
            traceback.print_exc()
            self._send_json({"error": f"Analyzer failed: {exc}"}, status=500)

    def log_message(self, format: str, *args: object) -> None:
        print(f"{self.address_string()} - {format % args}")

    def _extract_upload(self, body: bytes) -> tuple[str, bytes]:
        content_type = self.headers.get("Content-Type", "")
        if "multipart/form-data" not in content_type:
            raise CaptureFormatError("Use multipart/form-data with a file field named capture.")

        mime = (
            f"Content-Type: {content_type}\r\n"
            "MIME-Version: 1.0\r\n"
            "\r\n"
        ).encode("utf-8") + body
        message = BytesParser(policy=default).parsebytes(mime)
        for part in message.iter_parts():
            filename = part.get_filename()
            if filename:
                payload = part.get_payload(decode=True) or b""
                return filename, payload
        raise CaptureFormatError("No file part was found in the upload.")

    def _serve_static(self) -> None:
        request_path = unquote(self.path.split("?", 1)[0])
        if request_path in {"", "/"}:
            request_path = "/index.html"

        static_root = WEB_ROOT
        static_path = request_path.lstrip("/")
        if request_path.startswith("/samples/"):
            static_root = ROOT / "samples"
            static_path = request_path.removeprefix("/samples/").lstrip("/")

        target = (static_root / static_path).resolve()
        static_root_resolved = static_root.resolve()
        if static_root_resolved not in target.parents and target != static_root_resolved:
            self.send_error(403, "Forbidden")
            return
        if not target.exists() or target.is_dir():
            self.send_error(404, "Not found")
            return

        content_type = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, payload: dict, status: int = 200) -> None:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)


def main() -> int:
    import argparse
    import os

    # On Render, bind to 0.0.0.0; locally, use localhost for security
    is_production = os.environ.get("RENDER") == "true"
    default_host = "0.0.0.0" if is_production else "127.0.0.1"
    
    parser = argparse.ArgumentParser(description="Run the Automated PCAP Analyzer web app.")
    parser.add_argument("--host", default=default_host)
    parser.add_argument("--port", default=int(os.environ.get("PORT", 8000)), type=int)
    args = parser.parse_args()

    server = ThreadingHTTPServer((args.host, args.port), AnalyzerHandler)
    print(f"Automated PCAP Analyzer running at http://{args.host}:{args.port}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
