#!/usr/bin/env python3
"""
Browser UI Web Server for the Python Port & Banner Scanner

Serves the web dashboard (`static/`) and exposes a local JSON API backed by
`scanner.py` (real Python TCP sockets) and `lab_server.py` (mock local targets).

Zero external dependencies — uses Python's built-in `http.server`.

Usage:
    python app.py
    python app.py --port 5000 --open
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import socket
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from lab_server import LabManager
from scanner import parse_ports, scan_target

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
MAX_PORTS_PER_REQUEST = 4096

lab_manager = LabManager()


class ScannerRequestHandler(BaseHTTPRequestHandler):
    server_version = "PortScannerLab/1.0"

    def log_message(self, format: str, *args: object) -> None:
        print(f"[{self.address_string()}] {format % args}")

    def _send_json(self, payload: dict[str, object], status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _serve_static(self, rel_path: str) -> None:
        clean = rel_path.lstrip("/")
        if clean in ("", "index.html"):
            target = (BASE_DIR / "index.html").resolve()
        elif clean.startswith("static/"):
            sub = clean[len("static/") :]
            static_root = STATIC_DIR.resolve()
            target = (static_root / sub).resolve()
            if static_root not in target.parents:
                self._send_json({"error": "Forbidden"}, HTTPStatus.FORBIDDEN)
                return
        else:
            self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
            return

        if not target.is_file():
            self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
            return

        content_type, _ = mimetypes.guess_type(str(target))
        content_type = content_type or "application/octet-stream"
        data = target.read_bytes()

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8" if content_type.startswith("text/") or content_type.endswith("javascript") else content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        path = urlparse(self.path).path

        if path == "/api/health":
            self._send_json({"ok": True, "mode": "python-socket", "lab": lab_manager.status()})
            return

        if path == "/api/lab/status":
            self._send_json(lab_manager.status())
            return

        self._serve_static(path)

    def do_POST(self) -> None:
        path = urlparse(self.path).path

        if path == "/api/lab/start":
            try:
                self._send_json(lab_manager.start())
            except OSError as exc:
                self._send_json({"error": f"Failed to start lab services: {exc}"}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if path == "/api/lab/stop":
            self._send_json(lab_manager.stop())
            return

        if path == "/api/scan":
            self._handle_scan()
            return

        self._send_json({"error": "Unknown API endpoint"}, HTTPStatus.NOT_FOUND)

    def _handle_scan(self) -> None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, json.JSONDecodeError):
            self._send_json({"error": "Invalid JSON request body"}, HTTPStatus.BAD_REQUEST)
            return

        target = str(payload.get("target", "127.0.0.1")).strip()
        port_spec = str(payload.get("ports", "2120-2125,2220-2225,8078-8082")).strip()
        grab_banners = bool(payload.get("grab_banners", True))

        try:
            timeout = float(payload.get("timeout", 0.5))
            workers = int(payload.get("workers", 100))
        except (TypeError, ValueError):
            self._send_json({"error": "Invalid timeout or workers value"}, HTTPStatus.BAD_REQUEST)
            return

        if not target:
            self._send_json({"error": "Target host is required"}, HTTPStatus.BAD_REQUEST)
            return

        timeout = max(0.05, min(timeout, 5.0))
        workers = max(1, min(workers, 300))

        try:
            ports = parse_ports(port_spec)
        except ValueError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
            return

        if len(ports) > MAX_PORTS_PER_REQUEST:
            self._send_json(
                {"error": f"Too many ports ({len(ports)}). Max {MAX_PORTS_PER_REQUEST} per web request."},
                HTTPStatus.BAD_REQUEST,
            )
            return

        try:
            result = scan_target(
                target=target,
                ports=ports,
                timeout=timeout,
                workers=workers,
                grab_banners=grab_banners,
            )
        except socket.gaierror as exc:
            self._send_json({"error": f"Could not resolve '{target}': {exc}"}, HTTPStatus.BAD_REQUEST)
            return
        except OSError as exc:
            self._send_json({"error": f"Network error: {exc}"}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        self._send_json(result)


def main() -> None:
    parser = argparse.ArgumentParser(description="Web UI for the Python Port & Banner Scanner.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="HTTP port (default: 5000)")
    parser.add_argument("--open", action="store_true", help="Open browser automatically")
    parser.add_argument("--start-lab", action="store_true", help="Start mock lab services automatically")
    args = parser.parse_args()

    if args.start_lab:
        lab_manager.start()

    url = f"http://{args.host}:{args.port}"
    server = ThreadingHTTPServer((args.host, args.port), ScannerRequestHandler)
    print(f"Port & Banner Scanner Web UI running at {url}")
    print("Press Ctrl+C to stop.")

    if args.open:
        webbrowser.open(url)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        lab_manager.stop()
        server.server_close()


if __name__ == "__main__":
    main()
