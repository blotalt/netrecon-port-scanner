#!/usr/bin/env python3
"""
Controlled Local Lab Server

Spins up harmless mock TCP services bound ONLY to 127.0.0.1 (localhost)
so you can safely test `scanner.py`, `app.py`, or Nmap and observe banner grabbing.

Mock services started:
  - 127.0.0.1:2121 -> Fake FTP service (server-speaks-first banner)
  - 127.0.0.1:2222 -> Fake SSH service (server-speaks-first banner)
  - 127.0.0.1:8080 -> Mock HTTP service (client-speaks-first response)
"""

from __future__ import annotations

import socket
import threading

HOST = "127.0.0.1"

LAB_SERVICES = [
    {"port": 2121, "name": "Mock FTP", "type": "banner", "banner": b"220 LabFTP Server 2.1 Ready\r\n"},
    {"port": 2222, "name": "Mock SSH", "type": "banner", "banner": b"SSH-2.0-OpenSSH_9.6p1 LabMock\r\n"},
    {"port": 8080, "name": "Mock HTTP", "type": "http", "banner": b""},
]


def serve_banner(port: int, banner: bytes, stop_event: threading.Event) -> None:
    """Server-speaks-first mock service (like SSH or FTP)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, port))
        srv.listen(5)
        srv.settimeout(0.5)
        while not stop_event.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            with conn:
                try:
                    conn.sendall(banner)
                except OSError:
                    pass


def serve_http(port: int, stop_event: threading.Event) -> None:
    """Client-speaks-first mock HTTP server."""
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: LabMockHTTP/1.0\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Length: 14\r\n"
        b"Connection: close\r\n\r\n"
        b"Hello Lab!\r\n"
    )
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, port))
        srv.listen(5)
        srv.settimeout(0.5)
        while not stop_event.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            with conn:
                conn.settimeout(1.0)
                try:
                    _ = conn.recv(1024)
                    conn.sendall(response)
                except OSError:
                    pass


class LabManager:
    """Manages starting and stopping the local mock lab services."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._stop_event: threading.Event | None = None
        self._threads: list[threading.Thread] = []

    @property
    def running(self) -> bool:
        with self._lock:
            return self._stop_event is not None and not self._stop_event.is_set()

    def status(self) -> dict[str, object]:
        return {
            "running": self.running,
            "host": HOST,
            "services": [
                {"port": s["port"], "name": s["name"], "mode": s["type"]}
                for s in LAB_SERVICES
            ],
        }

    def start(self) -> dict[str, object]:
        with self._lock:
            if self._stop_event is not None and not self._stop_event.is_set():
                return self.status()

            self._stop_event = threading.Event()
            self._threads = []
            for svc in LAB_SERVICES:
                if svc["type"] == "banner":
                    t = threading.Thread(
                        target=serve_banner,
                        args=(svc["port"], svc["banner"], self._stop_event),
                        daemon=True,
                    )
                else:
                    t = threading.Thread(
                        target=serve_http,
                        args=(svc["port"], self._stop_event),
                        daemon=True,
                    )
                t.start()
                self._threads.append(t)

        return self.status()

    def stop(self) -> dict[str, object]:
        with self._lock:
            if self._stop_event is not None:
                self._stop_event.set()
            threads = list(self._threads)
            self._threads = []

        for t in threads:
            t.join(timeout=1.5)

        return self.status()


def main() -> None:
    manager = LabManager()
    manager.start()

    print("Local lab services running on 127.0.0.1:")
    for svc in LAB_SERVICES:
        print(f"  - {svc['port']}/tcp ({svc['name']})")
    print("Press Ctrl+C to stop.")

    try:
        while True:
            threading.Event().wait(1.0)
    except KeyboardInterrupt:
        print("\nStopping lab services...")
        manager.stop()


if __name__ == "__main__":
    main()
