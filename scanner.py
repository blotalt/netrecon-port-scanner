#!/usr/bin/env python3
"""
Basic TCP Port & Banner Scanner (Educational / Controlled Lab Use Only)

Scans a target host for open TCP ports using Python's built-in `socket` module
and attempts to grab service banners from open ports.

WARNING: Only scan hosts and networks you own or have explicit written permission to test.
"""

from __future__ import annotations

import argparse
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass

# Ports where the server usually waits for the client to speak first
HTTP_PROBE_PORTS = {80, 443, 8000, 8008, 8080, 8443, 8888}


@dataclass
class ScanResult:
    port: int
    service: str
    banner: str
    probe: str = "none"
    latency_ms: float = 0.0

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def parse_ports(port_spec: str) -> list[int]:
    """
    Parse port specifications like:
      - "80"
      - "22,80,443"
      - "1-1024"
      - "21-25,80,8000-8085"
    """
    ports: set[int] = set()
    for part in port_spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_str, end_str = part.split("-", 1)
            start, end = int(start_str), int(end_str)
            if not (1 <= start <= 65535 and 1 <= end <= 65535) or start > end:
                raise ValueError(f"Invalid port range: {part}")
            ports.update(range(start, end + 1))
        else:
            port = int(part)
            if not (1 <= port <= 65535):
                raise ValueError(f"Invalid port number: {port}")
            ports.add(port)
    if not ports:
        raise ValueError("No valid ports specified.")
    return sorted(ports)


def guess_service(port: int) -> str:
    """Look up the OS's standard service name for a TCP port (e.g. 22 -> ssh)."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def grab_banner(sock: socket.socket, host: str, port: int, timeout: float) -> tuple[str, str]:
    """
    Attempt to read a banner from an already-connected TCP socket.

    Returns (banner_text, probe_method):
      - "passive"    -> server sent greeting immediately (SSH, FTP, SMTP)
      - "http-head"  -> server responded after an HTTP HEAD probe
      - "silent"     -> open port, no readable banner received
    """
    sock.settimeout(timeout)

    # First, listen briefly for servers that send a banner immediately
    if port not in HTTP_PROBE_PORTS:
        try:
            data = sock.recv(1024)
            if data:
                return clean_banner(data), "passive"
        except socket.timeout:
            pass
        except OSError:
            return "", "silent"

    # If silent (or known HTTP port), send a minimal HTTP HEAD probe
    try:
        probe = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii")
        sock.sendall(probe)
        data = sock.recv(1024)
        if data:
            return clean_banner(data), "http-head"
    except (socket.timeout, OSError):
        pass

    return "", "silent"


def clean_banner(raw: bytes) -> str:
    """Decode raw banner bytes into a single readable summary line."""
    text = raw.decode("utf-8", errors="replace").strip()
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return ""

    # For HTTP responses, pull out the status line + Server header if present
    if lines[0].startswith("HTTP/"):
        server_hdr = next((l for l in lines[1:] if l.lower().startswith("server:")), None)
        summary = f"{lines[0]} | {server_hdr}" if server_hdr else lines[0]
        return summary[:140]

    # Otherwise return the first non-empty line, truncated cleanly
    return lines[0][:140]


def scan_port(ip: str, host: str, port: int, timeout: float, grab_banners: bool) -> ScanResult | None:
    """
    Perform a TCP Connect scan on a single port.

    `connect_ex()` completes a full TCP 3-way handshake (SYN -> SYN/ACK -> ACK).
    - Return code 0       -> Port is OPEN
    - Non-zero / timeout  -> Port is CLOSED (RST) or FILTERED (dropped)
    """
    t0 = time.perf_counter()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        result_code = sock.connect_ex((ip, port))
        if result_code != 0:
            return None

        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        service = guess_service(port)
        if grab_banners:
            banner, probe = grab_banner(sock, host, port, timeout)
        else:
            banner, probe = "", "skipped"
        return ScanResult(
            port=port,
            service=service,
            banner=banner,
            probe=probe,
            latency_ms=latency_ms,
        )


def scan_target(
    target: str,
    ports: list[int],
    timeout: float = 0.5,
    workers: int = 100,
    grab_banners: bool = True,
) -> dict[str, object]:
    """Programmatic API used by both the CLI and the browser web server."""
    ip = socket.gethostbyname(target)
    start = time.perf_counter()
    open_results: list[ScanResult] = []
    safe_workers = max(1, min(workers, 300))

    with ThreadPoolExecutor(max_workers=safe_workers) as pool:
        futures = {
            pool.submit(scan_port, ip, target, port, timeout, grab_banners): port
            for port in ports
        }
        for future in as_completed(futures):
            res = future.result()
            if res is not None:
                open_results.append(res)

    open_results.sort(key=lambda r: r.port)
    elapsed = round(time.perf_counter() - start, 3)

    return {
        "target": target,
        "ip": ip,
        "ports_scanned": len(ports),
        "open_count": len(open_results),
        "elapsed_seconds": elapsed,
        "results": [r.to_dict() for r in open_results],
    }


def run_scan(
    target: str,
    ports: list[int],
    timeout: float,
    workers: int,
    grab_banners: bool,
) -> list[dict[str, object]]:
    """Resolve target, scan ports concurrently, and print a CLI report."""
    try:
        summary = scan_target(target, ports, timeout, workers, grab_banners)
    except socket.gaierror as exc:
        print(f"[!] Could not resolve target '{target}': {exc}", file=sys.stderr)
        sys.exit(1)

    print(f"Target:   {summary['target']} ({summary['ip']})")
    print(f"Ports:    {summary['ports_scanned']} port(s) | Timeout: {timeout}s | Threads: {workers}")
    print("-" * 78)

    results = summary["results"]
    if results:
        print(f"{'PORT':<10} {'STATE':<8} {'SERVICE':<14} {'LATENCY':<10} {'BANNER'}")
        print("-" * 78)
        for r in results:
            port_label = f"{r['port']}/tcp"
            latency_label = f"{r['latency_ms']}ms"
            banner_display = r["banner"] if r["banner"] else "(no banner)"
            print(
                f"{port_label:<10} {'open':<8} {r['service']:<14} "
                f"{latency_label:<10} {banner_display}"
            )
    else:
        print("No open ports found in the specified range.")

    print("-" * 78)
    print(
        f"Scan finished in {summary['elapsed_seconds']:.2f}s — "
        f"{summary['open_count']} open port(s) found."
    )
    return results


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Basic TCP Port & Banner Scanner (controlled lab use only)."
    )
    parser.add_argument(
        "target",
        nargs="?",
        default="127.0.0.1",
        help="Target hostname or IPv4 address (default: 127.0.0.1)",
    )
    parser.add_argument(
        "-p",
        "--ports",
        default="1-1024",
        help="Ports to scan, e.g. '22,80,443' or '1-1024' (default: 1-1024)",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=0.5,
        help="Socket timeout in seconds per port (default: 0.5)",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=100,
        help="Number of concurrent worker threads (default: 100)",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Skip banner grabbing for faster scans",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        parser.error(str(exc))

    run_scan(
        target=args.target,
        ports=ports,
        timeout=args.timeout,
        workers=max(1, min(args.workers, 300)),
        grab_banners=not args.no_banner,
    )


if __name__ == "__main__":
    main()
