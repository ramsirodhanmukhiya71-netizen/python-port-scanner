#!/usr/bin/env python3
"""port_scanner.py - a small, multi-threaded TCP connect port scanner.

Built for learning and authorized security testing: your own systems, home
lab, CTF targets, or systems you have explicit written permission to test.

Usage:
    python port_scanner.py <target> [-p 22,80,443,8000-8100] [-t 100] [--timeout 1.0]
"""
from __future__ import annotations

import argparse
import errno
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import List, Optional, Sequence, Tuple

__version__ = "1.0.0"

COMMON_PORTS: Tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 8080,
)

DISCLAIMER = "Only scan systems that you own or have explicit written permission to test."


def parse_ports(spec: str) -> List[int]:
    """Parse a port specification such as ``22,80,443,8000-8005`` or ``common``."""
    spec = (spec or "").strip()
    if not spec:
        raise ValueError("no ports specified")
    if spec.lower() == "common":
        return list(COMMON_PORTS)

    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            bounds = part.split("-", 1)
            try:
                start, end = int(bounds[0]), int(bounds[1])
            except ValueError as exc:
                raise ValueError(f"invalid port range: {part!r}") from exc
            if start > end:
                raise ValueError(f"invalid port range: {part!r}")
            if start < 1 or end > 65535:
                raise ValueError(f"port out of range (1-65535): {part!r}")
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(part)
            except ValueError as exc:
                raise ValueError(f"invalid port: {part!r}") from exc
            if port < 1 or port > 65535:
                raise ValueError(f"port out of range (1-65535): {part!r}")
            ports.add(port)
    if not ports:
        raise ValueError("no ports specified")
    return sorted(ports)


def service_name(port: int) -> str:
    """Best-effort lookup of the service name registered for a TCP port."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


@dataclass(frozen=True)
class PortResult:
    port: int
    state: str  # "open", "closed" or "filtered"
    service: str


def scan_port(host: str, port: int, timeout: float = 1.0) -> PortResult:
    """TCP connect scan for a single port."""
    state = "filtered"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            rc = sock.connect_ex((host, port))
        except (OSError, socket.timeout):
            rc = None
        if rc == 0:
            state = "open"
        elif rc in (errno.ECONNREFUSED, 10061):  # 10061 = WSAECONNREFUSED on Windows
            state = "closed"
    return PortResult(port=port, state=state, service=service_name(port))


def resolve_target(target: str) -> Tuple[str, str]:
    """Resolve a hostname or IPv4 address. Returns (display_name, ipv4_address)."""
    try:
        infos = socket.getaddrinfo(target, None, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"could not resolve host: {target}") from exc
    if not infos:
        raise ValueError(f"could not resolve host: {target}")
    return target, infos[0][4][0]


def scan_target(ip: str, ports: Sequence[int], threads: int = 100, timeout: float = 1.0) -> List[PortResult]:
    """Scan several ports concurrently and return results sorted by port."""
    if not ports:
        return []
    workers = max(1, min(threads, len(ports)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda p: scan_port(ip, p, timeout), ports))
    results.sort(key=lambda r: r.port)
    return results


def format_results(
    target: str,
    ip: str,
    results: Sequence[PortResult],
    elapsed: float,
    show_closed: bool = False,
) -> str:
    """Build the human-readable scan report."""
    lines = ["=" * 58, " Python Port Scanner"]
    lines.append(f" Target : {target}" + (f" ({ip})" if ip != target else ""))
    lines.append(f" Ports  : {len(results)} scanned")
    lines.append("-" * 58)
    for r in results:
        if r.state == "open":
            lines.append(f"[+] {r.port:<5}/tcp  open      {r.service}")
        elif show_closed:
            lines.append(f"[-] {r.port:<5}/tcp  {r.state:<9} {r.service}")
    open_count = sum(1 for r in results if r.state == "open")
    if open_count == 0:
        lines.append("No open ports found.")
    lines.append("-" * 58)
    lines.append(
        f"Scan finished in {elapsed:.2f}s | open: {open_count} | closed/filtered: {len(results) - open_count}"
    )
    lines.append("=" * 58)
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="port_scanner.py",
        description="Multi-threaded TCP connect port scanner for authorized testing and learning.",
        epilog=DISCLAIMER,
    )
    parser.add_argument("target", help="hostname or IPv4 address to scan")
    parser.add_argument(
        "-p", "--ports", default="common",
        help="'common' (default) or a list of ports and ranges, e.g. 22,80,443,8000-8100",
    )
    parser.add_argument("-t", "--threads", type=int, default=100, help="number of worker threads (default: 100)")
    parser.add_argument("--timeout", type=float, default=1.0, help="per-port timeout in seconds (default: 1.0)")
    parser.add_argument("--show-closed", action="store_true", help="also list closed and filtered ports")
    parser.add_argument("--json", metavar="FILE", help="also write the report to FILE as JSON")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.threads < 1:
        parser.error("--threads must be at least 1")
    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")
    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        parser.error(str(exc))

    try:
        target, ip = resolve_target(args.target)
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1

    print(f"[*] Scanning {target} ({ip}) - {len(ports)} port(s) with {min(args.threads, len(ports))} thread(s)...", flush=True)
    started = time.perf_counter()
    try:
        results = scan_target(ip, ports, threads=args.threads, timeout=args.timeout)
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user.", file=sys.stderr)
        return 130
    elapsed = time.perf_counter() - started

    report = format_results(target, ip, results, elapsed, show_closed=args.show_closed)
    print(report)

    if args.json:
        payload = {
            "target": target,
            "ip": ip,
            "scanned_at": datetime.now().isoformat(timespec="seconds"),
            "elapsed_seconds": round(elapsed, 3),
            "ports": [asdict(r) for r in results],
        }
        try:
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
        except OSError as exc:
            print(f"[!] Could not write JSON file: {exc}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
