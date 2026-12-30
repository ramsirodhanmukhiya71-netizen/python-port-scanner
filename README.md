# Python Port Scanner

[![tests](https://github.com/ramsirodhanmukhiya71-netizen/python-port-scanner/actions/workflows/tests.yml/badge.svg)](https://github.com/ramsirodhanmukhiya71-netizen/python-port-scanner/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)

A small, dependency-free, multi-threaded TCP connect port scanner written in Python.
Built for learning network reconnaissance and for authorized security testing (home lab,
CTF targets, or systems you have explicit written permission to test).

## Features

- **TCP connect scan** using Python's standard `socket` module - no third-party dependencies.
- **Multi-threaded** with `ThreadPoolExecutor` (configurable thread count and timeout).
- **Flexible port selection**: built-in common-ports list, comma-separated ports and ranges (`8000-8100`).
- **Service name lookup** for open ports (`socket.getservbyport`), e.g. `22/tcp open ssh`.
- **Clean report** plus optional JSON output for further processing.
- **Graceful error handling** for invalid port specs, unresolvable hosts and Ctrl+C.

## Requirements

- Python 3.8 or newer (standard library only)

## Usage

```bash
python port_scanner.py <target> [options]
```

| Option | Description | Default |
| --- | --- | --- |
| `target` | Hostname or IPv4 address to scan | (required) |
| `-p`, `--ports` | `common`, or a list/ranges such as `22,80,443,8000-8010` | `common` |
| `-t`, `--threads` | Number of worker threads | `100` |
| `--timeout` | Per-port timeout in seconds | `1.0` |
| `--show-closed` | Also list closed/filtered ports | off |
| `--json FILE` | Also write the report as JSON | off |

### Examples

```bash
# Scan the 14 common ports
python port_scanner.py scanme.nmap.org

# Scan selected ports and a range
python port_scanner.py 127.0.0.1 -p 22,80,443,8000-8010

# Save results as JSON
python port_scanner.py 192.168.1.10 -p 1-1024 -t 200 --json scan.json
```

### Example output

```text
[*] Scanning scanme.nmap.org (45.33.32.156) - 14 port(s) with 14 thread(s)...
==========================================================
 Python Port Scanner
 Target : scanme.nmap.org (45.33.32.156)
 Ports  : 14 scanned
----------------------------------------------------------
[+] 22/tcp   open      ssh
[+] 80/tcp   open      http
----------------------------------------------------------
Scan finished in 1.21s | open: 2 | closed/filtered: 12
==========================================================
```

## How it works

1. `parse_ports()` turns your port specification into a sorted list of port numbers.
2. The target hostname is resolved to an IPv4 address with `socket.getaddrinfo`.
3. A thread pool runs `connect_ex()` against each port; the result is mapped to
   `open` (connection accepted), `closed` (connection refused) or `filtered`
   (timeout / no response).
4. Open ports are enriched with their registered service name and printed in a report.

## Tests

```bash
python -m unittest discover -s tests -v
```

The test-suite uses only local loopback sockets, so it runs anywhere (and in CI on every push).

## Roadmap

- [ ] IPv6 support
- [ ] Top-1000 ports preset
- [ ] Optional banner grabbing (opt-in)
- [ ] CSV export

## Disclaimer

This tool is provided for **educational purposes and authorized security testing only**.
Only scan systems that you own or that you have explicit, written permission to test.
Unauthorized port scanning may be illegal in your country and violates most providers'
terms of service. You are responsible for how you use it.

## License

Released under the [MIT License](LICENSE).
