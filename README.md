# Network Port Scanner

A multithreaded TCP port scanner built in Python for security auditing and reconnaissance practice. Given a host and a port range, it identifies open ports, guesses the likely service running on each, and flags common misconfiguration risks (e.g. exposed Redis/MongoDB with no auth, plaintext FTP/Telnet, exposed RDP).

## Why I built this

As I move from QA automation into cybersecurity, I wanted hands-on practice with the reconnaissance phase of a security assessment — the same "assume it's broken until proven otherwise" mindset I used to find defects in QA, applied to a network surface instead of an application.

## Features

- Multithreaded scanning (configurable thread count) for fast results even on wide port ranges
- Accepts port ranges and lists (`1-1024`, `22,80,443`, or a mix)
- Service-name guessing for common ports
- Flags ports with known security risk notes (e.g. SMB, Telnet, unauthenticated DB ports)
- Optional JSON report export for documentation

## Usage

```bash
python3 port_scanner.py <target> [--ports 1-1024] [--threads 100] [--output report.json]
```

### Examples

```bash
# Scan your own machine's common ports
python3 port_scanner.py 127.0.0.1

# Full port range scan on a home-lab device you own
python3 port_scanner.py 192.168.1.10 --ports 1-65535 --threads 200

# Scan specific ports and save a report
python3 port_scanner.py 192.168.1.1 --ports 20-25,80,443,3389 --output report.json
```

## ⚠️ Legal / Ethical Use

**Only scan hosts and networks you own or have explicit written authorization to test.** Unauthorized scanning of systems you don't control is illegal in most jurisdictions. This project was built and tested exclusively against `localhost` and personal home-lab devices for learning purposes.

## Tech

Python 3 standard library only (`socket`, `concurrent.futures`, `argparse`, `json`) — no external dependencies required.

## Roadmap / Next steps

- Add banner grabbing for more accurate service fingerprinting
- Add UDP scan support
- Export report as HTML in addition to JSON
