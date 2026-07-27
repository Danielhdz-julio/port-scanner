#!/usr/bin/env python3
"""
Network Port Scanner - Personal Security Auditing Tool
=========================================================

A lightweight, multithreaded TCP port scanner built to identify open ports
and running services on a host you own or are explicitly authorized to test.

IMPORTANT / LEGAL NOTICE:
Only scan hosts and networks you own or have explicit written permission
to test. Scanning systems without authorization is illegal in most
jurisdictions (unauthorized access laws, e.g. the U.S. Computer Fraud and
Abuse Act, Mexico's Ley Federal de Protección de Datos and related
computer-crime statutes). This tool is intended for home-lab practice,
learning, and authorized security assessments only.

Usage:
    python3 port_scanner.py <target> [--ports 1-1024] [--threads 100] [--output report.json]

Examples:
    python3 port_scanner.py 192.168.1.1
    python3 port_scanner.py 127.0.0.1 --ports 1-65535 --threads 200
    python3 port_scanner.py scanme.example.com --ports 20-25,80,443 --output my_report.json
"""

import argparse
import concurrent.futures
import json
import socket
import sys
import time
from datetime import datetime

# Common ports mapped to typical service names, used to give a human-readable
# hint about what might be running behind an open port. This is a best-effort
# guess based on convention only -- it does not fingerprint the real service.
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPCbind", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle DB", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 27017: "MongoDB",
}

RISK_NOTES = {
    21: "FTP often transmits credentials in plaintext -- prefer SFTP/FTPS.",
    23: "Telnet is unencrypted -- high risk if exposed; use SSH instead.",
    3389: "RDP is a common ransomware entry point if exposed to the internet.",
    6379: "Redis with no auth enabled is a frequent misconfiguration target.",
    27017: "MongoDB with no auth/binding is a well-known exposure risk.",
    445: "SMB exposure has been the vector for major worms (e.g. EternalBlue).",
}


def parse_port_ranges(port_arg: str):
    """Turn '1-1024,80,443' into a sorted list of unique ints."""
    ports = set()
    for part in port_arg.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.update(range(int(start), int(end) + 1))
        elif part:
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p <= 65535)


def scan_port(target_ip: str, port: int, timeout: float = 0.75):
    """Attempt a TCP connect to a single port. Returns a result dict or None if closed."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((target_ip, port))
            if result == 0:
                service = COMMON_PORTS.get(port, "unknown")
                note = RISK_NOTES.get(port)
                return {"port": port, "state": "open", "service_guess": service, "note": note}
    except socket.error:
        pass
    return None


def resolve_target(target: str) -> str:
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        print(f"[!] Could not resolve host: {target}")
        sys.exit(1)


def run_scan(target: str, ports, max_threads: int):
    target_ip = resolve_target(target)
    print(f"[*] Target: {target} ({target_ip})")
    print(f"[*] Scanning {len(ports)} ports with {max_threads} threads...\n")

    open_ports = []
    start = time.time()

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = {executor.submit(scan_port, target_ip, p): p for p in ports}
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                open_ports.append(res)
                flag = " ⚠ " if res["note"] else "   "
                print(f"[+]{flag}Port {res['port']:>5} OPEN  ({res['service_guess']})")

    elapsed = round(time.time() - start, 2)
    open_ports.sort(key=lambda r: r["port"])

    report = {
        "target": target,
        "target_ip": target_ip,
        "scan_date": datetime.now().isoformat(timespec="seconds"),
        "ports_scanned": len(ports),
        "open_ports_found": len(open_ports),
        "duration_seconds": elapsed,
        "open_ports": open_ports,
    }
    return report


def print_summary(report: dict):
    print("\n" + "=" * 55)
    print("SCAN SUMMARY")
    print("=" * 55)
    print(f"Target:          {report['target']} ({report['target_ip']})")
    print(f"Ports scanned:   {report['ports_scanned']}")
    print(f"Open ports:      {report['open_ports_found']}")
    print(f"Duration:        {report['duration_seconds']}s")

    risky = [p for p in report["open_ports"] if p.get("note")]
    if risky:
        print("\n[!] Findings worth reviewing:")
        for p in risky:
            print(f"    - Port {p['port']} ({p['service_guess']}): {p['note']}")
    print("=" * 55)


def main():
    parser = argparse.ArgumentParser(description="Multithreaded TCP port scanner for authorized security auditing.")
    parser.add_argument("target", help="IP address or hostname to scan (must be authorized)")
    parser.add_argument("--ports", default="1-1024", help="Port range/list, e.g. '1-1024' or '22,80,443'")
    parser.add_argument("--threads", type=int, default=100, help="Number of concurrent threads (default: 100)")
    parser.add_argument("--output", help="Optional path to save JSON report")
    args = parser.parse_args()

    print("=" * 55)
    print("  NETWORK PORT SCANNER - Authorized Use Only")
    print("=" * 55)

    ports = parse_port_ranges(args.ports)
    report = run_scan(args.target, ports, args.threads)
    print_summary(report)

    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\n[*] Full report saved to {args.output}")


if __name__ == "__main__":
    main()
