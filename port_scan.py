"""
port_scan.py
------------
Check 1: Open Port Scanner
Tests whether port 80 (HTTP) and port 443 (HTTPS) are open on the target host.
Uses only the built-in `socket` library.
"""

import socket

PORTS = {
    80:  "HTTP",
    443: "HTTPS",
}


def scan_ports(hostname: str, timeout: float = 3.0) -> dict:
    """
    Attempt a TCP connection to each target port.

    Args:
        hostname: bare hostname, e.g. 'example.com'
        timeout:  seconds to wait before marking port as closed

    Returns:
        dict  { port (int): status (str) }
              status is 'OPEN' or 'CLOSED'
    """
    results = {}

    for port in PORTS:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect((hostname, port))
            results[port] = "OPEN"
        except (socket.timeout, ConnectionRefusedError, OSError):
            results[port] = "CLOSED"
        finally:
            sock.close()

    return results


def format_results(results: dict) -> list[str]:
    """Return a list of human-readable lines for the report."""
    lines = []
    for port, status in results.items():
        service = PORTS.get(port, "?")
        lines.append(f"  {port} ({service})  :  {status}")
    return lines
