"""
====================================
  Basic Vulnerability Scanner
  BSc Forensic Science Mini Project
====================================
Main Entry Point
"""

import sys
import io
import datetime

# Import our individual check modules
from port_scan import scan_ports
from header_check import fetch_headers, check_security_headers, check_server_version
from xss_check import check_reflected_xss

# Force UTF-8 output on Windows so the report prints cleanly
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

REPORT_FILE = "report.txt"

# ─────────────────────────────────────────────
#  RISK CALCULATOR
# ─────────────────────────────────────────────

def calculate_risk(port_results, header_results, server, xss_result):
    """
    Simple risk scoring:
      Critical missing headers = HIGH
      One or two missing       = MEDIUM
      All present              = LOW
    XSS reflection bumps risk up one level.
    """
    score = 0

    missing_headers = [h for h, v in header_results.items() if v == "Missing"]
    score += len(missing_headers) * 10

    if server not in ("Not disclosed", "Unavailable"):
        score += 5                    # leaking version info = minor risk

    if "REFLECTED" in xss_result:
        score += 40                   # reflection is serious

    if score >= 50:
        return "HIGH"
    elif score >= 20:
        return "MEDIUM"
    else:
        return "LOW"


# ─────────────────────────────────────────────
#  REPORT GENERATOR
# ─────────────────────────────────────────────

def build_report(target, port_results, header_results, server, xss_result, risk):
    """
    Assemble a human-readable report string.
    """
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = []

    lines.append("=" * 44)
    lines.append("   Basic Vulnerability Scanner — Report")
    lines.append("=" * 44)
    lines.append(f"Target  : {target}")
    lines.append(f"Scanned : {now}")
    lines.append("")

    # PORT SCAN
    lines.append("PORT SCAN")
    lines.append("-" * 20)
    for port, status in port_results.items():
        service = "HTTP" if port == 80 else "HTTPS"
        lines.append(f"  {port} ({service})  :  {status}")
    lines.append("")

    # SECURITY HEADERS
    lines.append("SECURITY HEADERS")
    lines.append("-" * 20)
    for header, status in header_results.items():
        lines.append(f"  {header:<32} : {status}")
    lines.append("")

    # SERVER
    lines.append("SERVER")
    lines.append("-" * 20)
    lines.append(f"  {server}")
    lines.append("")

    # VULNERABILITIES
    lines.append("VULNERABILITIES")
    lines.append("-" * 20)

    findings = []

    missing = [h for h, v in header_results.items() if v == "Missing"]
    for h in missing:
        severity = "HIGH" if h in ("Content-Security-Policy", "Strict-Transport-Security") else "MEDIUM"
        findings.append((severity, f"Missing header: {h}"))

    if server not in ("Not disclosed", "Unavailable"):
        findings.append(("INFO", f"Server version disclosed: {server}"))

    if "REFLECTED" in xss_result:
        findings.append(("HIGH", f"Reflected XSS payload returned in response"))
    else:
        findings.append(("INFO", f"No reflected XSS detected ({xss_result})"))

    if not findings:
        lines.append("  None found.")
    else:
        for severity, desc in findings:
            lines.append(f"  [{severity}] {desc}")

    lines.append("")
    lines.append(f"Overall Risk : {risk}")
    lines.append("=" * 44)

    return "\n".join(lines)


# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────

def main():
    print("\n" + "=" * 44)
    print("   Basic Vulnerability Scanner")
    print("=" * 44)

    # ── Get target from user ──────────────────
    if len(sys.argv) > 1:
        raw_target = sys.argv[1]
    else:
        raw_target = input("\nEnter target URL (e.g. https://example.com): ").strip()

    if not raw_target:
        print("[!] No target provided. Exiting.")
        sys.exit(1)

    # Normalise: ensure URL has a scheme
    if not raw_target.startswith(("http://", "https://")):
        url = "http://" + raw_target
    else:
        url = raw_target

    # Extract bare hostname for socket operations
    hostname = url.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]

    print(f"\n[*] Target  : {url}")
    print(f"[*] Host    : {hostname}\n")

    # ── 1. Port Scan (port_scan.py) ──────────
    print("[*] Running port scan...")
    port_results = scan_ports(hostname)
    for port, status in port_results.items():
        icon = "+" if status == "OPEN" else "-"
        print(f"    [{icon}] Port {port}: {status}")

    # ── Fetch Headers (header_check.py) ──────
    print("\n[*] Checking security headers...")
    response = fetch_headers(url)
    
    # ── 2. Security Headers ──────────────────
    header_results = check_security_headers(response)
    for header, status in header_results.items():
        icon = "+" if status == "Present" else "-"
        print(f"    [{icon}] {header:<32} : {status}")

    # ── 3. Server Version ─────────────────────
    print("\n[*] Reading server version...")
    server = check_server_version(response)
    print(f"    Server: {server}")

    # ── 4. XSS Reflection (xss_check.py) ─────
    print("\n[*] Testing for reflected XSS...")
    xss_result = check_reflected_xss(url)
    print(f"    XSS: {xss_result}")

    # ── Risk & Report ─────────────────────────
    risk = calculate_risk(port_results, header_results, server, xss_result)
    report = build_report(url, port_results, header_results, server, xss_result, risk)

    # Print to console
    print("\n" + report)

    # Save to file
    with open(REPORT_FILE, "w", encoding="utf-8") as f:
        f.write(report)

    print(f"\n[+] Report saved to: {REPORT_FILE}\n")


if __name__ == "__main__":
    main()
