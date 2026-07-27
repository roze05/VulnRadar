"""
header_check.py
---------------
Check 2: Missing Security Headers
Check 3: Server Version Disclosure

Sends one GET request to the target URL and inspects the response headers.
Uses only the `requests` library.
"""

import requests

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "X-XSS-Protection",
    "Referrer-Policy",
]


def fetch_headers(url: str, timeout: float = 8.0):
    """
    Send a GET request and return the response object.

    Returns:
        requests.Response on success, None on failure.
    """
    try:
        response = requests.get(url, timeout=timeout, allow_redirects=True)
        return response
    except requests.exceptions.RequestException as e:
        print(f"[!] Could not reach {url}: {e}")
        return None


# ── Check 2: Security Headers ──────────────────────────────────────────────────

def check_security_headers(response) -> dict:
    """
    Inspect response headers for required security headers.

    Args:
        response: requests.Response object (or None)

    Returns:
        dict  { header_name (str): 'Present' | 'Missing' | 'Unavailable' }
    """
    if response is None:
        return {h: "Unavailable" for h in SECURITY_HEADERS}

    results = {}
    for header in SECURITY_HEADERS:
        results[header] = "Present" if header in response.headers else "Missing"
    return results


def format_header_results(results: dict) -> list[str]:
    """Return a list of human-readable lines for the report."""
    return [f"  {h:<34}: {s}" for h, s in results.items()]


# ── Check 3: Server Version ────────────────────────────────────────────────────

def check_server_version(response) -> str:
    """
    Read the 'Server' header to detect version disclosure.

    Returns:
        The server string (e.g. 'Apache/2.4.49') or 'Not disclosed'.
    """
    if response is None:
        return "Unavailable"
    return response.headers.get("Server", "Not disclosed")
