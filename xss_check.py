"""
xss_check.py
------------
Check 4: Basic Reflected XSS
Injects a script tag as a query parameter and checks if it reflects in the response body.
"""

import requests
import urllib.parse

XSS_PAYLOAD = "<script>alert('xss')</script>"

def check_reflected_xss(url: str, timeout: float = 8.0) -> str:
    """
    Append an XSS payload as a query parameter and check the response body.
    
    Returns:
        A string indicating the result ('REFLECTED (Potentially Vulnerable)', 'Not reflected', or 'Could not test').
    """
    test_url = f"{url}?q={urllib.parse.quote(XSS_PAYLOAD)}"
    try:
        response = requests.get(test_url, timeout=timeout, allow_redirects=True)
        if XSS_PAYLOAD in response.text:
            return "REFLECTED (Potentially Vulnerable)"
        else:
            return "Not reflected"
    except requests.exceptions.RequestException:
        return "Could not test"
