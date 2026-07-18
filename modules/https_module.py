"""
modules/https_module.py

Responsibility: determine the real-world HTTPS behavior of a host.

Per the Product Constitution, this module never assumes security.
It independently probes both HTTP and HTTPS, observes redirect
behavior, and reports evidence. It does not calculate scores and
does not know how its findings will be used downstream.
"""

import requests

TIMEOUT = 6


def assess(hostname: str) -> dict:
    """
    Probe a hostname over both HTTP and HTTPS.

    Returns a structured evidence dictionary:
        {
            "module": "https",
            "https_available": bool,
            "http_available": bool,
            "http_redirects_to_https": bool,
            "hsts_enforced": bool,   # filled in by headers_module normally,
                                     # left False here; kept independent
            "final_url": str | None,
            "error": str | None,
        }
    """
    evidence = {
        "module": "https",
        "https_available": False,
        "http_available": False,
        "http_redirects_to_https": False,
        "final_url": None,
        "error": None,
    }

    https_response = None
    try:
        https_response = requests.get(
            f"https://{hostname}",
            timeout=TIMEOUT,
            allow_redirects=True,
            headers={"User-Agent": "VIGILIS-SecurityAssessment/1.0"},
        )
        evidence["https_available"] = True
        evidence["final_url"] = https_response.url
    except requests.exceptions.SSLError:
        evidence["https_available"] = False
        evidence["error"] = "TLS handshake failed."
    except requests.exceptions.RequestException:
        evidence["https_available"] = False

    try:
        http_response = requests.get(
            f"http://{hostname}",
            timeout=TIMEOUT,
            allow_redirects=True,
            headers={"User-Agent": "VIGILIS-SecurityAssessment/1.0"},
        )
        evidence["http_available"] = True
        if http_response.url.startswith("https://"):
            evidence["http_redirects_to_https"] = True
    except requests.exceptions.RequestException:
        evidence["http_available"] = False

    if not evidence["https_available"] and not evidence["http_available"]:
        evidence["error"] = "The website could not be reached."

    return evidence
