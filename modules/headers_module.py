"""
modules/headers_module.py

Responsibility: inspect HTTP response headers returned by a host and
report which security-relevant headers are present. Evidence only.
"""

import requests

TIMEOUT = 6

# Each entry: key used internally, the actual HTTP header name, and a
# short educational description of its purpose.
CHECKED_HEADERS = [
    {
        "key": "hsts",
        "header": "Strict-Transport-Security",
        "purpose": "Forces browsers to communicate over HTTPS only.",
    },
    {
        "key": "csp",
        "header": "Content-Security-Policy",
        "purpose": "Restricts sources of executable content, reducing XSS risk.",
    },
    {
        "key": "x_frame_options",
        "header": "X-Frame-Options",
        "purpose": "Prevents the page from being embedded in a frame, mitigating clickjacking.",
    },
    {
        "key": "x_content_type_options",
        "header": "X-Content-Type-Options",
        "purpose": "Prevents browsers from MIME-sniffing responses away from the declared type.",
    },
    {
        "key": "referrer_policy",
        "header": "Referrer-Policy",
        "purpose": "Controls how much referrer information is leaked to other sites.",
    },
    {
        "key": "permissions_policy",
        "header": "Permissions-Policy",
        "purpose": "Restricts which browser features and APIs the page may use.",
    },
]


def assess(hostname: str) -> dict:
    """
    Request the host over HTTPS (falling back to HTTP if HTTPS is
    unavailable) and report which security headers are present.

    Returns:
        {
            "module": "headers",
            "reachable": bool,
            "headers": {
                "hsts": {"present": bool, "value": str | None, "purpose": str},
                ...
            },
            "raw_headers": dict,
            "error": str | None,
        }
    """
    evidence = {
        "module": "headers",
        "reachable": False,
        "headers": {},
        "raw_headers": {},
        "error": None,
    }

    response = None
    for scheme in ("https", "http"):
        try:
            response = requests.get(
                f"{scheme}://{hostname}",
                timeout=TIMEOUT,
                allow_redirects=True,
                headers={"User-Agent": "VIGILIS-SecurityAssessment/1.0"},
            )
            break
        except requests.exceptions.RequestException:
            continue

    if response is None:
        evidence["error"] = "The website could not be reached to inspect headers."
        for item in CHECKED_HEADERS:
            evidence["headers"][item["key"]] = {
                "present": False,
                "value": None,
                "purpose": item["purpose"],
                "header_name": item["header"],
            }
        return evidence

    evidence["reachable"] = True
    evidence["raw_headers"] = dict(response.headers)

    for item in CHECKED_HEADERS:
        header_value = response.headers.get(item["header"])
        evidence["headers"][item["key"]] = {
            "present": header_value is not None,
            "value": header_value,
            "purpose": item["purpose"],
            "header_name": item["header"],
        }

    return evidence
