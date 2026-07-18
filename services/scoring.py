"""
services/scoring.py

Responsibility: interpret evidence produced by assessment modules
and translate it into an explainable numeric score.

The scoring engine never performs assessments itself, and it never
contacts the network. Every point awarded or withheld can be traced
back to a specific piece of evidence, satisfying the constitutional
requirement that "every score awarded by VIGILIS should be
explainable."
"""

# Point allocation mirrors the Summer Training Project specification.
POINTS = {
    "https_enabled": 20,
    "valid_ssl_certificate": 20,
    "hsts": 10,
    "csp": 15,
    "x_frame_options": 10,
    "x_content_type_options": 10,
    "referrer_policy": 10,
    "permissions_policy": 5,
}

MAX_SCORE = sum(POINTS.values())  # 100


def _rating_for(total: int) -> str:
    if total >= 80:
        return "Secure"
    if total >= 60:
        return "Moderate"
    return "Needs Improvement"


def calculate_score(evidence: dict) -> dict:
    """
    Consume the evidence dictionary produced by the assessment
    engine and return a structured, explainable score:

        {
            "total": int,
            "max": int,
            "rating": str,
            "breakdown": [
                {"key": str, "label": str, "points_awarded": int,
                 "points_possible": int, "reason": str},
                ...
            ],
        }
    """
    breakdown = []
    total = 0

    https_evidence = evidence.get("https", {})
    https_ok = bool(https_evidence.get("https_available"))
    points = POINTS["https_enabled"] if https_ok else 0
    total += points
    breakdown.append({
        "key": "https_enabled",
        "label": "HTTPS Enabled",
        "points_awarded": points,
        "points_possible": POINTS["https_enabled"],
        "reason": (
            "HTTPS connection was successfully established."
            if https_ok else
            "The website did not respond over HTTPS on port 443."
        ),
    })

    ssl_evidence = evidence.get("ssl", {})
    cert_found = bool(ssl_evidence.get("certificate_found"))
    is_expired = ssl_evidence.get("is_expired")
    ssl_valid = cert_found and is_expired is False
    points = POINTS["valid_ssl_certificate"] if ssl_valid else 0
    total += points
    if not cert_found:
        reason = "No valid TLS certificate could be retrieved."
    elif is_expired:
        reason = "The TLS certificate has expired."
    else:
        reason = f"A valid certificate was found, issued by {ssl_evidence.get('issuer') or 'an unspecified authority'}."
    breakdown.append({
        "key": "valid_ssl_certificate",
        "label": "Valid SSL Certificate",
        "points_awarded": points,
        "points_possible": POINTS["valid_ssl_certificate"],
        "reason": reason,
    })

    headers_evidence = evidence.get("headers", {}).get("headers", {})
    header_score_map = [
        ("hsts", "hsts", "Strict-Transport-Security"),
        ("csp", "csp", "Content-Security-Policy"),
        ("x_frame_options", "x_frame_options", "X-Frame-Options"),
        ("x_content_type_options", "x_content_type_options", "X-Content-Type-Options"),
        ("referrer_policy", "referrer_policy", "Referrer-Policy"),
        ("permissions_policy", "permissions_policy", "Permissions-Policy"),
    ]

    for points_key, evidence_key, header_name in header_score_map:
        present = bool(headers_evidence.get(evidence_key, {}).get("present"))
        points = POINTS[points_key] if present else 0
        total += points
        breakdown.append({
            "key": points_key,
            "label": header_name,
            "points_awarded": points,
            "points_possible": POINTS[points_key],
            "reason": (
                f"{header_name} header was detected in the response."
                if present else
                f"{header_name} header was not detected in the response."
            ),
        })

    return {
        "total": total,
        "max": MAX_SCORE,
        "rating": _rating_for(total),
        "breakdown": breakdown,
    }
