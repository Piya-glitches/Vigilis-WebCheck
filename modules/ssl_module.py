"""
modules/ssl_module.py

Responsibility: retrieve and evaluate the TLS certificate presented
by a host on port 443. Evidence only -- no scoring, no reporting.
"""

import socket
import ssl
from datetime import datetime, timezone

TIMEOUT = 6
CERT_DATE_FORMAT = "%b %d %H:%M:%S %Y %Z"


def _parse_cert_date(value: str):
    try:
        return datetime.strptime(value, CERT_DATE_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def assess(hostname: str) -> dict:
    """
    Connect to hostname:443, retrieve the certificate, and report
    structured evidence:

        {
            "module": "ssl",
            "certificate_found": bool,
            "issuer": str | None,
            "subject": str | None,
            "valid_from": str | None,
            "valid_until": str | None,
            "days_remaining": int | None,
            "is_expired": bool | None,
            "is_self_signed": bool | None,
            "protocol_version": str | None,
            "error": str | None,
        }
    """
    evidence = {
        "module": "ssl",
        "certificate_found": False,
        "issuer": None,
        "subject": None,
        "valid_from": None,
        "valid_until": None,
        "days_remaining": None,
        "is_expired": None,
        "is_self_signed": None,
        "protocol_version": None,
        "error": None,
    }

    context = ssl.create_default_context()

    try:
        with socket.create_connection((hostname, 443), timeout=TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()
                evidence["protocol_version"] = tls_sock.version()
    except ssl.SSLCertVerificationError as exc:
        evidence["error"] = "Certificate verification failed."
        evidence["is_self_signed"] = "self" in str(exc).lower() or "unable to get local issuer" in str(exc).lower()
        return evidence
    except (socket.timeout, socket.gaierror, ConnectionRefusedError, OSError):
        evidence["error"] = "Unable to establish a TLS connection on port 443."
        return evidence

    if not cert:
        evidence["error"] = "No certificate was presented."
        return evidence

    evidence["certificate_found"] = True

    issuer_parts = dict(x[0] for x in cert.get("issuer", []))
    subject_parts = dict(x[0] for x in cert.get("subject", []))
    evidence["issuer"] = issuer_parts.get("organizationName") or issuer_parts.get("commonName")
    evidence["subject"] = subject_parts.get("commonName")

    not_before = cert.get("notBefore")
    not_after = cert.get("notAfter")
    evidence["valid_from"] = not_before
    evidence["valid_until"] = not_after

    valid_until_dt = _parse_cert_date(not_after) if not_after else None
    if valid_until_dt:
        now = datetime.now(timezone.utc)
        delta = valid_until_dt - now
        evidence["days_remaining"] = delta.days
        evidence["is_expired"] = delta.total_seconds() < 0

    evidence["is_self_signed"] = evidence["issuer"] is not None and evidence["issuer"] == subject_parts.get(
        "organizationName"
    ) and issuer_parts.get("commonName") == subject_parts.get("commonName")

    return evidence
