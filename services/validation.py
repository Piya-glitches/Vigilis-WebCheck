"""
services/validation.py

Responsibility: validate and normalize user-supplied website input.

This module answers exactly one question: "Can this input be processed?"
It does not assess security. It does not perform network calls beyond
what is strictly necessary to normalize a hostname. It is reusable by
Flask routes, CLI tools, or automated tests without duplication.
"""

import re
from urllib.parse import urlparse

# A conservative hostname pattern: labels of letters/digits/hyphens,
# separated by dots, ending in a plausible TLD.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.[A-Za-z]{2,63}$"
)


class ValidationError(Exception):
    """Raised when user input cannot be safely processed."""


def normalize_input(raw_input: str) -> str:
    """
    Normalize raw user input into a bare hostname.

    Accepts:
        google.com
        https://example.com
        http://example.com/path?query=1
        www.example.com

    Returns the exact hostname the user specified (e.g. "example.com"
    or "www.example.com") -- the "www." prefix, when present, is
    preserved rather than stripped, because the bare domain and the
    "www" subdomain are frequently configured differently (different
    redirect rules, sometimes different certificates). Assessing a
    guessed canonical form instead of the literal host the user
    supplied would violate the "Reality over Assumption" principle.
    Raises ValidationError with a human-readable, polite message on
    failure. Reality is determined later by the assessment modules.
    """
    if raw_input is None:
        raise ValidationError("Please enter a website address.")

    candidate = raw_input.strip()

    if not candidate:
        raise ValidationError("Please enter a website address.")

    if len(candidate) > 2048:
        raise ValidationError("That address is too long to process.")

    # Reject anything containing whitespace inside the value.
    if re.search(r"\s", candidate):
        raise ValidationError("Website addresses cannot contain spaces.")

    # If no scheme is present, add one temporarily so urlparse can
    # extract the hostname consistently.
    parse_target = candidate
    if "://" not in parse_target:
        parse_target = "https://" + parse_target

    parsed = urlparse(parse_target)
    hostname = parsed.hostname

    if not hostname:
        raise ValidationError(
            "Please enter a valid website address, such as example.com."
        )

    hostname = hostname.lower()

    if not _HOSTNAME_RE.match(hostname):
        raise ValidationError(
            "Please enter a valid website address, such as example.com."
        )

    # Reject obvious non-public / unsafe targets to keep assessments
    # scoped to publicly accessible websites, consistent with the
    # product constitution.
    blocked_hosts = {"localhost"}
    if hostname in blocked_hosts or hostname.startswith("127.") or hostname == "0.0.0.0":
        raise ValidationError(
            "VIGILIS assesses publicly accessible websites only."
        )

    return hostname
