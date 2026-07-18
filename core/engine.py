"""
core/engine.py

Responsibility: coordinate execution of independent assessment
modules and assemble their evidence into one structured result.

The engine performs coordination only. It never performs an
assessment itself, and it never interprets evidence -- interpretation
belongs to the scoring and recommendation layers.
"""

from datetime import datetime, timezone

from modules import https_module, ssl_module, headers_module
from services import scoring, recommendations


def run_assessment(hostname: str) -> dict:
    """
    Execute all assessment modules against hostname and return a
    complete, structured assessment result:

        {
            "hostname": str,
            "scanned_at": iso8601 str,
            "evidence": {
                "https": {...},
                "ssl": {...},
                "headers": {...},
            },
            "score": {...},
            "recommendations": [...],
        }

    Module failures are isolated -- a failure in one module never
    prevents the others from executing.
    """
    evidence = {}

    try:
        evidence["https"] = https_module.assess(hostname)
    except Exception as exc:  # module failures must not crash the engine
        evidence["https"] = {"module": "https", "error": f"Module failure: {exc}"}

    try:
        evidence["ssl"] = ssl_module.assess(hostname)
    except Exception as exc:
        evidence["ssl"] = {"module": "ssl", "error": f"Module failure: {exc}"}

    try:
        evidence["headers"] = headers_module.assess(hostname)
    except Exception as exc:
        evidence["headers"] = {"module": "headers", "error": f"Module failure: {exc}"}

    score = scoring.calculate_score(evidence)
    findings = recommendations.generate(evidence)

    return {
        "hostname": hostname,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "evidence": evidence,
        "score": score,
        "recommendations": findings,
    }
