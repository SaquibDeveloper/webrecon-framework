"""
security_check.py
Analyses HTTP response headers for common security misconfigurations.
Produces a structured list of findings with severity ratings.
No network calls — operates only on the header dict from http_headers.py.
"""

import logging

logger = logging.getLogger("webrecon.security")

# Severity constants
HIGH   = "High"
MEDIUM = "Medium"
LOW    = "Low"
INFO   = "Info"


SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "severity": HIGH,
        "description": "HSTS not set. Browsers may allow downgrade to HTTP.",
        "recommendation": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    },
    "Content-Security-Policy": {
        "severity": HIGH,
        "description": "CSP not set. XSS and data injection risks are elevated.",
        "recommendation": "Define a Content-Security-Policy header tailored to your application.",
    },
    "X-Frame-Options": {
        "severity": MEDIUM,
        "description": "X-Frame-Options missing. Site may be embeddable in iframes (clickjacking risk).",
        "recommendation": "Add: X-Frame-Options: DENY or SAMEORIGIN",
    },
    "X-Content-Type-Options": {
        "severity": MEDIUM,
        "description": "X-Content-Type-Options not set. Browsers may MIME-sniff responses.",
        "recommendation": "Add: X-Content-Type-Options: nosniff",
    },
    "Referrer-Policy": {
        "severity": LOW,
        "description": "Referrer-Policy absent. Full URL may leak in Referer headers.",
        "recommendation": "Add: Referrer-Policy: strict-origin-when-cross-origin",
    },
    "Permissions-Policy": {
        "severity": LOW,
        "description": "Permissions-Policy not defined. Browser features are unrestricted.",
        "recommendation": "Add a Permissions-Policy header to limit API access.",
    },
}

EXPOSING_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"]


def analyse(headers: dict) -> dict:
    """
    headers — dict from http_headers.fetch()
    Returns:
        missing_headers  – list of finding dicts
        exposed_banners  – list of {header, value} for info-disclosure headers
        score            – rough 0-100 security posture score
        summary          – one-line summary string
    """
    normalised = {k.lower(): (k, v) for k, v in headers.items()}

    missing = []
    for header, meta in SECURITY_HEADERS.items():
        if header.lower() not in normalised:
            missing.append({
                "header": header,
                "severity": meta["severity"],
                "description": meta["description"],
                "recommendation": meta["recommendation"],
                "present": False,
            })
        else:
            missing.append({
                "header": header,
                "severity": INFO,
                "description": "Header is present.",
                "recommendation": "Review value for correctness.",
                "present": True,
                "value": normalised[header.lower()][1],
            })

    exposed = []
    for h in EXPOSING_HEADERS:
        if h.lower() in normalised:
            exposed.append({"header": normalised[h.lower()][0], "value": normalised[h.lower()][1]})

    # Rough score: start at 100, deduct for missing headers
    deductions = {HIGH: 20, MEDIUM: 10, LOW: 5}
    score = 100
    for item in missing:
        if not item["present"]:
            score -= deductions.get(item["severity"], 0)
    for _ in exposed:
        score -= 5
    score = max(0, score)

    high_count   = sum(1 for m in missing if not m["present"] and m["severity"] == HIGH)
    medium_count = sum(1 for m in missing if not m["present"] and m["severity"] == MEDIUM)

    if score >= 80:
        summary = "Security posture appears reasonable — minor improvements recommended."
    elif score >= 50:
        summary = f"Moderate risk. {high_count} high-severity and {medium_count} medium-severity header(s) missing."
    else:
        summary = f"Poor security header coverage. Immediate remediation advised ({high_count} high-severity issues)."

    logger.info("Security analysis complete. Score: %d/100", score)
    return {
        "header_findings": missing,
        "exposed_banners": exposed,
        "score": score,
        "summary": summary,
    }
