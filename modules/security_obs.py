"""
Module: security_obs
Responsibility: Inspect collected HTTP headers and SSL data to produce
actionable security observations — missing headers, risky config, etc.
Returns a list of Observation dicts with severity + recommendation.
"""

import logging

log = logging.getLogger("webrecon.security")

# (header_key_lower, display_name, severity, recommendation)
SECURITY_HEADERS = [
    (
        "strict-transport-security",
        "HSTS (Strict-Transport-Security)",
        "HIGH",
        "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    ),
    (
        "content-security-policy",
        "Content-Security-Policy",
        "HIGH",
        "Define a CSP to restrict resource loading and mitigate XSS.",
    ),
    (
        "x-frame-options",
        "X-Frame-Options",
        "MEDIUM",
        "Add: X-Frame-Options: DENY or SAMEORIGIN to prevent clickjacking.",
    ),
    (
        "x-content-type-options",
        "X-Content-Type-Options",
        "MEDIUM",
        "Add: X-Content-Type-Options: nosniff",
    ),
    (
        "referrer-policy",
        "Referrer-Policy",
        "LOW",
        "Add: Referrer-Policy: strict-origin-when-cross-origin",
    ),
    (
        "permissions-policy",
        "Permissions-Policy",
        "LOW",
        "Define a Permissions-Policy to restrict browser feature access.",
    ),
]

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}


def analyze_security(headers_data: dict, ssl_data: dict) -> dict:
    observations = []
    score        = 100
    headers      = {k.lower(): v for k, v in headers_data.get("headers", {}).items()}

    # ── Missing security headers ───────────────────────────────────────────
    for key, name, severity, rec in SECURITY_HEADERS:
        if key not in headers:
            deduct = {"HIGH": 15, "MEDIUM": 10, "LOW": 5}.get(severity, 3)
            score -= deduct
            observations.append({
                "type":           "missing_header",
                "severity":       severity,
                "title":          f"Missing Header: {name}",
                "detail":         f"The response does not include the {name} header.",
                "recommendation": rec,
            })

    # ── Server banner exposure ─────────────────────────────────────────────
    server = headers.get("server", "")
    if server:
        observations.append({
            "type":           "info_exposure",
            "severity":       "MEDIUM" if any(c.isdigit() for c in server) else "LOW",
            "title":          "Server Banner Disclosure",
            "detail":         f"Server header exposes: \"{server}\"",
            "recommendation": "Configure the web server to suppress or anonymise the Server header.",
        })
        if any(c.isdigit() for c in server):
            score -= 8

    # ── X-Powered-By exposure ─────────────────────────────────────────────
    powered_by = headers.get("x-powered-by", "")
    if powered_by:
        observations.append({
            "type":           "info_exposure",
            "severity":       "LOW",
            "title":          "X-Powered-By Header Exposed",
            "detail":         f"X-Powered-By: {powered_by}",
            "recommendation": "Remove the X-Powered-By header entirely.",
        })
        score -= 5

    # ── SSL / TLS observations ────────────────────────────────────────────
    if ssl_data and not ssl_data.get("error"):
        if ssl_data.get("expired"):
            observations.append({
                "type":           "ssl",
                "severity":       "HIGH",
                "title":          "SSL Certificate EXPIRED",
                "detail":         f"Certificate expired on {ssl_data.get('not_after')}.",
                "recommendation": "Renew the certificate immediately.",
            })
            score -= 20

        elif ssl_data.get("expiring_soon"):
            days = ssl_data.get("days_remaining", 0)
            observations.append({
                "type":           "ssl",
                "severity":       "MEDIUM",
                "title":          f"SSL Certificate Expiring in {days} Days",
                "detail":         f"Certificate expires {ssl_data.get('not_after')}.",
                "recommendation": "Renew the certificate before expiry.",
            })
            score -= 10

        if not ssl_data.get("verification_ok"):
            observations.append({
                "type":           "ssl",
                "severity":       "HIGH",
                "title":          "SSL Certificate Verification Failed",
                "detail":         "The certificate could not be verified against trusted CAs.",
                "recommendation": "Replace with a certificate from a trusted CA.",
            })
            score -= 15

        tls = ssl_data.get("tls_version", "")
        if tls in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
            observations.append({
                "type":           "ssl",
                "severity":       "HIGH",
                "title":          f"Outdated TLS Version: {tls}",
                "detail":         f"Server negotiated {tls} which is considered insecure.",
                "recommendation": "Enforce TLS 1.2+ and disable older protocol versions.",
            })
            score -= 15

    # ── Sort by severity ───────────────────────────────────────────────────
    observations.sort(key=lambda o: SEVERITY_ORDER.get(o["severity"], 9))

    # Grade
    score = max(0, score)
    if score >= 85:
        grade = "A"
    elif score >= 70:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    counts = {}
    for o in observations:
        counts[o["severity"]] = counts.get(o["severity"], 0) + 1

    return {
        "observations": observations,
        "score":        score,
        "grade":        grade,
        "counts":       counts,
    }
