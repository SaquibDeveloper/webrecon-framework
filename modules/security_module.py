"""
Security Analysis Module
─────────────────────────
Synthesises the HTTP header data and SSL cert data into a set of
human-readable security observations, each with a severity level.

This module does NOT make network calls — it analyses data already
collected by the HTTP and SSL modules.
"""

from .logger import get_logger

log = get_logger("security")

# Severity levels used in observations
CRITICAL = "critical"
HIGH     = "high"
MEDIUM   = "medium"
LOW      = "low"
INFO     = "info"


def _obs(severity: str, title: str, detail: str) -> dict:
    return {"severity": severity, "title": title, "detail": detail}


def analyze_security(http_data: dict, ssl_data: dict) -> dict:
    """
    Produce a list of security observations from collected HTTP and SSL data.

    Each observation has: severity, title, detail.
    Also returns an overall risk_level string and a score (0-100, lower = riskier).
    """
    observations = []
    penalty = 0

    # ── SSL/TLS checks ────────────────────────────────────────────────────────
    if ssl_data.get("error"):
        observations.append(_obs(
            CRITICAL, "SSL/TLS Connection Failed",
            f"Could not establish a TLS connection: {ssl_data['error']}"
        ))
        penalty += 30

    elif ssl_data.get("expired"):
        observations.append(_obs(
            CRITICAL, "SSL Certificate Expired",
            f"The certificate expired on {ssl_data.get('not_after', 'unknown')}."
        ))
        penalty += 25

    else:
        days = ssl_data.get("days_until_expiry")
        if days is not None:
            if days < 14:
                observations.append(_obs(
                    HIGH, "Certificate Expiry Imminent",
                    f"Certificate expires in {days} day(s) ({ssl_data.get('not_after')})."
                ))
                penalty += 15
            elif days < 30:
                observations.append(_obs(
                    MEDIUM, "Certificate Expiry Soon",
                    f"Certificate expires in {days} days ({ssl_data.get('not_after')})."
                ))
                penalty += 8
            else:
                observations.append(_obs(
                    INFO, "Certificate Valid",
                    f"Certificate is valid for {days} more days (expires {ssl_data.get('not_after')})."
                ))

    if ssl_data.get("self_signed"):
        observations.append(_obs(
            HIGH, "Self-Signed Certificate",
            "The certificate is self-signed, which browsers will flag as untrusted."
        ))
        penalty += 15

    tls_ver = ssl_data.get("tls_version", "")
    if tls_ver in ("TLSv1", "TLSv1.1", "SSLv3"):
        observations.append(_obs(
            HIGH, f"Outdated TLS Version ({tls_ver})",
            "TLS 1.0 and 1.1 are deprecated. Upgrade to TLS 1.2 or 1.3."
        ))
        penalty += 15

    # ── Missing security headers ──────────────────────────────────────────────
    missing = http_data.get("security_headers_missing", [])

    if "Strict-Transport-Security" in missing:
        observations.append(_obs(
            HIGH, "Missing HSTS Header",
            "The Strict-Transport-Security header is absent. Browsers will not "
            "enforce HTTPS-only connections, leaving users vulnerable to "
            "SSL-stripping attacks."
        ))
        penalty += 12

    if "Content-Security-Policy" in missing:
        observations.append(_obs(
            HIGH, "Missing Content-Security-Policy",
            "No CSP header detected. Without CSP, the site is more susceptible "
            "to Cross-Site Scripting (XSS) attacks."
        ))
        penalty += 12

    if "X-Frame-Options" in missing:
        observations.append(_obs(
            MEDIUM, "Missing X-Frame-Options",
            "The site can be embedded in iframes, enabling clickjacking attacks."
        ))
        penalty += 8

    if "X-Content-Type-Options" in missing:
        observations.append(_obs(
            MEDIUM, "Missing X-Content-Type-Options",
            "Without 'nosniff', browsers may MIME-sniff responses, which can "
            "allow content-injection attacks."
        ))
        penalty += 6

    if "Referrer-Policy" in missing:
        observations.append(_obs(
            LOW, "Missing Referrer-Policy",
            "No Referrer-Policy set. Full URLs may leak to third parties via the Referer header."
        ))
        penalty += 3

    if "Permissions-Policy" in missing:
        observations.append(_obs(
            LOW, "Missing Permissions-Policy",
            "No Permissions-Policy (formerly Feature-Policy) header present."
        ))
        penalty += 2

    # ── Information disclosure ────────────────────────────────────────────────
    disclosure = http_data.get("disclosure_headers", {})
    for header, value in disclosure.items():
        observations.append(_obs(
            MEDIUM, f"Server Information Disclosed via {header}",
            f"The response includes '{header}: {value}', which reveals server "
            f"technology to potential attackers."
        ))
        penalty += 5

    # ── HTTP redirect to HTTPS ────────────────────────────────────────────────
    chain = http_data.get("redirect_chain", [])
    final_url = http_data.get("final_url", "")
    if chain and final_url.startswith("https://"):
        observations.append(_obs(
            INFO, "HTTP → HTTPS Redirect Detected",
            f"The server redirects HTTP to HTTPS ({len(chain)} hop(s)). "
            "Ensure HSTS is also set to prevent the initial insecure request."
        ))
    elif not final_url.startswith("https://"):
        observations.append(_obs(
            HIGH, "No HTTPS Redirect",
            "The site does not redirect HTTP traffic to HTTPS."
        ))
        penalty += 15

    # ── Score ─────────────────────────────────────────────────────────────────
    score = max(0, 100 - penalty)

    if score >= 80:
        risk_level = "Low"
    elif score >= 60:
        risk_level = "Moderate"
    elif score >= 40:
        risk_level = "High"
    else:
        risk_level = "Critical"

    # Severity order for sorting
    order = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4}
    observations.sort(key=lambda o: order.get(o["severity"], 99))

    return {
        "observations": observations,
        "score": score,
        "risk_level": risk_level,
        "headers_present": http_data.get("security_headers_present", []),
        "headers_missing": missing,
    }
