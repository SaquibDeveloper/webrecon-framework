"""
Module: ssl_cert
Responsibility: Connect over TLS and extract certificate details —
issuer, subject, SANs, validity window, and signature algorithm.
"""

import ssl
import socket
import logging
from datetime import datetime

log = logging.getLogger("webrecon.ssl")

PORT    = 443
TIMEOUT = 8


def _parse_dn(dn_tuple) -> dict:
    return {k: v for entry in dn_tuple for k, v in entry}


def collect_ssl(hostname: str) -> dict:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, PORT), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version()
    except ssl.SSLCertVerificationError as exc:
        # Still try to grab the cert without verification
        ctx2 = ssl.create_default_context()
        ctx2.check_hostname = False
        ctx2.verify_mode    = ssl.CERT_NONE
        with socket.create_connection((hostname, PORT), timeout=TIMEOUT) as sock:
            with ctx2.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert  = ssock.getpeercert()
                proto = ssock.version()
        cert["_verification_error"] = str(exc)
    except Exception as exc:
        raise RuntimeError(f"SSL connection failed: {exc}")

    not_before = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z")
    not_after  = datetime.strptime(cert["notAfter"],  "%b %d %H:%M:%S %Y %Z")
    days_left  = (not_after - datetime.utcnow()).days

    sans = [v for _, v in cert.get("subjectAltName", [])]

    return {
        "subject":          _parse_dn(cert.get("subject",  ())),
        "issuer":           _parse_dn(cert.get("issuer",   ())),
        "serial_number":    str(cert.get("serialNumber", "N/A")),
        "not_before":       not_before.strftime("%Y-%m-%d"),
        "not_after":        not_after.strftime("%Y-%m-%d"),
        "days_remaining":   days_left,
        "san":              sans,
        "tls_version":      proto,
        "expired":          days_left < 0,
        "expiring_soon":    0 <= days_left <= 30,
        "verification_ok":  "_verification_error" not in cert,
    }
