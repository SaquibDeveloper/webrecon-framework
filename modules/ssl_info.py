"""
ssl_info.py
Connects to host:443 and retrieves the TLS certificate details:
issuer, subject, SANs, validity window, signature algorithm.
Uses the built-in ssl module — no extra deps required.
"""

import logging
import ssl
import socket
import datetime

logger = logging.getLogger("webrecon.ssl")

TIMEOUT = 10


def _parse_name(name_obj) -> str:
    parts = dict(x[0] for x in name_obj)
    return parts.get("commonName", str(name_obj))


def fetch(domain: str, port: int = 443) -> dict:
    result = {
        "subject": "N/A",
        "issuer": "N/A",
        "issuer_org": "N/A",
        "valid_from": "N/A",
        "valid_to": "N/A",
        "days_remaining": "N/A",
        "san": [],
        "version": "N/A",
        "serial": "N/A",
        "sig_alg": "N/A",
        "expired": False,
        "error": None,
    }

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((domain, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()

        if not cert:
            result["error"] = "No certificate returned (possibly TLS but no cert data)"
            return result

        subject = dict(x[0] for x in cert.get("subject", []))
        issuer  = dict(x[0] for x in cert.get("issuer", []))

        result["subject"]     = subject.get("commonName", "N/A")
        result["issuer"]      = issuer.get("commonName", "N/A")
        result["issuer_org"]  = issuer.get("organizationName", "N/A")
        result["version"]     = cert.get("version", "N/A")
        result["serial"]      = str(cert.get("serialNumber", "N/A"))

        not_before_str = cert.get("notBefore", "")
        not_after_str  = cert.get("notAfter", "")
        fmt = "%b %d %H:%M:%S %Y %Z"

        if not_before_str:
            result["valid_from"] = datetime.datetime.strptime(not_before_str, fmt).strftime("%Y-%m-%d")
        if not_after_str:
            expiry = datetime.datetime.strptime(not_after_str, fmt)
            result["valid_to"] = expiry.strftime("%Y-%m-%d")
            delta = expiry - datetime.datetime.utcnow()
            result["days_remaining"] = delta.days
            result["expired"] = delta.days < 0

        # Subject Alternative Names
        sans = cert.get("subjectAltName", [])
        result["san"] = [v for t, v in sans if t == "DNS"]

        logger.info("SSL info retrieved for %s:%d", domain, port)

    except (socket.timeout, ConnectionRefusedError) as exc:
        result["error"] = f"Could not connect to {domain}:{port} — {exc}"
        logger.warning(result["error"])
    except Exception as exc:
        result["error"] = f"SSL probe failed: {exc}"
        logger.warning(result["error"])

    return result
