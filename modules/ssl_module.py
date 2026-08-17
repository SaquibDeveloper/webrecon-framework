"""
SSL/TLS Module
──────────────
Connects to the target host on port 443 and inspects the certificate using
Python's built-in ssl module. Extracts issuer, subject, validity window,
SANs, and cipher suite — no third-party dependencies required.
"""

import ssl
import socket
from datetime import datetime, timezone

from .logger import get_logger

log = get_logger("ssl")


def _parse_rdns(rdns_tuple) -> dict:
    """Convert an ssl cert RDN sequence into a flat dict."""
    result = {}
    for rdn in rdns_tuple:
        for attr in rdn:
            result[attr[0]] = attr[1]
    return result


def _days_until(dt: datetime) -> int:
    now = datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (dt - now).days


def collect_ssl(domain: str, port: int = 443) -> dict:
    """
    Retrieve and parse the TLS certificate for *domain*:*port*.

    Returns
    -------
    issuer, subject, not_before, not_after, days_until_expiry,
    san (Subject Alternative Names), cipher, tls_version, expired, self_signed
    """
    result = {
        "domain": domain,
        "port": port,
        "issuer": {},
        "subject": {},
        "not_before": "N/A",
        "not_after": "N/A",
        "days_until_expiry": None,
        "san": [],
        "cipher": "N/A",
        "tls_version": "N/A",
        "expired": None,
        "self_signed": None,
        "error": None,
    }

    ctx = ssl.create_default_context()

    try:
        with socket.create_connection((domain, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                cipher_info = ssock.cipher()

                result["tls_version"] = ssock.version() or "N/A"
                result["cipher"] = (
                    f"{cipher_info[0]} ({cipher_info[1]})"
                    if cipher_info else "N/A"
                )

                result["issuer"] = _parse_rdns(cert.get("issuer", []))
                result["subject"] = _parse_rdns(cert.get("subject", []))

                # Parse dates — ssl gives them as strings like "Aug  5 00:00:00 2024 GMT"
                date_fmt = "%b %d %H:%M:%S %Y %Z"
                not_before_str = cert.get("notBefore", "")
                not_after_str  = cert.get("notAfter", "")

                if not_before_str:
                    nb = datetime.strptime(not_before_str, date_fmt)
                    result["not_before"] = nb.strftime("%Y-%m-%d")

                if not_after_str:
                    na = datetime.strptime(not_after_str, date_fmt).replace(
                        tzinfo=timezone.utc
                    )
                    result["not_after"] = na.strftime("%Y-%m-%d")
                    result["days_until_expiry"] = _days_until(na)
                    result["expired"] = result["days_until_expiry"] < 0

                # Subject Alternative Names
                san_list = []
                for entry in cert.get("subjectAltName", []):
                    if entry[0] == "DNS":
                        san_list.append(entry[1])
                result["san"] = san_list

                # Self-signed: issuer CN == subject CN
                issuer_cn = result["issuer"].get("commonName", "")
                subject_cn = result["subject"].get("commonName", "")
                result["self_signed"] = bool(
                    issuer_cn and issuer_cn == subject_cn
                )

    except ssl.SSLCertVerificationError as exc:
        result["error"] = f"Certificate verification failed: {exc}"
        log.warning(f"SSL verification error for {domain}: {exc}")
        # Try again without verification to at least collect cert info
        _try_unverified(domain, port, result)

    except (socket.timeout, ConnectionRefusedError, OSError) as exc:
        result["error"] = f"Connection failed: {exc}"
        log.warning(f"SSL connection failed for {domain}:{port}: {exc}")

    return result


def _try_unverified(domain: str, port: int, result: dict):
    """Best-effort cert read without verification (records the insecure fact)."""
    ctx = ssl._create_unverified_context()
    try:
        with socket.create_connection((domain, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                result["issuer"] = _parse_rdns(cert.get("issuer", []))
                result["subject"] = _parse_rdns(cert.get("subject", []))
                result["tls_version"] = ssock.version() or "N/A"
                result["note"] = "Data collected without certificate verification"
    except Exception:
        pass
