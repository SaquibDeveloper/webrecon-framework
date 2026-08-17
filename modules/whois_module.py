"""
WHOIS Module
────────────
Queries WHOIS data for the target domain using the python-whois library.
Returns a normalised dict; never raises — failures are caught in the caller.
"""

from datetime import datetime
import whois

from .logger import get_logger

log = get_logger("whois")


def _fmt_date(val) -> str:
    """Coerce WHOIS date values (single, list, or None) to an ISO string."""
    if val is None:
        return "N/A"
    if isinstance(val, list):
        val = val[0]
    if isinstance(val, datetime):
        return val.strftime("%Y-%m-%d")
    return str(val)


def collect_whois(domain: str) -> dict:
    """
    Fetch WHOIS record for *domain* and return a cleaned dict.

    Keys returned
    -------------
    registrar, registrant_org, creation_date, expiry_date, updated_date,
    name_servers, status, dnssec, emails, raw_text
    """
    w = whois.whois(domain)

    name_servers = w.name_servers or []
    if isinstance(name_servers, str):
        name_servers = [name_servers]
    name_servers = sorted({ns.lower().rstrip(".") for ns in name_servers if ns})

    status = w.status or []
    if isinstance(status, str):
        status = [status]

    emails = w.emails or []
    if isinstance(emails, str):
        emails = [emails]

    return {
        "registrar":        w.registrar or "N/A",
        "registrant_org":   w.org or w.registrant or "N/A",
        "creation_date":    _fmt_date(w.creation_date),
        "expiry_date":      _fmt_date(w.expiration_date),
        "updated_date":     _fmt_date(w.updated_date),
        "name_servers":     name_servers,
        "status":           status,
        "dnssec":           w.dnssec or "N/A",
        "emails":           emails,
        "raw_text":         str(w.text)[:3000] if w.text else "N/A",
    }
