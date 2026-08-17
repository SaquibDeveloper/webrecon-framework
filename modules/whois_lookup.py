"""
whois_lookup.py
Pulls registrar, creation/expiry dates, name servers and raw WHOIS data
for a given domain. Returns a dict; never raises — errors are logged.
"""

import logging
import whois

logger = logging.getLogger("webrecon.whois")


def _safe_str(value):
    if value is None:
        return "N/A"
    if isinstance(value, list):
        unique = list(dict.fromkeys(str(v) for v in value if v))
        return ", ".join(unique) if unique else "N/A"
    return str(value)


def fetch(domain: str) -> dict:
    result = {
        "registrar": "N/A",
        "creation_date": "N/A",
        "expiry_date": "N/A",
        "updated_date": "N/A",
        "name_servers": "N/A",
        "status": "N/A",
        "emails": "N/A",
        "org": "N/A",
        "country": "N/A",
        "raw": "",
        "error": None,
    }
    try:
        w = whois.whois(domain)
        result["registrar"] = _safe_str(w.registrar)
        result["creation_date"] = _safe_str(w.creation_date)
        result["expiry_date"] = _safe_str(w.expiration_date)
        result["updated_date"] = _safe_str(w.updated_date)
        result["name_servers"] = _safe_str(w.name_servers)
        result["status"] = _safe_str(w.status)
        result["emails"] = _safe_str(w.emails)
        result["org"] = _safe_str(w.org)
        result["country"] = _safe_str(w.country)
        result["raw"] = w.text or ""
        logger.info("WHOIS lookup succeeded for %s", domain)
    except Exception as exc:
        msg = f"WHOIS lookup failed: {exc}"
        logger.warning(msg)
        result["error"] = msg
    return result
