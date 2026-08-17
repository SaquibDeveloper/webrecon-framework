"""
dns_enum.py
Enumerates A, AAAA, MX, NS, TXT, CNAME, SOA records for a domain.
Uses dnspython; falls back gracefully on NXDOMAIN or timeout.
"""

import logging
import dns.resolver
import dns.exception

logger = logging.getLogger("webrecon.dns")

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]


def _query(domain: str, rtype: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(domain, rtype, lifetime=8)
        results = []
        for rdata in answers:
            results.append(rdata.to_text())
        return results
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return []
    except dns.exception.Timeout:
        logger.warning("DNS timeout querying %s %s", rtype, domain)
        return ["(timeout)"]
    except Exception as exc:
        logger.warning("DNS %s query failed for %s: %s", rtype, domain, exc)
        return []


def fetch(domain: str) -> dict:
    """Return a dict keyed by record type, values are lists of strings."""
    records = {}
    errors = []

    for rtype in RECORD_TYPES:
        res = _query(domain, rtype)
        records[rtype] = res

    logger.info("DNS enumeration complete for %s", domain)
    return {"records": records, "error": None if not errors else "; ".join(errors)}
