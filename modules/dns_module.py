"""
DNS Module
──────────
Resolves common DNS record types for the target domain using dnspython.
Each record type is attempted independently so a failure on one doesn't
block the rest.
"""

import dns.resolver
import dns.exception

from .logger import get_logger

log = get_logger("dns")

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]


def _query(domain: str, rtype: str, resolver: dns.resolver.Resolver) -> list[str]:
    """Resolve *rtype* for *domain*. Returns empty list on any failure."""
    try:
        answers = resolver.resolve(domain, rtype, lifetime=8)
        results = []
        for rdata in answers:
            if rtype == "MX":
                results.append(f"{rdata.preference} {rdata.exchange}")
            elif rtype == "SOA":
                results.append(
                    f"mname={rdata.mname} rname={rdata.rname} "
                    f"serial={rdata.serial}"
                )
            else:
                results.append(str(rdata))
        return results
    except dns.resolver.NXDOMAIN:
        log.debug(f"DNS NXDOMAIN for {rtype} {domain}")
        return []
    except dns.resolver.NoAnswer:
        return []
    except dns.exception.DNSException as exc:
        log.debug(f"DNS error ({rtype} {domain}): {exc}")
        return []


def collect_dns(domain: str) -> dict:
    """
    Collect all common DNS record types for *domain*.

    Returns a dict mapping record type → list of string values.
    Also resolves www. prefix separately for comparison.
    """
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 10

    records = {}
    for rtype in RECORD_TYPES:
        records[rtype] = _query(domain, rtype, resolver)
        # Also check www subdomain for A records
        if rtype == "A":
            www_records = _query(f"www.{domain}", rtype, resolver)
            if www_records:
                records["A_www"] = www_records

    return records
