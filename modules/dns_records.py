"""
Module: dns_records
Responsibility: Query DNS for A, AAAA, MX, NS, TXT, CNAME records.
Uses dnspython for reliable resolver behaviour.
"""

import dns.resolver
import logging

log = logging.getLogger("webrecon.dns")

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]


def _query(hostname: str, rtype: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(hostname, rtype, lifetime=6)
        if rtype == "MX":
            return [f"{r.preference} {r.exchange.to_text().rstrip('.')}" for r in answers]
        return [r.to_text().strip('"') for r in answers]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
        return []
    except Exception as exc:
        log.debug(f"DNS {rtype} query failed for {hostname}: {exc}")
        return []


def collect_dns(hostname: str) -> dict:
    records = {}
    for rtype in RECORD_TYPES:
        records[rtype] = _query(hostname, rtype)

    # Also try www subdomain for A records if bare domain has none
    if not records["A"]:
        records["A_www"] = _query(f"www.{hostname}", "A")

    return records
