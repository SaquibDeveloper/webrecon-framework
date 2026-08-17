"""
IP & Geolocation Module
───────────────────────
Resolves the domain to its primary IP address, then looks up basic
geolocation data via the free ip-api.com JSON endpoint (no key required,
rate-limited to 45 req/min on the free tier).

Falls back gracefully if the API is unreachable.
"""

import socket
import requests

from .logger import get_logger

log = get_logger("ip_geo")

GEO_API = "http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,isp,org,as,query"


def _resolve_ip(domain: str) -> str | None:
    try:
        return socket.gethostbyname(domain)
    except socket.gaierror as exc:
        log.warning(f"Could not resolve {domain}: {exc}")
        return None


def collect_ip_geo(domain: str) -> dict:
    """
    Return the primary IP address of *domain* and its geolocation info.

    Keys: ip, country, region, city, isp, org, asn
    """
    ip = _resolve_ip(domain)
    result = {"ip": ip or "Unresolvable"}

    if not ip:
        return result

    try:
        resp = requests.get(GEO_API.format(ip=ip), timeout=6)
        resp.raise_for_status()
        geo = resp.json()

        if geo.get("status") == "success":
            result.update({
                "country":  geo.get("country", "N/A"),
                "region":   geo.get("regionName", "N/A"),
                "city":     geo.get("city", "N/A"),
                "isp":      geo.get("isp", "N/A"),
                "org":      geo.get("org", "N/A"),
                "asn":      geo.get("as", "N/A"),
            })
        else:
            result["geo_error"] = geo.get("message", "API returned failure status")

    except requests.RequestException as exc:
        log.warning(f"Geolocation API unreachable: {exc}")
        result["geo_error"] = str(exc)

    return result
