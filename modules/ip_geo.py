"""
ip_geo.py
Resolves the primary A record of a domain to an IPv4 address,
then fetches basic geolocation via ip-api.com (free, no key needed).
"""

import logging
import socket
import requests

logger = logging.getLogger("webrecon.ipgeo")

GEO_URL = "http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,query"
TIMEOUT = 8


def fetch(domain: str) -> dict:
    result = {
        "ip": "N/A",
        "country": "N/A",
        "region": "N/A",
        "city": "N/A",
        "isp": "N/A",
        "org": "N/A",
        "asn": "N/A",
        "error": None,
    }

    # Resolve IP
    try:
        ip = socket.gethostbyname(domain)
        result["ip"] = ip
        logger.info("Resolved %s -> %s", domain, ip)
    except socket.gaierror as exc:
        result["error"] = f"DNS resolution failed: {exc}"
        logger.warning(result["error"])
        return result

    # Geolocation
    try:
        resp = requests.get(GEO_URL.format(ip=ip), timeout=TIMEOUT)
        data = resp.json()
        if data.get("status") == "success":
            result["country"] = data.get("country", "N/A")
            result["region"] = data.get("regionName", "N/A")
            result["city"] = data.get("city", "N/A")
            result["isp"] = data.get("isp", "N/A")
            result["org"] = data.get("org", "N/A")
            result["asn"] = data.get("as", "N/A")
        else:
            result["error"] = "Geolocation API returned non-success status"
    except Exception as exc:
        msg = f"Geolocation request failed: {exc}"
        logger.warning(msg)
        result["error"] = msg

    return result
