"""
Crawl Module — robots.txt & sitemap.xml
────────────────────────────────────────
Fetches and parses robots.txt to surface Disallow/Allow rules and any
sitemap references. Also attempts to fetch sitemap.xml directly and
counts/lists the URLs it contains.
"""

import re
import requests
from urllib.parse import urljoin
from xml.etree import ElementTree as ET

from .logger import get_logger

log = get_logger("crawl")

SITEMAP_NS = "http://www.sitemaps.org/schemas/sitemap/0.9"


def _fetch(url: str, timeout: int) -> requests.Response | None:
    try:
        headers = {
            "User-Agent": (
                "Mozilla/5.0 (compatible; WebRecon/1.0; "
                "+https://github.com/your-handle/webrecon)"
            )
        }
        resp = requests.get(url, timeout=timeout, headers=headers, allow_redirects=True)
        return resp
    except requests.RequestException as exc:
        log.debug(f"Fetch failed for {url}: {exc}")
        return None


def _parse_robots(text: str) -> dict:
    """Extract user-agent blocks, disallow/allow rules, and sitemap lines."""
    agents = {}
    current_agents: list[str] = []
    sitemaps: list[str] = []

    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        if ":" not in line:
            continue

        key, _, val = line.partition(":")
        key = key.strip().lower()
        val = val.strip()

        if key == "user-agent":
            current_agents = [val] if val else []
            for agent in current_agents:
                agents.setdefault(agent, {"allow": [], "disallow": []})
        elif key == "disallow":
            for agent in current_agents:
                if val:
                    agents.setdefault(agent, {"allow": [], "disallow": []})
                    agents[agent]["disallow"].append(val)
        elif key == "allow":
            for agent in current_agents:
                if val:
                    agents.setdefault(agent, {"allow": [], "disallow": []})
                    agents[agent]["allow"].append(val)
        elif key == "sitemap":
            sitemaps.append(val)

    return {"agents": agents, "sitemaps": sitemaps}


def _parse_sitemap(text: str, limit: int = 50) -> dict:
    """Parse sitemap XML and return URL count + first *limit* URLs."""
    try:
        root = ET.fromstring(text)
        # Strip namespace for easier querying
        tag = root.tag
        ns = ""
        if tag.startswith("{"):
            ns = tag[1:tag.index("}")]

        prefix = f"{{{ns}}}" if ns else ""
        urls = [
            loc.text.strip()
            for loc in root.iter(f"{prefix}loc")
            if loc.text
        ]

        return {
            "total_urls": len(urls),
            "sample_urls": urls[:limit],
            "is_index": "sitemapindex" in tag.lower(),
        }
    except ET.ParseError as exc:
        return {"error": f"XML parse error: {exc}"}


def collect_robots_sitemap(base_url: str, timeout: int = 10) -> dict:
    """
    Fetch robots.txt and sitemap.xml for *base_url*.

    Returns a dict with separate "robots" and "sitemap" sub-dicts.
    """
    result = {
        "robots": {
            "url": urljoin(base_url, "/robots.txt"),
            "found": False,
            "raw": "",
            "parsed": {},
        },
        "sitemap": {
            "url": urljoin(base_url, "/sitemap.xml"),
            "found": False,
            "parsed": {},
        },
    }

    # ── robots.txt ────────────────────────────────────────────────────────────
    robots_url = urljoin(base_url, "/robots.txt")
    resp = _fetch(robots_url, timeout)
    if resp and resp.status_code == 200 and resp.text.strip():
        text = resp.text
        result["robots"]["found"] = True
        result["robots"]["raw"] = text[:4000]  # cap for report readability
        result["robots"]["parsed"] = _parse_robots(text)

        # If robots.txt points to a different sitemap, prefer that
        sitemap_refs = result["robots"]["parsed"].get("sitemaps", [])
        if sitemap_refs:
            result["sitemap"]["url"] = sitemap_refs[0]

    # ── sitemap.xml ───────────────────────────────────────────────────────────
    sitemap_url = result["sitemap"]["url"]
    resp = _fetch(sitemap_url, timeout)
    if resp and resp.status_code == 200:
        ctype = resp.headers.get("Content-Type", "")
        if "xml" in ctype or resp.text.strip().startswith("<"):
            result["sitemap"]["found"] = True
            result["sitemap"]["parsed"] = _parse_sitemap(resp.text)

    return result
