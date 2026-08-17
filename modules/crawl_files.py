"""
crawl_files.py
Fetches robots.txt and sitemap.xml (or the sitemap listed in robots.txt).
Returns raw content strings; never crashes on 404 or network errors.
"""

import logging
import re
import requests
from requests.exceptions import RequestException

logger = logging.getLogger("webrecon.crawl")

TIMEOUT = 10
UA = "Mozilla/5.0 (compatible; WebReconBot/1.0)"
HEADERS = {"User-Agent": UA}


def _get(url: str) -> tuple[int, str]:
    """Return (status_code, body_text). Body is '' on failure."""
    try:
        r = requests.get(url, headers=HEADERS, timeout=TIMEOUT, verify=False, allow_redirects=True)
        return r.status_code, r.text
    except RequestException as exc:
        logger.warning("GET %s failed: %s", url, exc)
        return 0, ""


def fetch(base_url: str) -> dict:
    """
    base_url should be the scheme+host, e.g. https://example.com
    """
    base_url = base_url.rstrip("/")

    result = {
        "robots_txt": {"status": "N/A", "content": "", "found": False},
        "sitemap_xml": {"status": "N/A", "content": "", "found": False, "url": ""},
        "error": None,
    }

    # --- robots.txt ---
    rb_status, rb_body = _get(f"{base_url}/robots.txt")
    result["robots_txt"]["status"] = rb_status
    if rb_status == 200 and rb_body.strip():
        result["robots_txt"]["found"] = True
        result["robots_txt"]["content"] = rb_body[:4000]  # cap at 4 KB
        logger.info("robots.txt found (%d bytes)", len(rb_body))

        # look for Sitemap: directive
        sm_match = re.search(r"^Sitemap:\s*(\S+)", rb_body, re.MULTILINE | re.IGNORECASE)
        if sm_match:
            result["sitemap_xml"]["url"] = sm_match.group(1)

    # --- sitemap.xml ---
    sitemap_url = result["sitemap_xml"]["url"] or f"{base_url}/sitemap.xml"
    result["sitemap_xml"]["url"] = sitemap_url
    sm_status, sm_body = _get(sitemap_url)
    result["sitemap_xml"]["status"] = sm_status
    if sm_status == 200 and sm_body.strip():
        result["sitemap_xml"]["found"] = True
        result["sitemap_xml"]["content"] = sm_body[:6000]
        logger.info("sitemap.xml found (%d bytes)", len(sm_body))

    return result
