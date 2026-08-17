"""
Module: robots_sitemap
Responsibility: Fetch robots.txt and sitemap.xml from the target.
Returns raw content (truncated for report readability) plus metadata.
"""

import requests
import logging

log  = logging.getLogger("webrecon.crawl")
HDRS = {"User-Agent": "Mozilla/5.0 (compatible; WebRecon/1.0)"}
MAX_CHARS = 3000   # cap content to keep reports readable


def _get(url: str) -> tuple[int, str]:
    try:
        r = requests.get(url, timeout=8, headers=HDRS, verify=False)
        return r.status_code, r.text[:MAX_CHARS]
    except Exception as exc:
        return 0, str(exc)


def collect_robots(base_url: str) -> dict:
    status, content = _get(f"{base_url}/robots.txt")
    found = status == 200 and ("Disallow" in content or "User-agent" in content)

    disallowed = []
    sitemaps   = []
    if found:
        for line in content.splitlines():
            l = line.strip()
            if l.lower().startswith("disallow:") and l[9:].strip():
                disallowed.append(l[9:].strip())
            if l.lower().startswith("sitemap:"):
                sitemaps.append(l[8:].strip())

    return {
        "found":      found,
        "status":     status,
        "content":    content if found else "",
        "disallowed": disallowed[:30],
        "sitemaps":   sitemaps,
    }


def collect_sitemap(base_url: str) -> dict:
    for path in ["/sitemap.xml", "/sitemap_index.xml", "/sitemap/"]:
        status, content = _get(f"{base_url}{path}")
        if status == 200 and ("<url" in content or "<sitemap" in content):
            url_count = content.count("<url>") + content.count("<sitemap>")
            return {
                "found":     True,
                "path":      path,
                "status":    status,
                "url_count": url_count,
                "content":   content,
            }

    return {"found": False, "path": None, "status": 0, "url_count": 0, "content": ""}
