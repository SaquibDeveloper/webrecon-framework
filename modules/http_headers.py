"""
http_headers.py
Sends a HEAD (falling back to GET) request and captures the response
headers. Keeps a copy of the raw header dict for the security analyser.
"""

import logging
import requests
from requests.exceptions import RequestException

logger = logging.getLogger("webrecon.headers")

TIMEOUT = 10
UA = "Mozilla/5.0 (compatible; WebReconBot/1.0)"


def fetch(url: str) -> dict:
    """
    Returns:
        status_code  – int or "N/A"
        headers      – dict of header name -> value
        final_url    – URL after any redirects
        error        – None or error string
    """
    result = {
        "status_code": "N/A",
        "headers": {},
        "final_url": url,
        "error": None,
    }

    session = requests.Session()
    session.headers.update({"User-Agent": UA})

    for method in ("HEAD", "GET"):
        try:
            resp = session.request(method, url, timeout=TIMEOUT, allow_redirects=True, verify=False)
            result["status_code"] = resp.status_code
            result["headers"] = dict(resp.headers)
            result["final_url"] = resp.url
            logger.info("%s %s -> %s", method, url, resp.status_code)
            return result
        except RequestException as exc:
            logger.warning("%s request to %s failed: %s", method, url, exc)
            result["error"] = str(exc)

    return result
