"""
HTTP Headers Module
───────────────────
Issues a HEAD request (falls back to GET) to the target URL and captures
the full response header set, status code, and redirect chain.

Sensitive headers (Server, X-Powered-By, etc.) are flagged as potential
information-disclosure issues for the security module to consume.
"""

import requests
from requests.exceptions import RequestException

from .logger import get_logger

log = get_logger("http")

# Headers that reveal server internals and should be noted
DISCLOSURE_HEADERS = {
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-AspNetMvc-Version",
    "X-Generator",
    "X-Drupal-Cache",
    "X-WordPress",
    "Via",
    "X-Varnish",
}

# Security headers that should be present
SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
]


def _build_session(timeout: int) -> requests.Session:
    session = requests.Session()
    session.headers.update({
        "User-Agent": (
            "Mozilla/5.0 (compatible; WebRecon/1.0; "
            "+https://github.com/your-handle/webrecon)"
        )
    })
    return session


def collect_http_headers(url: str, timeout: int = 10) -> dict:
    """
    Fetch HTTP response headers from *url*.

    Returns
    -------
    status_code, final_url, redirect_chain, headers (dict),
    disclosure_headers (headers that leak server info),
    security_headers_present (list), security_headers_missing (list)
    """
    session = _build_session(timeout)
    result = {
        "url": url,
        "status_code": None,
        "final_url": url,
        "redirect_chain": [],
        "headers": {},
        "disclosure_headers": {},
        "security_headers_present": [],
        "security_headers_missing": [],
    }

    try:
        # Try HEAD first (cheaper); some servers block it → fall back to GET
        try:
            resp = session.head(url, timeout=timeout, allow_redirects=True)
            if resp.status_code == 405:
                raise requests.exceptions.HTTPError("HEAD not allowed")
        except (requests.exceptions.HTTPError, requests.exceptions.ConnectionError):
            resp = session.get(url, timeout=timeout, allow_redirects=True, stream=True)
            resp.close()

        result["status_code"] = resp.status_code
        result["final_url"] = resp.url

        # Redirect chain
        result["redirect_chain"] = [
            {"url": r.url, "status_code": r.status_code}
            for r in resp.history
        ]

        # All headers (normalised to title-case keys)
        result["headers"] = dict(resp.headers)

        # Flag disclosure headers
        for h in DISCLOSURE_HEADERS:
            val = resp.headers.get(h)
            if val:
                result["disclosure_headers"][h] = val

        # Check security headers
        for h in SECURITY_HEADERS:
            if resp.headers.get(h):
                result["security_headers_present"].append(h)
            else:
                result["security_headers_missing"].append(h)

    except RequestException as exc:
        result["error"] = str(exc)
        log.warning(f"HTTP collection failed for {url}: {exc}")

    return result
