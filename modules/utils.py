"""
Shared utilities: target normalisation, banner, safe-get helpers.
"""

import re
from urllib.parse import urlparse


def normalize_target(raw: str) -> dict:
    """
    Accept anything the user might type (bare domain, URL with or without scheme)
    and return a clean dict with both a domain and a base URL.

    Examples
    --------
    "example.com"           → domain="example.com", url="https://example.com"
    "http://example.com"    → domain="example.com", url="http://example.com"
    "https://sub.example.com/path" → domain="sub.example.com", url="https://sub.example.com/path"
    """
    raw = raw.strip().rstrip("/")

    # Add scheme if missing so urlparse works reliably
    if not re.match(r"^https?://", raw, re.IGNORECASE):
        raw = "https://" + raw

    parsed = urlparse(raw)
    domain = parsed.hostname or parsed.netloc  # e.g. "example.com"
    base_url = f"{parsed.scheme}://{parsed.netloc}"  # drop path for header/SSL checks

    return {
        "domain": domain,
        "url": base_url,
        "raw": raw,
    }


def safe_get(d: dict, *keys, default="N/A"):
    """Drill into a nested dict without raising KeyError."""
    for key in keys:
        if not isinstance(d, dict):
            return default
        d = d.get(key, default)
    return d if d not in (None, "", [], {}) else default


def banner():
    art = r"""
  __        __   _     ____                          
  \ \      / /__| |__ |  _ \ ___  ___ ___  _ __    
   \ \ /\ / / _ \ '_ \| |_) / _ \/ __/ _ \| '_ \   
    \ V  V /  __/ |_) |  _ <  __/ (_| (_) | | | |  
     \_/\_/ \___|_.__/|_| \_\___|\___\___/|_| |_|  
                                                     
       Web Reconnaissance Automation Framework       
       ─────────────────────────────────────────    
    """
    print(art)
