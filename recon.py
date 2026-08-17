#!/usr/bin/env python3
"""
recon.py — WebRecon Framework entry point
=========================================
Usage:
    python recon.py example.com
    python recon.py https://example.com
    python recon.py example.com --output reports/myreport.html
    python recon.py example.com --verbose
"""

import argparse
import logging
import sys
import re
import os
import datetime
from urllib.parse import urlparse

# ── Module imports ────────────────────────────────────────────────────────────
sys.path.insert(0, os.path.dirname(__file__))
from modules import whois_lookup, dns_enum, ip_geo, http_headers, ssl_info, crawl_files, security_check, report_gen

# ── Logging setup ─────────────────────────────────────────────────────────────
def configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    fmt   = "%(asctime)s [%(levelname)s] %(name)s — %(message)s"
    datefmt = "%H:%M:%S"
    logging.basicConfig(level=level, format=fmt, datefmt=datefmt)
    # Silence noisy third-party loggers
    for lib in ("urllib3", "requests", "chardet"):
        logging.getLogger(lib).setLevel(logging.WARNING)

logger = logging.getLogger("webrecon.main")


# ── Helpers ───────────────────────────────────────────────────────────────────
def normalise_target(raw: str) -> tuple[str, str, str]:
    """
    Return (domain, base_url, display_target).
    Accepts bare domains or full URLs.
    """
    raw = raw.strip()
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw

    parsed = urlparse(raw)
    domain   = parsed.netloc or parsed.path
    domain   = domain.split(":")[0]          # strip port if present
    base_url = f"{parsed.scheme}://{parsed.netloc or domain}"
    return domain, base_url, domain


def banner(domain: str) -> None:
    line = "─" * 58
    print(f"\n  {line}")
    print(f"  WebRecon Framework  ·  target: {domain}")
    print(f"  {line}\n")


def step(label: str, index: int, total: int) -> None:
    bar = "█" * index + "░" * (total - index)
    print(f"  [{bar}] {index}/{total}  {label} ...", flush=True)


# ── Main ──────────────────────────────────────────────────────────────────────
def run(target_raw: str, output_path: str, verbose: bool) -> None:
    configure_logging(verbose)
    domain, base_url, display = normalise_target(target_raw)
    banner(domain)

    STEPS = [
        "WHOIS Lookup",
        "DNS Enumeration",
        "IP & Geolocation",
        "HTTP Headers",
        "SSL/TLS Certificate",
        "Crawl Files (robots/sitemap)",
        "Security Analysis",
        "Report Generation",
    ]
    N = len(STEPS)

    # 1 — WHOIS
    step(STEPS[0], 1, N)
    whois_data = whois_lookup.fetch(domain)

    # 2 — DNS
    step(STEPS[1], 2, N)
    dns_data = dns_enum.fetch(domain)

    # 3 — IP / Geo
    step(STEPS[2], 3, N)
    geo_data = ip_geo.fetch(domain)

    # 4 — HTTP headers
    step(STEPS[3], 4, N)
    http_data = http_headers.fetch(base_url)

    # 5 — SSL
    step(STEPS[4], 5, N)
    ssl_data = ssl_info.fetch(domain)

    # 6 — robots / sitemap
    step(STEPS[5], 6, N)
    crawl_data = crawl_files.fetch(base_url)

    # 7 — Security analysis (depends on http_data)
    step(STEPS[6], 7, N)
    sec_data = security_check.analyse(http_data.get("headers", {}))

    # 8 — Report
    step(STEPS[7], 8, N)
    if not output_path:
        ts = datetime.datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        safe_domain = re.sub(r"[^\w\-]", "_", domain)
        output_path = os.path.join("reports", f"recon_{safe_domain}_{ts}.html")

    payload = {
        "target":   display,
        "whois":    whois_data,
        "dns":      dns_data,
        "ip_geo":   geo_data,
        "http":     http_data,
        "ssl":      ssl_data,
        "crawl":    crawl_data,
        "security": sec_data,
    }
    report_gen.generate(payload, output_path)

    print(f"\n  ✓ Done!  Report saved → {output_path}\n")
    logger.info("WebRecon completed for %s", domain)


# ── CLI ───────────────────────────────────────────────────────────────────────
def main() -> None:
    parser = argparse.ArgumentParser(
        prog="recon",
        description="WebRecon — Passive web reconnaissance framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python recon.py example.com
  python recon.py https://testphp.vulnweb.com
  python recon.py example.com --output /tmp/report.html
  python recon.py example.com --verbose
        """,
    )
    parser.add_argument("target", help="Domain or URL to recon (e.g. example.com)")
    parser.add_argument("--output", "-o", default="", help="Output file path (default: auto-named in reports/)")
    parser.add_argument("--verbose", "-v", action="store_true", help="Enable debug logging")
    args = parser.parse_args()

    try:
        run(args.target, args.output, args.verbose)
    except KeyboardInterrupt:
        print("\n  Interrupted.\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
