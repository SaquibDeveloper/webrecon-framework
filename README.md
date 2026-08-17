# WebRecon — Passive Web Reconnaissance Framework

A modular, command-line recon tool that collects publicly available data about a target domain and compiles it into a professional HTML report. Built for penetration testers, security students, and red teamers who want one tool that does it all — cleanly.

---

## Quick Start

```bash
# Install dependencies
pip install python-whois dnspython requests pyOpenSSL cryptography jinja2

# Run against any domain you're authorised to test
python recon.py example.com

# Full URL also works
python recon.py https://testphp.vulnweb.com

# Custom output path
python recon.py example.com --output /tmp/report.html

# Verbose / debug mode
python recon.py example.com --verbose
```

The report is saved to `reports/recon_<domain>_<timestamp>.html` by default. Open it in any browser.

---

## What It Collects

| Module | File | Data |
|---|---|---|
| WHOIS | `modules/whois_lookup.py` | Registrar, creation/expiry dates, name servers, registrant org |
| DNS | `modules/dns_enum.py` | A, AAAA, MX, NS, TXT, CNAME, SOA records |
| IP & Geo | `modules/ip_geo.py` | Resolved IPv4, country, city, ISP, ASN |
| HTTP Headers | `modules/http_headers.py` | Full response header dump, status code, redirects |
| SSL/TLS | `modules/ssl_info.py` | Certificate issuer, validity window, SANs, expiry countdown |
| Crawl Files | `modules/crawl_files.py` | robots.txt content, sitemap.xml location and content |
| Security Check | `modules/security_check.py` | Missing/present security headers, server banners, posture score |
| Report | `modules/report_gen.py` | Renders all data into a self-contained HTML file |

---

## Project Structure

```
webrecon/
├── recon.py               ← Entry point / orchestrator
├── README.md
├── modules/
│   ├── __init__.py
│   ├── whois_lookup.py    ← WHOIS data
│   ├── dns_enum.py        ← DNS record enumeration
│   ├── ip_geo.py          ← IP resolution + geolocation
│   ├── http_headers.py    ← HTTP response headers
│   ├── ssl_info.py        ← TLS certificate details
│   ├── crawl_files.py     ← robots.txt + sitemap.xml
│   ├── security_check.py  ← Header analysis + scoring
│   └── report_gen.py      ← HTML report renderer
└── reports/               ← Generated reports land here
```

---

## Dependencies

| Library | Purpose |
|---|---|
| `python-whois` | WHOIS lookups |
| `dnspython` | DNS record queries |
| `requests` | HTTP requests (headers, crawl files) |
| `cryptography` / `pyOpenSSL` | SSL certificate parsing (stdlib `ssl` used by default) |
| `jinja2` | HTML report templating |

All dependencies are installable via pip. No API keys required. The geolocation module uses [ip-api.com](https://ip-api.com) (free, no key needed, rate-limited to 45 req/min).

---

## Architecture Notes

**One module, one responsibility.** Each file in `modules/` does exactly one thing and returns a plain dict. The orchestrator (`recon.py`) calls them in sequence, collects results, and passes everything to the report generator. This means:

- Any module can fail without killing the run — errors are captured in each dict's `error` key and surfaced in the report.
- Modules are independently testable. You can `import modules.ssl_info; print(ssl_info.fetch("example.com"))` without touching anything else.
- Adding a new data source means adding one new file and two lines in `recon.py`. Nothing else changes.

**Why HTML over Markdown/PDF?** A single self-contained HTML file is universally openable, looks professional without a PDF viewer, and lets the template embed all styling inline — no external assets means the report is fully portable.

**Error handling philosophy:** Every `fetch()` function wraps its logic in try/except and returns a dict with an `error` key set to `None` on success or a message on failure. The report template checks for errors and renders a graceful fallback instead of crashing. The tool is designed to always produce a report, even if half the modules time out.

---

## Limitations

- **WHOIS privacy shields** — Many modern registrars proxy WHOIS data. You may see redacted registrant info for `.com`/`.net` domains.
- **Geolocation accuracy** — ip-api.com gives city-level accuracy which varies by ISP. Not precise enough for physical attribution.
- **Rate limiting** — Running recon against many targets in quick succession may trigger rate limits on ip-api.com or DNS resolvers. The tool does not implement throttling.
- **Active scanning is out of scope** — This tool does passive recon only. It makes no port scans, no directory brute-forcing, no exploit attempts. It only reads publicly available data.
- **robots.txt/sitemap access** — Some servers block automated User-Agents. The tool sends a browser-like UA string but cannot work around IP-level blocks.
- **IPv6** — IP geolocation is done on the primary A (IPv4) record only. AAAA records are enumerated but not geolocated.

---

## Legal Notice

Only use this tool against domains you own or have explicit written permission to test. Passive recon is generally legal, but laws vary by jurisdiction. The author assumes no responsibility for misuse.
