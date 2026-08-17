"""
Module: html_report
Responsibility: Accept the collected results dict and write a polished,
self-contained HTML reconnaissance report to disk.
"""

import os
import json
import html
import logging
from datetime import datetime

log = logging.getLogger("webrecon.report")


def _e(text) -> str:
    """HTML-escape any value."""
    return html.escape(str(text) if text is not None else "")


def _badge(severity: str) -> str:
    colours = {
        "HIGH":   ("#c0392b", "#fdf2f2"),
        "MEDIUM": ("#d68910", "#fefdf0"),
        "LOW":    ("#1a5276", "#eaf4fb"),
        "INFO":   ("#555",    "#f5f5f5"),
    }
    fg, bg = colours.get(severity, ("#555", "#eee"))
    return (
        f'<span style="background:{bg};color:{fg};padding:2px 9px;'
        f'border-radius:12px;font-size:0.75rem;font-weight:600;'
        f'letter-spacing:0.04em;">{_e(severity)}</span>'
    )


def _kv(label: str, value, mono=False) -> str:
    val_html = f'<code>{_e(value)}</code>' if mono else f'<span>{_e(value)}</span>'
    return f'<div class="kv"><span class="kv-label">{_e(label)}</span>{val_html}</div>'


def _section(title: str, icon: str, body: str, anchor: str = "") -> str:
    anchor_attr = f' id="{anchor}"' if anchor else ""
    return f"""
<section class="card"{anchor_attr}>
  <div class="card-header">
    <span class="card-icon">{icon}</span>
    <h2>{_e(title)}</h2>
  </div>
  <div class="card-body">
    {body}
  </div>
</section>"""


# ── Section builders ──────────────────────────────────────────────────────────

def _build_whois(data: dict) -> str:
    if "error" in data:
        return f'<p class="err">Collection failed: {_e(data["error"])}</p>'
    ns = "<br>".join(_e(n) for n in data.get("name_servers", [])) or "N/A"
    emails = ", ".join(_e(e) for e in data.get("emails", [])) or "N/A"
    rows = [
        ("Domain", data.get("domain_name")),
        ("Registrar", data.get("registrar")),
        ("Organisation", data.get("org")),
        ("Country", data.get("country")),
        ("Created", data.get("creation_date")),
        ("Expires", data.get("expiry_date")),
        ("Last Updated", data.get("updated_date")),
        ("Status", data.get("status")),
        ("Registrant Emails", emails),
    ]
    html_out = "".join(_kv(k, v) for k, v in rows)
    html_out += f'<div class="kv"><span class="kv-label">Name Servers</span><span style="line-height:1.8">{ns}</span></div>'
    return html_out


def _build_dns(data: dict) -> str:
    if "error" in data:
        return f'<p class="err">Collection failed: {_e(data["error"])}</p>'
    out = ""
    for rtype in ["A", "A_www", "AAAA", "MX", "NS", "TXT", "CNAME"]:
        records = data.get(rtype, [])
        if not records:
            continue
        label = rtype.replace("_www", " (www)")
        vals  = "<br>".join(f'<code>{_e(r)}</code>' for r in records)
        out  += f'<div class="kv"><span class="kv-label">{label}</span><span style="line-height:2">{vals}</span></div>'
    return out or "<p>No DNS records collected.</p>"


def _build_ipgeo(data: dict) -> str:
    if "error" in data:
        return f'<p class="err">Collection failed: {_e(data["error"])}</p>'
    rows = [
        ("IP Address", data.get("ip")),
        ("Country",    data.get("country")),
        ("Region",     data.get("region")),
        ("City",       data.get("city")),
        ("ISP",        data.get("isp")),
        ("Organisation", data.get("org")),
        ("ASN",        data.get("as")),
    ]
    return "".join(_kv(k, v) for k, v in rows if v and v != "N/A")


def _build_headers(data: dict) -> str:
    if "error" in data:
        return f'<p class="err">Collection failed: {_e(data["error"])}</p>'
    rows = [
        ("Status Code", data.get("status_code")),
        ("Final URL",   data.get("final_url")),
        ("Response Time", f'{data.get("elapsed_ms", "N/A")} ms'),
    ]
    if data.get("redirect_history"):
        rows.append(("Redirect Chain", " → ".join(_e(u) for u in data["redirect_history"])))

    out = "".join(_kv(k, v) for k, v in rows)
    out += "<br><h3 style='margin:0 0 8px;font-size:0.9rem;color:#555;font-weight:600'>All Response Headers</h3>"
    out += '<div class="header-table">'
    for k, v in sorted(data.get("headers", {}).items()):
        out += f'<div class="hrow"><span class="hkey">{_e(k)}</span><span class="hval">{_e(v)}</span></div>'
    out += "</div>"
    return out


def _build_ssl(data: dict) -> str:
    if "error" in data:
        return f'<p class="err">Collection failed: {_e(data["error"])}</p>'

    days = data.get("days_remaining", 0)
    day_color = "#c0392b" if days < 0 else ("#d68910" if days <= 30 else "#1e8449")
    day_label = f'<span style="color:{day_color};font-weight:600">{days} days</span>'

    subj = data.get("subject", {})
    issr = data.get("issuer", {})

    rows = [
        ("Common Name",      subj.get("commonName", "N/A")),
        ("Organisation",     subj.get("organizationName", "N/A")),
        ("Issued By",        issr.get("organizationName", "N/A")),
        ("Issuer CN",        issr.get("commonName", "N/A")),
        ("Valid From",       data.get("not_before")),
        ("Valid Until",      data.get("not_after")),
        ("TLS Version",      data.get("tls_version")),
        ("Serial Number",    data.get("serial_number")),
        ("Verification",     "✓ Passed" if data.get("verification_ok") else "✗ Failed"),
    ]
    out = "".join(_kv(k, v) for k, v in rows)
    out += f'<div class="kv"><span class="kv-label">Days Remaining</span>{day_label}</div>'

    sans = data.get("san", [])
    if sans:
        san_html = " &nbsp;·&nbsp; ".join(f'<code>{_e(s)}</code>' for s in sans[:20])
        out += f'<div class="kv"><span class="kv-label">SANs ({len(sans)})</span><span style="line-height:2">{san_html}</span></div>'
    return out


def _build_robots(data: dict) -> str:
    if "error" in data:
        return f'<p class="err">Collection failed: {_e(data["error"])}</p>'
    if not data.get("found"):
        return '<p class="muted">robots.txt not found or returned a non-200 status.</p>'

    out = _kv("Status", data.get("status"))
    disallowed = data.get("disallowed", [])
    if disallowed:
        out += f'<div class="kv"><span class="kv-label">Disallowed Paths ({len(disallowed)})</span>'
        out += '<span>' + "<br>".join(f'<code>{_e(p)}</code>' for p in disallowed) + '</span></div>'
    sitemaps = data.get("sitemaps", [])
    if sitemaps:
        out += '<div class="kv"><span class="kv-label">Sitemaps Referenced</span>'
        out += '<span>' + "<br>".join(f'<code>{_e(s)}</code>' for s in sitemaps) + '</span></div>'

    out += f'<details style="margin-top:12px"><summary style="cursor:pointer;color:#555;font-size:0.85rem">Raw robots.txt</summary><pre class="raw-block">{_e(data.get("content",""))}</pre></details>'
    return out


def _build_sitemap(data: dict) -> str:
    if "error" in data:
        return f'<p class="err">Collection failed: {_e(data["error"])}</p>'
    if not data.get("found"):
        return '<p class="muted">sitemap.xml was not found at common paths.</p>'
    out = _kv("Path", data.get("path"))
    out += _kv("Status", data.get("status"))
    out += _kv("URL Entries Found", data.get("url_count"))
    out += f'<details style="margin-top:12px"><summary style="cursor:pointer;color:#555;font-size:0.85rem">Raw sitemap content</summary><pre class="raw-block">{_e(data.get("content",""))}</pre></details>'
    return out


def _build_security(data: dict) -> str:
    if "error" in data:
        return f'<p class="err">Collection failed: {_e(data["error"])}</p>'

    score  = data.get("score", 0)
    grade  = data.get("grade", "?")
    counts = data.get("counts", {})
    observations = data.get("observations", [])

    grade_color = {
        "A": "#1e8449", "B": "#1a5276",
        "C": "#d68910", "D": "#c0392b", "F": "#7b241c"
    }.get(grade, "#555")

    out = f"""
<div class="score-row">
  <div class="score-circle" style="border-color:{grade_color};color:{grade_color}">
    <span class="grade">{_e(grade)}</span>
    <span class="score-num">{score}/100</span>
  </div>
  <div class="score-counts">
    <div class="sc-item high">HIGH <strong>{counts.get('HIGH',0)}</strong></div>
    <div class="sc-item medium">MEDIUM <strong>{counts.get('MEDIUM',0)}</strong></div>
    <div class="sc-item low">LOW <strong>{counts.get('LOW',0)}</strong></div>
  </div>
</div>"""

    if not observations:
        out += '<p style="color:#1e8449;margin-top:16px">&#10003; No security issues detected.</p>'
        return out

    out += '<div class="obs-list">'
    for obs in observations:
        sev = obs.get("severity", "INFO")
        out += f"""
<div class="obs-item obs-{sev.lower()}">
  <div class="obs-header">
    {_badge(sev)}
    <strong>{_e(obs.get('title',''))}</strong>
  </div>
  <p class="obs-detail">{_e(obs.get('detail',''))}</p>
  <p class="obs-rec"><strong>Recommendation:</strong> {_e(obs.get('recommendation',''))}</p>
</div>"""
    out += "</div>"
    return out


# ── TOC ───────────────────────────────────────────────────────────────────────

TOC_ITEMS = [
    ("whois",    "WHOIS Information"),
    ("dns",      "DNS Records"),
    ("ipgeo",    "IP & Geolocation"),
    ("headers",  "HTTP Headers"),
    ("ssl",      "SSL/TLS Certificate"),
    ("robots",   "robots.txt"),
    ("sitemap",  "sitemap.xml"),
    ("security", "Security Observations"),
]


# ── Main generator ────────────────────────────────────────────────────────────

def generate_html_report(results: dict, output_dir: str = "output") -> str:
    os.makedirs(output_dir, exist_ok=True)

    meta    = results.get("meta", {})
    target  = meta.get("target", "unknown")
    ts      = meta.get("scan_time", datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"))
    sec     = results.get("Security Observations", {})
    grade   = sec.get("grade", "?")
    score   = sec.get("score", "?")

    toc_html = "".join(
        f'<li><a href="#{anchor}">{_e(label)}</a></li>'
        for anchor, label in TOC_ITEMS
    )

    sections_html = (
        _section("WHOIS Information",       "🔎", _build_whois(   results.get("WHOIS Information",     {})), "whois")  +
        _section("DNS Records",             "📡", _build_dns(     results.get("DNS Records",            {})), "dns")    +
        _section("IP & Geolocation",        "🌍", _build_ipgeo(   results.get("IP & Geolocation",       {})), "ipgeo")  +
        _section("HTTP Response Headers",   "📋", _build_headers( results.get("HTTP Response Headers",  {})), "headers")+
        _section("SSL/TLS Certificate",     "🔒", _build_ssl(     results.get("SSL/TLS Certificate",    {})), "ssl")    +
        _section("robots.txt",              "🤖", _build_robots(  results.get("robots.txt",             {})), "robots") +
        _section("sitemap.xml",             "🗺️", _build_sitemap( results.get("sitemap.xml",            {})), "sitemap")+
        _section("Security Observations",   "🛡️", _build_security(sec),                                      "security")
    )

    grade_color = {
        "A": "#1e8449", "B": "#1a5276",
        "C": "#d68910", "D": "#c0392b", "F": "#7b241c"
    }.get(grade, "#888")

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Recon Report — {_e(target)}</title>
<style>
  :root {{
    --bg:      #f4f6f8;
    --card-bg: #ffffff;
    --border:  #e0e4ea;
    --text:    #1a1f2e;
    --muted:   #6b7280;
    --accent:  #2c3e91;
    --radius:  10px;
    --shadow:  0 2px 8px rgba(0,0,0,0.07);
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.6;
    font-size: 14px;
  }}

  /* ── Top bar ── */
  .topbar {{
    background: linear-gradient(135deg, #1a2060 0%, #2c3e91 60%, #1a6080 100%);
    color: #fff; padding: 36px 40px 30px;
  }}
  .topbar h1 {{ font-size: 1.55rem; font-weight: 700; letter-spacing: -0.02em; }}
  .topbar .sub {{ opacity: 0.75; font-size: 0.9rem; margin-top: 4px; }}
  .topbar .meta-row {{
    display: flex; gap: 24px; flex-wrap: wrap; margin-top: 18px;
    font-size: 0.83rem; opacity: 0.85;
  }}
  .meta-row span {{ display: flex; align-items: center; gap: 6px; }}

  /* ── Layout ── */
  .layout {{ display: flex; gap: 24px; max-width: 1200px; margin: 28px auto; padding: 0 24px 48px; }}

  /* ── Sidebar ── */
  .sidebar {{
    width: 210px; flex-shrink: 0;
  }}
  .sidebar-card {{
    background: var(--card-bg); border: 1px solid var(--border);
    border-radius: var(--radius); padding: 18px; position: sticky; top: 20px;
    box-shadow: var(--shadow);
  }}
  .sidebar-card h3 {{ font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); margin-bottom: 12px; }}
  .sidebar-card ul {{ list-style: none; }}
  .sidebar-card li {{ margin-bottom: 2px; }}
  .sidebar-card a {{
    text-decoration: none; color: var(--text); font-size: 0.85rem;
    display: block; padding: 5px 8px; border-radius: 6px; transition: background 0.15s;
  }}
  .sidebar-card a:hover {{ background: #eef0f8; color: var(--accent); }}

  .score-widget {{
    margin-top: 16px; padding-top: 16px; border-top: 1px solid var(--border);
    text-align: center;
  }}
  .score-widget .lbl {{ font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.07em; color: var(--muted); margin-bottom: 8px; }}
  .sw-grade {{
    font-size: 2.8rem; font-weight: 800; line-height: 1;
    color: {grade_color};
  }}
  .sw-score {{ font-size: 0.8rem; color: var(--muted); margin-top: 2px; }}

  /* ── Main content ── */
  .main {{ flex: 1; min-width: 0; }}

  .card {{
    background: var(--card-bg); border: 1px solid var(--border);
    border-radius: var(--radius); margin-bottom: 20px;
    box-shadow: var(--shadow); overflow: hidden;
  }}
  .card-header {{
    display: flex; align-items: center; gap: 10px;
    padding: 14px 20px; border-bottom: 1px solid var(--border);
    background: #fafbfd;
  }}
  .card-icon {{ font-size: 1.1rem; }}
  .card-header h2 {{ font-size: 0.97rem; font-weight: 600; color: var(--text); }}
  .card-body {{ padding: 18px 20px; }}

  /* ── Key-value pairs ── */
  .kv {{
    display: flex; gap: 12px; padding: 7px 0;
    border-bottom: 1px solid #f0f2f5;
    flex-wrap: wrap;
  }}
  .kv:last-child {{ border-bottom: none; }}
  .kv-label {{
    min-width: 150px; color: var(--muted);
    font-size: 0.82rem; font-weight: 500; flex-shrink: 0;
  }}
  .kv code {{
    font-family: "SFMono-Regular", Consolas, monospace;
    font-size: 0.82rem; background: #f0f2f6; padding: 1px 5px; border-radius: 4px;
  }}

  /* ── Header table ── */
  .header-table {{ margin-top: 4px; }}
  .hrow {{
    display: flex; gap: 12px; padding: 5px 0;
    border-bottom: 1px solid #f4f4f4; font-size: 0.82rem; flex-wrap: wrap;
  }}
  .hkey {{ min-width: 200px; color: var(--accent); font-weight: 500; flex-shrink: 0; }}
  .hval {{ color: #374151; word-break: break-all; }}

  /* ── Security score ── */
  .score-row {{ display: flex; align-items: center; gap: 24px; margin-bottom: 20px; flex-wrap: wrap; }}
  .score-circle {{
    width: 90px; height: 90px; border-radius: 50%;
    border: 4px solid; display: flex; flex-direction: column;
    align-items: center; justify-content: center;
    flex-shrink: 0;
  }}
  .grade {{ font-size: 2.2rem; font-weight: 800; line-height: 1; }}
  .score-num {{ font-size: 0.7rem; color: var(--muted); }}
  .score-counts {{ display: flex; gap: 10px; flex-wrap: wrap; }}
  .sc-item {{
    padding: 8px 14px; border-radius: 8px; font-size: 0.8rem;
    display: flex; flex-direction: column; align-items: center;
    gap: 2px; min-width: 64px;
  }}
  .sc-item strong {{ font-size: 1.3rem; }}
  .sc-item.high   {{ background:#fdf2f2; color:#c0392b; }}
  .sc-item.medium {{ background:#fefdf0; color:#d68910; }}
  .sc-item.low    {{ background:#eaf4fb; color:#1a5276; }}

  /* ── Observations ── */
  .obs-list {{ display: flex; flex-direction: column; gap: 12px; }}
  .obs-item {{
    border-radius: 8px; padding: 14px 16px;
    border-left: 4px solid;
  }}
  .obs-high   {{ background:#fdf6f6; border-color:#c0392b; }}
  .obs-medium {{ background:#fefef5; border-color:#d68910; }}
  .obs-low    {{ background:#f0f8ff; border-color:#1a5276; }}
  .obs-info   {{ background:#f9f9f9; border-color:#888; }}
  .obs-header {{ display: flex; align-items: center; gap: 10px; margin-bottom: 6px; }}
  .obs-detail {{ font-size: 0.85rem; color: #555; margin: 4px 0; }}
  .obs-rec    {{ font-size: 0.83rem; color: #374151; margin-top: 6px; }}

  .raw-block {{
    font-family: monospace; font-size: 0.78rem; background: #f7f8fa;
    border: 1px solid var(--border); border-radius: 6px;
    padding: 12px; margin-top: 8px; overflow-x: auto;
    white-space: pre-wrap; word-break: break-all;
    max-height: 300px; overflow-y: auto;
  }}

  .err   {{ color: #c0392b; font-size: 0.87rem; }}
  .muted {{ color: var(--muted); font-size: 0.87rem; }}

  /* ── Footer ── */
  footer {{
    text-align: center; color: var(--muted); font-size: 0.78rem;
    padding: 20px 24px 36px;
  }}

  @media (max-width: 720px) {{
    .layout {{ flex-direction: column; }}
    .sidebar {{ width: 100%; }}
    .sidebar-card {{ position: static; }}
  }}
</style>
</head>
<body>

<div class="topbar">
  <h1>Reconnaissance Report</h1>
  <p class="sub">Passive OSINT &amp; Surface Analysis</p>
  <div class="meta-row">
    <span>🎯 <strong>{_e(target)}</strong></span>
    <span>🕐 {_e(ts)}</span>
    <span>⚙️ WebRecon Framework v1.0</span>
  </div>
</div>

<div class="layout">

  <aside class="sidebar">
    <div class="sidebar-card">
      <h3>Sections</h3>
      <ul>{toc_html}</ul>

      <div class="score-widget">
        <div class="lbl">Security Grade</div>
        <div class="sw-grade">{_e(grade)}</div>
        <div class="sw-score">{score} / 100</div>
      </div>
    </div>
  </aside>

  <main class="main">
    {sections_html}
  </main>

</div>

<footer>
  Generated by <strong>WebRecon</strong> &nbsp;·&nbsp; {_e(ts)} &nbsp;·&nbsp;
  Data collected via passive, publicly available sources only.
  This report is intended for authorised security assessment purposes.
</footer>

</body>
</html>"""

    safe_name = target.replace(".", "_").replace(":", "_")
    filename  = f"recon_{safe_name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    path      = os.path.join(output_dir, filename)

    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html_doc)

    return path
