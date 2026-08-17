"""
Report Generator
────────────────
Converts the collected recon data dict into a professional HTML report
and/or a Markdown report. The HTML is self-contained (no external deps).
"""

import json
from datetime import datetime
from pathlib import Path

from .logger import get_logger

log = get_logger("report")

SEVERITY_COLOURS = {
    "critical": "#e53e3e",
    "high":     "#dd6b20",
    "medium":   "#d69e2e",
    "low":      "#3182ce",
    "info":     "#48bb78",
}


# ── HTML ──────────────────────────────────────────────────────────────────────

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Recon Report — {domain}</title>
<style>
  :root {{
    --bg:        #0f1117;
    --surface:   #1a1d27;
    --border:    #2d3147;
    --text:      #e2e8f0;
    --muted:     #718096;
    --accent:    #63b3ed;
    --mono:      'JetBrains Mono', 'Fira Code', 'Courier New', monospace;
    --sans:      'Inter', system-ui, -apple-system, sans-serif;
  }}
  *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
  html {{ font-size: 15px; scroll-behavior: smooth; }}
  body {{
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.65;
    padding: 0;
  }}

  /* ── Header ── */
  .report-header {{
    background: linear-gradient(135deg, #0d1b2a 0%, #1a1d27 60%, #0f2040 100%);
    border-bottom: 2px solid var(--border);
    padding: 3rem 4rem 2.5rem;
    position: relative;
    overflow: hidden;
  }}
  .report-header::before {{
    content: '';
    position: absolute;
    top: -80px; right: -80px;
    width: 320px; height: 320px;
    background: radial-gradient(circle, rgba(99,179,237,0.08) 0%, transparent 70%);
    pointer-events: none;
  }}
  .badge {{
    display: inline-block;
    font-size: 0.7rem;
    font-family: var(--mono);
    letter-spacing: 0.12em;
    text-transform: uppercase;
    background: rgba(99,179,237,0.12);
    color: var(--accent);
    border: 1px solid rgba(99,179,237,0.3);
    border-radius: 4px;
    padding: 0.25rem 0.6rem;
    margin-bottom: 1rem;
  }}
  .report-header h1 {{
    font-size: clamp(1.6rem, 4vw, 2.4rem);
    font-weight: 700;
    letter-spacing: -0.02em;
    color: #fff;
    margin-bottom: 0.4rem;
  }}
  .report-header h1 span {{
    color: var(--accent);
  }}
  .meta-grid {{
    display: flex;
    flex-wrap: wrap;
    gap: 2rem;
    margin-top: 1.5rem;
  }}
  .meta-item label {{
    font-size: 0.68rem;
    text-transform: uppercase;
    letter-spacing: 0.1em;
    color: var(--muted);
    display: block;
    margin-bottom: 0.15rem;
  }}
  .meta-item span {{
    font-family: var(--mono);
    font-size: 0.82rem;
    color: var(--text);
  }}

  /* ── Risk badge ── */
  .risk-badge {{
    display: inline-flex;
    align-items: center;
    gap: 0.5rem;
    padding: 0.4rem 1rem;
    border-radius: 6px;
    font-size: 0.8rem;
    font-weight: 600;
    letter-spacing: 0.04em;
    margin-top: 1.2rem;
  }}
  .risk-critical {{ background: rgba(229,62,62,0.15);  color: #fc8181; border: 1px solid rgba(229,62,62,0.4); }}
  .risk-high     {{ background: rgba(221,107,32,0.15); color: #f6ad55; border: 1px solid rgba(221,107,32,0.4); }}
  .risk-moderate {{ background: rgba(214,158,46,0.15); color: #f6e05e; border: 1px solid rgba(214,158,46,0.4); }}
  .risk-low      {{ background: rgba(72,187,120,0.15); color: #68d391; border: 1px solid rgba(72,187,120,0.4); }}
  .dot {{ width: 8px; height: 8px; border-radius: 50%; background: currentColor; }}

  /* ── Navigation ── */
  nav {{
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    padding: 0.75rem 4rem;
    display: flex;
    gap: 2rem;
    flex-wrap: wrap;
    position: sticky;
    top: 0;
    z-index: 100;
  }}
  nav a {{
    font-size: 0.78rem;
    color: var(--muted);
    text-decoration: none;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    transition: color 0.2s;
  }}
  nav a:hover {{ color: var(--accent); }}

  /* ── Layout ── */
  .container {{
    max-width: 1100px;
    margin: 0 auto;
    padding: 2.5rem 4rem 4rem;
  }}

  /* ── Sections ── */
  .section {{
    margin-bottom: 2.5rem;
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
  }}
  .section-header {{
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    padding: 0.9rem 1.4rem;
    display: flex;
    align-items: center;
    gap: 0.7rem;
  }}
  .section-icon {{
    font-size: 1rem;
    opacity: 0.8;
  }}
  .section-header h2 {{
    font-size: 0.9rem;
    font-weight: 600;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--text);
  }}
  .section-body {{
    padding: 1.4rem;
  }}

  /* ── KV table ── */
  .kv-table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 0.83rem;
  }}
  .kv-table tr {{
    border-bottom: 1px solid var(--border);
  }}
  .kv-table tr:last-child {{ border-bottom: none; }}
  .kv-table td {{
    padding: 0.55rem 0.75rem;
    vertical-align: top;
  }}
  .kv-table td:first-child {{
    width: 38%;
    color: var(--muted);
    font-family: var(--mono);
    font-size: 0.78rem;
    white-space: nowrap;
  }}
  .kv-table td:last-child {{
    font-family: var(--mono);
    font-size: 0.8rem;
    word-break: break-all;
  }}

  /* ── DNS records ── */
  .dns-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
    gap: 1rem;
  }}
  .dns-card {{
    background: rgba(255,255,255,0.02);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 1rem;
  }}
  .dns-card .rtype {{
    font-size: 0.65rem;
    text-transform: uppercase;
    letter-spacing: 0.12em;
    color: var(--accent);
    font-family: var(--mono);
    margin-bottom: 0.5rem;
  }}
  .dns-card ul {{
    list-style: none;
    font-family: var(--mono);
    font-size: 0.77rem;
    color: var(--text);
  }}
  .dns-card li {{
    padding: 0.2rem 0;
    border-bottom: 1px solid rgba(255,255,255,0.05);
    word-break: break-all;
  }}
  .dns-card li:last-child {{ border-bottom: none; }}

  /* ── Security observations ── */
  .obs-list {{ display: flex; flex-direction: column; gap: 0.75rem; }}
  .obs-item {{
    border-left: 3px solid;
    padding: 0.8rem 1rem;
    border-radius: 0 6px 6px 0;
    background: rgba(255,255,255,0.02);
  }}
  .obs-item.critical {{ border-color: #e53e3e; }}
  .obs-item.high     {{ border-color: #dd6b20; }}
  .obs-item.medium   {{ border-color: #d69e2e; }}
  .obs-item.low      {{ border-color: #3182ce; }}
  .obs-item.info     {{ border-color: #48bb78; }}
  .obs-header {{
    display: flex;
    align-items: center;
    gap: 0.6rem;
    margin-bottom: 0.3rem;
  }}
  .sev-tag {{
    font-size: 0.62rem;
    font-family: var(--mono);
    text-transform: uppercase;
    letter-spacing: 0.1em;
    padding: 0.15rem 0.4rem;
    border-radius: 3px;
    font-weight: 700;
  }}
  .sev-tag.critical {{ background: rgba(229,62,62,0.2);  color: #fc8181; }}
  .sev-tag.high     {{ background: rgba(221,107,32,0.2); color: #f6ad55; }}
  .sev-tag.medium   {{ background: rgba(214,158,46,0.2); color: #f6e05e; }}
  .sev-tag.low      {{ background: rgba(49,130,206,0.2); color: #90cdf4; }}
  .sev-tag.info     {{ background: rgba(72,187,120,0.2); color: #68d391; }}
  .obs-title {{
    font-size: 0.85rem;
    font-weight: 600;
    color: var(--text);
  }}
  .obs-detail {{
    font-size: 0.8rem;
    color: var(--muted);
    line-height: 1.5;
  }}

  /* ── Score bar ── */
  .score-row {{
    display: flex;
    align-items: center;
    gap: 1.2rem;
    margin-bottom: 1.2rem;
  }}
  .score-num {{
    font-size: 2.2rem;
    font-weight: 700;
    font-family: var(--mono);
    color: var(--text);
    min-width: 3.5rem;
  }}
  .score-bar-wrap {{
    flex: 1;
    height: 8px;
    background: var(--border);
    border-radius: 99px;
    overflow: hidden;
  }}
  .score-bar {{
    height: 100%;
    border-radius: 99px;
    transition: width 0.6s ease;
  }}

  /* ── Pre / code ── */
  .raw-block {{
    font-family: var(--mono);
    font-size: 0.74rem;
    color: #a0aec0;
    background: rgba(0,0,0,0.3);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 1rem 1.2rem;
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-all;
    max-height: 280px;
    overflow-y: auto;
  }}

  /* ── Tags ── */
  .tag-list {{ display: flex; flex-wrap: wrap; gap: 0.4rem; }}
  .tag {{
    font-family: var(--mono);
    font-size: 0.73rem;
    background: rgba(99,179,237,0.08);
    color: var(--accent);
    border: 1px solid rgba(99,179,237,0.2);
    border-radius: 4px;
    padding: 0.18rem 0.5rem;
  }}
  .tag.danger {{
    background: rgba(229,62,62,0.08);
    color: #fc8181;
    border-color: rgba(229,62,62,0.2);
  }}
  .tag.ok {{
    background: rgba(72,187,120,0.08);
    color: #68d391;
    border-color: rgba(72,187,120,0.2);
  }}

  /* ── Empty state ── */
  .empty {{
    text-align: center;
    padding: 2rem;
    color: var(--muted);
    font-size: 0.82rem;
  }}

  /* ── Footer ── */
  footer {{
    text-align: center;
    padding: 2rem;
    color: var(--muted);
    font-size: 0.73rem;
    border-top: 1px solid var(--border);
    font-family: var(--mono);
  }}

  @media (max-width: 700px) {{
    .report-header, nav, .container {{ padding-left: 1.2rem; padding-right: 1.2rem; }}
    nav {{ gap: 1rem; }}
    .meta-grid {{ gap: 1rem; }}
  }}
</style>
</head>
<body>

<div class="report-header">
  <div class="badge">Reconnaissance Report</div>
  <h1>Recon — <span>{domain}</span></h1>
  <div class="meta-grid">
    <div class="meta-item"><label>Target</label><span>{url}</span></div>
    <div class="meta-item"><label>Scan Time</label><span>{scan_time}</span></div>
    <div class="meta-item"><label>Duration</label><span>{elapsed}s</span></div>
    <div class="meta-item"><label>Analyst</label><span>WebRecon v1.0</span></div>
  </div>
  {risk_badge_html}
</div>

<nav>
  <a href="#whois">WHOIS</a>
  <a href="#dns">DNS</a>
  <a href="#ip">IP / Geo</a>
  <a href="#http">HTTP</a>
  <a href="#ssl">SSL/TLS</a>
  <a href="#crawl">Crawl</a>
  <a href="#security">Security</a>
</nav>

<div class="container">

{whois_section}
{dns_section}
{ip_section}
{http_section}
{ssl_section}
{crawl_section}
{security_section}

</div>

<footer>
  Generated by WebRecon &nbsp;·&nbsp; {domain} &nbsp;·&nbsp; {scan_time} UTC &nbsp;·&nbsp;
  Data collected from public sources only. For authorised use only.
</footer>
</body>
</html>
"""


def _kv(label: str, value) -> str:
    if isinstance(value, list):
        value = ", ".join(str(v) for v in value) if value else "—"
    if value is None or value == "" or value == {} or value == []:
        value = "—"
    return f'<tr><td>{label}</td><td>{value}</td></tr>\n'


def _section(icon: str, title: str, anchor: str, body: str) -> str:
    return f"""
<div class="section" id="{anchor}">
  <div class="section-header">
    <span class="section-icon">{icon}</span>
    <h2>{title}</h2>
  </div>
  <div class="section-body">
    {body}
  </div>
</div>"""


def _risk_class(level: str) -> str:
    return f"risk-{level.lower()}"


def _score_colour(score: int) -> str:
    if score >= 80: return "#68d391"
    if score >= 60: return "#f6e05e"
    if score >= 40: return "#f6ad55"
    return "#fc8181"


# ── Section builders ──────────────────────────────────────────────────────────

def _build_whois(d: dict) -> str:
    if d.get("_error"):
        return f'<p class="empty">WHOIS lookup failed: {d["_error"]}</p>'
    rows = (
        _kv("Registrar", d.get("registrar"))
        + _kv("Registrant / Org", d.get("registrant_org"))
        + _kv("Created", d.get("creation_date"))
        + _kv("Expires", d.get("expiry_date"))
        + _kv("Last Updated", d.get("updated_date"))
        + _kv("Name Servers", d.get("name_servers"))
        + _kv("DNSSEC", d.get("dnssec"))
        + _kv("Status", d.get("status"))
        + _kv("Contact Emails", d.get("emails"))
    )
    return f'<table class="kv-table">{rows}</table>'


def _build_dns(d: dict) -> str:
    if d.get("_error"):
        return f'<p class="empty">DNS lookup failed: {d["_error"]}</p>'
    cards = ""
    for rtype, vals in sorted(d.items()):
        if rtype.startswith("_") or not vals:
            continue
        items = "".join(f"<li>{v}</li>" for v in vals)
        cards += f'<div class="dns-card"><div class="rtype">{rtype}</div><ul>{items}</ul></div>'
    return f'<div class="dns-grid">{cards}</div>' if cards else '<p class="empty">No DNS records found.</p>'


def _build_ip(d: dict) -> str:
    if d.get("_error"):
        return f'<p class="empty">IP lookup failed: {d["_error"]}</p>'
    rows = (
        _kv("IP Address", d.get("ip"))
        + _kv("Country", d.get("country"))
        + _kv("Region", d.get("region"))
        + _kv("City", d.get("city"))
        + _kv("ISP", d.get("isp"))
        + _kv("Organisation", d.get("org"))
        + _kv("ASN", d.get("asn"))
    )
    if d.get("geo_error"):
        rows += _kv("Geo Error", d["geo_error"])
    return f'<table class="kv-table">{rows}</table>'


def _build_http(d: dict) -> str:
    if d.get("_error"):
        return f'<p class="empty">HTTP collection failed: {d["_error"]}</p>'

    # Redirect chain
    chain = d.get("redirect_chain", [])
    chain_str = " → ".join(f'{r["status_code"]} {r["url"]}' for r in chain) or "None"

    # All headers
    headers_html = "".join(
        f"<tr><td>{k}</td><td>{v}</td></tr>"
        for k, v in d.get("headers", {}).items()
    )

    rows = (
        _kv("Final URL", d.get("final_url"))
        + _kv("Status Code", d.get("status_code"))
        + _kv("Redirect Chain", chain_str)
    )

    headers_table = (
        f'<h3 style="font-size:0.78rem;color:var(--muted);margin:1rem 0 0.5rem;'
        f'text-transform:uppercase;letter-spacing:0.08em;">All Response Headers</h3>'
        f'<table class="kv-table">{headers_html}</table>'
        if headers_html else ""
    )

    return f'<table class="kv-table">{rows}</table>{headers_table}'


def _build_ssl(d: dict) -> str:
    if d.get("_error") and not d.get("issuer"):
        return f'<p class="empty">SSL data unavailable: {d["_error"]}</p>'

    issuer = d.get("issuer", {})
    subject = d.get("subject", {})

    days = d.get("days_until_expiry")
    days_str = f"{days} days" if days is not None else "N/A"
    if isinstance(days, int) and days < 30:
        days_str = f'<span style="color:#f6ad55">{days_str}</span>'

    san = d.get("san", [])
    san_html = "".join(f'<span class="tag">{s}</span>' for s in san[:20])
    if len(san) > 20:
        san_html += f'<span class="tag">+{len(san)-20} more</span>'

    rows = (
        _kv("Subject CN", subject.get("commonName"))
        + _kv("Issuer CN", issuer.get("commonName"))
        + _kv("Issuer Org", issuer.get("organizationName"))
        + _kv("Valid From", d.get("not_before"))
        + _kv("Valid Until", d.get("not_after"))
        + _kv("Days Until Expiry", days_str)
        + _kv("TLS Version", d.get("tls_version"))
        + _kv("Cipher Suite", d.get("cipher"))
        + _kv("Self-Signed", "Yes ⚠" if d.get("self_signed") else "No")
        + _kv("Expired", "Yes ⚠" if d.get("expired") else "No")
    )

    san_block = (
        f'<div style="margin-top:1rem"><div style="font-size:0.7rem;color:var(--muted);'
        f'text-transform:uppercase;letter-spacing:0.1em;margin-bottom:0.5rem">Subject Alternative Names ({len(san)})</div>'
        f'<div class="tag-list">{san_html}</div></div>'
        if san else ""
    )

    err_note = (
        f'<p style="font-size:0.78rem;color:#fc8181;margin-bottom:0.5rem">⚠ {d["error"]}</p>'
        if d.get("error") else ""
    )

    return f'{err_note}<table class="kv-table">{rows}</table>{san_block}'


def _build_crawl(d: dict) -> str:
    if d.get("_error"):
        return f'<p class="empty">Crawl failed: {d["_error"]}</p>'

    robots = d.get("robots", {})
    sitemap = d.get("sitemap", {})

    # Robots section
    rob_parsed = robots.get("parsed", {})
    agents = rob_parsed.get("agents", {})
    sitemap_refs = rob_parsed.get("sitemaps", [])

    agent_rows = ""
    for agent, rules in list(agents.items())[:10]:
        disallows = ", ".join(rules.get("disallow", [])[:10]) or "—"
        agent_rows += f"<tr><td>{agent}</td><td>{disallows}</td></tr>"

    robots_html = f"""
      <table class="kv-table">
        <tr><td>URL</td><td>{robots.get('url','—')}</td></tr>
        <tr><td>Found</td><td>{'Yes' if robots.get('found') else 'No'}</td></tr>
        <tr><td>User-Agent Blocks</td><td>{len(agents)}</td></tr>
        <tr><td>Sitemap References</td><td>{', '.join(sitemap_refs) or '—'}</td></tr>
      </table>
    """
    if agent_rows:
        robots_html += f"""
          <div style="margin-top:1rem">
            <div style="font-size:0.7rem;color:var(--muted);text-transform:uppercase;letter-spacing:0.1em;margin-bottom:0.5rem">
              Disallow Rules (sample)
            </div>
            <table class="kv-table">
              <tr><td style="color:var(--muted)">User-Agent</td><td style="color:var(--muted)">Disallowed Paths</td></tr>
              {agent_rows}
            </table>
          </div>"""

    # Sitemap section
    sm_parsed = sitemap.get("parsed", {})
    sm_urls = sm_parsed.get("sample_urls", [])
    sm_items = "".join(
        f'<li style="font-family:var(--mono);font-size:0.73rem;padding:0.2rem 0;'
        f'border-bottom:1px solid var(--border);word-break:break-all">{u}</li>'
        for u in sm_urls[:15]
    )
    sitemap_html = f"""
      <table class="kv-table">
        <tr><td>URL</td><td>{sitemap.get('url','—')}</td></tr>
        <tr><td>Found</td><td>{'Yes' if sitemap.get('found') else 'No'}</td></tr>
        <tr><td>Total URLs</td><td>{sm_parsed.get('total_urls','—')}</td></tr>
        <tr><td>Is Sitemap Index</td><td>{'Yes' if sm_parsed.get('is_index') else 'No'}</td></tr>
      </table>
    """
    if sm_items:
        sitemap_html += f"""
          <div style="margin-top:1rem">
            <div style="font-size:0.7rem;color:var(--muted);text-transform:uppercase;letter-spacing:0.1em;margin-bottom:0.5rem">
              Sample URLs (first 15)
            </div>
            <ul style="list-style:none;max-height:200px;overflow-y:auto;background:rgba(0,0,0,0.2);
                border:1px solid var(--border);border-radius:6px;padding:0.6rem 0.8rem">
              {sm_items}
            </ul>
          </div>"""

    return f"""
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:1.5rem;flex-wrap:wrap">
        <div>
          <div style="font-size:0.7rem;color:var(--muted);text-transform:uppercase;letter-spacing:0.1em;margin-bottom:0.6rem">robots.txt</div>
          {robots_html}
        </div>
        <div>
          <div style="font-size:0.7rem;color:var(--muted);text-transform:uppercase;letter-spacing:0.1em;margin-bottom:0.6rem">sitemap.xml</div>
          {sitemap_html}
        </div>
      </div>"""


def _build_security(d: dict) -> str:
    if d.get("_error"):
        return f'<p class="empty">Security analysis failed: {d["_error"]}</p>'

    score = d.get("score", 0)
    risk_level = d.get("risk_level", "Unknown")
    colour = _score_colour(score)

    score_html = f"""
      <div class="score-row">
        <div class="score-num" style="color:{colour}">{score}</div>
        <div>
          <div style="font-size:0.7rem;color:var(--muted);margin-bottom:0.3rem">Security Score (100 = best)</div>
          <div class="score-bar-wrap">
            <div class="score-bar" style="width:{score}%;background:{colour}"></div>
          </div>
          <div style="font-size:0.75rem;color:var(--muted);margin-top:0.3rem">
            Risk Level: <strong style="color:{colour}">{risk_level}</strong>
          </div>
        </div>
      </div>"""

    # Present / missing headers
    present = d.get("headers_present", [])
    missing = d.get("headers_missing", [])
    present_tags = "".join(f'<span class="tag ok">✓ {h}</span>' for h in present)
    missing_tags = "".join(f'<span class="tag danger">✗ {h}</span>' for h in missing)

    headers_html = f"""
      <div style="margin-bottom:1.2rem">
        <div style="font-size:0.7rem;color:var(--muted);text-transform:uppercase;letter-spacing:0.1em;margin-bottom:0.5rem">
          Security Header Coverage
        </div>
        <div class="tag-list">{present_tags}{missing_tags}</div>
      </div>"""

    # Observations
    obs_html = ""
    for obs in d.get("observations", []):
        sev = obs["severity"]
        obs_html += f"""
          <div class="obs-item {sev}">
            <div class="obs-header">
              <span class="sev-tag {sev}">{sev.upper()}</span>
              <span class="obs-title">{obs['title']}</span>
            </div>
            <div class="obs-detail">{obs['detail']}</div>
          </div>"""

    obs_block = (
        f'<div class="obs-list">{obs_html}</div>'
        if obs_html else '<p class="empty">No observations.</p>'
    )

    return f"""
      {score_html}
      {headers_html}
      <div style="font-size:0.7rem;color:var(--muted);text-transform:uppercase;letter-spacing:0.1em;margin-bottom:0.7rem">
        Findings ({len(d.get('observations',[]))})
      </div>
      {obs_block}"""


# ── HTML report assembly ──────────────────────────────────────────────────────

def build_html(data: dict) -> str:
    meta     = data.get("meta", {})
    domain   = meta.get("domain", "unknown")
    url      = meta.get("url", "")
    scan_ts  = meta.get("scan_time", "")[:19].replace("T", " ")
    elapsed  = meta.get("elapsed_seconds", "?")

    sec = data.get("security", {})
    risk_level = sec.get("risk_level", "Unknown")
    rc = _risk_class(risk_level)
    risk_badge_html = (
        f'<div class="risk-badge {rc}"><div class="dot"></div>'
        f'Overall Risk: {risk_level}</div>'
    )

    return HTML_TEMPLATE.format(
        domain=domain,
        url=url,
        scan_time=scan_ts,
        elapsed=elapsed,
        risk_badge_html=risk_badge_html,
        whois_section=_section("🔍", "WHOIS Information",       "whois",    _build_whois(data.get("whois", {}))),
        dns_section=  _section("📡", "DNS Records",              "dns",      _build_dns(data.get("dns", {}))),
        ip_section=   _section("🌐", "IP Address & Geolocation", "ip",       _build_ip(data.get("ip_geo", {}))),
        http_section= _section("📨", "HTTP Response Headers",    "http",     _build_http(data.get("http", {}))),
        ssl_section=  _section("🔒", "SSL/TLS Certificate",      "ssl",      _build_ssl(data.get("ssl", {}))),
        crawl_section=_section("🕷", "robots.txt & sitemap.xml", "crawl",    _build_crawl(data.get("crawl", {}))),
        security_section=_section("🛡", "Security Observations",  "security", _build_security(data.get("security", {}))),
    )


# ── Markdown report ───────────────────────────────────────────────────────────

def build_markdown(data: dict) -> str:
    meta   = data.get("meta", {})
    domain = meta.get("domain", "unknown")
    sec    = data.get("security", {})
    whois  = data.get("whois", {})
    dns    = data.get("dns", {})
    ip     = data.get("ip_geo", {})
    http   = data.get("http", {})
    ssl    = data.get("ssl", {})
    crawl  = data.get("crawl", {})

    lines = [
        f"# Reconnaissance Report — {domain}",
        "",
        f"**Target:** {meta.get('url')}  ",
        f"**Scan Time:** {meta.get('scan_time', '')[:19].replace('T', ' ')} UTC  ",
        f"**Duration:** {meta.get('elapsed_seconds')}s  ",
        f"**Risk Level:** {sec.get('risk_level', 'N/A')}  ",
        f"**Security Score:** {sec.get('score', 'N/A')} / 100",
        "",
        "---",
        "",
        "## 1. WHOIS Information",
        "",
        f"| Field | Value |",
        f"|---|---|",
        f"| Registrar | {whois.get('registrar','N/A')} |",
        f"| Registrant/Org | {whois.get('registrant_org','N/A')} |",
        f"| Created | {whois.get('creation_date','N/A')} |",
        f"| Expires | {whois.get('expiry_date','N/A')} |",
        f"| Updated | {whois.get('updated_date','N/A')} |",
        f"| Name Servers | {', '.join(whois.get('name_servers',[]))} |",
        f"| DNSSEC | {whois.get('dnssec','N/A')} |",
        "",
        "## 2. DNS Records",
        "",
    ]

    for rtype, vals in sorted(dns.items()):
        if rtype.startswith("_") or not vals:
            continue
        lines.append(f"**{rtype}**")
        for v in vals:
            lines.append(f"- `{v}`")
        lines.append("")

    lines += [
        "## 3. IP Address & Geolocation",
        "",
        f"- **IP:** {ip.get('ip','N/A')}",
        f"- **Country:** {ip.get('country','N/A')}",
        f"- **Region:** {ip.get('region','N/A')}",
        f"- **City:** {ip.get('city','N/A')}",
        f"- **ISP:** {ip.get('isp','N/A')}",
        f"- **ASN:** {ip.get('asn','N/A')}",
        "",
        "## 4. HTTP Headers",
        "",
        f"- **Status:** {http.get('status_code','N/A')}",
        f"- **Final URL:** {http.get('final_url','N/A')}",
        "",
        "### Response Headers",
        "",
    ]
    for k, v in http.get("headers", {}).items():
        lines.append(f"- `{k}`: {v}")

    lines += [
        "",
        "## 5. SSL/TLS Certificate",
        "",
        f"- **Subject:** {ssl.get('subject',{}).get('commonName','N/A')}",
        f"- **Issuer:** {ssl.get('issuer',{}).get('commonName','N/A')}",
        f"- **Valid From:** {ssl.get('not_before','N/A')}",
        f"- **Valid Until:** {ssl.get('not_after','N/A')}",
        f"- **Days Until Expiry:** {ssl.get('days_until_expiry','N/A')}",
        f"- **TLS Version:** {ssl.get('tls_version','N/A')}",
        f"- **Cipher:** {ssl.get('cipher','N/A')}",
        f"- **Self-Signed:** {'Yes' if ssl.get('self_signed') else 'No'}",
        "",
        "**Subject Alternative Names:**",
        "",
    ]
    for san in ssl.get("san", []):
        lines.append(f"- `{san}`")

    lines += [
        "",
        "## 6. robots.txt & sitemap.xml",
        "",
        f"- **robots.txt found:** {'Yes' if crawl.get('robots',{}).get('found') else 'No'}",
        f"- **sitemap.xml found:** {'Yes' if crawl.get('sitemap',{}).get('found') else 'No'}",
        f"- **Sitemap URL count:** {crawl.get('sitemap',{}).get('parsed',{}).get('total_urls','N/A')}",
        "",
        "## 7. Security Observations",
        "",
        f"**Score:** {sec.get('score','N/A')}/100  **Risk:** {sec.get('risk_level','N/A')}",
        "",
    ]
    for obs in sec.get("observations", []):
        sev = obs["severity"].upper()
        lines.append(f"### [{sev}] {obs['title']}")
        lines.append("")
        lines.append(obs["detail"])
        lines.append("")

    lines += [
        "---",
        "",
        f"*Generated by WebRecon v1.0 — {meta.get('scan_time','')}*",
        "*For authorised use only.*",
    ]

    return "\n".join(lines)


# ── Entry point ───────────────────────────────────────────────────────────────

def generate_report(data: dict, output_dir: Path, fmt: str) -> list[Path]:
    domain = data["meta"].get("domain", "target")
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    slug = f"recon_{domain}_{ts}"
    paths = []

    if fmt in ("html", "both"):
        html = build_html(data)
        p = output_dir / f"{slug}.html"
        p.write_text(html, encoding="utf-8")
        paths.append(p)
        log.info(f"HTML report: {p}")

    if fmt in ("markdown", "both"):
        md = build_markdown(data)
        p = output_dir / f"{slug}.md"
        p.write_text(md, encoding="utf-8")
        paths.append(p)
        log.info(f"Markdown report: {p}")

    # Always save raw JSON for auditability
    p = output_dir / f"{slug}.json"
    p.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    paths.append(p)

    return paths
