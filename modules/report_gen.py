"""
report_gen.py
Renders all collected recon data into a self-contained HTML report.
Uses an inline Jinja2 template — no external template files needed.
"""

import logging
import datetime
import os
from jinja2 import Environment, BaseLoader

logger = logging.getLogger("webrecon.report")

# ── Inline HTML template ──────────────────────────────────────────────────────
TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Recon Report — {{ target }}</title>
<style>
  :root {
    --bg: #0f1117;
    --surface: #1a1d27;
    --surface2: #222535;
    --border: #2e3148;
    --accent: #5b8af0;
    --accent2: #38d9a9;
    --text: #e2e8f0;
    --muted: #8892a4;
    --danger: #f87171;
    --warn: #fbbf24;
    --ok: #34d399;
    --info: #60a5fa;
  }
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: var(--bg);
    color: var(--text);
    font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
    font-size: 14px;
    line-height: 1.6;
  }
  a { color: var(--accent); text-decoration: none; }

  /* ── Layout ── */
  .wrapper { max-width: 1100px; margin: 0 auto; padding: 40px 24px 80px; }

  /* ── Cover ── */
  .cover {
    border: 1px solid var(--border);
    border-radius: 12px;
    background: var(--surface);
    padding: 48px 48px 40px;
    margin-bottom: 40px;
    position: relative;
    overflow: hidden;
  }
  .cover::before {
    content: "";
    position: absolute;
    top: -60px; right: -60px;
    width: 300px; height: 300px;
    background: radial-gradient(circle, rgba(91,138,240,.15) 0%, transparent 70%);
    pointer-events: none;
  }
  .cover-label {
    font-size: 11px;
    letter-spacing: .12em;
    text-transform: uppercase;
    color: var(--accent);
    font-weight: 600;
    margin-bottom: 12px;
  }
  .cover h1 {
    font-size: 32px;
    font-weight: 700;
    color: #fff;
    margin-bottom: 6px;
    word-break: break-all;
  }
  .cover-sub { color: var(--muted); font-size: 13px; margin-bottom: 28px; }
  .cover-meta {
    display: flex; flex-wrap: wrap; gap: 24px;
    border-top: 1px solid var(--border);
    padding-top: 20px;
  }
  .cover-meta-item { display: flex; flex-direction: column; gap: 2px; }
  .cover-meta-item .k { font-size: 11px; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); }
  .cover-meta-item .v { font-size: 13px; color: var(--text); font-weight: 500; }

  /* ── Score badge ── */
  .score-badge {
    display: inline-flex; align-items: center; gap: 10px;
    background: var(--surface2);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 18px;
    margin-top: 20px;
  }
  .score-ring {
    width: 48px; height: 48px;
    border-radius: 50%;
    display: flex; align-items: center; justify-content: center;
    font-size: 16px; font-weight: 700;
  }
  .score-ring.high   { background: rgba(52,211,153,.15); color: var(--ok); border: 2px solid var(--ok); }
  .score-ring.medium { background: rgba(251,191,36,.12); color: var(--warn); border: 2px solid var(--warn); }
  .score-ring.low    { background: rgba(248,113,113,.12); color: var(--danger); border: 2px solid var(--danger); }
  .score-label { font-size: 12px; color: var(--muted); }
  .score-summary { font-size: 13px; color: var(--text); max-width: 480px; }

  /* ── Sections ── */
  .section { margin-bottom: 32px; }
  .section-head {
    display: flex; align-items: center; gap: 10px;
    margin-bottom: 14px;
    padding-bottom: 10px;
    border-bottom: 1px solid var(--border);
  }
  .section-icon {
    width: 28px; height: 28px;
    border-radius: 6px;
    background: rgba(91,138,240,.15);
    display: flex; align-items: center; justify-content: center;
    font-size: 14px;
  }
  .section-head h2 { font-size: 15px; font-weight: 600; color: #fff; }
  .section-head .section-num {
    font-size: 11px; color: var(--muted);
    font-variant-numeric: tabular-nums;
  }

  /* ── Cards ── */
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 20px 24px;
    margin-bottom: 12px;
  }
  .kv-grid {
    display: grid;
    grid-template-columns: 180px 1fr;
    gap: 6px 16px;
  }
  .kv-grid .k {
    color: var(--muted); font-size: 12px;
    padding-top: 2px;
    white-space: nowrap;
  }
  .kv-grid .v {
    color: var(--text); font-size: 13px;
    word-break: break-word;
  }
  .tag {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 4px;
    font-size: 11px;
    font-weight: 600;
  }
  .tag-ok     { background: rgba(52,211,153,.15); color: var(--ok); }
  .tag-warn   { background: rgba(251,191,36,.12);  color: var(--warn); }
  .tag-danger { background: rgba(248,113,113,.12); color: var(--danger); }
  .tag-info   { background: rgba(96,165,250,.12);  color: var(--info); }

  /* ── DNS table ── */
  table { width: 100%; border-collapse: collapse; }
  th {
    text-align: left; font-size: 11px; text-transform: uppercase;
    letter-spacing: .08em; color: var(--muted);
    padding: 8px 12px; border-bottom: 1px solid var(--border);
  }
  td { padding: 8px 12px; font-size: 12px; font-family: monospace; color: var(--text); word-break: break-all; }
  tr:not(:last-child) td { border-bottom: 1px solid var(--border); }
  tr:hover td { background: var(--surface2); }

  /* ── Security findings ── */
  .finding {
    background: var(--surface);
    border: 1px solid var(--border);
    border-left-width: 3px;
    border-radius: 8px;
    padding: 14px 18px;
    margin-bottom: 10px;
    display: grid;
    grid-template-columns: 90px 1fr;
    gap: 8px 16px;
    align-items: start;
  }
  .finding.present { border-left-color: var(--ok); }
  .finding.high    { border-left-color: var(--danger); }
  .finding.medium  { border-left-color: var(--warn); }
  .finding.low     { border-left-color: var(--info); }
  .finding-sev { display: flex; flex-direction: column; gap: 4px; padding-top: 2px; }
  .finding-body h4 { font-size: 13px; font-weight: 600; color: #fff; margin-bottom: 4px; }
  .finding-body p  { font-size: 12px; color: var(--muted); margin-bottom: 6px; }
  .finding-rec { font-size: 11px; color: var(--accent2); font-family: monospace; }

  /* ── Pre/code blocks ── */
  pre {
    background: #0d0f18;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px;
    overflow-x: auto;
    font-size: 11.5px;
    line-height: 1.7;
    color: #a8b4c8;
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 320px;
    overflow-y: auto;
  }

  /* ── SAN list ── */
  .pill-list { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .pill {
    background: var(--surface2);
    border: 1px solid var(--border);
    border-radius: 20px;
    padding: 3px 10px;
    font-size: 11px;
    font-family: monospace;
    color: var(--muted);
  }

  /* ── Exposed banners ── */
  .banner-row {
    display: flex; justify-content: space-between; align-items: center;
    padding: 8px 12px;
    background: var(--surface2);
    border: 1px solid var(--border);
    border-radius: 6px;
    margin-bottom: 6px;
  }
  .banner-row .bk { font-size: 12px; color: var(--warn); font-weight: 600; }
  .banner-row .bv { font-size: 11px; font-family: monospace; color: var(--muted); }

  /* ── Footer ── */
  .footer {
    border-top: 1px solid var(--border);
    padding-top: 20px;
    margin-top: 40px;
    font-size: 11px;
    color: var(--muted);
    display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px;
  }
</style>
</head>
<body>
<div class="wrapper">

  <!-- ══ COVER ══ -->
  <div class="cover">
    <div class="cover-label">Web Reconnaissance Report · Confidential</div>
    <h1>{{ target }}</h1>
    <div class="cover-sub">Passive recon — publicly available information only</div>
    <div class="cover-meta">
      <div class="cover-meta-item"><span class="k">Generated</span><span class="v">{{ generated_at }}</span></div>
      <div class="cover-meta-item"><span class="k">IP Address</span><span class="v">{{ ip_geo.ip }}</span></div>
      <div class="cover-meta-item"><span class="k">Location</span><span class="v">{{ ip_geo.city }}, {{ ip_geo.country }}</span></div>
      <div class="cover-meta-item"><span class="k">ISP / ASN</span><span class="v">{{ ip_geo.isp }}</span></div>
      <div class="cover-meta-item"><span class="k">TLS Expiry</span><span class="v">
        {% if ssl.expired %}<span class="tag tag-danger">EXPIRED</span>
        {% elif ssl.days_remaining != "N/A" and ssl.days_remaining < 30 %}<span class="tag tag-warn">{{ ssl.days_remaining }}d left</span>
        {% else %}{{ ssl.valid_to }}{% endif %}
      </span></div>
    </div>

    <!-- Security Score -->
    <div class="score-badge">
      {% if security.score >= 75 %}
        <div class="score-ring high">{{ security.score }}</div>
      {% elif security.score >= 45 %}
        <div class="score-ring medium">{{ security.score }}</div>
      {% else %}
        <div class="score-ring low">{{ security.score }}</div>
      {% endif %}
      <div>
        <div class="score-label">Security Header Score / 100</div>
        <div class="score-summary">{{ security.summary }}</div>
      </div>
    </div>
  </div>

  <!-- ══ 1. WHOIS ══ -->
  <div class="section">
    <div class="section-head">
      <div class="section-icon">🔍</div>
      <h2>WHOIS Registration</h2>
      <span class="section-num">01</span>
    </div>
    <div class="card">
      {% if whois.error and not whois.registrar %}
        <p style="color:var(--muted)">{{ whois.error }}</p>
      {% else %}
      <div class="kv-grid">
        <span class="k">Registrar</span>         <span class="v">{{ whois.registrar }}</span>
        <span class="k">Organisation</span>      <span class="v">{{ whois.org }}</span>
        <span class="k">Country</span>           <span class="v">{{ whois.country }}</span>
        <span class="k">Created</span>           <span class="v">{{ whois.creation_date }}</span>
        <span class="k">Expires</span>           <span class="v">{{ whois.expiry_date }}</span>
        <span class="k">Last Updated</span>      <span class="v">{{ whois.updated_date }}</span>
        <span class="k">Name Servers</span>      <span class="v">{{ whois.name_servers }}</span>
        <span class="k">Registrant Email</span>  <span class="v">{{ whois.emails }}</span>
        <span class="k">Status</span>            <span class="v">{{ whois.status }}</span>
      </div>
      {% if whois.error %}<p style="color:var(--warn);margin-top:10px;font-size:12px">Note: {{ whois.error }}</p>{% endif %}
      {% endif %}
    </div>
  </div>

  <!-- ══ 2. IP & GEO ══ -->
  <div class="section">
    <div class="section-head">
      <div class="section-icon">🌐</div>
      <h2>IP Address &amp; Geolocation</h2>
      <span class="section-num">02</span>
    </div>
    <div class="card">
      {% if ip_geo.error and ip_geo.ip == "N/A" %}
        <p style="color:var(--muted)">{{ ip_geo.error }}</p>
      {% else %}
      <div class="kv-grid">
        <span class="k">IPv4 Address</span>  <span class="v">{{ ip_geo.ip }}</span>
        <span class="k">Country</span>       <span class="v">{{ ip_geo.country }}</span>
        <span class="k">Region</span>        <span class="v">{{ ip_geo.region }}</span>
        <span class="k">City</span>          <span class="v">{{ ip_geo.city }}</span>
        <span class="k">ISP</span>           <span class="v">{{ ip_geo.isp }}</span>
        <span class="k">Organisation</span>  <span class="v">{{ ip_geo.org }}</span>
        <span class="k">ASN</span>           <span class="v">{{ ip_geo.asn }}</span>
      </div>
      {% endif %}
    </div>
  </div>

  <!-- ══ 3. DNS ══ -->
  <div class="section">
    <div class="section-head">
      <div class="section-icon">📡</div>
      <h2>DNS Records</h2>
      <span class="section-num">03</span>
    </div>
    <div class="card" style="padding:0">
      <table>
        <thead><tr><th>Type</th><th>Value(s)</th></tr></thead>
        <tbody>
        {% for rtype, values in dns.records.items() %}
          {% if values %}
            {% for val in values %}
            <tr>
              {% if loop.first %}<td><span class="tag tag-info">{{ rtype }}</span></td>{% else %}<td></td>{% endif %}
              <td>{{ val }}</td>
            </tr>
            {% endfor %}
          {% else %}
            <tr><td><span class="tag" style="background:var(--surface2);color:var(--muted)">{{ rtype }}</span></td><td style="color:var(--muted)">—</td></tr>
          {% endif %}
        {% endfor %}
        </tbody>
      </table>
    </div>
  </div>

  <!-- ══ 4. SSL/TLS ══ -->
  <div class="section">
    <div class="section-head">
      <div class="section-icon">🔒</div>
      <h2>SSL / TLS Certificate</h2>
      <span class="section-num">04</span>
    </div>
    {% if ssl.error %}
      <div class="card"><p style="color:var(--muted)">{{ ssl.error }}</p></div>
    {% else %}
    <div class="card">
      <div class="kv-grid">
        <span class="k">Subject (CN)</span>     <span class="v">{{ ssl.subject }}</span>
        <span class="k">Issuer (CN)</span>      <span class="v">{{ ssl.issuer }}</span>
        <span class="k">Issuer Org</span>       <span class="v">{{ ssl.issuer_org }}</span>
        <span class="k">Valid From</span>        <span class="v">{{ ssl.valid_from }}</span>
        <span class="k">Valid To</span>
        <span class="v">
          {% if ssl.expired %}<span class="tag tag-danger">EXPIRED — {{ ssl.valid_to }}</span>
          {% elif ssl.days_remaining != "N/A" and ssl.days_remaining < 30 %}
            <span class="tag tag-warn">{{ ssl.valid_to }} ({{ ssl.days_remaining }} days left)</span>
          {% else %}{{ ssl.valid_to }}{% if ssl.days_remaining != "N/A" %} <span style="color:var(--muted)">({{ ssl.days_remaining }} days)</span>{% endif %}
          {% endif %}
        </span>
        <span class="k">Serial Number</span>    <span class="v" style="font-family:monospace;font-size:11px">{{ ssl.serial }}</span>
        <span class="k">TLS Version</span>      <span class="v">{{ ssl.version }}</span>
      </div>
      {% if ssl.san %}
      <div style="margin-top:14px">
        <div style="font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.08em;margin-bottom:6px">Subject Alternative Names ({{ ssl.san|length }})</div>
        <div class="pill-list">{% for s in ssl.san %}<span class="pill">{{ s }}</span>{% endfor %}</div>
      </div>
      {% endif %}
    </div>
    {% endif %}
  </div>

  <!-- ══ 5. HTTP HEADERS ══ -->
  <div class="section">
    <div class="section-head">
      <div class="section-icon">📋</div>
      <h2>HTTP Response Headers</h2>
      <span class="section-num">05</span>
    </div>
    <div class="card" style="padding:0">
      {% if http.error and not http.headers %}
        <p style="padding:16px;color:var(--muted)">{{ http.error }}</p>
      {% else %}
      <div style="padding:10px 16px 6px;display:flex;gap:12px;align-items:center;border-bottom:1px solid var(--border)">
        <span class="tag {% if http.status_code and http.status_code < 400 %}tag-ok{% else %}tag-danger{% endif %}">{{ http.status_code }}</span>
        <span style="font-size:12px;color:var(--muted);font-family:monospace">{{ http.final_url }}</span>
      </div>
      <table>
        <thead><tr><th>Header</th><th>Value</th></tr></thead>
        <tbody>
        {% for k, v in http.headers.items() %}
          <tr><td style="color:var(--accent);font-weight:500">{{ k }}</td><td>{{ v }}</td></tr>
        {% endfor %}
        </tbody>
      </table>
      {% endif %}
    </div>
  </div>

  <!-- ══ 6. SECURITY ANALYSIS ══ -->
  <div class="section">
    <div class="section-head">
      <div class="section-icon">🛡️</div>
      <h2>Security Header Analysis</h2>
      <span class="section-num">06</span>
    </div>

    {% if security.exposed_banners %}
    <div style="margin-bottom:14px">
      <div style="font-size:12px;color:var(--warn);font-weight:600;margin-bottom:8px">⚠ Server / Technology Banners Exposed</div>
      {% for b in security.exposed_banners %}
      <div class="banner-row"><span class="bk">{{ b.header }}</span><span class="bv">{{ b.value }}</span></div>
      {% endfor %}
    </div>
    {% endif %}

    {% for f in security.header_findings %}
    <div class="finding {% if f.present %}present{% else %}{{ f.severity|lower }}{% endif %}">
      <div class="finding-sev">
        {% if f.present %}
          <span class="tag tag-ok">Present</span>
        {% elif f.severity == "High" %}
          <span class="tag tag-danger">{{ f.severity }}</span>
        {% elif f.severity == "Medium" %}
          <span class="tag tag-warn">{{ f.severity }}</span>
        {% else %}
          <span class="tag tag-info">{{ f.severity }}</span>
        {% endif %}
      </div>
      <div class="finding-body">
        <h4>{{ f.header }}</h4>
        <p>{{ f.description }}</p>
        {% if not f.present %}
        <div class="finding-rec">→ {{ f.recommendation }}</div>
        {% else %}
        <div style="font-size:11px;font-family:monospace;color:var(--muted)">{{ f.value }}</div>
        {% endif %}
      </div>
    </div>
    {% endfor %}
  </div>

  <!-- ══ 7. ROBOTS & SITEMAP ══ -->
  <div class="section">
    <div class="section-head">
      <div class="section-icon">🤖</div>
      <h2>Crawl Files</h2>
      <span class="section-num">07</span>
    </div>
    <div class="card">
      <div class="kv-grid" style="margin-bottom:14px">
        <span class="k">robots.txt</span>
        <span class="v">
          {% if crawl.robots_txt.found %}<span class="tag tag-ok">Found (HTTP {{ crawl.robots_txt.status }})</span>
          {% else %}<span class="tag tag-warn">Not found (HTTP {{ crawl.robots_txt.status }})</span>{% endif %}
        </span>
        <span class="k">sitemap.xml</span>
        <span class="v">
          {% if crawl.sitemap_xml.found %}<span class="tag tag-ok">Found (HTTP {{ crawl.sitemap_xml.status }})</span>
          {% else %}<span class="tag tag-warn">Not found (HTTP {{ crawl.sitemap_xml.status }})</span>{% endif %}
          {% if crawl.sitemap_xml.url %}<span style="color:var(--muted);font-size:11px;margin-left:8px">{{ crawl.sitemap_xml.url }}</span>{% endif %}
        </span>
      </div>
      {% if crawl.robots_txt.content %}
      <div style="font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.08em;margin-bottom:6px">robots.txt content</div>
      <pre>{{ crawl.robots_txt.content }}</pre>
      {% endif %}
    </div>
  </div>

  <div class="footer">
    <span>Generated by WebRecon v1.0 · {{ generated_at }}</span>
    <span>Target: {{ target }} · For authorised testing only</span>
  </div>
</div>
</body>
</html>"""


def generate(data: dict, output_path: str) -> str:
    """
    Render and write the HTML report. Returns the output path.
    data must contain keys: target, whois, dns, ip_geo, http, ssl, crawl, security
    """
    env = Environment(loader=BaseLoader())
    tmpl = env.from_string(TEMPLATE)

    data["generated_at"] = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

    html = tmpl.render(**data)

    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write(html)

    logger.info("Report written to %s", output_path)
    return output_path
