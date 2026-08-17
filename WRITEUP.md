# Project Write-up — WebRecon Framework

## What Was Hardest to Build

**The SSL module surprised me the most.** Python's stdlib `ssl` module gives you a parsed certificate dict when you call `getpeercert()`, but only if you pass `CERT_REQUIRED` — which means if the cert is self-signed or expired, the connection just throws before you get anything useful. The trick is to set `CERT_NONE` to grab the raw data anyway (you're doing recon, not validating trust), then manually compute expiry and flag expired certs yourself. Getting that logic right — especially the date format strptime string that ssl uses internally — took longer than expected.

**WHOIS data normalisation** was the other rough edge. The `python-whois` library returns fields as lists half the time and strings the other half, depending on whether the registrar included multiple records. I wrote a `_safe_str()` helper that deduplicates list entries, converts datetimes, and returns "N/A" on None — and tested it against about a dozen domains before it stopped producing garbage output.

**Report design.** Getting a dark-themed HTML report to look genuinely professional rather than "student project dark mode" took real iteration. The key decisions were: use CSS custom properties for the entire colour system, use left-border colour coding (green/amber/red) for security findings instead of background colours, and cap pre blocks at `max-height` so robots.txt dumps don't push the certificate section halfway down the page.

---

## What I Learned About Recon While Building It

**Recon is mostly about cross-referencing, not just collecting.** The interesting findings come when you combine data sources: the WHOIS org name contradicts the SSL issuer; the geolocation puts the server in a different country than the registrant; the robots.txt disallows `/admin/` which tells you there's an admin panel worth probing later. I started building this as a data-dumping tool and realised the value is in presenting data in a way that makes those relationships visible.

**Security headers are an underrated signal.** A missing Content-Security-Policy on a ten-year-old SaaS product tells you something about the engineering culture. Missing HSTS on an e-commerce site tells you someone wasn't paying attention during deployment. The header analysis module started as a checkbox list but became a genuine risk indicator once I added the weighted score.

**WHOIS is quietly dying.** GDPR-era privacy screens mean most `.com` WHOIS records now return a proxy registrar. The tool handles this gracefully — if the registrant info is redacted, we say so and move on — but it means WHOIS went from "find out who owns this" to "find out when it was registered and which registrar they used." Still useful, just more narrow than it was five years ago.

**Fail loudly, recover silently.** The most important design decision was that no module failure should stop the report from generating. A WHOIS timeout on a busy registrar shouldn't cost you the SSL cert data. I log warnings for every failure but the report always renders, showing a graceful "data unavailable" message in place of each failed section.
