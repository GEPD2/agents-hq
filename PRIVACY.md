# Privacy and Data Collection

AGENTS-HQ is a self-hosted security intelligence platform that runs on your own machine. This document says
what the software stores, where, for how long, and exactly what leaves the machine. It is written from the
code in this repository (checked 2026-11-29); when the code changes what it collects, this file changes with it.

## Summary

- Everything listens on **loopback only** (`127.0.0.1`): the Control Panel (`:8080`, HTTPS proxy `:8443`),
  n8n, MySQL, Ollama and the agent webhooks. Nothing is exposed to your local network or the internet.
- **No telemetry, no analytics, no tracking cookies**, and nothing is sent to the authors of AGENTS-HQ.
  n8n's diagnostics, version checks, templates and personalisation are switched off in `docker-compose.yml`.
- **The language model runs locally** (Ollama on `127.0.0.1:11434`). No prompt, item, report or indicator is
  sent to a cloud AI service.
- All collected data is stored **locally**, in files under `reports/` and `runtime/` and in your local MySQL.
- The agents make **deliberate outbound requests** to the sources listed below; that is their job. What each
  one sends is listed per agent, so you can see which provider learns which of your search terms.
- The platform handles **personal data of third parties** (ransomware victims, breach records, OSINT
  subjects). See "Personal data of other people" for what that means for you as the operator.

## Control Panel

### In your browser

| Item | Where | Purpose |
|------|-------|---------|
| Session cookie `ahq_session` | Cookie (HttpOnly, SameSite=Lax, 7 days by default, `SESSION_TTL`) | Keeps you signed in; holds a value derived from a per-install secret, never your password |
| Theme `ahq-theme` | `localStorage` | Dark or light mode |
| Sidebar state | `localStorage` | Whether the navigation is collapsed |

`localStorage` never leaves your browser. Clearing the site data removes it.

### What the panel sends out

Every interface library (Chart.js, Cytoscape, marked, Prism) and the font are vendored under
`website/static/vendor/`, and the Geo Map is offline (bundled world map, local IP-to-country data). No CDN,
font host, map tile or geolocation API is contacted on a page load. Two outbound paths exist:

1. **Market correlation view.** Opening it asks Yahoo Finance (`query1.finance.yahoo.com`) for daily prices
   of the tickers shown. Only ticker symbols are sent, with a generic User-Agent.
2. **Alert webhook (off by default).** If you set an alert webhook URL in Settings, alert notifications
   are POSTed to that URL.

Both requests are made by the panel's server, not by your browser, so the browser-side Content Security
Policy stays `'self'` only.

### Your account

The panel account is stored hashed (PBKDF2) in `runtime/auth.json`. The password itself is never stored or
transmitted. See `SECURITY.md` for the forced first-login password change.

## Data stored on your machine

| Data | Where | Retention |
|------|-------|-----------|
| Agent reports | `reports/*.md` | Until you delete them |
| Replay reports and their item sidecars | `reports/replay/` | Until you delete them |
| Fixtures (items of each run as collected, passwords masked, for replay) | `reports/fixtures/` | Newest **30 per agent**; older ones are deleted automatically |
| Evidence captures (Agent-10): raw items exactly as collected (the only unmasked copy), hashes, RFC 3161 tokens, custody chain | `reports/evidence/<run_id>/`, `reports/evidence/custody.jsonl` | Kept; files are read-only (0444) and the custody log is append-only, because deleting them breaks the evidence chain |
| Event log (what each agent did, when, UTC) | `reports/events/events.jsonl` | Rotated at 10 MB; one previous file (`.1`) is kept |
| Agent console logs (includes model output and tool observations) | `reports/logs/agentNN.log` | Rotated at 10 MB; one previous file is kept |
| Word lexicon learned from stored text | `runtime/config/lexicon.json` | Rebuilt on demand (`python3 tools/lexicon.py build`); contains words from collected items, so it stays local and is not committed |
| Panel settings, chosen model, account | `runtime/` | Until you change or delete them |
| Knowledge base | MySQL `documents` | Until you delete rows |
| Threat actor profiles and platform facts | MySQL `threat_actors` | Until you delete rows |
| Indicators of compromise (IPs, domains, hashes, CVEs, .onion, wallets) | MySQL `iocs` | Until you delete rows |
| Cases you assemble | MySQL `cases`, `case_items` | Until you delete them in the panel |
| IP geolocation cache | MySQL `ip_geo` | Until you delete rows |
| Evidence and ATT&CK index | MySQL `evidence_runs`, `attack_mappings` | Until you delete rows |
| Dashboard metric snapshots | MySQL `metrics_snapshots` | Until you delete rows |

`reports/`, `lab/`, every `.env` file and the local parts of `runtime/` (account, certificates, config with
the lexicon, logs, tokens) are excluded from git, so none of this data is pushed with the code. The evaluation labels in `tests/eval/labels.jsonl` point at stored runs by SHA-256 prefix and
hold no collected text.

## What each agent sends out

A lookup tells the provider what you are looking at. The table lists the value that leaves the machine; the
provider's own privacy policy then applies to it. API keys live in local `.env` files, are sent only to their
own provider, and are never committed.

| Agent | Service | What is sent |
|-------|---------|--------------|
| 01 OSINT | crt.sh, SecurityTrails, VirusTotal, urlscan.io, Wayback Machine, Hunter.io, OTX, ThreatFox | The target domain (urlscan.io scans are submitted as `private`) |
| 01 OSINT | Shodan, Censys, GreyNoise, AbuseIPDB, BGPView, HackerTarget, ipinfo.io, VirusTotal, OTX | The target IP address |
| 01 OSINT | Have I Been Pwned | The target email address |
| 01 OSINT | numverify (apilayer) | The target phone number |
| 01 OSINT | OpenStreetMap Nominatim | Coordinates to turn into a place name |
| 01, 02 | DuckDuckGo (HTML search) | The search query |
| 02 Task recon | NVD, Exploit-DB | Product / CVE search terms |
| 05 Red team | Exploit-DB | Search terms. In active mode (approval required) it sends traffic to the target you give, which must be in your own scope |
| 06 Ghidra RE | VirusTotal | The **SHA-256 hash** of a sample, never the file |
| 08 News intel | Public RSS / web feeds (CISA, NCSC, ENISA, BSI, CERT-FR, vendors, news), NVD, OTX | Plain requests for the feeds; no search terms of yours |
| 08 News intel | PatentsView | Fixed technology keywords for the patent watch |
| 09 Market intel | SEC EDGAR, Yahoo Finance, Finnhub, news RSS feeds | Ticker symbols / company names, with a generic User-Agent (no contact details) |
| 10 Dark web | ransomware.live, Have I Been Pwned (breach list) | Plain requests for recent victims / breaches; nothing about you or your targets |
| 10 Dark web | IntelligenceX (only with a key) | Fixed generic queries ("ransomware victim leak", ...) |
| 10 Dark web | .onion sites through the local Tor container (opt-in) | Page requests over Tor |
| 10 Dark web | FreeTSA (`freetsa.org/tsr`) | Only the SHA-256 hash of the run's `manifest.json` |

Agents 03 (knowledge base), 04 (orchestrator) and 07 (crypto analysis) make no requests outside the machine.

## Personal data of other people

The platform collects and stores data about people who are not its user:
- names and websites of ransomware victims (organisations, sometimes people) from leak-site listings;
- breach records and dark web text, which can contain leaked `email:password` pairs. The password is
  **masked** (`alice@example.com:****`, `tools/redact.py`) in every copy except the evidence capture:
  fixtures, the items the model and the report see, the IOC extractor's output, reports, agent console
  logs, event log fields, and knowledge-base / threat-actor writes. The address is kept, so analysis can
  still say which domains are affected. The evidence copy (`reports/evidence/<run_id>/capture.jsonl`)
  keeps the text exactly as collected, because its hashes, timestamp and custody chain depend on every byte;
  treat that directory as sensitive;
- OSINT results about a target you choose (domains, IPs, email addresses, phone numbers, usernames).

All of it stays on your machine, and the model that reads it is local. You, as the operator, decide what is
collected and are responsible for having a lawful basis for it (for example legitimate interest in
security monitoring under the GDPR), for limiting it to that purpose, and for deleting it when the purpose
ends. Evidence captures are kept on purpose; delete a run directory only when its evidence is no longer needed.

## Your control

- Delete any report, fixture, replay, log or database row at any time; cases can be deleted in the panel.
- `docker compose down -v` removes the MySQL volume and with it every database row.
- Remove an API key from `.env` to stop that agent from contacting its provider; leave Tor off to keep
  Agent-10 on clearnet sources only.
- Clear your browser's site data to remove the interface preferences and the session.

## Scope

This declaration describes the software in this repository. It is not legal advice. If you deploy or modify
AGENTS-HQ, you are responsible for the data it then handles. For credentials, the webhook token and the
evidence model, see `SECURITY.md`.

## Appendix: every external host in the code

Generated from the source and kept in step by `tests/test_privacy_doc.py`, which fails when the code gains
a host this list does not name. Some are only shown as links in reports (for example map or patent
pages) and are opened only if you click them; the tables above say what is actually sent.

| Part | Hosts |
|------|-------|
| 01 OSINT | `api.abuseipdb.com`, `api.bgpview.io`, `api.greynoise.io`, `api.hackertarget.com`, `api.hunter.io`, `api.securitytrails.com`, `api.shodan.io`, `apilayer.net`, `archive.org`, `crt.sh`, `github.com`, `haveibeenpwned.com`, `html.duckduckgo.com`, `ipinfo.io`, `maps.google.com`, `nominatim.openstreetmap.org`, `otx.alienvault.com`, `search.censys.io`, `threatfox-api.abuse.ch`, `urlscan.io`, `web.archive.org`, `www.openstreetmap.org`, `www.virustotal.com` |
| 02 Task recon | `html.duckduckgo.com`, `services.nvd.nist.gov`, `www.exploit-db.com` |
| 05 Red team | `www.exploit-db.com` |
| 06 Ghidra RE | `www.virustotal.com` |
| 08 News intel | `api.patentsview.org`, `blog.talosintelligence.com`, `cert.europa.eu`, `feeds.feedburner.com`, `feeds.reuters.com`, `isc.sans.edu`, `krebsonsecurity.com`, `msrc.microsoft.com`, `nvd.nist.gov`, `otx.alienvault.com`, `patents.google.com`, `research.checkpoint.com`, `rss.packetstormsecurity.com`, `rsshub.app`, `securelist.com`, `services.nvd.nist.gov`, `unit42.paloaltonetworks.com`, `warontherocks.com`, `www.auscert.org.au`, `www.bellingcat.com`, `www.bleepingcomputer.com`, `www.bsi.bund.de`, `www.cert.ssi.gouv.fr`, `www.cisa.gov`, `www.crowdstrike.com`, `www.csis.org`, `www.darkreading.com`, `www.enisa.europa.eu`, `www.ic3.gov`, `www.ncsc.gov.uk`, `www.securityweek.com`, `www.understandingwar.org` |
| 09 Market intel | `cointelegraph.com`, `decrypt.co`, `efts.sec.gov`, `feeds.a.dj.com`, `feeds.feedburner.com`, `feeds.marketwatch.com`, `feeds.reuters.com`, `finance.yahoo.com`, `finnhub.io`, `query1.finance.yahoo.com`, `search.cnbc.com`, `www.barrons.com`, `www.coindesk.com`, `www.investopedia.com`, `www.sec.gov`, `www.theblock.co`, `www.thestreet.com` |
| 10 Dark web | `2.intelx.io`, `api-pro.ransomware.live`, `api.ransomware.live`, `freetsa.org`, `haveibeenpwned.com`, `intelx.io`, `www.ransomware.live` |
| Control Panel | `query1.finance.yahoo.com` |
