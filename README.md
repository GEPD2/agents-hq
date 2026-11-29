# AGENTS-HQ Autonomous Intelligence Platform

A modular, local-first security intelligence platform built around Ollama LLMs.
All agents run fully on-device, no cloud AI, no telemetry, no external inference.
Everything is bound to `127.0.0.1`. Nothing is exposed outside localhost.

---

## Stack

| Component | Technology | Port |
|-----------|-----------|------|
| Control Panel | FastAPI + Jinja2 + vanilla JS | 8080 |
| Database | MySQL 8.4 (reports, IOCs, KB, threat actors) | 3306 |
| LLM | Ollama (qwen2.5:14b) | 11434 |
| Workflow | n8n (host network, listens on 127.0.0.1) | 5678 |
| TLS proxy | nginx (website-tls, HTTPS for the panel) | 8443 |
| Tor | osminogin/tor-simple | 9050 |
| Agents | Python 3.12 + http.server webhooks | 8763-8770 |

---

## Quick Start

### 1. Prerequisites

- Docker + Docker Compose
- Ollama running on the host with `qwen2.5:14b` pulled
- (Optional) Ghidra installed if using Agent-06

```bash
ollama pull qwen2.5:14b
```

### 2. Configure credentials

```bash
cp .env.example agent_01_osint/.env
# Edit agent_01_osint/.env - fill in your API keys
# The root .env controls MySQL passwords (docker-compose reads it)
cp .env.example .env
# Edit .env - set MYSQL_ROOT_PASSWORD and MYSQL_PASSWORD
```

### 3. Build and start

```bash
cd agents-hq
docker compose up --build -d
```

### 4. Open the control panel

```
https://127.0.0.1:8443   TLS via the website-tls proxy (self-signed, one browser trust prompt)
http://127.0.0.1:8080    loopback, direct to the app
```

The panel binds `127.0.0.1` only and is not exposed to the network. It sends security
headers (CSP, X-Frame-Options, nosniff) and validates the Host header (DNS-rebinding
defense).

**Login (required).** The panel gates the database and privileged settings behind a login.
A default admin account is seeded on first run:

```
username: GEPD2
password: tbHTP5eVmXRDHyQv
```

**You must change it on first sign-in.** After logging in with the default, the panel
sends you to a setup screen and blocks every page and API until you set a new password
(username optional; the new password must be at least 8 characters and cannot be the
shipped default). You can change the account again later in Settings > Account. The
credential is hashed (pbkdf2) into `runtime/auth.json` (gitignored); the plaintext above
is only the first-run default. `runtime/` is mounted into the container, so the account and
session survive restarts. `ALLOWED_HOSTS` (comma list) overrides the accepted Host headers.
See `SECURITY.md` for credential hygiene and the webhook / evidence security model.

The login cookie persists for `SESSION_TTL` seconds (default 604800 = 7 days). Repeated
failed logins from one IP are throttled: after `LOGIN_MAX_FAILS` (default 5) failures within
`LOGIN_WINDOW` (900s), that IP is locked out for `LOGIN_LOCKOUT` (900s).

**Status indicators.** The sidebar shows egress posture: **Tor** (SOCKS 9050), **VPN**
(a `tun/wg/utun/ppp` interface present on the host), and **Proxy** (reachability of
`PROXY_URL`, e.g. `socks5://127.0.0.1:1080` or `http://host:port`; unset = down). The
Ollama/MySQL/n8n dots were removed - if the panel loads through nginx, those are up.

**Geo Map** is fully offline: an SVG world map plotted by country, with keyless
IP-to-country resolution from a dataset `setup_stack.py` fetches into `website/data/`.
No API key and no external tiles.

**No external hosts in the browser.** All front-end libraries (Chart.js, Cytoscape,
marked, Prism) are vendored under `website/static/vendor/`, the font is self-hosted, and
the map is offline, so pages load nothing external and the CSP is `'self'` only. The panel's
server makes two outbound requests: Yahoo Finance prices for the tickers in the Market
correlation view, and the alert webhook if you set one. See `PRIVACY.md`.

**Database migrations.** Schema changes live in `mysql/migrations/*.sql`, tracked in a
`schema_migrations` table. They run automatically at website startup (after `init.sql`, the
fresh-container baseline) and can be applied manually with
`cd website && python -m services.migrations`.

**Dashboard KPI tiles** show a real time-series: a daily snapshot in `metrics_snapshots`
drives each tile's value, day-over-day delta, and sparkline (served by `/api/metrics`).

### Choose, warm up and stop the LLM

Nothing is preloaded. In **Settings > LLM model** pick one of the models installed in your local Ollama
and press **Warm up**: it is loaded into RAM/VRAM and stays there until you press **Stop**, which frees the
memory. While the model is stopped, agent runs are refused with an `error` event (they never load a model
by themselves). The card shows the memory available before you load and warns when a model will not fit.
Set `GPU_VRAM_GB` in the root `.env` so the fit check counts your GPU memory.

```bash
python3 setup_stack.py models                                    # installed models, choice, what is loaded
python3 setup_stack.py models --set qwen3-30b-abliterated-iq3:latest   # choose only, does not load
```

### Rotate the database passwords

```bash
python3 setup_stack.py rotate-db   # new random MySQL root + app passwords, saved to .env, never printed
```

### 5. Verify services

```bash
curl -s http://127.0.0.1:8080/api/status   # platform health
curl -s http://127.0.0.1:5678/healthz       # n8n
curl -s http://127.0.0.1:11434/api/tags     # Ollama
```

**VPN:** a VPN client that blocks local networks also blocks the Docker bridge, so agents and the panel
cannot reach MySQL (runs lose evidence, threat-actor and knowledge-base writes). Keep the VPN off while
AGENTS-HQ runs, or allow local networks / Docker bridges in the VPN client. A run that cannot reach the
database says "Knowledge base unreachable this run" in its first message and logs an `error` event.

### Run tests

```bash
cd website
pip install -r requirements-dev.txt
pytest
```

Covers the security surface (headers, CORS, Host allowlist, rate limits), the login flow,
endpoint shapes and input validation, and an offline-first asset check.

### Evaluate report rules on stored runs

Report checks are rules tested on every stored run, not on single examples:

```bash
pytest tests/                        # unit tests + invariants over every stored run
python3 tools/lexicon.py build       # relearn names vs ordinary words from stored data (after new runs)
python3 tests/eval/labels.py         # precision / recall of the rules on the lab's labelled cases
python3 tests/eval/scorecard.py reports/replay/<report>.md   # one replayed report
```

- Every live run of agents 08/09/10 saves its items to `reports/fixtures/`; `--replay <fixture>` re-runs
  the analysis on them without side effects (reports in `reports/replay/`).
- A new finding becomes a row in `tests/eval/labels.jsonl`. A rule change is accepted when no kind loses
  precision or recall (`labels.py --record` stores the new baseline).
- `runtime/config/lexicon.json` is built from local data and is not committed; without it the cold-start
  word lists apply (separate baseline).

### Stop

```bash
docker compose down
```

### Rebuild after code changes

```bash
docker compose up --build -d
```

---

## Control Panel (`/` - port 8080)

The web UI is the primary interface for the platform. All agent runs, report viewing, and configuration happen here.

| Page | URL | Description |
|------|-----|-------------|
| Dashboard | `/` | Platform health, agent status, stats, charts, activity timeline |
| Agents | `/agents` | Run agents, stream live logs via SSE, tail Docker logs |
| Reports | `/reports` | Browse all generated reports, fulltext search, delete |
| Report Viewer | `/reports/{filename}` | Rendered markdown, IOC sidebar with pivot links |
| Knowledge Base | `/kb` | Search MySQL RAG documents across all collections |
| Threat Actors | `/threat-actors` | Threat actor profiles ingested by Agent-10 |
| Settings | `/settings` | API keys, ticker watchlist, onion targets, alert channels |
| Timeline | `/timeline` | Chronological dot-plot of all reports by agent with zoom controls |
| IOC Explorer | `/iocs` | All extracted IOCs from all reports, filterable by type |
| Pivot | `/pivot/{type}/{value}` | Cross-report correlation for any IOC value |
| Batch OSINT | `/batch` | Run Agent-01 sequentially over a target list, live progress and summary report |
| Market x Security | `/market-intel` | Live security-sector stock prices against security-event activity (dual-axis) |
| Case Files | `/cases`, `/cases/{id}` | Group intel into investigations, Ollama auto-brief, ZIP export |
| Geo Map | `/map` | IP indicators on an offline SVG world map, top-countries sidebar |
| MITRE ATT&CK | `/attack` | Techniques mapped from Agent-10 findings, by tactic (offline index) |
| Event Log | `/events` | Shared UTC log of every agent run, report and rejected webhook |
| Intelligence Graph | `/graph` | Cytoscape link analysis of IOCs, co-occurrence edges, PNG export |

---

## Agent Roster

| # | Agent | Status | Port | Schedule |
|---|-------|--------|------|----------|
| 01 | OSINT Collector | ✅ Built | 8765 | On-demand |
| 02 | Task Recon | ✅ Built | - | Subprocess |
| 03 | RAG Knowledge Base | ✅ Built | - | Passive store (MySQL) |
| 04 | Master Orchestrator | ✅ Built | 8764 | On-demand |
| 05 | Red Team | ✅ Built | 8763 | On-demand |
| 06 | Ghidra RE | ✅ Built | 8766 | On-demand |
| 07 | Crypto Analysis | ✅ Built | 8767 | On-demand |
| 08 | News Intel | ✅ Built | 8768 | Every 6h (n8n cron) |
| 09 | Market Intel | ✅ Built | 8769 | Daily 13:30 UTC (n8n cron) |
| 10 | Dark Web Monitor | ✅ Built | 8770 | Every 12h (n8n cron) |

### Agent-01 OSINT Collector
Maps the public attack surface of any target type:
- **Domain** → WHOIS, DNS, crt.sh, subdomains, Wayback, reverse IP
- **IP** → Shodan, GreyNoise, Censys, AbuseIPDB, ASN/BGP, ipinfo
- **Email** → HIBP breach check, Hunter.io pattern, DNS
- **Phone** → Numverify carrier/region
- **Company** → web search, cert search, email harvest
- **Image** → EXIF/GPS extraction

Modes: `fast` (15 steps) | `deep` (25) | `adaptive` (30) | `insane` (60)

Webhook: `POST http://127.0.0.1:8765/webhook/agent01`

### Agent-02 Task Recon
Penetration testing: `nmap` → RAG lookup → ExploitDB → NVD → report.
ReAct loop with tools: `shell`, `web_search`, `exploitdb`, `rag_lookup`, `file_write`, `python_exec`.
`shell` runs argv only (no shell). Unattended it allows nmap with safe flags, searchsploit, dig,
host and whois; anything else, and every `python_exec`, needs an interactive `yes` and is refused
in webhook/orchestrated runs. The sudo password (if given) goes to sudo over stdin, never argv.

### Agent-03 RAG Knowledge Base
Passive MySQL-backed store. Not a running process.
All other agents write to it via `tools/rag_mysql.py` after each run.
Queryable at `/kb` in the control panel.

### Agent-04 Master Orchestrator
Routes any input to the correct agent pipeline.

| Input | Pipeline |
|-------|----------|
| IP / Domain | Agent-01 → Agent-02 → Agent-03 |
| Email / Phone | Agent-01 |
| Hash | Agent-01 (VT) → Agent-06 (Ghidra) |
| File / Binary | Agent-06 → Agent-01 (IOCs) → Agent-03 |
| CVE ID | Agent-03 (RAG) → Agent-02 (NVD) |

Webhook: `POST http://127.0.0.1:8764/webhook/agent04`

### Agent-05 Red Team
PTES methodology + MITRE ATT&CK framework.
- **Advisory mode** (webhook): full attack surface analysis, kill chain, technique mapping.
- **Active mode** (CLI only): ReAct loop with real execution - every action requires human approval (`yes`/`no` prompt, no bypass).

Webhook: `POST http://127.0.0.1:8763/webhook/agent05` (advisory only)

### Agent-06 Ghidra RE
Full binary reverse engineering pipeline:
`binary_info` → `hash` → `VirusTotal` → `PE analysis` → `strings` → `IOC extract`
→ `Ghidra decompile` → `function map` → `YARA generate` → `RAG ingest`

Requires Ghidra installed at `$GHIDRA_PATH` (auto-detects `/opt/ghidra`).
Webhook: `POST http://127.0.0.1:8766/webhook/agent06`

### Agent-07 Crypto Analysis
- Hash identification + cracking (hashcat GPU / john CPU fallback)
- TLS audit across all protocol versions, vuln checks (POODLE, BEAST, SWEET32…)
- X.509 certificate chain analysis
- Entropy check on binaries (flags encrypted/packed to Agent-06)

Webhook: `POST http://127.0.0.1:8767/webhook/agent07` (TLS/cert only - hash cracking requires CLI)

### Agent-08 News Intel
30+ sources across 5 intelligence tracks (CTI feeds, CISA KEV, NVD, GovCERT, GeoInt, Patents).
Runs every 6 hours via n8n cron. Writes findings to MySQL RAG.

Webhook: `POST http://127.0.0.1:8768/webhook/agent08` with `{"since": 6}`

### Agent-09 Market Intel
Tracks cybersecurity stocks (CRWD, PANW, S, FTNT, CYBR…), generates RSI/MACD/BB signals,
correlates market moves with threat activity from Agent-08 and Agent-10.

Webhook: `POST http://127.0.0.1:8769/webhook/agent09`

### Agent-10 Dark Web Monitor
Monitors `.onion` sites, paste sites, and leak forums via Tor.
Extracts IOCs, builds threat actor profiles in MySQL, scores findings by severity.
Supports Tor-proxied requests: `POST {"tor": true}`.

Webhook: `POST http://127.0.0.1:8770/webhook/agent10`

**Evidence integrity.** Before scoring or the LLM, each run's raw capture is frozen in
`reports/evidence/<run_id>/` (`capture.jsonl` + `manifest.json`, SHA-256 per item and per file,
read-only), timestamped with RFC 3161 by FreeTSA (`manifest.tsq` / `manifest.tsr`, only the hash
leaves the machine), and logged in the hash-chained `reports/evidence/custody.jsonl`. The report
gets code-generated `MITRE ATT&CK Mapping` and `Evidence Integrity` sections, and its final hash
goes into the custody log.

**Leaked passwords are masked.** The password of every `email:password` pair is replaced by `****`
(`tools/redact.py`) in fixtures, the items the model and the report see, the IOC extractor's output,
reports, logs and database writes. Only `capture.jsonl` keeps the text exactly as collected, because
the evidence hashes depend on it; treat `reports/evidence/` as sensitive.

```bash
python3 agent_10_darkweb/agent_10_darkweb.py --verify DW_20261126T120000Z_ab12cd
python3 agent_10_darkweb/agent_10_darkweb.py --retimestamp DW_20261126T120000Z_ab12cd
```

**ATT&CK mapping.** Offline, from `data/attack/attack-index.json` (built from the pinned
Enterprise STIX bundle with `tools/build_attack_index.py`). Group names are matched to ATT&CK
groups and software (high confidence); keyword rules and LLM-cited ids are low confidence, and
LLM ids that do not exist in ATT&CK are rejected.

---

## Data Flow

```
                    ┌──────────────────────┐
                    │    Web Control Panel │  :8080
                    │  (run / view / pivot)│
                    └──────────┬───────────┘
                               │ HTTP webhooks
        ┌──────────────────────┼──────────────────────┐
        ▼                      ▼                      ▼
    Agent-04             Agent-01              Agent-08/09/10
   Orchestrator         OSINT Collector         Scheduled feeds
        │                     │                      │
        ├──► Agent-01          │                      │
        ├──► Agent-02          └──► Agent-06 ◄────────┘
        ├──► Agent-05               Ghidra RE  (binary samples)
        └──► Agent-06          
                               All agents
                                   │
                                   ▼
                         MySQL (tools/rag_mysql.py)
                         ├── documents        (RAG KB)
                         ├── threat_actors    (Agent-10 profiles)
                         └── iocs             (IOC Correlation Engine)
```

---

## File Structure

```
agents-hq/
├── docker-compose.yml           All services
├── Dockerfile                   Shared agent image (Python 3.12)
├── requirements.txt             Shared agent Python deps
├── .env.example                 Template - copy to .env and agent_01_osint/.env
├── setup_stack.py               One-command stack launcher (python3 setup_stack.py)
│
├── agent_01_osint/
│   ├── agent_01_osint_v3.py
│   └── .env                     API keys (gitignored) - shared by all agents
│
├── agent_02_task/agent.py
├── agent_03_rag/                ingest.py, query.py (CLI over the MySQL knowledge base)
├── agent_04_orchestrator/agent_04_orchestrator.py
├── agent_05_redteam/agent_05_redteam.py
├── agent_06_ghidra/agent_06_ghidra.py
├── agent_07_crypto/agent_07_crypto.py
├── agent_08_news_intel/agent_08_news_intel.py
├── agent_09_market_intel/agent_09_market_intel.py
├── agent_10_darkweb/agent_10_darkweb.py, evidence.py, tsa/ (FreeTSA certs)
│
├── tools/
│   ├── rag_mysql.py             Shared RAG module - all agents import this
│   ├── webhook_guard.py         Token / Content-Type / Host gate for agent webhooks
│   ├── safe_write.py            Report writes confined to reports/
│   ├── event_log.py             Shared UTC event log + per-agent log files
│   ├── attack_map.py            Offline MITRE ATT&CK mapper
│   └── build_attack_index.py    STIX bundle -> data/attack/attack-index.json
│
├── data/attack/                 attack-index.json (raw STIX bundle fetched, not committed)
│
├── mysql/
│   ├── init.sql                 Baseline schema: documents, threat_actors, iocs, cases
│   └── migrations/              001 metrics, 002 evidence_runs + attack_mappings
│
├── website/                     FastAPI control panel
│   ├── main.py
│   ├── Dockerfile
│   ├── routers/                 agents, reports, kb, settings, iocs, batch, market, cases, map_router, graph_router, events, evidence
│   ├── services/                agent_monitor, alerter, ioc_store, mysql_client, report_parser, log_streamer, batch_runner, market_correlator, case_store, case_exporter, geo_store, graph_builder, ollama, evidence_store
│   ├── templates/               Jinja2 HTML (base, dashboard, agents, reports, kb, threat_actors, settings, timeline, iocs, pivot, batch, market_intel, cases, case_detail, map_view, graph, events, attack)
│   └── static/                  CSS + JS (no build step, no Node.js)
│
├── runtime/                     auth.json, certs/, torrc, config/*.json, nginx-website.conf (TLS proxy)
│
├── n8n_workflows/               n8n workflow JSON exports
├── yara/                        YARA rules generated by Agent-06
├── reports/                     All agent output (gitignored - may contain PII)
│   ├── evidence/                Agent-10 captures, manifests, RFC 3161 tokens, custody.jsonl
│   ├── events/events.jsonl      Shared event log (UTC)
│   ├── logs/agentNN.log         Per-agent console logs (tailed by the panel)
│   └── samples/                 Files Agent-06 may analyse via webhook
```

---

## API Keys

All keys live in `agent_01_osint/.env` (gitignored). Use the Settings page at
`http://127.0.0.1:8080/settings` to update individual keys without editing files manually.

| Key | Service | Free tier |
|-----|---------|-----------|
| `OTX_API_KEY` | AlienVault OTX | Yes |
| `FINNHUB_API_KEY` | Finnhub (market data) | Yes |
| `INTELX_API_KEY` | IntelligenceX | Yes |
| `HIBP_API_KEY` | Have I Been Pwned | Paid |
| `VT_API_KEY` | VirusTotal | Yes |
| `IPINFO_TOKEN` | ipinfo.io (Geo Map IP geolocation) | Yes |
| `SHODAN_API_KEY` | Shodan | Paid |
| `GREYNOISE_API_KEY` | GreyNoise | Yes |
| `CENSYS_ID` / `CENSYS_SECRET` | Censys | Yes |
| `HUNTER_KEY` | Hunter.io | Yes |
| `URLSCAN_KEY` | urlscan.io | Yes |
| `SECURITYTRAILS_KEY` | SecurityTrails | Yes |
| `ABUSEIPDB_KEY` | AbuseIPDB | Yes |

| `RANSOMWARE_LIVE_API_KEY` | ransomware.live PRO for Agent-10 (without it: free API v2, 1 req/min, personal use) | Yes |

Free / keyless sources always available: crt.sh, Wayback CDX, BGPView, HackerTarget,
DuckDuckGo, NVD NIST, ExploitDB, Shodan InternetDB.

---

## Alert System

Configure in Settings → Alert Channels. Fires on any `CRITICAL` finding after an agent run.

**Webhook** (Slack / Discord / custom): set `ALERT_WEBHOOK_URL` in `.env`.

**Email via SMTP**: set `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `ALERT_EMAIL_TO`.

Use the **Send Test** button to verify channels before relying on them.

---

## IOC Correlation

Every report viewed in the control panel automatically ingests its IOCs into MySQL.
Use **IOC Explorer** (`/iocs`) to browse all extracted indicators across all reports,
then click **Pivot ↗** on any IOC to see which other reports contain it and what
other IOCs co-occur with it in the same reports.

Bulk-ingest all existing reports at once: IOC Explorer → **Scan All Reports**.

---

## Triggering Agents Manually

Via the control panel (recommended): Agents → Run Now.

Every webhook needs the per-install token that `setup_stack.py start` writes to the root
`.env` as `AGENT_WEBHOOK_TOKEN`, plus `Content-Type: application/json` and a `127.0.0.1` /
`localhost` Host. Anything else is refused (401/415/400) and logged in the Event Log. In n8n,
use an HTTP Request node with a Header Auth credential (`X-AHQ-Token`).

Via curl:
```bash
set -a; . ./.env; set +a      # loads AGENT_WEBHOOK_TOKEN into this shell only

# OSINT on a target
curl -s -X POST http://127.0.0.1:8765/webhook/agent01 \
  -H "Content-Type: application/json" -H "X-AHQ-Token: $AGENT_WEBHOOK_TOKEN" \
  -d '{"target": "example.com", "mode": "deep"}'

# News intel (last 6 hours)
curl -s -X POST http://127.0.0.1:8768/webhook/agent08 \
  -H "Content-Type: application/json" -H "X-AHQ-Token: $AGENT_WEBHOOK_TOKEN" \
  -d '{"since": 6}'

# Dark web monitor (via Tor)
curl -s -X POST http://127.0.0.1:8770/webhook/agent10 \
  -H "Content-Type: application/json" -H "X-AHQ-Token: $AGENT_WEBHOOK_TOKEN" \
  -d '{"tor": true}'
```

Agent-06 webhook runs only analyse files placed under `reports/samples/`.

---

## Requirements

| Resource | Minimum | Notes |
|----------|---------|-------|
| OS | 64-bit Linux with Docker Engine + Compose v2 | Debian-based distributions tested |
| RAM | 16 GB | qwen2.5:14b runs on the host through Ollama |
| GPU | optional, NVIDIA 4 GB+ VRAM | speeds up Ollama and hashcat (Agent-07) |
| Disk | 30 GB free | models, images, reports and evidence |
