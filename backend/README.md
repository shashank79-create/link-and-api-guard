# Backend: fast link check (layers 0–2)

FastAPI service that decides Safe / Suspicious / Dangerous for a link in about a second, without ever fetching the link itself.

## Run

```powershell
cd backend
py -3.11 -m venv .venv
.venv\Scripts\pip install -r requirements-dev.txt
copy .env.example .env   # add your Google Safe Browsing key
.venv\Scripts\uvicorn app.main:app --reload
```

Docs at http://127.0.0.1:8000/docs. Tests: `.venv\Scripts\python -m pytest`.

## API

`POST /v1/check` `{"url": "..."}` returns:

```json
{"verdict": "dangerous", "score": 99, "layer": 2,
 "reasons": ["Uses the name SBI in its address, but it is not SBI's official site (sbi.co.in).", "..."],
 "needs_deep_scan": false, "deep_scan_allowed": true, "domain": "sbi-kyc-update.xyz",
 "domain_age_days": null, "checks_unavailable": ["safe_browsing"], "cached": false,
 "url_hash": "...", "elapsed_ms": 412}
```

`422` with `code: private_address | unsupported_scheme | invalid | too_long | empty` for links that must not be checked.

`GET /v1/blocklist?since=<unix time>` returns hosts added since then (the phone pulls this daily).

## How a check flows

| Layer | Where | What |
|---|---|---|
| 0 | `rules.is_allowlisted` | Well-known sites and `*.gov.in` → Safe. Free-hosting hosts (sites.google.com, github.io…) are never allowlisted. |
| 1 | `threat_db` | Blocked host (or parent domain) → Dangerous; cached verdict by URL hash. |
| 2 | `checker` | Safe Browsing + RDAP domain age in parallel under a 1 s deadline, then `scoring.score`. |

Score = sum of rule weights (capped at 100): brand impersonation, lookalike domain, government lure, IP host, `@` trick, punycode, `.apk`, cheap TLD, free hosting, new domain, scam keywords… Under 30 Safe, 30–70 Suspicious (→ deep scan), over 70 Dangerous. Top three reasons are returned.

A Safe Browsing match is Dangerous and blocks the host for every user (except shared hosts like free-hosting sites, where only that URL's verdict is cached).

When an ML model exists it plugs in through `scoring.UrlModel`; the model alone can raise a link to Suspicious but needs a rule to agree before it reaches Dangerous. `features.UrlFeatures.numeric_vector()` is the feature set to train on.

## Safety and privacy in code

- `url_guard.normalize` rejects non-http(s) schemes and every private/local target, including encoded IPs (`2130706433`, `0x7f.1`, `0177.0.0.1`), IPv4-mapped IPv6, `.local`/`.internal` names and single-label hosts.
- Links that look like they carry a secret (reset/login/order tokens, long random values, `user:pass@`) get `deep_scan_allowed: false`, and only the query-stripped URL is sent to Safe Browsing.
- RDAP receives only the registered domain.
- The database stores URL hashes and hosts, never full links.

## Not done yet

- Layer 3 deep scan (urlscan.io), APK endpoint (VirusTotal / Androguard), user reports + review queue
- Redis cache, Postgres, rate limiting, auth between app and backend
- Better ML training data: safe URLs with paths and subdomains (see `ml/README.md`)
