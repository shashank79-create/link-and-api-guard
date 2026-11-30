# Backend: link checks (layers 0–3)

FastAPI service that decides Safe / Suspicious / Dangerous for a link: about a second for most links (layers 0–2), 10–30 s for a sandbox deep scan of the uncertain few (layer 3). The server never opens the link itself; only urlscan.io's sandbox does.

## Run

```powershell
cd backend
py -3.11 -m venv .venv
.venv\Scripts\pip install -r requirements-dev.txt
copy .env.example .env   # add your Google Safe Browsing and urlscan.io keys
.venv\Scripts\uvicorn app.main:app --reload
```

Docs at http://127.0.0.1:8000/docs. Tests: `.venv\Scripts\python -m pytest`. `GET /health` shows which of Safe Browsing, the ML model and the deep scan are active.

## API

### Fast check (layers 0–2)

`POST /v1/check` `{"url": "..."}` returns:

```json
{"verdict": "dangerous", "score": 99, "layer": 2,
 "reasons": ["Uses the name SBI in its address, but it is not SBI's official site (sbi.co.in).", "..."],
 "needs_deep_scan": false, "deep_scan_allowed": true, "domain": "sbi-kyc-update.xyz",
 "domain_age_days": null, "checks_unavailable": ["safe_browsing"], "cached": false,
 "url_hash": "...", "elapsed_ms": 412}
```

`422` with `code: private_address | unsupported_scheme | invalid | too_long | empty` for links that must not be checked.

### Deep scan (layer 3)

Call it when `/v1/check` says `needs_deep_scan: true` and `deep_scan_allowed: true`. The phone can open the page in Safe Mode meanwhile.

1. `POST /v1/deep-scan` `{"url": "..."}` returns `202` `{"scan_id": "...", "status": "pending", "poll_after_s": 10}`.
2. Poll `GET /v1/deep-scan/{scan_id}` every `poll_after_s` until `status` is `done` or `failed`:

```json
{"scan_id": "...", "status": "done", "verdict": "dangerous", "score": 100,
 "reasons": ["Pretends to be SBI and asks for your details, but it is not sbi.co.in.", "..."],
 "final_domain": "example-host.in", "redirected": false, "page_title": "SBI Net Banking",
 "screenshot_url": "/v1/deep-scan/{scan_id}/screenshot"}
```

3. `GET /v1/deep-scan/{scan_id}/screenshot` returns a PNG of the page, proxied from urlscan so the phone only talks to this server.

`page_title` is text from the scanned (possibly malicious) page: show it as plain text only.

Failures come back as `status: failed` with an `error_code`: `rate_limited`, `refused` (urlscan won't scan that target), `not_configured` (no or invalid API key), `unavailable`, `timeout` (120 s). `422 token_link` means the link may hold a private code and is never sent to the sandbox. Trusted and already-blocked links return `done` straight away with no scan. The same link scanned again within 24 h reuses the earlier scan.

### Blocklist

`GET /v1/blocklist?since=<unix time>` returns hosts added since then (the phone pulls this daily).

## How a check flows

| Layer | Where | What |
|---|---|---|
| 0 | `rules.is_allowlisted` | Well-known sites and `*.gov.in` are Safe. Free-hosting hosts (sites.google.com, github.io…) are never allowlisted. |
| 1 | `threat_db` | Blocked host (or parent domain) is Dangerous; otherwise a cached verdict by URL hash. |
| 2 | `checker` | Safe Browsing + RDAP domain age in parallel under a 1 s deadline, then `scoring.score`. |
| 3 | `deep_scanner`, `deep_scan` | urlscan.io visits the page (unlisted scan). We read its verdict, redirects, downloads and the captured HTML. |

**Fast-check score** = sum of rule weights (capped at 100): brand impersonation, lookalike domain, government lure, IP host, `@` trick, punycode, `.apk`, cheap TLD, free hosting, new domain, scam keywords… Under 30 Safe, 30–70 Suspicious (needs a deep scan), over 70 Dangerous. Top three reasons are returned.

A Safe Browsing match is Dangerous and blocks the host for every user (except shared hosts like free-hosting sites, where only that URL's verdict is cached).

**Deep-scan signals** (`deep_scan.analyze`):
- urlscan marks the page malicious: score 100, and the start and final hosts go on the shared blocklist
- the page names a brand or government service and asks for a password, OTP, card, Aadhaar or PAN, on a site that isn't the official one
- a form sends what you type to a different site
- a redirect to a different site (re-checked with the brand and lookalike rules)
- an `.apk` download, hidden iframes

Deep score = those weights + half the fast-check score, so a link that looked iffy but turns out to be an ordinary page drops back to Safe. The deep verdict replaces the cached fast-check verdict for that link.

When the ML model exists (`ml/`), it plugs in through `scoring.UrlModel`; the model alone can raise a link to Suspicious but needs a rule to agree before it reaches Dangerous.

## Safety and privacy in code

- `url_guard.normalize` rejects non-http(s) schemes and every private/local target, including encoded IPs (`2130706433`, `0x7f.1`, `0177.0.0.1`), IPv4-mapped IPv6, `.local`/`.internal` names and single-label hosts.
- Links that look like they carry a secret (reset/login/order tokens, long random values, `user:pass@`) get `deep_scan_allowed: false` and are refused by the deep scan; only the query-stripped URL is sent to Safe Browsing.
- RDAP receives only the registered domain.
- urlscan scans are always `unlisted`. The urlscan scan id never reaches the phone; it gets a random id of ours.
- The page HTML from urlscan is parsed with the stdlib `HTMLParser` as text. Nothing in it is executed, rendered or fetched.
- The database stores URL hashes and hosts, never full links.

## Not done yet

- APK endpoint (VirusTotal / Androguard), user reports + review queue
- Redis cache, Postgres, rate limiting, auth between app and backend
- Cloaking: some phishing pages show scanners a harmless page, so a deep-scan Safe is not a guarantee
- Better ML training data: safe URLs with paths and subdomains (see `ml/README.md`)
