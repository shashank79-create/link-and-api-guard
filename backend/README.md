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

Docs at http://127.0.0.1:8000/docs. Tests: `.venv\Scripts\python -m pytest`. `GET /health` shows whether login is on, and which of Safe Browsing, the ML model, the deep scan and VirusTotal are active.

## API

### Login and limits (`access.py`)

On when `AUTH_SECRET` is set. Any hosted server needs it; `render.yaml` has Render generate one. Leave it empty on your own PC (the scripts in `eval/` expect that).

`POST /v1/register` returns `{"token": "<random id>.<signature>"}`. The phone sends it as `Authorization: Bearer <token>` on every other `/v1` call. `/health` stays open for Render's health checks.

| Problem | Answer |
|---|---|
| No login, or one we did not sign | `401`, `code: login_required`. The app signs up again and retries once. |
| Over a limit | `429`, `code: too_many_requests`, with `Retry-After` and a message the app shows |

| Limit | Per app install | Per network address |
|---|---|---|
| Sign-ups | – | 30 an hour |
| Link checks | 60 a minute, 1,000 a day | 300 a minute, 3,000 a day |
| Deep scans | 20 an hour | 40 an hour |
| APK checks | 20 an hour | 80 an hour |
| Screenshots | 30 an hour | 120 an hour |
| Scan polling, blocklist | 120 a minute | 600 a minute |

For all callers together, the server also stops at 80 urlscan scans an hour (quota: 100), 400 VirusTotal lookups a day (quota: 500) and 9,000 Safe Browsing lookups a day (quota: about 10,000; check yours in the Google Cloud console). Reused and cached answers do not count. Past that, a deep scan returns `rate_limited`, and link and APK checks go on without that service and say so. The settings are `URLSCAN_HOURLY_BUDGET`, `VIRUSTOTAL_DAILY_BUDGET` and `SAFE_BROWSING_DAILY_BUDGET`.

**Why it is built this way**
- **No secret in the app.** A key shipped in an APK can be extracted by anyone. Each install gets its own random id instead, signed by the server with HMAC-SHA256.
- **No accounts stored.** The signature proves the login, so it survives Render's free plan wiping the disk. The id is random and says nothing about the phone or its user.
- **Two counters.** Many phones on a mobile network share one address, so the address limit alone would punish strangers. The install limit alone could be dodged by signing up again.
- **The real address** comes from `CLIENT_IP_HEADER`. On Render that is `CF-Connecting-IP`: Cloudflare refuses requests that try to fake it (tested 30 Dec 2026). `X-Forwarded-For` can be faked, so it is never used: hosted servers must run uvicorn with `--no-proxy-headers` (as `render.yaml` does), because uvicorn reads that header by default. The flag also keeps callers' addresses out of the access log; the limiter holds them in memory only.

**Turning it on for the hosted server** (the order matters: app builds from before 30 Dec 2026 cannot sign in and will ask to be updated)
1. Install the new app build. It also works with a server that has no login.
2. Merge to `main`. Render redeploys, generates `AUTH_SECRET` and sets the rest from `render.yaml`. If the service was not created from the Blueprint, set the two variables and the start command in the dashboard.
3. Check that `/health` says `"login": true`, then run `eval/run_abuse_test.py --server https://link-apk-guard.onrender.com`. Every line should say STOPPED.
4. Right after that, take a phone on mobile data, clear the app's storage and check a new link. It must be answered. The PC has just used up its sign-ups, so if this phone cannot sign up either, `CF-Connecting-IP` is not reaching the server and everyone shares one limit.

**Not confirmed yet:** that Render passes `CF-Connecting-IP` on to the app. Step 4 is the test.

**What it does not do**
- It does not prove the caller is the real app: anyone can sign up. Only a service like Play Integrity can, and it needs a Play Store listing.
- An attacker with a few addresses can still use up a shared budget. Deep scans then stop for everyone until the hour is over; fast checks keep working.
- All counts live in memory and start again when the server restarts. Render's free plan stops the server after 15 idle minutes, so someone patient gets fresh limits. The outside services' own quotas are the final ceiling.
- Domain-age lookups (RDAP) have no key or shared budget; only the link-check limits bound them.
- One login cannot be cancelled on its own. Changing `AUTH_SECRET` cancels all of them, and the apps sign up again by themselves.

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

### APK check (before install)

`POST /v1/apk/check` takes what the phone read from the APK. **The APK file itself is never uploaded**, to us or to VirusTotal:

```json
{"sha256": "<64 hex>", "package_name": "com.echallan.pay", "label": "RTO e-Challan", "version_name": "1.0",
 "file_size": 2345678, "permissions": ["android.permission.READ_SMS", "..."],
 "has_accessibility_service": true, "has_notification_listener": false, "has_device_admin": false,
 "cert_sha256": ["<64 hex>"], "cert_subjects": ["CN=..."], "installed_cert_sha256": null}
```

Returns `verdict`, `score`, top-3 `reasons`, `can_do` (every risky capability in plain words, e.g. "Read your SMS messages, including bank OTPs"), a `virustotal` summary (or `null` + `checks_unavailable: ["virustotal"]`) and `sha256`.

Signals (`apk.py`):
- VirusTotal hash lookup: 3+ engines flag it → Dangerous (100); 1–2 → +30; never seen → +5.
- SMS read + Accessibility service → the OTP-stealer pattern (+60).
- Risky capabilities: Accessibility, notification reader, device admin, SMS read/send, draw over apps, install other apps, contacts, calls.
- Name claims a bank/UPI/government brand but the package isn't the official one (official package list in `BRAND_APPS`; verify it before the demo).
- Lure names: wedding invitation, challan, KYC, electricity bill, reward…
- Signature differs from the installed app with the same package (a fake "update"); debug/test signing key; unreadable signature.

VirusTotal results are cached per hash (7 days if found, 1 day if unknown), which matters on the free API tier (4 lookups/minute).

### Blocklist

`GET /v1/blocklist?since=<unix time>` returns hosts added since then (the phone pulls this daily).

## How a check flows

| Layer | Where | What |
|---|---|---|
| 0 | `rules.is_allowlisted` | Well-known sites and `*.gov.in` are Safe. Free-hosting hosts (sites.google.com, github.io…) are never allowlisted. |
| 1 | `threat_db` | Blocked host (or parent domain) is Dangerous; otherwise a cached verdict by URL hash. |
| 2 | `checker` | Safe Browsing (2.5 s deadline) + RDAP domain age (1 s) in parallel, then `scoring.score`. |
| 3 | `deep_scanner`, `deep_scan` | urlscan.io visits the page (unlisted scan). We read its verdict, redirects, downloads and the captured HTML. |

**Fast-check score** = sum of rule weights (capped at 100): brand impersonation, lookalike domain, government lure, IP host, `@` trick, punycode, `.apk`, cheap TLD, free hosting, new domain, scam keywords… Under 30 Safe, 30–70 Suspicious (needs a deep scan), over 70 Dangerous. Top three reasons are returned.

**Measured live (2026-12-02):** Safe Browsing answers in ~0.1 s on a warm connection but ~1.2 s on a cold one, so the server warms it at startup and keeps connections open for 4 minutes. RDAP takes 0.9–3 s: when it misses its 1 s deadline the check goes on without it, but the lookup finishes in the background, so the next link to that site has the domain age. Typical checks then take ~0.1 s with every signal present. A verdict made while Safe Browsing didn't answer is cached for only 5 minutes on the server, and not at all on the phone.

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

- User reports + review queue
- Server-side APK analysis (Androguard) for hidden launcher icons; it would need the APK uploaded, which we avoid for now
- Redis cache and Postgres. Either would let the rate-limit counts survive a restart
- Play Integrity, to tell the real app from a script
- A size limit on request bodies
- Cloaking: some phishing pages show scanners a harmless page, so a deep-scan Safe is not a guarantee
- Better ML training data: safe URLs with paths and subdomains (see `ml/README.md`)
