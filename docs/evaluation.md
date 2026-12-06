# Evaluation

Run on 6 Dec 2026 against the backend version deployed on Render (commit `aef5ec7`), started locally with an empty cache so no link was pre-answered. Reproduce with `eval/run_link_eval.py` (see the end of this page).

## 1. Fresh-link test: Link & APK Guard vs Google Safe Browsing alone

### Method

- **Phishing set:** 100 links from the [OpenPhish](https://openphish.com/) public feed, fetched the same day (300 links, 272 sites). One link per site so a single campaign cannot dominate, then a random sample (seed 7). These are live, recently reported phishing pages.
- **Safe set:** 99 hand-picked real links an Indian user might tap: banks and UPI, government services (parivahan, UIDAI, income tax), shopping, food, travel, news articles, social media, education, utilities, and two link shorteners. 39 are on the backend's allowlist of major sites; 60 are not and are judged by the rules and the ML model.
- **What each link goes through**, exactly as when a user taps it in the app:
  1. the **fast check** (`POST /v1/check`): allowlist, blocklist and cache, Google Safe Browsing, domain age, rules and the ML model;
  2. the **sandbox deep scan** (`POST /v1/deep-scan`, urlscan.io), only when the fast check asks for one (Suspicious, or a shortened link).
- **Baseline:** Google Safe Browsing alone, queried directly for every link. This is what Chrome and many other "link checker" apps rely on.
- "**Flagged**" means the app shows Suspicious or Dangerous, so the user is warned before the page opens.
- Links were sent only as text to the backend, Google and urlscan.io. Nothing was opened on the test machine or phone.

### Results

| | Phishing links flagged (higher is better) | Safe links flagged (lower is better) |
|---|---|---|
| **Google Safe Browsing alone** | 17 / 100 (17%) | 0 / 99 (0%) |
| **Link & APK Guard, fast check** (answer within ~1 s) | 64 / 100 (64%) | 7 / 99 (7.1%) |
| **Link & APK Guard, after deep scan** (final answer) | **58 / 100 (58%)** | **0 / 99 (0%)** |
| of which shown as Dangerous | 53 / 100 | 0 / 99 |

- **Every link Safe Browsing caught, the app caught too** (17 of 17). The app's other layers caught **41 more** phishing links that Google did not yet list: 3.4 times as many in total.
- **No false alarms in the end.** The fast check flagged 7 safe links (ajio.com, 1mg.com, jio.com, livemint.com, drive.google.com, bit.ly, tinyurl.com); the deep scan visited each and cleared all 7. The cost is a wait of about 20 s for those links.
- Safe Browsing was reachable for every link (no "check unavailable" cases).

### Speed

| Step | Median | 95th percentile | Max |
|---|---|---|---|
| Fast check (server time) | **0.15 s** | 0.75 s | 1.03 s |
| Fast check (round trip from client) | 0.16 s | 0.75 s | |
| Deep scan, start to verdict (52 scans) | **24 s** | 49 s | 72 s |

98.5% of fast checks finished under 1 second, the plan's target. A deep scan was needed for 45 of 100 phishing links and 7 of 99 safe links.

### Where it fails (error analysis)

**Missed phishing (42 links)** fall into three groups:

1. **Pages on free hosting platforms (31 of 42 misses).** Of the 100 phishing links, 71 were on platforms where anyone can publish a page for free (Cloudflare `pages.dev` and `workers.dev`, Blogspot, Vercel, GitHub Pages, Weebly, Square). The app recognises these and adds risk, but a link on such a platform with no other warning sign scores just under the Suspicious line (20–29 out of 100), so it is shown as Safe and is **never sent to the sandbox**. Examples: `instagramloginsignup.vercel.app`, `coinbaseupdate.weebly.com`, `trezos-uite-apps.pages.dev` (a fake Trezor crypto wallet).
2. **The deep scan lowered 6 correct warnings to Safe.** When the sandbox finds no login form, app download or known brand on the page, the app halves the fast-check score. On these 6, the page was probably already taken down, showed the sandbox a harmless page (cloaking), or imitated a brand the app does not know (Spectrum, Aramex and Xfinity are US/Gulf brands; the brand list is focused on India).
3. **Ordinary-looking domains (5 misses),** such as `chtme.com` and `nepbe.com`, with nothing suspicious in the name. Only Safe Browsing or a community report can catch these, and Safe Browsing had not listed them yet.

**False alarms:** none in the final answer. The 7 fast-check flags on safe links come from the ML model scoring some brand-like names high (`ajio`, `1mg`, `jio`, `drive.google`) and from shorteners always being scanned.

### What these numbers mean, and limits

- **Fresh phishing is hard.** Safe Browsing catching only 17% is typical for links reported in the last hours or days: blocklists lag behind new campaigns. That gap is the reason for the app's extra layers.
- **The phishing set is international**, as OpenPhish is. Most targets were US and global brands (Instagram, Coinbase, Ledger, AT&T, Netflix), not Indian banks. The app's brand and government rules are tuned for India, so Indian scams may be caught at a higher rate than measured here, but this test does not show that.
- **The safe set is small and hand-picked**, so 0% false alarms means "none in these 99", not "never". A larger safe set (e.g. the Tranco top sites filtered to India) would give a tighter estimate.
- **One snapshot, one day.** Phishing pages are taken down within hours; some were probably already offline when scanned, which is a cause of the 6 downgrades.

### Fixes these results point to

1. **Send free-hosting links to the sandbox,** as shortened links already are. This targets the largest group of misses (31 of 42).
2. **Do not lower a warning when the sandbox page is empty, offline or shows nothing:** lack of evidence on a page is not evidence of safety.
3. **Add common global brands** (Instagram, Facebook, Netflix, PayPal, Coinbase, Ledger, Microsoft, Apple…) to the brand list used on scanned pages.

## 2. ML model (domain names)

Held-out test set of 26,309 domains from the UCI PhiUSIIL dataset; full details in [`ml/README.md`](../ml/README.md).

| | Previous model | Current model |
|---|---|---|
| Inputs | 16 hand-made domain features | + character patterns of the domain name |
| Phishing caught at the Suspicious threshold | 33% | **42%** |
| False alarms at that threshold | 2.8% | 2.7% |
| ROC-AUC | 0.73 | **0.81** |
| Real Indian sites wrongly flagged (40 tested, not on the allowlist) | 0 | 1 |

## 3. APK check

Not yet measured. Tested by hand on a real phone (Android, model CPH2629): the official Chrome APK was rated Safe (14/100, 0 of 64 VirusTotal engines), and a debug-signed test app Safe (15/100) with the warning "signed with a developer test key". A proper test needs known Android malware hashes (e.g. from MalwareBazaar, which requires a free API key) against Play Store apps.

## 4. On-device checks (real phone, 5 Dec 2026)

| Test | Result |
|---|---|
| Tap `example.com` in another app | Safe, opened in Chrome without stopping the user |
| Tap Google's phishing test page | Dangerous 100/100: "Google Safe Browsing lists this link as dangerous" |
| Tap `sbi-kyc-update.xyz/login` | Dangerous 97/100, from the domain name alone |
| Tap a shortened link | Sandbox verdict with screenshot in 27–29 s |
| `example.com` and `sbi-kyc-update.xyz/login` again through the hosted server (Render), with the local server stopped | Same verdicts (Safe; Dangerous 97/100) |

## Reproduce

```powershell
# 1. fresh phishing feed (text only; never opened)
curl.exe -sL -o eval\data\openphish_feed.txt https://openphish.com/feed.txt
# 2. backend with an empty cache (backend/.env must have all three API keys)
$env:DATABASE_PATH="eval\data\eval.db"; backend\.venv\Scripts\uvicorn app.main:app --app-dir backend --port 8000
# 3. in another terminal
backend\.venv\Scripts\python eval\run_link_eval.py --server http://127.0.0.1:8000
```

Writes `eval/results/link_eval_summary.json` (committed) and `eval/data/link_eval_rows.json` (per link; not committed because it lists live phishing URLs). Results will differ on another day because the feed changes.
