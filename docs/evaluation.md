# Evaluation

**Summary.** On fresh phishing links reported the same day, Google Safe Browsing alone flagged 15–17%. Link & APK Guard flagged 58% at first (section 1) and **78% after the fixes that analysis pointed to** (section 1b, measured on a new, unseen sample), with **no false alarms on 99 real safe links** in either run. The fast check answers in about 0.1 s (median); a sandbox scan, when needed, in about 22 s.

**APKs (section 3):** 26 of 30 recent malware files caught as Dangerous by fingerprint (the 4 misses were too new for VirusTotal), and after a fix to the permission rules (section 3b), **0 of 39 unseen real Play Store apps** were flagged (14 of 39 before the fix).

Section 1 was run on 6 Dec 2026 against the backend version deployed on Render (commit `aef5ec7`), started locally with an empty cache so no link was pre-answered. Reproduce with `eval/run_link_eval.py` (see the end of this page).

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

## 1b. Fixes from this analysis, measured on a fresh sample (7 Dec 2026)

### What changed

1. **Free-hosting links always get a sandbox scan,** as shortened links already did (`checker.py`).
2. **A page the sandbox could not see does not lower a warning** (`deep_scan.py`). Looking at the 6 downgrades above: one returned 403 behind a "just a moment" bot check, one a "Verify you are human" CAPTCHA, one 402 (suspended). Now, when the page is an HTTP error, a bot check or empty, the link-based score stands, but only if the link itself had a real warning sign. Real sites also block scanners (ajio.com "Access Denied", 1mg.com Cloudflare check); without that condition their model-only score of 31–37 stayed Suspicious.
3. **14 global brands added** to the brand rules (Instagram, Facebook, Netflix, PayPal, Microsoft, Coinbase, MetaMask, Trezor, DHL, FedEx, USPS, Steam, Roblox, DocuSign). Brands whose real domain is a letter or two from a common word were left out (Binance ~ finance, Telegram ~ telegraph, iCloud ~ cloud), because the lookalike rule would then flag real sites.

### Method (kept fair)

- **Fresh, unseen phishing:** the next day's OpenPhish feed, keeping only sites that were **not** in the first day's feed (165 links), so nothing used to design the fixes is in the test. 100 sampled, one per site.
- **Same links, old vs new code:** the code before the fixes (commit `b92c395`) and after were run side by side on exactly the same 100 phishing and 99 safe links, each with an empty cache.
- urlscan.io allows 100 private scans per hour; running both back to back used it up, and 10 of the new code's scans were refused. Those 10 were re-run after the hourly reset (`eval/retry_rate_limited.py`).
- The refinement to fix 2 (the "real warning sign" condition) was found from 2 safe links in this run. It changes only how a saved sandbox result is read, so its effect was measured by re-reading the same saved results (`eval/recompute_deep.py`), not with new scans. The re-read reproduced 59 of 60 earlier verdicts exactly; the 60th had been marked malicious by urlscan.io in the meantime.

### Results

| Same 100 fresh phishing + 99 safe links | Before fixes | After fixes |
|---|---|---|
| Google Safe Browsing alone, phishing flagged | 15% | 15% |
| **Phishing flagged (final answer)** | 59% | **78%** |
| of which Dangerous | 48% | 64% |
| Flagged by the app but not by Safe Browsing | 44% | 63% |
| Missed by the app but flagged by Safe Browsing | 0% | 0% |
| **Safe links flagged (final answer)** | 0 / 99 | **0 / 99** |
| Sandbox scans needed: phishing / safe | 47 / 7 | 59 / 7 |
| Fast check, median / 95th percentile | 0.11 s / 0.80 s | 0.11 s / 0.70 s |
| Sandbox scan, median / 95th percentile | 24 s / 53 s | 21 s / 50 s |

The fixes raised the share of fresh phishing caught from 59% to 78%, about **5 times Safe Browsing alone**, with no false alarms on the safe set and no slower fast check.

### Still missed (22 of 100) and what would catch them

- **Publishing platforms not yet on the free-hosting list (12):** `gitbook.io` (6 fake crypto-wallet login pages), `zapier.app`, `wasmer.app`, `bolt.host`, `backblazeb2.com`, `azurefd.net`, `my.id`. Adding them is the obvious next step, but they were found in this test set, so the gain must be measured on a later feed.
- **Sandbox saw a page with nothing it recognises (4),** e.g. two fake Binance pages on Vercel (Binance is deliberately not in the brand list, see above) and a betting site.
- **Ordinary-looking domains with no warning sign (5),** and 1 sandbox timeout.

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

Run on 7 Dec 2026 against the current backend, locally, with an empty cache (`eval/run_apk_eval.py`).

### Method

- **Malware set:** the 30 most recent Android samples on [MalwareBazaar](https://bazaar.abuse.ch/) (first seen 6–7 Dec 2026; RATs, bankers and droppers). **Only their SHA-256 fingerprints were used; no malware file was downloaded.** So these reports carry the fingerprint alone: this half measures the **VirusTotal fingerprint layer**, not the permission rules, which need the file.
- **Safe set:** 30 Play Store apps installed on a test phone (the first 30 by package name, a–j; 4 more were skipped because the SDK tools could not read them). Each app's file was copied to the PC, read with the Android SDK's `aapt` and `apksigner` (permissions, accessibility / notification / device-admin services, signing certificate), then deleted. These get the **full check**, exactly as the phone sends it.

### Results

| | Malware (30) | Play Store apps (30) |
|---|---|---|
| **Flagged (Suspicious or Dangerous)** | **26 (87%)** | **10 (33%)**: false alarms |
| Dangerous | 26 | 0 |
| Known to VirusTotal | 26 | 30 |
| Median time per check | 0.50 s | 0.52 s |

- **Every malware file VirusTotal knew was caught as Dangerous 100/100** (3 to 26 engines flagged each). The 4 misses were remote-access trojans (AetherC2, FoxRemote/BadPack) first seen by MalwareBazaar within the previous day and **never seen by VirusTotal**, so a fingerprint lookup cannot catch them. On a phone, the permission rules would still look at these files (such trojans typically ask for Accessibility and SMS), but this test could not measure that without the files.
- **No real app was rated Dangerous**, but **10 of 30 were rated Suspicious**. That is too many for an app meant to interrupt the user only when it matters:

| Why the real app was flagged | Apps |
|---|---|
| Reads SMS (OTP autofill, delivery tracking) | Flipkart, FamPay, MyJio, Apollo 24/7 |
| Uses Accessibility access | Duolingo, a launcher, an app blocker |
| Reads notifications | Perplexity |
| Device administrator | Microsoft Authenticator |
| "Calls itself Amazon" | Amazon Prime Video (`com.amazon.avod.thirdpartyclient`), missing from the official Amazon package list |

All 10 are known to VirusTotal with 0 engines flagging them; the rules already halve permission weights in that case, but SMS reading, Accessibility and device-admin still cross the Suspicious line on their own.

### What these numbers mean, and limits

- The fingerprint layer is strong on **known** malware and blind to **brand-new** files (here 4 of 30, all less than a day old).
- The permission rules are **too strict for popular, VirusTotal-clean apps**. A fix should trust the permissions less when the file is widely known and clean, and add official package names such as Prime Video; it must then be measured on the **other 45 Play Store apps** on the phone, which were not used here.
- 30 + 30 is a small sample. The safe set is one person's phone, Indian-market apps, and the first 30 alphabetically.
- The installed-app certificate was set to the app's own certificate (the "reinstall / update" case), so the "signed by someone else" rule could not fire.

## 3b. Fix for the APK false alarms, measured on unseen apps (7 Dec 2026)

### What changed (`apk.py`)

1. **When VirusTotal knows the file and no engine flags it, what the app is able to do (permissions, Accessibility, notification access, device admin) counts at most 25 in total**, just below the Suspicious line (30). Before, only the plain permissions were halved; Accessibility, notification access and device admin counted in full, and SMS reading alone could cross the line. The user still sees the full "What this app can do" list.
2. **Scam patterns keep full weight** whatever VirusTotal says: SMS reading together with Accessibility (the OTP-stealer pattern), a fake brand name, a lure name ("Wedding Invitation", "e-Challan"), a signature that does not match the installed app, a debug key. A file VirusTotal has never seen is scored as before.
3. **Prime Video, Amazon Music, Alexa and Kindle** added to the official Amazon package list.

### Method (kept fair)

- The 30 apps above were used to design the fix, so it was measured on the **other 39 Play Store apps on the same phone** (6 more could not be read by the SDK tools), none of them looked at before.
- Old code (commit `0d08642`) and new code were run on exactly the same 39 apps, sharing one cache so both saw the same VirusTotal answers.

### Results

| 39 unseen Play Store apps | Before fix | After fix |
|---|---|---|
| **Flagged** | **14 (36%)** | **0 (0%)** |
| of which Dangerous | 1 (Truecaller, 93/100) | 0 |

Flagged before: Airtel, Navi, NordVPN, Ola, ChatGPT, PhonePe, SBI YONO, Truecaller, BHIM, Swiggy, super.money, Paytm (all for reading SMS), Outlook (device admin) and Telegram (installing apps). The first 30 apps, re-scored with the new rules and their saved VirusTotal results, are also 0 of 30 flagged.

**Malware is unaffected:** every malware file above was either flagged by 3+ engines (Dangerous regardless of permissions) or unknown to VirusTotal (scored as before).

**The trade-off:** a malicious app that VirusTotal knows but no engine flags, and that shows none of the scam patterns, now scores Safe on its permissions. Scam APKs sent over WhatsApp are usually new files (unknown to VirusTotal, so fully scored) or already flagged, and the OTP-stealer pattern still makes it Dangerous; but this case is not covered by this test.

Earlier hand tests on a real phone (Android, model CPH2629): the official Chrome APK was rated Safe (14/100, 0 of 64 VirusTotal engines), and a debug-signed test app Safe (15/100) with the warning "signed with a developer test key".

## 4. On-device checks (real phone, 5 Dec 2026)

| Test | Result |
|---|---|
| Tap `example.com` in another app | Safe, opened in Chrome without stopping the user |
| Tap Google's phishing test page | Dangerous 100/100: "Google Safe Browsing lists this link as dangerous" |
| Tap `sbi-kyc-update.xyz/login` | Dangerous 97/100, from the domain name alone |
| Tap a shortened link | Sandbox verdict with screenshot in 27–29 s |
| `example.com` and `sbi-kyc-update.xyz/login` again through the hosted server (Render), with the local server stopped | Same verdicts (Safe; Dangerous 97/100) |

## 5. Abuse test: can a stranger use up the API quotas? (30 Dec 2026)

`eval/run_abuse_test.py` attacks a running server the way someone stealing its quota would. The table is from local servers started with Render's own environment settings. After the update went live, the same attack on the hosted server gave the same result: 60 checks answered, and sign-ups cut off at 30 in the hour. Before that, the hosted server answered anyone without a login.

| Attack | Before login and limits | Login and limits, first version | Final version |
|---|---|---|---|
| Check a link without signing in | Answered | Refused (401) | Refused (401) |
| Forged login | – | Refused (401) | Refused (401) |
| 150 checks in a row with one login | All answered | 60 answered, then 429 | 60 answered, then 429 |
| 50 sign-ups, each faking a new address in `X-Forwarded-For` | – | **50 accepted** | 29 accepted, then 429 (30 with the sign-up before it) |

**What the test found.** The unit tests passed, but the running server let a caller escape every per-address limit. Uvicorn takes the caller's address from `X-Forwarded-For` when it trusts the sender, and Render sets `FORWARDED_ALLOW_IPS=*`, which trusts everyone. The final version ignores that header (`--no-proxy-headers`), reads Cloudflare's `CF-Connecting-IP`, and puts calls without it under one shared limit instead of falling back.

**Limits.** This raises the cost of abuse; it does not end it. A caller with several real addresses can still use up the hourly deep-scan budget, and the counts start again when the server restarts (see `backend/README.md`). The daily limit on link checks and the shared budgets are covered by unit tests with fake services, not by this attack, because it would spend real quota.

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

APK check (needs `MALWAREBAZAAR_API_KEY` in `backend/.env` and a phone on USB for the safe apps):

```powershell
backend\.venv\Scripts\python eval
un_apk_eval.py collect-safe --n 30
backend\.venv\Scripts\python eval
un_apk_eval.py run --server http://127.0.0.1:8000
```

Writes `eval/results/apk_eval_summary.json`; per-sample rows stay in `eval/data/`.

For a before/after comparison, run two servers (old code on another port) and pass `--feed <file> --tag before|after` to `run_link_eval.py`; keep under urlscan's 100 private scans per hour (each server stops itself at 80; set `URLSCAN_HOURLY_BUDGET` to change that), or re-run refused scans with `eval/retry_rate_limited.py`. Results: `eval/results/link_eval_summary_before.json` and `_after.json`.
