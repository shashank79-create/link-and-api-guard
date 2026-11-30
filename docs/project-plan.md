# Link & APK Guard: Project Plan

Markdown copy of `Link & APK Guard - Project Plan.docx` (Dec 1, 2026). The .docx is the original.

## Overview
An Android app that checks a link or APK the moment the user taps it, before it opens or installs, and explains the risk in plain words.

**Problem.** Scam links and fake APKs spread through WhatsApp, SMS and Telegram (fake KYC, RTO challan, electricity bill, wedding-invitation APKs). Play Protect and Chrome Safe Browsing miss brand-new scams, don't cover every app's links, don't reach older phones, and give no explanation.

**Pitch.** An explainable link and APK scanner that intercepts links from any app, checks them in layers (instant for known sites, ~1 s for most, sandbox deep scan for the uncertain few), and shares every confirmed scam with all users instantly.

**User flow.** Tap a link → Safe / Suspicious / Dangerous with reasons and a screenshot → Go back, Open in Safe Mode, or Open anyway.

## Scope

| Feature | Priority | Notes |
|---|---|---|
| Link interception (default browser) | MVP | WhatsApp, SMS, Gmail, Telegram links |
| Layered check: allowlist, blocklist, cache, Safe Browsing, ML on URL | MVP | Most links < 1 s |
| Deep scan via urlscan.io API | MVP | Screenshot, redirects, scripts, downloads |
| Explainable verdict screen | MVP | Plain-word reasons + screenshot |
| Shared threat DB + daily blocklist push | MVP | One detection protects every user |
| APK scanner before install (permissions, signature, VirusTotal hash) | MVP | Fake challan / KYC / invitation APKs |
| Safe Mode WebView (JS off, no downloads, checks every click) | Stretch | Clicks inside websites |
| NLP scam-text model (English, Hindi, Telugu, Hinglish) | Stretch | Links to NLP course |
| Installed-app audit + baseline change monitor | Stretch | Older phones |
| DNS filter via local VPN | Future | In-app browsers |
| Own Playwright sandbox replacing urlscan | Future | Needs isolated cloud VM |
| Camera/mic background-use detector, tracker scanner | Future | Privacy Watch module |

Out of scope: root-level malware detection, iOS, decrypting HTTPS traffic.

## Architecture
The app only catches the link and shows the verdict; the backend makes every decision, so API keys and the model stay off the phone. The phone checks its local lists first; only unknown links go to the backend, which calls outside services only when its own model is unsure.

## Tech stack

| Layer | Choice | Used for |
|---|---|---|
| Android app | Kotlin, Jetpack Compose, RoleManager (ROLE_BROWSER), WorkManager | Link handler, verdict screen, APK checks, local blocklist |
| Local storage | Room (SQLite) | Allowlist, blocklist, cached verdicts |
| Backend API | Python, FastAPI | URL checks, scoring, caching, secret API keys |
| Database | PostgreSQL (SQLite for demo) + Redis | Threat DB, scan history |
| ML | scikit-learn / XGBoost on Kaggle/UCI phishing URL datasets | URL + page-feature classifier |
| NLP (stretch) | TF-IDF + logistic regression, or small multilingual transformer | Scam text on page |
| External APIs | Google Safe Browsing, urlscan.io, VirusTotal, WHOIS | Blacklists, sandbox, hashes, domain age |
| APK analysis | PackageManager on phone; Androguard on server | Permissions, signature, hidden components |
| Hosting | Free-tier cloud VM | Demo backend |

## Detection engine
- **Layer 0 – allowlist (phone, instant):** Tranco top list, gov.in, major banks.
- **Layer 1 – blocklist + cache (phone, instant):** known-bad domains and earlier verdicts, refreshed daily.
- **Layer 2 – fast check (server, ~1 s):** Safe Browsing + WHOIS domain age + ML on URL features.
- **Layer 3 – deep scan (server, 10–30 s):** urlscan.io sandbox; user can open in Safe Mode meanwhile.

**ML features.** URL length, dots/subdomains, IP in host, `@` or `//` tricks, suspicious TLD, lookalike distance to brands, domain age, HTTPS, redirect count. From deep scan: password/OTP fields, external script domains, hidden iframes, auto-downloads.

**India rules.** Page mentions SBI, UPI, KYC, challan, electricity bill or a government scheme but domain isn't official (sbi.co.in, parivahan.gov.in, *.gov.in) → flag.

**APK checks.** VirusTotal hash; risky permission combos (SMS + Accessibility = OTP stealer); signature mismatch with real app; hidden launcher icon.

**Risk score.** Weighted 0–100: < 30 Safe, 30–70 Suspicious, > 70 Dangerous. Top three reasons per verdict.

**Shared threat DB.** Keyed by URL hash, domain and final URL after redirects. Dangerous verdicts last weeks; safe ones expire after ~1 day. User reports go to a review queue, never straight to blocking.

## Safety, privacy and limitations
**Safety:** malicious pages only in urlscan's sandbox (later: throwaway Docker on a separate VM). Downloads hashed, never opened. Block private/internal addresses before any scan (SSRF). API keys only on backend.

**Privacy:** store URL hashes; unlisted urlscan scans; never send token-bearing links; no Accessibility permission.

**Limitations:** in-app browsers (Instagram, Facebook) and clicks inside Chrome aren't intercepted; cloaking; root-level malware; HTTPS content is opaque.

## Evaluation and demo
**Metrics:** precision, recall, F1, FPR on held-out set (phishing recall first, low FPR); fresh-link test with 50–100 recent PhishTank/OpenPhish URLs vs Safe Browsing alone; median time per layer and share under 1 s; APK test with known malicious hashes vs Play Store apps.

**Demo script:**
1. Normal link (wikipedia.org) in WhatsApp → opens instantly.
2. Fake bank KYC link → blocked in ~1 s with reasons.
3. Unknown link → Safe Mode, deep scan finishes, screenshot + verdict.
4. Second phone taps same scam link → blocked instantly from shared DB.
5. Fake challan.apk → flagged pre-install for SMS + Accessibility.

Test pages and known sample lists only; never live malware on a real device.

## Report outline
Introduction · Related work (Play Protect, Safe Browsing, urlscan.io, VirusTotal, Exodus Privacy, ML phishing papers) · Threat model · Architecture · Detection engine · Implementation · Evaluation · Limitations & future work · Conclusion.

**Contribution:** interception at the moment of tapping, layered fast-then-deep check, ML + rules engine tuned for Indian scams, APK pre-install analysis, explainable verdicts, shared threat database.
