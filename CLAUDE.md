# Link & APK Guard: notes for Claude

Android link/APK scam checker. Plan: `docs/project-plan.md`. Unrelated to the CareFlow/QuickMed project in a sibling folder; never touch that folder.

## Stack
- `android/`: Kotlin, Jetpack Compose, RoleManager (ROLE_BROWSER), WorkManager, Room
- `backend/`: Python, FastAPI, PostgreSQL (SQLite for demo), Redis
- `ml/`: scikit-learn / XGBoost on Kaggle/UCI phishing URL datasets
- External: Google Safe Browsing, urlscan.io, VirusTotal, WHOIS; Androguard for server-side APK analysis

## Architecture rule
The app only catches the link and shows the verdict. The backend makes every decision. API keys and the model never ship inside the app.

## Safety rules (non-negotiable)
- Never open, fetch, or render a suspected malicious URL on this machine or a real phone. Live pages are visited only through urlscan.io's sandbox.
- Never download or execute malware samples. Use hashes and known sample lists only. Downloaded files are hashed, never opened.
- Block private/internal addresses (localhost, 10.x, 172.16–31.x, 192.168.x, 169.254.169.254, IPv6 loopback/link-local) before any scan to prevent SSRF.
- Secrets go in `backend/.env` (gitignored). Only `.env.example` is committed.
- Privacy: store URL hashes, not plain links. Use unlisted urlscan scans. Never submit URLs carrying tokens (password reset, one-time login, order links).
- The app requests no Accessibility permission.
- The demo uses test pages and known sample lists only.
