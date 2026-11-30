# Link & APK Guard

An Android app that checks a link or APK the moment the user taps it, before it opens or installs, and explains the risk in plain words: **Safe / Suspicious / Dangerous**, with its top reasons and a screenshot preview.

Full plan: [docs/project-plan.md](docs/project-plan.md)

## Repo layout

| Folder | What lives there |
|---|---|
| `android/` | Kotlin + Jetpack Compose app: default-browser link handler, verdict screen, APK checks, local allowlist/blocklist (Room) |
| `backend/` | Python FastAPI service: layered URL checks, risk scoring, shared threat DB, external API calls (keys stay here) |
| `ml/` | Phishing URL classifier (scikit-learn / XGBoost): datasets, notebooks, training scripts, exported models |
| `docs/` | Project plan, report drafts, architecture diagrams, evaluation results |

## Detection layers

0. **Allowlist** (phone, instant): Tranco top domains, gov.in, major banks
1. **Blocklist + cache** (phone, instant): refreshed daily from the server
2. **Fast check** (server, ~1 s): Safe Browsing + WHOIS domain age + ML on URL features
3. **Deep scan** (server, 10–30 s): urlscan.io sandbox, only for uncertain links

Risk score 0–100: under 30 Safe, 30–70 Suspicious, over 70 Dangerous.

## MVP scope

Link interception, layered check, urlscan deep scan, explainable verdict screen, shared threat DB with daily blocklist push, APK pre-install scanner.
Stretch: Safe Mode WebView, multilingual scam-text NLP, installed-app audit.
