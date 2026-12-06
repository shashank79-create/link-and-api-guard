# ML: registered-domain phishing model

A logistic-regression classifier that estimates how much a website's **registered domain** (e.g. `python.org`, `sbi-kyc-update.xyz`) looks like a throwaway phishing domain. It reads character patterns of the domain's name part plus 16 hand-made features. The backend blends it with the rules in `backend/app/scoring.py`.

## Train

```powershell
# one-time: download + unzip the dataset into ml\data\raw\ (see ml\data\README.md)
backend\.venv\Scripts\python ml\train_url_model.py
```

Takes about three minutes. Writes `ml/models/url_domain_model.joblib` (committed so the hosted backend has it) and `url_domain_model.metrics.json`. The backend loads the model on startup if the file exists. `/health` reports `"ml_model": true`.

## Data: UCI PhiUSIIL (235,795 URLs)

Labels are **1 = safe, 0 = phishing**. Two strong biases in this dataset shape the design:

| | Safe URLs | Phishing URLs |
|---|---|---|
| Have a path | 0% | 27% |
| Use https | 100% | 49% |
| Have a subdomain other than `www` | 3% | 54% |

A model trained on full URLs learns "has a path / http / subdomain → phishing", which would flag every shared news article. The first attempt (host-level features) scored `docs.python.org` 0.93 and `en.wikipedia.org` 0.74.

So the model sees **only the registered domain**. Scheme, path and subdomain signals stay with the rules (`.apk`, `@` tricks, many subdomains, free hosting, brand names in the address). One row per registered domain (175,388 after dropping 120 with both labels), split 70/15/15 by domain so no site is in both train and test.

## Inputs (`backend/app/features.py`)

- **Character 2–5-grams (TF-IDF) of the name part only** (`domain_label`: `groww` for `groww.in`). The suffix is left out on purpose, see below.
- **16 hand-made features** (`domain_features`): domain and label length, hyphens, digits, digit ratio, longest digit run, longest consonant run, vowel ratio, label entropy, IP, punycode, cheap TLD, common TLD, suffix depth, scam keywords as whole tokens and as substrings. The suffix reaches the model only through these.

**Calibration.** Raw scores are mapped (on the validation set) so 0.43 means a 2.75% false-alarm rate on safe domains and 0.80 means 0.1%, the scale `scoring.py` expects. The mapping is stored in the model file.

## Results (held-out test domains)

| Threshold | Meaning in the backend | Precision | Recall | False-positive rate | Previous model's recall |
|---|---|---|---|---|---|
| 0.43 | Model alone lifts a clean link to Suspicious | 0.84 | **0.42** | 2.7% | 0.33 |
| 0.80 | Adds the "throwaway name" reason | 0.99 | 0.21 | 0.09% | 0.21 |

ROC-AUC 0.81 (previous: gradient boosting on the 16 hand-made features alone, 0.73; still trained each run as a baseline, see `metrics.json`).

Sanity checks (in `metrics.json`):
- Obvious scam domains (`sbi-kyc-update.xyz`, `hdfc-secure-login.top`, `a8x2kq9z.bond`) score 0.99 to 1.0.
- **40 real Indian sites not on the backend allowlist** (Groww, BESCOM, LIC, BSNL, Zerodha, redBus, NPTEL…): one, `cred.club` (0.48), crosses 0.43; the next highest is 0.34.
- Brand names score high on their own (`google` 0.63, `onlinesbi` 0.57) because they appear in so many phishing domains. The real brand sites are on the allowlist, which runs before the model.

**How to read this:** many phishing sites use ordinary-looking or hacked domains (`marciavidal.com`, `bodybybennett.com`) that no name-based model can catch. That is the job of Safe Browsing, domain age, the rules and the urlscan deep scan. The model's value is catching scam-style names the rules miss.

## Why the name part only

The first character-n-gram attempt read the whole domain (`groww.in`). It raised test AUC to 0.84 but learned that Indian and brand-like letter patterns mean phishing: `irctc.co.in` 0.63, `amazon.in` 0.46, and 6 of the 40 real Indian sites above were flagged. The training data has few safe Indian sites, so `.in` letters show up mostly in phishing. Reading only the name part costs a little AUC (0.81) and flags 1 of 40.

## Next steps

- Add safe Indian domains (Tranco top list filtered to `.in`, banks, gov.in) and safe URLs with paths, then retrain; that may allow the suffix back into the n-grams.
- Run the plan's fresh-link test: 50–100 recent PhishTank/OpenPhish URLs (text only, never opened) vs Safe Browsing alone.
- Calibrate probabilities to the real-world base rate (most tapped links are safe).
