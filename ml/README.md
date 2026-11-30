# ML: registered-domain phishing model

A gradient-boosted classifier that estimates how much a website's **registered domain** (e.g. `python.org`, `sbi-kyc-update.xyz`) looks like a throwaway phishing domain. The backend blends it with the rules in `backend/app/scoring.py`.

## Train

```powershell
# one-time: download + unzip the dataset into ml\data\raw\ (see ml\data\README.md)
backend\.venv\Scripts\python ml\train_url_model.py
```

Takes about a minute. Writes `ml/models/url_domain_model.joblib` (not committed, ~0.9 MB) and `url_domain_model.metrics.json` (committed). The backend loads the model on startup if the file exists. `/health` reports `"ml_model": true`.

## Data: UCI PhiUSIIL (235,795 URLs)

Labels are **1 = safe, 0 = phishing**. Two strong biases in this dataset shape the design:

| | Safe URLs | Phishing URLs |
|---|---|---|
| Have a path | 0% | 27% |
| Use https | 100% | 49% |
| Have a subdomain other than `www` | 3% | 54% |

A model trained on full URLs learns "has a path / http / subdomain → phishing", which would flag every shared news article. The first attempt (host-level features) scored `docs.python.org` 0.93 and `en.wikipedia.org` 0.74.

So the model sees **only the registered domain**. Scheme, path and subdomain signals stay with the rules (`.apk`, `@` tricks, many subdomains, free hosting, brand names in the address). One row per registered domain (175,388 after dropping 120 with both labels), split 70/15/15 by domain so no site is in both train and test.

## Features (16, `backend/app/features.py: domain_features`)

Domain and label length, hyphens, digits, digit ratio, longest digit run, longest consonant run, vowel ratio, label entropy, IP, punycode, cheap TLD, common TLD, suffix depth, scam keywords as whole tokens and as substrings.

## Results (held-out test domains)

| Threshold | Meaning in the backend | Precision | Recall | False-positive rate |
|---|---|---|---|---|
| 0.43 | Model alone lifts a clean link to Suspicious | 0.80 | 0.33 | 2.8% |
| 0.80 | Adds the "throwaway name" reason | 0.98 | 0.21 | 0.14% |

ROC-AUC 0.73. Logistic regression on the same features scored 0.70.

Sanity check: all 14 real sites tested (Wikipedia, SBI, IRCTC, Amazon.in, parivahan.gov.in, IIT Madras…) score below 0.30. Obvious scam domains (`sbi-kyc-update.xyz`, `hdfc-secure-login.top`, `a8x2kq9z.bond`) score 0.98 to 0.999.

**How to read this:** the model is precise but catches only a fifth to a third of phishing domains by name alone. Many phishing sites use ordinary-looking or hacked domains that no name-based model can catch. That is the job of Safe Browsing, domain age, the rules and the urlscan deep scan. Its value is catching random-looking new domains the rules miss: `a8x2kq9z.bond` goes from Safe (rules only, 20) to Dangerous (75).

## Tried and rejected: character n-grams

TF-IDF character 2–4-grams + logistic regression, stacked into the booster, raised test AUC to **0.84**, but it learned that Indian and brand-like letter patterns mean phishing: `onlinesbi.sbi` 0.63, `irctc.co.in` 0.63, `amazon.in` 0.46. That is unacceptable for an app aimed at Indian users, so it is not used. Revisit once there is a safe set of Indian domains to train on.

## Next steps

- Add safe Indian domains (Tranco top list filtered to `.in`, banks, gov.in) and safe URLs with paths, then retrain the full-URL and n-gram variants.
- Run the plan's fresh-link test: 50–100 recent PhishTank/OpenPhish URLs (text only, never opened) vs Safe Browsing alone.
- Calibrate probabilities to the real-world base rate (most tapped links are safe).
