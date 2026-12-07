"""Recompute deep-scan verdicts from the saved urlscan.io results with the current analysis code.

    backend\\.venv\\Scripts\\python eval\\recompute_deep.py --tag after [--write]

The sandbox visit itself is not repeated: each scan's result and page HTML are fetched again by
scan id (stored in the run's cache database) and passed to deep_scan.analyze with the same
fast-check score and reasons. Used to measure a change to the analysis without new scans.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))
from app.config import get_settings  # noqa: E402
from app.deep_scan import analyze  # noqa: E402
from app.url_guard import normalize  # noqa: E402

sys.path.insert(0, str(ROOT / "eval"))
from run_link_eval import DATA, RESULTS, summarize  # noqa: E402

FLAGGED = {"suspicious", "dangerous"}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", required=True)
    ap.add_argument("--write", action="store_true", help="save the recomputed verdicts and summary")
    args = ap.parse_args()

    rows_path = DATA / f"link_eval_rows_{args.tag}.json"
    rows = json.loads(rows_path.read_text())
    db = sqlite3.connect(DATA / f"eval_{args.tag}.db")
    key = get_settings().urlscan_api_key
    changed, same = [], 0
    with httpx.Client(timeout=30, headers={"API-Key": key}) as http:
        for r in rows:
            d = r.get("deep")
            if not d or d.get("status") != "done":
                continue
            job = db.execute(
                "SELECT urlscan_uuid, fast_score, fast_reasons FROM deep_scans "
                "WHERE url_hash=? AND status='done' ORDER BY created_at DESC LIMIT 1",
                (normalize(r["url"]).url_hash,),
            ).fetchone()
            if not job or not job[0]:
                continue  # answered without a sandbox visit (e.g. allowlisted); nothing to recompute
            uuid, fast_score, fast_reasons = job[0], job[1], json.loads(job[2] or "[]")
            result = http.get(f"https://urlscan.io/api/v1/result/{uuid}/").json()
            dom_r = http.get(f"https://urlscan.io/dom/{uuid}/")
            dom = dom_r.text if dom_r.status_code == 200 else None
            new = analyze(result, dom, fast_score, fast_reasons)
            if new.verdict != d["verdict"] or new.score != d["score"]:
                changed.append((r["set"], r["url"][:60], d["verdict"], d["score"], new.verdict, new.score))
            else:
                same += 1
            d.update(verdict=new.verdict, score=new.score, reason=new.reasons[0] if new.reasons else None)
            r["final"] = new.verdict
            time.sleep(0.3)  # stay well under urlscan's retrieve limit

    print(f"unchanged: {same}, changed: {len(changed)}")
    for c in changed:
        print(f"  [{c[0]}] {c[2]} {c[3]} -> {c[4]} {c[5]}")
    if args.write:
        rows_path.write_text(json.dumps(rows, indent=1))
        sp = RESULTS / f"link_eval_summary_{args.tag}.json"
        old = json.loads(sp.read_text())
        summary = summarize(rows)
        summary["run"] = {**old["run"], "deep_verdicts_recomputed_utc": time.strftime("%Y-%m-%d %H:%M", time.gmtime())}
        sp.write_text(json.dumps(summary, indent=2))
        for k in ("phishing", "safe"):
            print(k, "flagged_final", summary[k]["flagged_final"])


if __name__ == "__main__":
    main()
