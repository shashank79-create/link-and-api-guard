"""Re-run deep scans that urlscan.io refused for its hourly quota, then rebuild the summary.

    backend\\.venv\\Scripts\\python eval\\retry_rate_limited.py --server http://127.0.0.1:8000 --tag after [--wait-until 08:01]

Only scans with error_code "rate_limited" are retried; every other result is kept as it was.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import time

import httpx

from run_link_eval import DATA, RESULTS, deep_scan, summarize


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="http://127.0.0.1:8000")
    ap.add_argument("--tag", default="")
    ap.add_argument("--wait-until", help="UTC HH:MM to wait for (the quota reset)")
    args = ap.parse_args()
    sfx = f"_{args.tag}" if args.tag else ""

    if args.wait_until:
        h, m = map(int, args.wait_until.split(":"))
        now = dt.datetime.now(dt.timezone.utc)
        target = now.replace(hour=h, minute=m, second=0, microsecond=0)
        if target > now:
            print(f"waiting {int((target - now).total_seconds())} s for the quota reset", flush=True)
            time.sleep((target - now).total_seconds())

    rows_path = DATA / f"link_eval_rows{sfx}.json"
    rows = json.loads(rows_path.read_text())
    todo = [r for r in rows if (r.get("deep") or {}).get("error_code") == "rate_limited"]
    print(f"retrying {len(todo)} scans", flush=True)
    sem = asyncio.Semaphore(4)
    async with httpx.AsyncClient(timeout=30) as http:
        results = await asyncio.gather(*(deep_scan(http, args.server, r["url"], sem) for r in todo))
    for r, d in zip(todo, results):
        r["deep"] = {**d, "retried_after_rate_limit": True}
        r["final"] = d["verdict"] if d.get("status") == "done" else r["fast"]["verdict"]
    rows_path.write_text(json.dumps(rows, indent=1))

    summary_path = RESULTS / f"link_eval_summary{sfx}.json"
    old = json.loads(summary_path.read_text())
    summary = summarize(rows)
    summary["run"] = {**old["run"], "retried_rate_limited": len(todo),
                      "retried_at_utc": time.strftime("%Y-%m-%d %H:%M", time.gmtime())}
    summary_path.write_text(json.dumps(summary, indent=2))
    print(json.dumps({k: summary[k] for k in ("phishing", "safe")}, indent=1))


if __name__ == "__main__":
    asyncio.run(main())
