"""End-to-end link evaluation against a running backend (the same API the phone calls).

    backend\\.venv\\Scripts\\python eval\\run_link_eval.py --server http://127.0.0.1:8000

Phishing: one URL per host, sampled from an OpenPhish feed snapshot (eval/data/openphish_feed.txt).
Safe: eval/data/safe_links.txt. Every link goes through:
  1. the fast check (POST /v1/check), as the phone does on every tap;
  2. the sandbox deep scan (POST /v1/deep-scan) when the fast check asks for one;
  3. Google Safe Browsing alone, called directly: the baseline to beat.
URLs are only sent as text to the backend, Google and urlscan.io; this script never opens them.

Writes eval/data/link_eval_rows.json (per link, not committed: contains live phishing URLs)
and eval/results/link_eval_summary.json.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import random
import statistics
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

ROOT = Path(__file__).resolve().parent.parent
import sys  # noqa: E402

sys.path.insert(0, str(ROOT / "backend"))
from app.config import get_settings  # noqa: E402
from app.services.safe_browsing import SafeBrowsingClient  # noqa: E402

DATA, RESULTS = ROOT / "eval" / "data", ROOT / "eval" / "results"
FLAGGED = {"suspicious", "dangerous"}


def load_phish(path: Path, n: int, seed: int) -> list[str]:
    by_host: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        u = line.strip()
        host = urlsplit(u).hostname if u.startswith("http") else None
        if host and host not in by_host:
            by_host[host] = u
    urls = sorted(by_host.values())
    random.Random(seed).shuffle(urls)
    return urls[:n]


def load_safe(path: Path) -> list[str]:
    return [l.strip() for l in path.read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]


async def deep_scan(http: httpx.AsyncClient, server: str, url: str, sem: asyncio.Semaphore) -> dict:
    async with sem:
        t0 = time.perf_counter()
        r = await http.post(f"{server}/v1/deep-scan", json={"url": url})
        s = r.json()
        while s.get("status") == "pending" and time.perf_counter() - t0 < 180:
            await asyncio.sleep(max(3.0, s.get("poll_after_s") or 5.0))
            s = (await http.get(f"{server}/v1/deep-scan/{s['scan_id']}")).json()
        return {"status": s.get("status"), "verdict": s.get("verdict"), "score": s.get("score"),
                "error_code": s.get("error_code"), "reason": (s.get("reasons") or [None])[0],
                "seconds": round(time.perf_counter() - t0, 1)}


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="http://127.0.0.1:8000")
    ap.add_argument("--n-phish", type=int, default=100)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--deep-concurrency", type=int, default=4)
    ap.add_argument("--feed", type=Path, default=DATA / "openphish_feed.txt")
    ap.add_argument("--tag", default="", help="suffix for output files, e.g. 'before' / 'after'")
    args = ap.parse_args()
    sfx = f"_{args.tag}" if args.tag else ""

    sets = {"phishing": load_phish(args.feed, args.n_phish, args.seed),
            "safe": load_safe(DATA / "safe_links.txt")}
    print({k: len(v) for k, v in sets.items()}, flush=True)

    rows: list[dict] = []
    async with httpx.AsyncClient(timeout=30) as http:
        settings = get_settings()
        sb = SafeBrowsingClient(http, settings.google_safe_browsing_api_key, settings.safe_browsing_timeout_s)
        assert sb.enabled, "Safe Browsing key needed for the baseline"
        await sb.lookup("https://example.com/")  # warm the connection, like the server does

        # 1 + 3: fast check (sequential, so timings are not inflated by our own load) and Safe Browsing alone.
        for label, urls in sets.items():
            for i, url in enumerate(urls, 1):
                t0 = time.perf_counter()
                r = await http.post(f"{args.server}/v1/check", json={"url": url})
                wall_ms = int((time.perf_counter() - t0) * 1000)
                c = r.json() if r.status_code == 200 else {}
                threats = await sb.lookup(url)
                rows.append({
                    "set": label, "url": url, "http_status": r.status_code,
                    "fast": {"verdict": c.get("verdict"), "score": c.get("score"), "layer": c.get("layer"),
                             "needs_deep_scan": c.get("needs_deep_scan"), "deep_allowed": c.get("deep_scan_allowed"),
                             "server_ms": c.get("elapsed_ms"), "wall_ms": wall_ms,
                             "unavailable": c.get("checks_unavailable") or [],
                             "reason": (c.get("reasons") or [r.json().get("detail") if r.status_code != 200 else None])[0]},
                    "safe_browsing": None if threats is None else bool(threats),
                })
                if i % 20 == 0:
                    print(f"  {label}: {i}/{len(urls)}", flush=True)

        # 2: deep scan where the fast check asked for one, as the app does.
        sem = asyncio.Semaphore(args.deep_concurrency)
        todo = [r for r in rows if r["fast"]["needs_deep_scan"] and r["fast"]["deep_allowed"]]
        print(f"deep scans: {len(todo)}", flush=True)
        results = await asyncio.gather(*(deep_scan(http, args.server, r["url"], sem) for r in todo))
        for r, d in zip(todo, results):
            r["deep"] = d

    for r in rows:
        deep = r.get("deep") or {}
        r["final"] = deep["verdict"] if deep.get("status") == "done" else r["fast"]["verdict"]

    DATA.mkdir(parents=True, exist_ok=True)
    (DATA / f"link_eval_rows{sfx}.json").write_text(json.dumps(rows, indent=1))
    summary = summarize(rows)
    summary["run"] = {"date_utc": time.strftime("%Y-%m-%d %H:%M", time.gmtime()), "server": args.server,
                      "seed": args.seed, "feed": args.feed.name, "tag": args.tag,
                      "phishing_source": "OpenPhish public feed snapshot, one URL per host"}
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / f"link_eval_summary{sfx}.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(q * (len(xs) - 1))))] if xs else None


def summarize(rows: list[dict]) -> dict:
    out: dict = {}
    for label in ("phishing", "safe"):
        rs = [r for r in rows if r["set"] == label and r["fast"]["verdict"]]
        n = len(rs)
        rate = lambda f: round(sum(1 for r in rs if f(r)) / n, 3) if n else None  # noqa: E731
        out[label] = {
            "n": n,
            "rejected_by_server": sum(1 for r in rows if r["set"] == label and not r["fast"]["verdict"]),
            "flagged_fast": rate(lambda r: r["fast"]["verdict"] in FLAGGED),
            "flagged_final": rate(lambda r: r["final"] in FLAGGED),
            "dangerous_final": rate(lambda r: r["final"] == "dangerous"),
            "flagged_safe_browsing_alone": rate(lambda r: r["safe_browsing"] is True),
            "flagged_by_us_not_by_safe_browsing": rate(lambda r: r["final"] in FLAGGED and r["safe_browsing"] is not True),
            "flagged_by_safe_browsing_not_by_us": rate(lambda r: r["final"] not in FLAGGED and r["safe_browsing"] is True),
            "safe_browsing_unavailable": sum(1 for r in rs if r["safe_browsing"] is None),
            "deep_scanned": sum(1 for r in rs if r.get("deep")),
            "deep_failed": sum(1 for r in rs if r.get("deep") and r["deep"]["status"] != "done"),
            "layer_counts": {str(k): sum(1 for r in rs if r["fast"]["layer"] == k) for k in sorted({r["fast"]["layer"] for r in rs}, key=str)},
        }
    fast_ms = [r["fast"]["server_ms"] for r in rows if r["fast"]["server_ms"] is not None]
    wall_ms = [r["fast"]["wall_ms"] for r in rows if r["fast"]["verdict"]]
    deep_s = [r["deep"]["seconds"] for r in rows if r.get("deep") and r["deep"]["status"] == "done"]
    out["timing"] = {
        "fast_check_server_ms": {"median": statistics.median(fast_ms), "p95": pct(fast_ms, 0.95), "max": max(fast_ms),
                                 "share_under_1s": round(sum(m < 1000 for m in fast_ms) / len(fast_ms), 3)},
        "fast_check_round_trip_ms": {"median": statistics.median(wall_ms), "p95": pct(wall_ms, 0.95)},
        "deep_scan_s": {"n": len(deep_s), "median": statistics.median(deep_s) if deep_s else None,
                        "p95": pct(deep_s, 0.95), "max": max(deep_s) if deep_s else None},
    }
    return out


if __name__ == "__main__":
    asyncio.run(main())
