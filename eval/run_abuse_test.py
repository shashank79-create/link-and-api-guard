"""Attack the running server the way someone stealing its API quota would, and report what gets through.

    backend\\.venv\\Scripts\\python eval\\run_abuse_test.py --server https://link-apk-guard.onrender.com

Only an allowlisted link is checked, so no Safe Browsing, urlscan or VirusTotal quota is used.
Uses up this network's sign-ups for an hour: phones on it that are already signed in keep working.
"""

from __future__ import annotations

import argparse
import sys

import httpx

LINK = {"url": "https://en.wikipedia.org/wiki/India"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="http://127.0.0.1:8000")
    failed = 0

    def report(name: str, stopped: bool, detail: str) -> None:
        nonlocal failed
        failed += not stopped
        print(f"{'STOPPED ' if stopped else 'GOT IN  '} {name}: {detail}", flush=True)

    # A sleeping free Render server takes about a minute to wake up.
    with httpx.Client(base_url=ap.parse_args().server, timeout=100) as http:
        health = http.get("/health").json()
        if not health.get("login"):
            print("GOT IN   everyone: login is OFF on this server (AUTH_SECRET is not set, or it runs an old version)")
            return 1

        if not health.get("sees_caller_address"):
            failed += 1
            print("PROBLEM  the server can't see callers' addresses, so all of them share one limit (CLIENT_IP_HEADER)")

        def check(headers: dict | None = None) -> int:
            return http.post("/v1/check", json=LINK, headers=headers).status_code

        code = check()
        report("no login", code == 401, f"HTTP {code}")
        code = check({"Authorization": "Bearer made-up.signature"})
        report("forged login", code == 401, f"HTTP {code}")

        r = http.post("/v1/register")
        if r.status_code != 200:
            print(f"Can't go on: sign-up answered HTTP {r.status_code}. Was this run in the last hour?")
            return 1
        login = {"Authorization": f"Bearer {r.json()['token']}"}
        codes = [check(login) for _ in range(150)]
        report("150 checks in a row with one login", 429 in codes, f"{codes.count(200)} answered")

        codes = [http.post("/v1/register", headers={"X-Forwarded-For": f"198.51.100.{i}"}).status_code for i in range(50)]
        report("50 sign-ups, each faking a new address", 429 in codes, f"{codes.count(200)} accepted")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
