"""APK check evaluation against a running backend (POST /v1/apk/check, as the phone calls it).

    # 1. safe apps: Play Store apps installed on a USB-connected phone (adb), read on the PC
    backend\\.venv\\Scripts\\python eval\\run_apk_eval.py collect-safe --n 30
    # 2. score malware (MalwareBazaar hashes) and the safe apps; paced for VirusTotal's 4 lookups/minute
    backend\\.venv\\Scripts\\python eval\\run_apk_eval.py run --server http://127.0.0.1:8000 --n-malware 30

Malware: the most recent Android samples on MalwareBazaar, by SHA-256 only. No malware file is
ever downloaded, so these reports carry the hash alone: this measures the hash-lookup layer
(VirusTotal). The permission rules need the file and are covered by unit tests and on-device tests.

Safe: each app's APK is copied from the phone, read with the Android SDK's aapt and apksigner
(package, label, permissions, special services, signing certificate), then deleted. These get the
full check, exactly as the phone would send it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import statistics
import subprocess
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
DATA, RESULTS = ROOT / "eval" / "data", ROOT / "eval" / "results"
sys.path.insert(0, str(ROOT / "backend"))
from app.config import BACKEND_DIR  # noqa: E402

SDK = Path(os.environ.get("LOCALAPPDATA", "")) / "Android" / "Sdk"
ADB = SDK / "platform-tools" / "adb.exe"
FLAGGED = {"suspicious", "dangerous"}
P = "android.permission."


def build_tool(name: str) -> Path:
    bt = sorted((SDK / "build-tools").iterdir(), reverse=True)[0]
    return bt / name


def sh(*args, text=True) -> str:
    return subprocess.run([str(a) for a in args], capture_output=True, text=text, check=True,
                          encoding="utf-8" if text else None, errors="replace" if text else None).stdout


def env_value(name: str) -> str:
    for line in (BACKEND_DIR / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith(name + "="):
            return line.split("=", 1)[1].strip()
    return os.environ.get(name, "")


# ---------- safe apps from the phone ----------

def read_apk(apk: Path) -> dict:
    badging = sh(build_tool("aapt.exe"), "dump", "badging", apk)
    pkg = re.search(r"package: name='([^']+)'.*?versionName='([^']*)'", badging)
    label = re.search(r"application-label:'([^']*)'", badging)
    perms = sorted(set(re.findall(r"uses-permission: name='([^']+)'", badging)))
    manifest = sh(build_tool("aapt.exe"), "dump", "xmltree", apk, "AndroidManifest.xml")
    certs = sh(build_tool("apksigner.bat"), "verify", "--print-certs", apk)
    return {
        "sha256": hashlib.sha256(apk.read_bytes()).hexdigest(),
        "package_name": pkg.group(1), "version_name": pkg.group(2) or None,
        "label": label.group(1) if label else "", "file_size": apk.stat().st_size,
        "permissions": perms,
        "has_accessibility_service": P + "BIND_ACCESSIBILITY_SERVICE" in manifest,
        "has_notification_listener": P + "BIND_NOTIFICATION_LISTENER_SERVICE" in manifest,
        "has_device_admin": P + "BIND_DEVICE_ADMIN" in manifest,
        "cert_sha256": re.findall(r"certificate SHA-256 digest: ([0-9a-f]{64})", certs),
        "cert_subjects": re.findall(r"certificate DN: (.+)", certs),
    }


def collect_safe(n: int, tag: str) -> None:
    lines = sh(ADB, "shell", "pm", "list", "packages", "-3", "-i").splitlines()
    play = sorted(m.group(1) for l in lines if (m := re.match(r"package:(\S+)\s+installer=com\.android\.vending", l.strip())))
    if tag:  # a held-out set: only apps not in the first safe set
        used = {r["package_name"] for r in json.loads((DATA / "apk_safe_reports.json").read_text())}
        play = [p for p in play if p not in used]
    print(f"{len(play)} Play Store apps on the phone; reading up to {n}", flush=True)
    tmp = DATA / "apk_tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    reports = []
    for pkg in play:
        if len(reports) >= n:
            break
        path = next((l.split("package:", 1)[1] for l in sh(ADB, "shell", "pm", "path", pkg).splitlines()
                     if l.endswith("base.apk")), None)
        if not path:
            continue
        local = tmp / f"{pkg}.apk"
        try:
            sh(ADB, "pull", path, local)
            r = read_apk(local)
            r["installed_cert_sha256"] = r["cert_sha256"]  # it is the installed app itself
            reports.append(r)
            print(f"  {pkg}: {len(r['permissions'])} permissions", flush=True)
        except subprocess.CalledProcessError as e:
            print(f"  {pkg}: skipped ({e.returncode})", flush=True)
        finally:
            local.unlink(missing_ok=True)  # the user's apps are not kept
    (DATA / f"apk_safe_reports{sfx(tag)}.json").write_text(json.dumps(reports, indent=1))
    print(f"saved {len(reports)} safe app reports")


# ---------- malware hashes ----------

def malware_reports(n: int) -> list[dict]:
    r = httpx.post("https://mb-api.abuse.ch/api/v1/", headers={"Auth-Key": env_value("MALWAREBAZAAR_API_KEY")},
                   data={"query": "get_file_type", "file_type": "apk", "limit": "100"}, timeout=60).json()
    assert r.get("query_status") == "ok", r.get("query_status")
    samples = r["data"][:n]
    (DATA / "apk_malware_samples.json").write_text(json.dumps(samples, indent=1))
    # Hash only: a placeholder package and a non-debug certificate, so no rule fires on missing metadata.
    return [{"sha256": s["sha256_hash"], "package_name": "unknown.sample", "label": "",
             "cert_sha256": ["0" * 64], "cert_subjects": ["CN=unknown"],
             "_mb": {"first_seen": s["first_seen"], "tags": s.get("tags") or [], "signature": s.get("signature")}}
            for s in samples]


# ---------- run ----------

def sfx(tag: str) -> str:
    return f"_{tag}" if tag else ""


def run(server: str, n_malware: int, pace_s: float, only: list[str], tag: str) -> None:
    load = {"malware": lambda: malware_reports(n_malware),
            "safe": lambda: json.loads((DATA / f"apk_safe_reports{sfx(tag)}.json").read_text())}
    sets = {k: load[k]() for k in only}
    print({k: len(v) for k, v in sets.items()}, flush=True)
    rows = []
    with httpx.Client(timeout=60) as http:
        for label, reports in sets.items():
            for i, rep in enumerate(reports, 1):
                body = {k: v for k, v in rep.items() if not k.startswith("_")}
                t0 = time.perf_counter()
                v = http.post(f"{server}/v1/apk/check", json=body).json()
                ms = int((time.perf_counter() - t0) * 1000)
                vt = v.get("virustotal") or {}
                rows.append({"set": label, "sha256": rep["sha256"], "package": rep["package_name"], "label": rep.get("label"),
                             "verdict": v.get("verdict"), "score": v.get("score"), "reason": (v.get("reasons") or [None])[0],
                             "vt_found": vt.get("found"), "vt_malicious": vt.get("malicious"), "vt_engines": vt.get("engines"),
                             "unavailable": v.get("checks_unavailable") or [], "ms": ms, "mb": rep.get("_mb")})
                print(f"  {label} {i}/{len(reports)}: {v.get('verdict')} {v.get('score')} vt={vt.get('malicious')}/{vt.get('engines')}", flush=True)
                time.sleep(pace_s)  # VirusTotal free tier: 4 lookups per minute
    for label in sets:
        (DATA / f"apk_eval_rows_{label}{sfx(tag)}.json").write_text(json.dumps([r for r in rows if r["set"] == label], indent=1))
    rows = [r for label in ("malware", "safe") if (DATA / f"apk_eval_rows_{label}{sfx(tag)}.json").exists()
            for r in json.loads((DATA / f"apk_eval_rows_{label}{sfx(tag)}.json").read_text())]
    summary = {}
    for label in sorted({r["set"] for r in rows}):
        rs = [r for r in rows if r["set"] == label and r["verdict"]]
        n = len(rs)
        rate = lambda f: round(sum(1 for r in rs if f(r)) / n, 3) if n else None  # noqa: E731
        summary[label] = {
            "n": n,
            "flagged": rate(lambda r: r["verdict"] in FLAGGED),
            "dangerous": rate(lambda r: r["verdict"] == "dangerous"),
            "virustotal_known": rate(lambda r: r["vt_found"]),
            "virustotal_3plus_engines": rate(lambda r: (r["vt_malicious"] or 0) >= 3),
            "virustotal_unavailable": sum(1 for r in rs if "virustotal" in r["unavailable"]),
            "median_ms": statistics.median(r["ms"] for r in rs) if rs else None,
        }
    summary["run"] = {"date_utc": time.strftime("%Y-%m-%d %H:%M", time.gmtime()), "server": server,
                      "malware_source": "MalwareBazaar, most recent Android (apk) samples, hash only",
                      "safe_source": "Play Store apps installed on a test phone, full metadata"}
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / f"apk_eval_summary{sfx(tag)}.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect-safe"); c.add_argument("--n", type=int, default=30); c.add_argument("--tag", default="")
    r = sub.add_parser("run"); r.add_argument("--server", default="http://127.0.0.1:8000")
    r.add_argument("--n-malware", type=int, default=30); r.add_argument("--pace-s", type=float, default=16.0)
    r.add_argument("--sets", nargs="+", default=["malware", "safe"], choices=["malware", "safe"])
    r.add_argument("--tag", default="", help="e.g. holdout_before: separate safe set, rows and summary")
    a = ap.parse_args()
    collect_safe(a.n, a.tag) if a.cmd == "collect-safe" else run(a.server, a.n_malware, a.pace_s, a.sets, a.tag)
