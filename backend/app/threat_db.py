"""Shared threat database: cached verdicts and the domain blocklist.

SQLite for the demo. Stores URL hashes, never plain links.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS verdicts (
    url_hash   TEXT PRIMARY KEY,
    verdict    TEXT NOT NULL,
    score      INTEGER NOT NULL,
    reasons    TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS blocked_hosts (
    host     TEXT PRIMARY KEY,
    reason   TEXT NOT NULL,
    source   TEXT NOT NULL,
    added_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_blocked_added ON blocked_hosts(added_at);
CREATE TABLE IF NOT EXISTS deep_scans (
    scan_id      TEXT PRIMARY KEY,   -- our id, given to the phone
    url_hash     TEXT NOT NULL,
    urlscan_uuid TEXT,               -- never sent to the phone
    status       TEXT NOT NULL,      -- pending | done | failed
    fast_score   INTEGER NOT NULL,
    fast_reasons TEXT NOT NULL,
    result       TEXT,               -- JSON of the finished verdict
    error_code   TEXT,
    error        TEXT,
    created_at   REAL NOT NULL,
    polled_at    REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_deep_hash ON deep_scans(url_hash, created_at);
CREATE TABLE IF NOT EXISTS vt_cache (
    sha256     TEXT PRIMARY KEY,   -- APK file hash
    data       TEXT NOT NULL,      -- VirusTotal summary JSON
    expires_at REAL NOT NULL
);
"""


@dataclass
class CachedVerdict:
    verdict: str
    score: int
    reasons: list[str]
    created_at: float


class ThreatDB:
    def __init__(self, path: Path | str):
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def get_verdict(self, url_hash: str, now: float | None = None) -> CachedVerdict | None:
        now = now or time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT verdict, score, reasons, created_at FROM verdicts WHERE url_hash=? AND expires_at>?",
                (url_hash, now),
            ).fetchone()
        if not row:
            return None
        return CachedVerdict(row[0], row[1], json.loads(row[2]), row[3])

    def put_verdict(self, url_hash: str, verdict: str, score: int, reasons: list[str], ttl_s: int) -> None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO verdicts VALUES (?,?,?,?,?,?)",
                (url_hash, verdict, score, json.dumps(reasons), now, now + ttl_s),
            )
            self._conn.commit()

    def blocked_host(self, host: str) -> tuple[str, str] | None:
        """Return (matched_host, reason) if host or any parent domain is blocked."""
        labels = host.split(".")
        candidates = [".".join(labels[i:]) for i in range(len(labels) - 1)]
        if not candidates:
            return None
        q = "SELECT host, reason FROM blocked_hosts WHERE host IN (%s)" % ",".join("?" * len(candidates))
        with self._lock:
            row = self._conn.execute(q, candidates).fetchone()
        return (row[0], row[1]) if row else None

    def block_host(self, host: str, reason: str, source: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO blocked_hosts VALUES (?,?,?,?)",
                (host, reason, source, time.time()),
            )
            self._conn.commit()

    def blocklist_since(self, since: float) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT host, added_at FROM blocked_hosts WHERE added_at>? ORDER BY added_at", (since,)
            ).fetchall()
        return [{"host": h, "added_at": a} for h, a in rows]

    # --- deep scans -------------------------------------------------------

    _DEEP_COLS = ("scan_id", "url_hash", "urlscan_uuid", "status", "fast_score", "fast_reasons",
                  "result", "error_code", "error", "created_at", "polled_at")

    def _deep_row(self, row) -> dict | None:
        if not row:
            return None
        d = dict(zip(self._DEEP_COLS, row))
        d["fast_reasons"] = json.loads(d["fast_reasons"])
        d["result"] = json.loads(d["result"]) if d["result"] else None
        return d

    def create_deep_scan(self, scan_id: str, url_hash: str, fast_score: int, fast_reasons: list[str]) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO deep_scans (scan_id, url_hash, status, fast_score, fast_reasons, created_at) "
                "VALUES (?,?,?,?,?,?)",
                (scan_id, url_hash, "pending", fast_score, json.dumps(fast_reasons), time.time()),
            )
            self._conn.commit()

    def get_deep_scan(self, scan_id: str) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                f"SELECT {','.join(self._DEEP_COLS)} FROM deep_scans WHERE scan_id=?", (scan_id,)
            ).fetchone()
        return self._deep_row(row)

    def recent_deep_scan(self, url_hash: str, max_age_s: float) -> dict | None:
        """Latest pending or finished scan of this URL, to avoid re-scanning."""
        with self._lock:
            row = self._conn.execute(
                f"SELECT {','.join(self._DEEP_COLS)} FROM deep_scans "
                "WHERE url_hash=? AND status IN ('pending','done') AND created_at>? "
                "ORDER BY created_at DESC LIMIT 1",
                (url_hash, time.time() - max_age_s),
            ).fetchone()
        return self._deep_row(row)

    def update_deep_scan(self, scan_id: str, **fields) -> None:
        allowed = {"urlscan_uuid", "status", "result", "error_code", "error", "polled_at"}
        if not fields or not set(fields) <= allowed:
            raise ValueError(f"bad fields: {set(fields) - allowed}")
        if "result" in fields and fields["result"] is not None:
            fields["result"] = json.dumps(fields["result"])
        sets = ",".join(f"{k}=?" for k in fields)
        with self._lock:
            self._conn.execute(f"UPDATE deep_scans SET {sets} WHERE scan_id=?", (*fields.values(), scan_id))
            self._conn.commit()

    # --- VirusTotal cache (APK hashes) --------------------------------------

    def get_vt(self, sha256: str) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT data FROM vt_cache WHERE sha256=? AND expires_at>?", (sha256, time.time())
            ).fetchone()
        return json.loads(row[0]) if row else None

    def put_vt(self, sha256: str, data: dict, ttl_s: int) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO vt_cache VALUES (?,?,?)", (sha256, json.dumps(data), time.time() + ttl_s)
            )
            self._conn.commit()
