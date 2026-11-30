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
