"""Persistent per-target scan memory (SQLite, stdlib only).

Learns across scans: it stores metadata about prior test outcomes, validated
findings, endpoint fingerprints and scan runs, isolated per target (by host).
Previous outcomes nudge the planner's priors so useful tests are prioritised —
but a past finding is a *historical observation*, never proof the current
target is vulnerable (the influence is bounded and labelled).

SAFETY / privacy:
  * Never stores credentials, session tokens, cookies, or response bodies —
    the schema has no columns for them and `_reject_sensitive()` blocks such
    keys defensively.
  * Per-target isolation by normalised host.
  * Fully optional: disable via env `CYBRIENT_MEMORY=off` or `enabled=False`.
  * Inspect / export / clear are first-class (data-retention control).

Config:
  CYBRIENT_MEMORY      = off  → disabled (default: on)
  CYBRIENT_MEMORY_DB   = path to the SQLite file
                         (default: ~/.cybrient/memory.db)
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from urllib.parse import urlparse

_SENSITIVE = ("cookie", "token", "authorization", "password", "secret",
              "body", "response", "apikey", "api_key", "credential")


def _reject_sensitive(mapping: dict):
    for k in mapping:
        kl = str(k).lower()
        if any(s in kl for s in _SENSITIVE):
            raise ValueError(f"refusing to persist sensitive field '{k}'")


def _host(target: str) -> str:
    t = target or ""
    if "://" not in t:
        t = "https://" + t
    return (urlparse(t).hostname or target or "unknown").lower()


def default_db_path() -> str:
    return os.environ.get(
        "CYBRIENT_MEMORY_DB",
        os.path.join(os.path.expanduser("~"), ".cybrient", "memory.db"),
    )


class ScanMemory:
    def __init__(self, db_path: str = None, enabled: bool = None):
        if enabled is None:
            enabled = (os.environ.get("CYBRIENT_MEMORY", "on").lower()
                       not in ("off", "0", "false", "no"))
        self.enabled = enabled
        self.db_path = db_path or default_db_path()
        self._conn = None
        if self.enabled:
            try:
                d = os.path.dirname(self.db_path)
                if d:
                    os.makedirs(d, exist_ok=True)
                self._conn = sqlite3.connect(self.db_path)
                self._conn.row_factory = sqlite3.Row
                self._init_schema()
            except Exception:
                # Never let a storage problem break a scan.
                self.enabled = False
                self._conn = None

    # ------------------------------------------------------------------ schema
    def _init_schema(self):
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS test_outcomes (
                target TEXT, endpoint_class TEXT, vuln_class TEXT,
                confirmed INTEGER DEFAULT 0, suspected INTEGER DEFAULT 0,
                refuted INTEGER DEFAULT 0, inconclusive INTEGER DEFAULT 0,
                attempts INTEGER DEFAULT 0, last_seen REAL,
                PRIMARY KEY (target, endpoint_class, vuln_class)
            );
            CREATE TABLE IF NOT EXISTS findings (
                target TEXT, vuln_class TEXT, path TEXT, parameter TEXT,
                severity TEXT, verification TEXT, times_seen INTEGER DEFAULT 1,
                first_seen REAL, last_seen REAL,
                PRIMARY KEY (target, vuln_class, path, parameter)
            );
            CREATE TABLE IF NOT EXISTS endpoints (
                target TEXT, path TEXT, method TEXT, classification TEXT,
                last_seen REAL, PRIMARY KEY (target, path, method)
            );
            CREATE TABLE IF NOT EXISTS scans (
                target TEXT, scan_id TEXT, started REAL,
                tool_count INTEGER, finding_count INTEGER,
                PRIMARY KEY (target, scan_id)
            );
            """
        )
        self._conn.commit()

    # ------------------------------------------------------------- write APIs
    def record_outcome(self, target: str, endpoint_class: str, vuln_class: str,
                       status: str):
        """Aggregate one resolved test outcome (metadata only)."""
        if not self.enabled:
            return
        col = {"confirmed": "confirmed", "probable": "confirmed",
               "suspected": "suspected", "refuted": "refuted",
               "inconclusive": "inconclusive"}.get(status)
        if col is None:
            return  # not_tested / blocked / selected → not learned from
        t = _host(target)
        now = time.time()
        cur = self._conn.execute(
            "SELECT attempts FROM test_outcomes WHERE target=? AND endpoint_class=? "
            "AND vuln_class=?", (t, endpoint_class, vuln_class))
        if cur.fetchone() is None:
            self._conn.execute(
                "INSERT INTO test_outcomes (target, endpoint_class, vuln_class, "
                "last_seen) VALUES (?,?,?,?)", (t, endpoint_class, vuln_class, now))
        self._conn.execute(
            f"UPDATE test_outcomes SET {col}={col}+1, attempts=attempts+1, "
            "last_seen=? WHERE target=? AND endpoint_class=? AND vuln_class=?",
            (now, t, endpoint_class, vuln_class))
        self._conn.commit()

    def record_finding(self, target: str, vuln_class: str, path: str,
                       parameter: str, severity: str, verification: str):
        if not self.enabled:
            return
        t, now = _host(target), time.time()
        param = parameter or "-"
        row = self._conn.execute(
            "SELECT times_seen FROM findings WHERE target=? AND vuln_class=? AND "
            "path=? AND parameter=?", (t, vuln_class, path, param)).fetchone()
        if row is None:
            self._conn.execute(
                "INSERT INTO findings (target, vuln_class, path, parameter, "
                "severity, verification, first_seen, last_seen) VALUES "
                "(?,?,?,?,?,?,?,?)",
                (t, vuln_class, path, param, severity, verification, now, now))
        else:
            self._conn.execute(
                "UPDATE findings SET times_seen=times_seen+1, severity=?, "
                "verification=?, last_seen=? WHERE target=? AND vuln_class=? AND "
                "path=? AND parameter=?",
                (severity, verification, now, t, vuln_class, path, param))
        self._conn.commit()

    def record_endpoint(self, target: str, path: str, method: str,
                        classification: str):
        if not self.enabled:
            return
        t, now = _host(target), time.time()
        self._conn.execute(
            "INSERT INTO endpoints (target, path, method, classification, last_seen) "
            "VALUES (?,?,?,?,?) ON CONFLICT(target, path, method) DO UPDATE SET "
            "classification=excluded.classification, last_seen=excluded.last_seen",
            (t, path, method, classification, now))
        self._conn.commit()

    def record_scan(self, target: str, scan_id: str, tool_count: int,
                    finding_count: int, **extra):
        if not self.enabled:
            return
        _reject_sensitive(extra)
        self._conn.execute(
            "INSERT OR REPLACE INTO scans (target, scan_id, started, tool_count, "
            "finding_count) VALUES (?,?,?,?,?)",
            (_host(target), scan_id, time.time(), tool_count, finding_count))
        self._conn.commit()

    # -------------------------------------------------------------- learning
    def prior_for(self, target: str, endpoint_class: str, vuln_class: str):
        """Historical plausibility in [0,1] for this (target, class, vuln), or
        None when there is no history. = (confirmed + 0.5*suspected) / attempts.
        This PRIORITISES future tests; it is not proof of a new vulnerability."""
        if not self.enabled:
            return None
        row = self._conn.execute(
            "SELECT confirmed, suspected, attempts FROM test_outcomes WHERE "
            "target=? AND endpoint_class=? AND vuln_class=?",
            (_host(target), endpoint_class, vuln_class)).fetchone()
        if not row or not row["attempts"]:
            return None
        return (row["confirmed"] + 0.5 * row["suspected"]) / row["attempts"]

    # -------------------------------------------------- inspect / export / clear
    def inspect(self, target: str = None) -> dict:
        if not self.enabled:
            return {"enabled": False}
        where, args = ("", ())
        if target:
            where, args = ("WHERE target=?", (_host(target),))
        out = {"enabled": True, "db_path": self.db_path,
               "target": _host(target) if target else "ALL"}
        for tbl in ("test_outcomes", "findings", "endpoints", "scans"):
            n = self._conn.execute(
                f"SELECT COUNT(*) c FROM {tbl} {where}", args).fetchone()["c"]
            out[tbl] = n
        out["targets"] = [r["target"] for r in self._conn.execute(
            "SELECT DISTINCT target FROM scans").fetchall()]
        return out

    def export(self, target: str = None) -> dict:
        if not self.enabled:
            return {"enabled": False}
        where, args = ("", ())
        if target:
            where, args = ("WHERE target=?", (_host(target),))
        data = {}
        for tbl in ("test_outcomes", "findings", "endpoints", "scans"):
            rows = self._conn.execute(f"SELECT * FROM {tbl} {where}", args).fetchall()
            data[tbl] = [dict(r) for r in rows]
        return data

    def export_json(self, target: str = None) -> str:
        return json.dumps(self.export(target), indent=2, default=str)

    def clear(self, target: str = None) -> int:
        """Delete stored knowledge (all, or just one target). Returns rows removed."""
        if not self.enabled:
            return 0
        removed = 0
        for tbl in ("test_outcomes", "findings", "endpoints", "scans"):
            if target:
                cur = self._conn.execute(
                    f"DELETE FROM {tbl} WHERE target=?", (_host(target),))
            else:
                cur = self._conn.execute(f"DELETE FROM {tbl}")
            removed += cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
        self._conn.commit()
        return removed

    def close(self):
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None
