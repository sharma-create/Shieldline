"""SQLite evidence store with persistent, collision-free evidence IDs.

Uses stdlib sqlite3 behind a small repository interface so a PostgreSQL
implementation can replace it later without touching callers.

Integrity notes (be precise in documentation):
  * All SQL is parameterized.
  * Findings are append-only: duplicate IDs are rejected and UPDATE/DELETE are
    blocked by triggers. This prevents ACCIDENTAL overwrite; it is NOT a security
    control, since anyone with write access to the DB file can drop the triggers.
  * `add_findings` is atomic: all findings of one scanned file are stored or none.
  * IDs come from an AUTOINCREMENT table, so they are unique across restarts,
    threads, connections and processes sharing one DB file. Gaps are possible.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Iterable

from ..core.schemas import Finding, SchemaError

SCHEMA_USER_VERSION = 1
BUSY_TIMEOUT_S = 30
WAL_RETRY_INITIAL_S = 0.005
WAL_RETRY_MAX_S = 0.1


def _is_transient_lock(exc: sqlite3.OperationalError) -> bool:
    """Return whether SQLite reports a retryable busy/locked condition."""
    code = getattr(exc, "sqlite_errorcode", None)
    if isinstance(code, int):
        primary = code & 0xFF
        if primary in (getattr(sqlite3, "SQLITE_BUSY", 5), getattr(sqlite3, "SQLITE_LOCKED", 6)):
            return True
    message = str(exc).lower()
    return "locked" in message or "busy" in message


def _ensure_wal_mode(conn: sqlite3.Connection) -> None:
    """Enable persistent WAL mode once, retrying concurrent initialization.

    SQLite's journal-mode transition can return BUSY/LOCKED immediately even
    when the connection has a busy timeout. Other constructors may be doing
    the same one-time transition, so inspect the persisted mode and retry only
    this idempotent setup operation within a fixed deadline.
    """
    deadline = time.monotonic() + BUSY_TIMEOUT_S
    delay = WAL_RETRY_INITIAL_S
    last_mode: str | None = None
    while True:
        try:
            current = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
            if current == "wal":
                return
            last_mode = str(conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]).lower()
            if last_mode == "wal":
                return
        except sqlite3.OperationalError as exc:
            if not _is_transient_lock(exc):
                raise
            last_mode = str(exc)

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise sqlite3.OperationalError(
                f"timed out enabling WAL mode after concurrent initialization; last result: {last_mode}"
            )
        time.sleep(min(delay, remaining))
        delay = min(delay * 2, WAL_RETRY_MAX_S)


class EvidenceError(RuntimeError):
    """Any evidence-store failure (I/O, corruption, locking, duplicates, bad version)."""


class EvidenceStore:
    def __init__(self, path: str | os.PathLike[str] = ":memory:") -> None:
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None
        try:
            if str(path) != ":memory:":
                Path(path).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(path), timeout=BUSY_TIMEOUT_S, check_same_thread=False)
            ver = self._conn.execute("PRAGMA user_version").fetchone()[0]
            if ver not in (0, SCHEMA_USER_VERSION):
                raise EvidenceError(f"unsupported evidence DB schema version {ver}")
            if str(path) != ":memory:":
                _ensure_wal_mode(self._conn)
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS id_seq (n INTEGER PRIMARY KEY AUTOINCREMENT);
                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY, entity TEXT NOT NULL, source TEXT NOT NULL,
                    category TEXT NOT NULL, weight INTEGER NOT NULL,
                    timestamp TEXT NOT NULL, body TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS idx_findings_entity ON findings(entity);
                CREATE TRIGGER IF NOT EXISTS findings_no_update BEFORE UPDATE ON findings
                    BEGIN SELECT RAISE(ABORT, 'evidence is append-only'); END;
                CREATE TRIGGER IF NOT EXISTS findings_no_delete BEFORE DELETE ON findings
                    BEGIN SELECT RAISE(ABORT, 'evidence is append-only'); END;
                """
            )
            self._conn.execute(f"PRAGMA user_version={SCHEMA_USER_VERSION}")
            self._conn.commit()
        except EvidenceError:
            self._abort_init()
            raise
        except (sqlite3.Error, OSError) as exc:
            self._abort_init()
            raise EvidenceError(f"cannot open evidence DB: {exc}") from exc

    def _abort_init(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            finally:
                self._conn = None

    def _c(self) -> sqlite3.Connection:
        if self._conn is None:
            raise EvidenceError("evidence store is closed")
        return self._conn

    # same interface as EvidenceIdGenerator, so analyzers accept either
    def next_id(self) -> str:
        with self._lock:
            try:
                cur = self._c().execute("INSERT INTO id_seq DEFAULT VALUES")
                self._c().commit()
                return f"EV-{cur.lastrowid:06d}"
            except sqlite3.Error as exc:
                self._rollback()
                raise EvidenceError(f"cannot allocate evidence id: {exc}") from exc

    def _rollback(self) -> None:
        try:
            if self._conn is not None:
                self._conn.rollback()
        except sqlite3.Error:
            pass

    def add_findings(self, findings: Iterable[Finding]) -> None:
        """Store all findings in ONE transaction (all-or-nothing)."""
        rows = [(f.id, f.entity, f.source, f.category, f.weight, f.timestamp,
                 json.dumps(f.to_dict(), sort_keys=True)) for f in findings]
        with self._lock:
            try:
                self._c().executemany("INSERT INTO findings VALUES (?,?,?,?,?,?,?)", rows)
                self._c().commit()
            except sqlite3.IntegrityError as exc:
                self._rollback()
                raise EvidenceError(f"duplicate evidence id (nothing stored): {exc}") from exc
            except sqlite3.Error as exc:
                self._rollback()
                raise EvidenceError(f"cannot store findings (nothing stored): {exc}") from exc

    def add_finding(self, f: Finding) -> None:
        self.add_findings([f])

    @staticmethod
    def _decode(body: str) -> Finding:
        try:
            return Finding.from_dict(json.loads(body))
        except (ValueError, TypeError, SchemaError) as exc:
            raise EvidenceError(f"corrupt evidence record: {exc}") from exc

    def get_finding(self, evidence_id: str) -> Finding | None:
        with self._lock:
            try:
                row = self._c().execute("SELECT body FROM findings WHERE id=?", (evidence_id,)).fetchone()
            except sqlite3.Error as exc:
                raise EvidenceError(f"cannot read evidence: {exc}") from exc
        return self._decode(row[0]) if row else None

    def findings_for(self, entity: str) -> list[Finding]:
        with self._lock:
            try:
                rows = self._c().execute("SELECT body FROM findings WHERE entity=? ORDER BY id", (entity,)).fetchall()
            except sqlite3.Error as exc:
                raise EvidenceError(f"cannot read evidence: {exc}") from exc
        return [self._decode(r[0]) for r in rows]

    def count(self) -> int:
        with self._lock:
            try:
                return self._c().execute("SELECT COUNT(*) FROM findings").fetchone()[0]
            except sqlite3.Error as exc:
                raise EvidenceError(f"cannot read evidence: {exc}") from exc

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                finally:
                    self._conn = None

    def __enter__(self) -> "EvidenceStore":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
