"""Append-only, hash-chained decision log (JSON Lines).

Each record stores prev_hash and hash = SHA-256(prev_hash + canonical JSON of
the record body). Editing or deleting any earlier line breaks verification.
This gives tamper-EVIDENCE only. Known limits: (1) an attacker with write access
can rewrite the whole chain; (2) deleting the LAST records is undetectable
without an externally anchored head hash; (3) appends are serialized with an
inter-process lock file (fcntl on POSIX, msvcrt on Windows; the Windows branch
has NOT been run by the authors yet).
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..core.schemas import Decision

GENESIS = "0" * 64


class DecisionLogError(RuntimeError):
    """The log cannot be safely appended to (corrupt tail, lock failure, I/O error)."""


@contextlib.contextmanager
def _exclusive(lock_path: Path):
    """Inter-process exclusive lock on a sidecar file."""
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if os.name == "nt":  # pragma: no cover - not exercised on POSIX CI
            import msvcrt
            for _ in range(100):
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                raise DecisionLogError("could not lock decision log")
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            if os.name == "nt":  # pragma: no cover
                import msvcrt
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    records: int
    bad_line: int | None = None
    reason: str = ""


def _canonical(body: dict[str, Any]) -> str:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _digest(prev: str, body: dict[str, Any]) -> str:
    return hashlib.sha256((prev + _canonical(body)).encode("utf-8")).hexdigest()


class DecisionLog:
    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = GENESIS
        try:
            with self.path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    if line.strip():
                        last = json.loads(line)["hash"]
                if line and not line.endswith("\n"):
                    raise DecisionLogError("log ends with an incomplete record; run verify-log")
        except (json.JSONDecodeError, KeyError, TypeError, UnicodeDecodeError) as exc:
            raise DecisionLogError(f"log tail is corrupt; refusing to extend the chain ({exc})") from exc
        return last

    def append(self, decision: Decision) -> str:
        body = decision.to_dict()
        try:
            with _exclusive(self.path.with_name(self.path.name + ".lock")):
                prev = self._last_hash()   # read + append are one critical section
                record = {"body": body, "prev_hash": prev, "hash": _digest(prev, body)}
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(_canonical(record) + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())
        except OSError as exc:
            raise DecisionLogError(f"cannot append to decision log: {exc}") from exc
        return record["hash"]

    def verify(self) -> VerifyResult:
        if not self.path.exists():
            return VerifyResult(True, 0)
        prev, count = GENESIS, 0
        with self.path.open("r", encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                    body, rprev, rhash = rec["body"], rec["prev_hash"], rec["hash"]
                except (json.JSONDecodeError, KeyError, TypeError):
                    return VerifyResult(False, count, n, "malformed record")
                if rprev != prev:
                    return VerifyResult(False, count, n, "chain link broken (record removed or reordered)")
                if _digest(prev, body) != rhash:
                    return VerifyResult(False, count, n, "record content modified")
                prev, count = rhash, count + 1
        return VerifyResult(True, count)
