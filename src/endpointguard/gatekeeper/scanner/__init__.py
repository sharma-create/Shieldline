"""Phase 2 scanner: identify + hash one file and emit evidence. (No scoring, no verdicts.)

Security properties and their honest limits:
  * Read-only. The sample is never executed, modified, extracted or deleted.
  * The final path component is opened with O_NOFOLLOW where the OS has it
    (POSIX). The OPENED HANDLE is then validated with fstat(): must be a regular
    file, and its (device, inode) must match the lstat() taken just before.
    On Windows there is no O_NOFOLLOW: reparse points (symlinks, junctions) are
    rejected via lstat() attributes beforehand and a swap in the tiny window
    before open() is detected only through the identity comparison. Parent
    directory components are NOT protected on any platform (documented in ADR 0003).
  * Hashing and type detection use ONE handle. size/mtime/ctime/inode are compared
    before and after; a mismatch marks the scan UNSTABLE. Metadata cannot PROVE a
    file was unchanged during the scan, and detection reads happen after hashing,
    so on a file being modified in place the type may not describe the hashed bytes.
  * Unexpected failures yield FAILED/INCOMPLETE/UNSTABLE, never a clean-looking result.
"""
from __future__ import annotations

import errno
import os
import stat
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Iterator, Protocol

from ...core.config import AppConfig
from ...core.log import get_logger
from ...core.schemas import Finding
from ..file_detector import ClaimAssessment, FileTypeInfo, assess_claim, detect_type
from ..hashing import FileHashes, HashIncomplete, hash_stream

log = get_logger("gatekeeper.scanner")

_IS_WINDOWS = os.name == "nt"
_WIN_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
_MB = 1024 * 1024
# archive notes that mean "internals were NOT inspected"
_ZIP_UNINSPECTED = {"too_many_entries", "central_directory_too_large", "zip64_or_large_archive_not_inspected",
                    "corrupt_or_unreadable_zip", "no_end_of_central_directory",
                    "central_directory_out_of_bounds", "content_analysis_skipped_oversize"}


class ScanStatus(str, Enum):
    COMPLETE = "complete"                   # hashed fully, identified, stable
    COMPLETE_LIMITED = "complete_limited"   # hashed fully; analysis was limited (see `limitations`)
    INCOMPLETE = "incomplete"               # not hashed (limit/timeout); NO identity established
    UNSTABLE = "unstable"                   # file changed during scan; result is unreliable
    SKIPPED = "skipped"                     # deliberately not opened (symlink, device, ...)
    FAILED = "failed"                       # read/parse error; nothing can be concluded


class IdSource(Protocol):
    def next_id(self) -> str: ...


class _Skip(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class FileReport:
    path: str
    name: str
    status: ScanStatus = ScanStatus.FAILED   # pessimistic default
    skipped_reason: str | None = None
    error: str | None = None
    incomplete_reason: str | None = None
    size: int = 0
    hashes: FileHashes | None = None
    hash_complete: bool = False
    type_info: FileTypeInfo | None = None
    claim: ClaimAssessment | None = None
    stable: bool = True
    oversize: bool = False                   # exceeds the CONTENT-ANALYSIS limit
    limitations: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def entity(self) -> str | None:
        return f"file:sha256:{self.hashes.sha256}" if self.hashes else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path, "name": self.name, "entity": self.entity,
            "status": self.status.value, "skipped_reason": self.skipped_reason, "error": self.error,
            "incomplete_reason": self.incomplete_reason, "size": self.size,
            "hashes": self.hashes.__dict__ if self.hashes else None, "hash_complete": self.hash_complete,
            "actual_type": self.type_info.actual_type if self.type_info else None,
            "type_family": self.type_info.family if self.type_info else None,
            "type_confidence": self.type_info.confidence if self.type_info else None,
            "claimed_ext": self.claim.claimed_ext if self.claim else None,
            "claimed_family": self.claim.claimed_family if self.claim else None,
            "mismatch": self.claim.mismatch if self.claim else None,
            "stable": self.stable, "oversize": self.oversize, "limitations": list(self.limitations),
            "findings": [f.to_dict() for f in self.findings],
        }


def _build_findings(r: FileReport, ids: IdSource) -> list[Finding]:
    ent, ti, cl = r.entity, r.type_info, r.claim
    assert ent and ti and cl
    out: list[Finding] = []

    def add(source: str, title: str, weight: int, **detail: Any) -> None:
        out.append(Finding(ids.next_id(), ent, source, "static", title, detail, weight))

    add("file_detector.identified",
        f"Content identified as '{ti.actual_type}' ({ti.confidence} confidence)", 0,
        actual_type=ti.actual_type, family=ti.family, confidence=ti.confidence, name=r.name, **ti.details)
    if ti.actual_type == "dos_mz":
        add("file_detector.malformed_pe",
            "File starts with an MZ header but its PE structure is invalid or truncated", 15,
            reason=ti.details.get("reason"))
    if ti.details.get("structure_warnings"):
        add("file_detector.pe_structure_anomaly", "PE headers parse but contain structural inconsistencies", 10,
            warnings=ti.details["structure_warnings"])
    if cl.mismatch:
        add("file_detector.type_mismatch",
            f"Extension '.{cl.claimed_ext}' suggests {cl.claimed_family}, but content is '{ti.actual_type}' ({ti.family})",
            cl.mismatch_weight, claimed_ext=cl.claimed_ext, claimed_family=cl.claimed_family,
            actual_type=ti.actual_type, actual_family=ti.family)
    if cl.unusual_extension_for_content:
        add("file_detector.unusual_extension",
            f"Runnable content ('{ti.actual_type}') has an unrecognized extension '.{cl.claimed_ext}'"
            if cl.claimed_ext else f"Runnable content ('{ti.actual_type}') has no extension", 10,
            claimed_ext=cl.claimed_ext, actual_type=ti.actual_type)
    flag_text = {
        "double_extension": ("Filename uses a double extension that hides a runnable type", 25),
        "bidi_override_in_filename": ("Filename contains a right-to-left/bidirectional override character", 35),
        "control_characters_in_filename": ("Filename contains control characters", 10),
        "trailing_dot_or_space": ("Filename ends with a dot or space (ignored by Windows)", 10),
        "padded_filename": ("Filename contains a long run of spaces that can hide its real extension", 15),
    }
    for flag in cl.flags:
        title, w = flag_text[flag]
        add(f"file_detector.{flag}", title, w, filename=r.name)
    if r.oversize:
        add("scanner.oversize", "File exceeds the configured content-analysis size limit; analysis limited", 15,
            size=r.size)
    if not r.stable:
        add("scanner.unstable_file", "File changed while it was being scanned; results are unreliable", 20)
    if r.limitations:
        add("scanner.limitations", "Scan was limited; some content was not inspected", 0,
            limitations=list(r.limitations))
    return out


def _snapshot(st: os.stat_result) -> tuple[int, int, int, int, int]:
    return (st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino, st.st_dev)


def _is_reparse(st: Any) -> bool:
    return bool(getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _open_no_follow(p: Path, pre: os.stat_result) -> tuple[int, os.stat_result, bool]:
    """Open without following a final symlink; validate the handle. Returns
    (fd, fstat, path_identity_changed). Raises _Skip / OSError."""
    flags = os.O_RDONLY
    for name in ("O_BINARY", "O_NOFOLLOW", "O_CLOEXEC", "O_NONBLOCK"):  # O_NONBLOCK: never hang on FIFOs
        flags |= getattr(os, name, 0)
    try:
        fd = os.open(p, flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)) and hasattr(os, "O_NOFOLLOW"):
            raise _Skip("symlink_not_followed") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise _Skip("not_a_regular_file")
        if _is_reparse(st):
            raise _Skip("reparse_point_not_followed")
        changed = bool(pre.st_ino and st.st_ino and (pre.st_ino, pre.st_dev) != (st.st_ino, st.st_dev))
        return fd, st, changed
    except BaseException:
        os.close(fd)
        raise


def _finish(rep: FileReport) -> FileReport:
    if rep.error:
        rep.status = ScanStatus.FAILED
    elif rep.skipped_reason:
        rep.status = ScanStatus.SKIPPED
    elif rep.incomplete_reason:
        rep.status = ScanStatus.INCOMPLETE
    elif not rep.stable or not rep.hash_complete:
        rep.status = ScanStatus.UNSTABLE
    elif rep.limitations:
        rep.status = ScanStatus.COMPLETE_LIMITED
    else:
        rep.status = ScanStatus.COMPLETE
    return rep


def scan_file(path: str | os.PathLike[str], cfg: AppConfig, ids: IdSource) -> FileReport:
    p = Path(path)
    rep = FileReport(path=str(p), name=p.name)
    if _IS_WINDOWS:
        if ":" in p.name:
            rep.skipped_reason = "alternate_data_stream_path_rejected"
            return _finish(rep)
        if p.name.split(".")[0].rstrip(" ").upper() in _WIN_RESERVED:
            rep.skipped_reason = "reserved_device_name"
            return _finish(rep)
    try:
        pre = os.lstat(p)
    except OSError as exc:
        rep.error = f"cannot stat: {exc.strerror or exc}"
        return _finish(rep)
    if stat.S_ISLNK(pre.st_mode):
        rep.skipped_reason = "symlink_not_followed"
        return _finish(rep)
    if _is_reparse(pre):
        rep.skipped_reason = "reparse_point_not_followed"
        return _finish(rep)
    if not stat.S_ISREG(pre.st_mode):
        rep.skipped_reason = "not_a_regular_file"
        return _finish(rep)

    try:
        fd, before, replaced = _open_no_follow(p, pre)
    except _Skip as s:
        rep.skipped_reason = s.reason
        return _finish(rep)
    except OSError as exc:
        rep.error = f"cannot open: {exc.strerror or exc}"
        return _finish(rep)
    try:
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise

    max_hash, max_analyze = cfg.max_hash_size_mb * _MB, cfg.max_file_size_mb * _MB
    with fh:
        try:
            rep.size = before.st_size
            if replaced:
                rep.stable = False
                rep.limitations.append("path_identity_changed_between_check_and_open")
            if before.st_size > max_hash:
                rep.incomplete_reason = "exceeds_hash_limit"
                return _finish(rep)
            deadline = time.monotonic() + cfg.analysis_timeout_s
            try:
                hashes = hash_stream(fh, deadline=deadline, max_bytes=max_hash)
            except HashIncomplete as inc:
                rep.incomplete_reason = inc.reason
                return _finish(rep)
            rep.hashes = hashes
            rep.size = hashes.size
            rep.hash_complete = hashes.size == before.st_size
            rep.oversize = before.st_size > max_analyze
            if rep.oversize:
                rep.limitations.append("content_analysis_limited_oversize")
            rep.type_info = detect_type(fh, hashes.size, analyze_content=not rep.oversize)
            after = os.fstat(fh.fileno())
            if _snapshot(before) != _snapshot(after) or hashes.size != after.st_size:
                rep.stable = False
            note = rep.type_info.details.get("note")
            if note in _ZIP_UNINSPECTED and "content_analysis_limited_oversize" not in rep.limitations:
                rep.limitations.append(f"archive_not_inspected:{note}")
            if rep.type_info.actual_type == "unknown":
                rep.limitations.append("unrecognized_format")
            rep.claim = assess_claim(p.name, rep.type_info)
            rep.findings = _build_findings(rep, ids)
        except OSError as exc:
            rep.error = f"read error: {exc.strerror or exc}"
            rep.findings = []
        except Exception as exc:  # untrusted input / bug: fail visibly, never look clean
            log.error("internal error during scan", exc_info=True)
            rep.error = f"internal_error:{type(exc).__name__}"
            rep.findings = []
    _finish(rep)
    log.info("file scanned", extra={"fields": {
        "sha256": rep.hashes.sha256 if rep.hashes else None, "status": rep.status.value,
        "type": rep.type_info.actual_type if rep.type_info else None, "findings": len(rep.findings)}})
    return rep


def _link_or_reparse(path: str) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) or _is_reparse(st)


def iter_files(root: str | os.PathLike[str], recursive: bool = False,
               on_error: Callable[[OSError], None] | None = None) -> Iterator[Path]:
    """Yield files under root without following symlinks/junctions.

    Linked directories are YIELDED (so scan_file reports them as SKIPPED) but
    never descended into. Directory-listing errors are passed to `on_error`
    instead of being silently dropped, so callers can mark the scan incomplete.
    """
    r = Path(root)
    if not r.is_dir() or _link_or_reparse(str(r)):
        yield r
        return
    for dirpath, dirnames, filenames in os.walk(r, followlinks=False, onerror=on_error):
        linked = [d for d in dirnames if _link_or_reparse(os.path.join(dirpath, d))]
        dirnames[:] = [d for d in dirnames if d not in linked] if recursive else []
        for d in sorted(linked):
            yield Path(dirpath, d)
        for fn in sorted(filenames):
            yield Path(dirpath, fn)
