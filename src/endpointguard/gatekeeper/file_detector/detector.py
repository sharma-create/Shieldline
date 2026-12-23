"""Content-based file type detection. Never trusts the filename.

Confidence levels: "structural" (header fields validated), "magic" (signature
only), "heuristic" (text pattern guess; can be wrong).
"""
from __future__ import annotations

import re
import struct
import zipfile
from dataclasses import dataclass, field
from typing import Any, BinaryIO

HEADER_BYTES = 65536
MAX_ZIP_ENTRIES = 20000

TYPE_FAMILY = {
    "pe_exe": "executable", "pe_dll": "executable", "dos_mz": "executable", "elf": "executable",
    "script_ps1": "script", "script_bat": "script", "script_vbs": "script",
    "script_js": "script", "script_sh": "script",
    "lnk": "shortcut",
    "zip": "archive", "jar": "archive", "rar": "archive", "7z": "archive",
    "gzip": "archive", "cab": "archive", "iso": "archive",
    "ooxml": "document", "pdf": "document", "rtf": "document", "ole": "ole_container",
    "png": "image", "jpeg": "image", "gif": "image", "bmp": "image",
    "text": "text", "empty": "empty", "unknown": "unknown",
}
DANGEROUS_FAMILIES = frozenset({"executable", "script", "shortcut"})


@dataclass(frozen=True)
class FileTypeInfo:
    actual_type: str
    confidence: str
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def family(self) -> str:
        return TYPE_FAMILY[self.actual_type]


_SIGS: list[tuple[bytes, int, str]] = [
    (b"%PDF-", 0, "pdf"), (b"{\\rtf", 0, "rtf"),
    (b"\x89PNG\r\n\x1a\n", 0, "png"), (b"\xff\xd8\xff", 0, "jpeg"),
    (b"GIF87a", 0, "gif"), (b"GIF89a", 0, "gif"),
    (b"Rar!\x1a\x07", 0, "rar"), (b"7z\xbc\xaf\x27\x1c", 0, "7z"),
    (b"\x1f\x8b", 0, "gzip"), (b"MSCF", 0, "cab"), (b"\x7fELF", 0, "elf"),
    (bytes.fromhex("d0cf11e0a1b11ae1"), 0, "ole"),
]
_LNK_GUID = bytes.fromhex("0114020000000000c000000000000046")


PE_MAX_SECTIONS = 96            # Windows loader limit
PE_MAX_DATA_DIRS = 16
MAX_ZIP_CD_BYTES = 2 * 1024 * 1024   # bounds zipfile's in-memory entry table (~45k entries max)
_KNOWN_OPT_MAGIC = {0x10B: ("pe32", 96, 92), 0x20B: ("pe32+", 112, 108)}  # (name, min size, NumberOfRvaAndSizes offset)


def _check_pe(fh: BinaryIO, header: bytes, size: int) -> FileTypeInfo | None:
    """Validate the PE header chain with explicit bounds checks.

    Checks: DOS header, e_lfanew, PE signature, COFF header, optional-header size
    and magic, data-directory count, section-table bounds, and section raw-data
    bounds. Header-chain failures -> 'dos_mz' (classified, not trusted).
    Section raw-data problems keep the PE classification but are reported in
    details['structure_warnings'] (e.g. a truncated download).
    Not validated here (Phase 3 territory): RVAs, imports, resources, overlay.
    """
    if header[:2] != b"MZ":
        return None

    def bad(reason: str, **extra: Any) -> FileTypeInfo:
        return FileTypeInfo("dos_mz", "structural", {"reason": reason, **extra})

    if len(header) < 0x40:
        return bad("truncated_dos_header")
    e_lfanew = struct.unpack_from("<I", header, 0x3C)[0]
    if e_lfanew < 0x40:
        return bad("e_lfanew_inside_dos_header")
    if e_lfanew + 24 > size:
        return bad("e_lfanew_out_of_range")
    fh.seek(e_lfanew)
    coff = fh.read(24)
    if len(coff) < 24 or coff[:4] != b"PE\x00\x00":
        return bad("missing_pe_signature")
    machine, nsec, _ts, _symptr, _nsyms, sizeopt, chars = struct.unpack_from("<HHIIIHH", coff, 4)
    if nsec > PE_MAX_SECTIONS:
        return bad("too_many_sections", sections=nsec)
    opt_off = e_lfanew + 24
    if sizeopt < 96:
        return bad("optional_header_too_small", size_of_optional_header=sizeopt)
    if opt_off + sizeopt > size:
        return bad("optional_header_out_of_bounds")
    fh.seek(opt_off)
    opt = fh.read(min(sizeopt, 112))
    magic = struct.unpack_from("<H", opt, 0)[0]
    if magic not in _KNOWN_OPT_MAGIC:
        return bad("unknown_optional_header_magic", magic=hex(magic))
    fmt, min_size, ndd_off = _KNOWN_OPT_MAGIC[magic]
    if sizeopt < min_size or len(opt) < ndd_off + 4:
        return bad("optional_header_size_inconsistent", format=fmt, size_of_optional_header=sizeopt)
    size_of_headers = struct.unpack_from("<I", opt, 60)[0]
    ndd = struct.unpack_from("<I", opt, ndd_off)[0]
    if ndd > PE_MAX_DATA_DIRS or min_size + 8 * ndd > sizeopt:
        return bad("invalid_data_directory_count", data_directories=ndd)
    sec_off = opt_off + sizeopt
    sec_end = sec_off + 40 * nsec
    if sec_end > size:
        return bad("section_table_out_of_bounds", sections=nsec)

    warnings: list[str] = []
    if nsec == 0:
        warnings.append("no_sections")
    if nsec and size_of_headers < sec_end:
        warnings.append("size_of_headers_smaller_than_section_table")
    if nsec:
        fh.seek(sec_off)
        table = fh.read(40 * nsec)
        if len(table) < 40 * nsec:
            return bad("section_table_truncated_read")
        oob = 0
        for i in range(nsec):
            raw_size, raw_ptr = struct.unpack_from("<II", table, i * 40 + 16)
            if raw_size and raw_ptr + raw_size > size:
                oob += 1
        if oob:
            warnings.append(f"section_raw_data_out_of_bounds:{oob}")
    details: dict[str, Any] = {
        "machine": hex(machine), "sections": nsec, "characteristics": hex(chars),
        "pe_header_offset": e_lfanew, "optional_header": fmt, "data_directories": ndd,
    }
    if warnings:
        details["structure_warnings"] = warnings
    return FileTypeInfo("pe_dll" if chars & 0x2000 else "pe_exe", "structural", details)


def _zip_eocd(fh: BinaryIO, size: int) -> tuple[int, int, int] | None:
    """Return (total_entries, central_dir_size, central_dir_offset) from the EOCD
    record, or None. Reads at most 64 KiB + 22 bytes from the end of the file."""
    tail_len = min(size, 65535 + 22)
    fh.seek(size - tail_len)
    tail = fh.read(tail_len)
    idx = tail.rfind(b"PK\x05\x06")
    if idx < 0 or idx + 22 > len(tail):
        return None
    entries, cd_size, cd_off = struct.unpack_from("<HII", tail, idx + 10)
    return entries, cd_size, cd_off


def _check_zip(fh: BinaryIO, header: bytes, size: int, analyze: bool) -> FileTypeInfo | None:
    """Recognize ZIP and classify OOXML/JAR from entry NAMES only. Nothing is
    decompressed or extracted. The EOCD is validated BEFORE zipfile loads the
    central directory so a hostile directory cannot exhaust memory."""
    if not (header.startswith(b"PK\x03\x04") or header.startswith(b"PK\x05\x06")):
        return None

    def note(n: str, **extra: Any) -> FileTypeInfo:
        return FileTypeInfo("zip", "magic", {"note": n, **extra})

    if not analyze:
        return note("content_analysis_skipped_oversize")
    eocd = _zip_eocd(fh, size)
    if eocd is None:
        return note("no_end_of_central_directory")
    entries, cd_size, cd_off = eocd
    if entries == 0xFFFF or cd_size == 0xFFFFFFFF or cd_off == 0xFFFFFFFF:
        return note("zip64_or_large_archive_not_inspected")
    if entries > MAX_ZIP_ENTRIES:
        return note("too_many_entries", entries=entries)
    if cd_size > MAX_ZIP_CD_BYTES:
        return note("central_directory_too_large", central_directory_bytes=cd_size)
    if cd_off + cd_size > size:
        return note("central_directory_out_of_bounds")
    try:
        fh.seek(0)
        with zipfile.ZipFile(fh) as z:
            infos = z.infolist()
            if len(infos) > MAX_ZIP_ENTRIES:
                return note("too_many_entries", entries=len(infos))
            names = {i.filename for i in infos}
    except Exception:  # untrusted input: any parser failure is classified, never propagated
        return note("corrupt_or_unreadable_zip")
    if "[Content_Types].xml" in names:
        for prefix, kind in (("word/", "docx"), ("xl/", "xlsx"), ("ppt/", "pptx")):
            if any(n.startswith(prefix) for n in names):
                return FileTypeInfo("ooxml", "structural", {"subtype": kind, "entries": len(names)})
    if "META-INF/MANIFEST.MF" in names:
        return FileTypeInfo("jar", "structural", {"entries": len(names)})
    return FileTypeInfo("zip", "structural", {"entries": len(names)})


def _decode_text(header: bytes) -> str | None:
    if header.startswith(b"\xef\xbb\xbf"):
        return header[3:].decode("utf-8", "replace")
    if header.startswith((b"\xff\xfe", b"\xfe\xff")):
        body = header[2:]
        body = body[: len(body) // 2 * 2]
        return body.decode("utf-16-le" if header[:2] == b"\xff\xfe" else "utf-16-be", "replace")
    if b"\x00" in header:
        return None
    ctrl = sum(1 for b in header if b < 32 and b not in (9, 10, 13))
    if header and ctrl / len(header) > 0.05:
        return None
    return header.decode("utf-8", "replace")


_PAT = {
    "script_bat": [r"^\s*@?echo\s+(off|on)\b", r"^\s*(setlocal|goto|call)\b", r"^\s*rem\b",
                   r"^\s*:\w+\s*$", r"\bif\s+(not\s+)?(errorlevel|exist|defined)\b", r"^\s*set\s+/?[a-z]*\s*\w+="],
    "script_ps1": [r"\bparam\s*\(", r"\b(Invoke-\w+|New-Object|Write-Host|Start-Process|Get-\w+|Set-\w+)\b",
                   r"\$\w+\s*=", r"-(ExecutionPolicy|EncodedCommand|NoProfile)\b", r"\[System\.[\w.]+\]"],
    "script_vbs": [r"\bCreateObject\s*\(", r"\bWScript\.\w+", r"^\s*Dim\s+\w+", r"\bOn Error Resume Next\b",
                   r"^\s*Set\s+\w+\s*=", r"\bMsgBox\b"],
    "script_js": [r"\bfunction\s*\w*\s*\(", r"\bvar\s+\w+\s*=", r"\bActiveXObject\b", r"\bWScript\.\w+", r"\beval\s*\("],
}
_COMPILED = {k: [re.compile(p, re.I | re.M) for p in v] for k, v in _PAT.items()}
_SCRIPT_ORDER = ["script_ps1", "script_vbs", "script_js", "script_bat"]  # tie-break order
MIN_SCRIPT_HITS = 2


def _classify_text(header: bytes) -> FileTypeInfo | None:
    text = _decode_text(header)
    if text is None:
        return None
    if text.startswith("#!"):
        return FileTypeInfo("script_sh", "heuristic", {"shebang": text.splitlines()[0][:80]})
    scores = {k: sum(1 for p in pats if p.search(text)) for k, pats in _COMPILED.items()}
    best = max(_SCRIPT_ORDER, key=lambda k: scores[k])
    if scores[best] >= MIN_SCRIPT_HITS:
        return FileTypeInfo(best, "heuristic", {"pattern_hits": scores[best]})
    return FileTypeInfo("text", "heuristic", {})


def detect_type(fh: BinaryIO, size: int, analyze_content: bool = True) -> FileTypeInfo:
    """Identify content type. Reads at most HEADER_BYTES plus small bounded probes.

    analyze_content=False (oversize files) skips the archive-directory and ISO
    probes; header-level checks still run. Confidence values: "structural" means
    header/directory fields were validated; "magic" means signature only;
    "heuristic" means a text-pattern guess.
    """
    if size == 0:
        return FileTypeInfo("empty", "structural")
    fh.seek(0)
    header = fh.read(HEADER_BYTES)

    info = _check_pe(fh, header, size)
    if info:
        return info
    if header[:4] == b"L\x00\x00\x00" and header[4:20] == _LNK_GUID:
        return FileTypeInfo("lnk", "structural")
    info = _check_zip(fh, header, size, analyze_content)
    if info:
        return info
    for sig, off, name in _SIGS:
        if header[off:off + len(sig)] == sig:
            return FileTypeInfo(name, "magic")
    if header[:2] == b"BM" and len(header) >= 14 and struct.unpack_from("<I", header, 2)[0] <= size:
        return FileTypeInfo("bmp", "magic")
    if analyze_content and size > 0x8006:
        fh.seek(0x8001)
        if fh.read(5) == b"CD001":
            return FileTypeInfo("iso", "magic")
    info = _classify_text(header)
    return info or FileTypeInfo("unknown", "heuristic", {"note": "unrecognized_binary"})
