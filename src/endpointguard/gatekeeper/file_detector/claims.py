"""Claimed-vs-actual type assessment (extension and filename tricks).

NOTE: the weights below are *advisory producer weights* for the risk engine.
They are provisional and will move into config in Phase 4 (risk engine v1),
where they are validated experimentally. They are isolated here deliberately.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .detector import DANGEROUS_FAMILIES, FileTypeInfo

# (claimed family, extensions, actual types accepted for those extensions)
_TABLE = [
    ("executable", ["exe", "scr", "com", "sys", "cpl", "ocx"], ["pe_exe", "pe_dll", "dos_mz"]),
    ("executable", ["dll"], ["pe_dll", "pe_exe"]),
    ("installer", ["msi"], ["ole"]),
    ("script", ["bat", "cmd"], ["script_bat", "text"]),
    ("script", ["ps1"], ["script_ps1", "text"]),
    ("script", ["vbs", "vbe"], ["script_vbs", "text"]),
    ("script", ["js", "jse", "wsf"], ["script_js", "text"]),
    ("shortcut", ["lnk"], ["lnk"]),
    ("archive", ["zip"], ["zip", "ooxml", "jar"]),
    ("archive", ["jar"], ["jar", "zip"]),
    ("archive", ["rar"], ["rar"]), ("archive", ["7z"], ["7z"]),
    ("archive", ["gz"], ["gzip"]), ("archive", ["cab"], ["cab"]),
    ("archive", ["iso", "img"], ["iso"]),
    ("document", ["docx", "xlsx", "pptx", "docm", "xlsm", "pptm"], ["ooxml"]),
    ("document", ["doc", "xls", "ppt"], ["ole"]),
    ("document", ["pdf"], ["pdf"]), ("document", ["rtf"], ["rtf"]),
    ("image", ["jpg", "jpeg"], ["jpeg"]), ("image", ["png"], ["png"]),
    ("image", ["gif"], ["gif"]), ("image", ["bmp"], ["bmp"]),
    ("text", ["txt", "csv", "log", "json", "xml", "ini", "md", "cfg", "yaml", "yml"], ["text", "empty"]),
]
EXT_FAMILY: dict[str, str] = {}
EXT_EXPECTED: dict[str, frozenset[str]] = {}
for _fam, _exts, _types in _TABLE:
    for _e in _exts:
        EXT_FAMILY[_e] = _fam
        EXT_EXPECTED[_e] = frozenset(_types)

_BIDI = re.compile("[\u200e\u200f\u061c\u202a-\u202e\u2066-\u2069]")
_CONTROL = re.compile("[\x00-\x1f\x7f]")
_PADDING = re.compile(r" {5,}")
_BENIGN_LOOKING = {"txt", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "csv", "rtf", "zip"}
_RUNNABLE = {"exe", "scr", "com", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "lnk", "msi", "cpl"}


@dataclass(frozen=True)
class ClaimAssessment:
    claimed_ext: str
    claimed_family: str          # "unknown" if extension not in table
    mismatch: bool
    mismatch_weight: int = 0
    flags: tuple[str, ...] = field(default_factory=tuple)  # filename tricks
    unusual_extension_for_content: bool = False


def split_extension(filename: str) -> tuple[str, list[str]]:
    """Return (effective extension, all extensions) the way Windows sees them:
    trailing dots/spaces are ignored."""
    cleaned = filename.rstrip(" .")
    parts = cleaned.split(".")
    exts = [p.lower() for p in parts[1:]] if len(parts) > 1 else []
    return (exts[-1] if exts else ""), exts


def _weight(claimed: str, actual_family: str) -> int:
    if actual_family in DANGEROUS_FAMILIES and claimed not in DANGEROUS_FAMILIES:
        return 15 if (claimed == "text" and actual_family == "script") else 45
    if actual_family == "executable" and claimed in {"script", "shortcut"}:
        return 30
    if claimed in DANGEROUS_FAMILIES:
        return 5 if actual_family == "empty" else 20
    if actual_family in {"archive", "ole_container"}:
        return 20
    return 10


def assess_claim(filename: str, info: FileTypeInfo) -> ClaimAssessment:
    ext, exts = split_extension(filename)
    flags: list[str] = []
    if _BIDI.search(filename):
        flags.append("bidi_override_in_filename")
    if _CONTROL.search(filename):
        flags.append("control_characters_in_filename")
    if filename != filename.rstrip(" ."):
        flags.append("trailing_dot_or_space")
    if _PADDING.search(filename):
        flags.append("padded_filename")
    if len(exts) >= 2 and exts[-2] in _BENIGN_LOOKING and exts[-1] in _RUNNABLE:
        flags.append("double_extension")

    family = EXT_FAMILY.get(ext, "unknown")
    if family == "unknown":
        unusual = info.family in DANGEROUS_FAMILIES
        return ClaimAssessment(ext, "unknown", False, 0, tuple(flags), unusual)
    mismatch = info.actual_type not in EXT_EXPECTED[ext]
    w = _weight(family, info.family) if mismatch else 0
    return ClaimAssessment(ext, family, mismatch, w, tuple(flags))
