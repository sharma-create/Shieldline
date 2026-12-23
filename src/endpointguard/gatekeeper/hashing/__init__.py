"""Single-pass streaming file hashing. SHA-256 is the primary identifier;
MD5/SHA-1 are computed only for IOC/threat-feed compatibility.

A hash is an identifier, not a verdict. `hash_stream` either returns hashes of
every byte it read or raises HashIncomplete; it never returns a partial hash.
"""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from typing import BinaryIO

CHUNK = 1024 * 1024


class HashIncomplete(Exception):
    """Hashing stopped early (timeout or size cap). `reason` is machine-readable."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class FileHashes:
    sha256: str
    sha1: str
    md5: str
    size: int          # number of bytes actually hashed


def hash_stream(fh: BinaryIO, chunk_size: int = CHUNK, *, deadline: float | None = None,
                max_bytes: int | None = None) -> FileHashes:
    """Hash `fh` from its CURRENT position to EOF in bounded memory.

    deadline: time.monotonic() value after which HashIncomplete("timeout") is raised.
    max_bytes: if more than this many bytes are read (file grew), raise
               HashIncomplete("size_limit_exceeded").
    """
    s256, s1 = hashlib.sha256(), hashlib.sha1()
    m5 = hashlib.md5(usedforsecurity=False)  # identifier only, not a security control
    total = 0
    while True:
        if deadline is not None and time.monotonic() >= deadline:
            raise HashIncomplete("timeout")
        block = fh.read(chunk_size)
        if not block:
            break
        total += len(block)
        if max_bytes is not None and total > max_bytes:
            raise HashIncomplete("size_limit_exceeded")
        s256.update(block); s1.update(block); m5.update(block)
    return FileHashes(s256.hexdigest(), s1.hexdigest(), m5.hexdigest(), total)
