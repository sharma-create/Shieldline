"""Thread-safe evidence ID generation (EV-000001, ...)."""
from __future__ import annotations

import threading


class EvidenceIdGenerator:
    def __init__(self, start: int = 1) -> None:
        if start < 1:
            raise ValueError("start must be >= 1")
        self._next = start
        self._lock = threading.Lock()

    def next_id(self) -> str:
        with self._lock:
            n, self._next = self._next, self._next + 1
        return f"EV-{n:06d}"
