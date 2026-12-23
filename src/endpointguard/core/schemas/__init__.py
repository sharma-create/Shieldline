"""Versioned, validated data contracts shared by every component.

Everything the engines produce (Finding, Event, Decision) is defined here.
The explanation layer may only consume these records, which is how we
enforce "the LLM must not invent telemetry".
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any

SCHEMA_VERSION = 1
_EVIDENCE_ID = re.compile(r"^EV-\d{6,}$")


class RiskLevel(str, Enum):
    SAFE = "SAFE"
    LOW = "LOW"
    SUSPICIOUS = "SUSPICIOUS"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Action(str, Enum):
    ALLOW = "ALLOW"
    WARN = "WARN"
    QUARANTINE = "QUARANTINE"


class SchemaError(ValueError):
    """Raised when a record violates its contract."""


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _check_ts(ts: str) -> None:
    try:
        datetime.fromisoformat(ts)
    except (TypeError, ValueError) as exc:
        raise SchemaError(f"invalid ISO-8601 timestamp: {ts!r}") from exc


@dataclass(frozen=True)
class Finding:
    """One piece of evidence from a Gatekeeper analyzer or correlation rule.

    `weight` is the risk contribution (0-100) the producer claims; it is
    advisory input to the risk engine, never a verdict by itself.
    """
    id: str
    entity: str            # e.g. "file:sha256:<hex>" or "process:<guid>"
    source: str            # producing analyzer/rule, e.g. "pe.entropy"
    category: str          # e.g. "static", "reputation", "behavior"
    title: str             # short human-readable fact
    detail: dict[str, Any] = field(default_factory=dict)
    weight: int = 0
    confidence: float = 1.0
    timestamp: str = field(default_factory=utcnow)
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not _EVIDENCE_ID.match(self.id):
            raise SchemaError(f"bad evidence id: {self.id!r}")
        for name in ("entity", "source", "category", "title"):
            if not getattr(self, name):
                raise SchemaError(f"Finding.{name} must be non-empty")
        if not 0 <= self.weight <= 100:
            raise SchemaError("Finding.weight must be in [0, 100]")
        if not 0.0 <= self.confidence <= 1.0:
            raise SchemaError("Finding.confidence must be in [0, 1]")
        _check_ts(self.timestamp)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Finding":
        return cls(**d)


@dataclass(frozen=True)
class Event:
    """A normalized runtime observation (Watchdog). Filled in from Phase 6."""
    id: str
    event_type: str        # process_create | file_create | registry_set | net_connect | dns_query ...
    entity: str
    data: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=utcnow)
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not _EVIDENCE_ID.match(self.id):
            raise SchemaError(f"bad evidence id: {self.id!r}")
        if not self.event_type or not self.entity:
            raise SchemaError("Event.event_type and Event.entity are required")
        _check_ts(self.timestamp)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Event":
        return cls(**d)


@dataclass(frozen=True)
class Decision:
    """A logged security decision and exactly which evidence supports it."""
    entity: str
    score: int
    level: RiskLevel
    action: Action
    evidence_ids: tuple[str, ...]
    policy_version: str
    reason: str = ""
    timestamp: str = field(default_factory=utcnow)
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not 0 <= self.score <= 100:
            raise SchemaError("Decision.score must be in [0, 100]")
        if not isinstance(self.level, RiskLevel) or not isinstance(self.action, Action):
            raise SchemaError("Decision.level/action must be enum members")
        for eid in self.evidence_ids:
            if not _EVIDENCE_ID.match(eid):
                raise SchemaError(f"bad evidence id in decision: {eid!r}")
        _check_ts(self.timestamp)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["level"], d["action"] = self.level.value, self.action.value
        d["evidence_ids"] = list(self.evidence_ids)
        return d
