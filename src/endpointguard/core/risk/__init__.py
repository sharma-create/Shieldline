"""Decision policy: maps a 0-100 score to a level and action using ONLY config.

Features and models (later phases) produce scores; this module alone decides
what a score means. Thresholds are never written in code.
"""
from __future__ import annotations

from ..config import Thresholds
from ..schemas import Action, RiskLevel


def classify(score: int, thresholds: Thresholds) -> RiskLevel:
    if not isinstance(score, int) or isinstance(score, bool) or not 0 <= score <= 100:
        raise ValueError(f"score must be an int in [0, 100], got {score!r}")
    for band in thresholds.bands:
        if score <= band.max:
            return RiskLevel(band.level)
    raise AssertionError("unreachable: validated bands end at 100")


def action_for(level: RiskLevel, thresholds: Thresholds) -> Action:
    return Action(thresholds.actions[level.value])
