"""Configuration loading: packaged defaults -> optional user file -> env vars.

No paths, thresholds, or secrets are hard-coded in application code.
"""
from __future__ import annotations

import copy
import os
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

ENV_CONFIG = "ENDPOINTGUARD_CONFIG"
ENV_THRESHOLDS = "ENDPOINTGUARD_THRESHOLDS"
ENV_DATA_DIR = "ENDPOINTGUARD_DATA_DIR"
_LEVELS = ["SAFE", "LOW", "SUSPICIOUS", "HIGH", "CRITICAL"]
_ACTIONS = {"ALLOW", "WARN", "QUARANTINE"}


class ConfigError(ValueError):
    """Raised for missing or invalid configuration."""


@dataclass(frozen=True)
class Band:
    level: str
    max: int


@dataclass(frozen=True)
class Thresholds:
    policy_version: str
    bands: tuple[Band, ...]
    actions: dict[str, str]


@dataclass(frozen=True)
class AppConfig:
    data_dir: Path
    log_level: str
    log_json: bool
    max_file_size_mb: int
    analysis_timeout_s: int
    thresholds: Thresholds
    max_hash_size_mb: int = 1024  # hashing limit; distinct from the content-analysis limit


def _read_default(name: str) -> dict[str, Any]:
    text = resources.files("endpointguard.core.config").joinpath("defaults", name).read_text("utf-8")
    return yaml.safe_load(text) or {}


def _read_file(path: str | os.PathLike[str]) -> dict[str, Any]:
    p = Path(path)
    if not p.is_file():
        raise ConfigError(f"config file not found: {p}")
    try:
        data = yaml.safe_load(p.read_text("utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {p}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{p}: top level must be a mapping")
    return data


def _merge(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def parse_thresholds(raw: dict[str, Any]) -> Thresholds:
    """Validate the decision policy; bad policy must fail loudly, not silently."""
    try:
        bands = tuple(Band(str(b["level"]), int(b["max"])) for b in raw["bands"])
        actions = {str(k): str(v) for k, v in raw["actions"].items()}
        version = str(raw["policy_version"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ConfigError(f"malformed thresholds: {exc!r}") from exc
    if [b.level for b in bands] != _LEVELS:
        raise ConfigError(f"bands must be exactly {_LEVELS} in order")
    maxes = [b.max for b in bands]
    if maxes != sorted(set(maxes)) or maxes[-1] != 100 or maxes[0] < 0:
        raise ConfigError("band maxima must be strictly ascending and end at 100")
    if set(actions) != set(_LEVELS) or not set(actions.values()) <= _ACTIONS:
        raise ConfigError("actions must map every level to ALLOW/WARN/QUARANTINE")
    return Thresholds(version, bands, actions)


def load_config(config_path: str | None = None, thresholds_path: str | None = None) -> AppConfig:
    raw = _read_default("default.yaml")
    cfg_file = config_path or os.environ.get(ENV_CONFIG)
    if cfg_file:
        raw = _merge(raw, _read_file(cfg_file))

    thr_raw = _read_default("thresholds.yaml")
    thr_file = thresholds_path or os.environ.get(ENV_THRESHOLDS)
    if thr_file:
        thr_raw = _read_file(thr_file)  # replaced wholesale, never partially merged

    data_dir = os.environ.get(ENV_DATA_DIR) or (raw.get("paths") or {}).get("data_dir")
    data_dir = Path(data_dir).expanduser() if data_dir else Path.home() / ".endpointguard"

    try:
        cfg = AppConfig(
            data_dir=data_dir,
            log_level=str(raw["logging"]["level"]).upper(),
            log_json=bool(raw["logging"]["json"]),
            max_file_size_mb=int(raw["scanner"]["max_file_size_mb"]),
            analysis_timeout_s=int(raw["scanner"]["analysis_timeout_s"]),
            thresholds=parse_thresholds(thr_raw),
            max_hash_size_mb=int(raw["scanner"].get("max_hash_size_mb", 1024)),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ConfigError(f"invalid configuration: {exc!r}") from exc
    _validate_limits(cfg)
    return cfg


def _validate_limits(cfg: AppConfig) -> None:
    if cfg.max_file_size_mb < 0 or cfg.max_hash_size_mb < 0:
        raise ConfigError("scanner size limits must be >= 0")
    if cfg.analysis_timeout_s < 1:
        raise ConfigError("scanner.analysis_timeout_s must be >= 1")
    if cfg.max_hash_size_mb < cfg.max_file_size_mb:
        raise ConfigError("scanner.max_hash_size_mb must be >= scanner.max_file_size_mb")
