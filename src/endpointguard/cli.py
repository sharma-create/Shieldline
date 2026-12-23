"""Command-line entry point. Phase 1 exposes only safe, read-only commands."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .core.config import ConfigError, load_config
from .core.log import setup_logging
from .core.risk import action_for, classify
from .evidence import DecisionLog, DecisionLogError, EvidenceError, EvidenceIdGenerator, EvidenceStore
from .gatekeeper.scanner import FileReport, ScanStatus, iter_files, scan_file


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="endpointguard", description="EndpointGuard research prototype")
    p.add_argument("--config", help="path to a YAML config override")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("version", help="print version")
    sub.add_parser("show-config", help="print the effective configuration")
    c = sub.add_parser("classify", help="show level/action the policy gives a score")
    c.add_argument("score", type=int)
    v = sub.add_parser("verify-log", help="verify the hash chain of a decision log")
    v.add_argument("path")
    i = sub.add_parser("identify", help="identify + hash file(s) and list evidence (read-only, never executes)")
    i.add_argument("path")
    i.add_argument("-r", "--recursive", action="store_true")
    i.add_argument("--db", help="persist findings to this SQLite evidence DB")
    return p


# Exit codes: 0 all files COMPLETE/COMPLETE_LIMITED; 1 at least one FAILED; 2 usage/config error;
# 3 no failures but at least one file INCOMPLETE/UNSTABLE/SKIPPED (coverage gap, NOT a clean result);
# 4 evidence-store failure.
def _identify(args, cfg) -> int:
    walk_errors: list[OSError] = []
    try:
        store = EvidenceStore(args.db) if args.db else None
    except EvidenceError as exc:
        print(f"evidence store error: {exc}", file=sys.stderr)
        return 4
    ids = store or EvidenceIdGenerator()
    reports: list[dict] = []
    statuses: set[ScanStatus] = set()
    try:
        for fp in iter_files(args.path, args.recursive, on_error=walk_errors.append):
            rep = scan_file(fp, cfg, ids)
            statuses.add(rep.status)
            if store and rep.findings:
                store.add_findings(rep.findings)   # atomic per file
            reports.append(rep.to_dict())
    except EvidenceError as exc:
        print(f"evidence store error: {exc}", file=sys.stderr)
        return 4
    finally:
        if store:
            store.close()
    for err in walk_errors:   # unreadable directories must not vanish silently
        r = FileReport(path=str(err.filename or args.path), name=os.path.basename(str(err.filename or "")),
                       error=f"directory listing failed: {err.strerror or err}")
        statuses.add(r.status)
        reports.append(r.to_dict())
    print(json.dumps(reports, indent=2))
    if ScanStatus.FAILED in statuses:
        return 1
    if statuses & {ScanStatus.INCOMPLETE, ScanStatus.UNSTABLE, ScanStatus.SKIPPED}:
        return 3
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "version":
        print(__version__)
        return 0
    try:
        cfg = load_config(args.config)
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    setup_logging(cfg.log_level, cfg.log_json)

    if args.cmd == "show-config":
        out = {
            "data_dir": str(cfg.data_dir), "log_level": cfg.log_level,
            "max_file_size_mb": cfg.max_file_size_mb, "max_hash_size_mb": cfg.max_hash_size_mb, "analysis_timeout_s": cfg.analysis_timeout_s,
            "policy_version": cfg.thresholds.policy_version,
            "bands": [{"level": b.level, "max": b.max} for b in cfg.thresholds.bands],
            "actions": cfg.thresholds.actions,
        }
        print(json.dumps(out, indent=2))
        return 0
    if args.cmd == "classify":
        try:
            level = classify(args.score, cfg.thresholds)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        print(f"{args.score} -> {level.value} -> {action_for(level, cfg.thresholds).value} "
              f"(policy {cfg.thresholds.policy_version})")
        return 0
    if args.cmd == "identify":
        return _identify(args, cfg)
    if args.cmd == "verify-log":
        try:
            r = DecisionLog(args.path).verify()
        except (OSError, DecisionLogError) as exc:
            print(f"cannot read log: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(r.__dict__))
        return 0 if r.ok else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
