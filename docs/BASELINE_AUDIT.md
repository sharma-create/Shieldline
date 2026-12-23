# EndpointGuard Baseline Audit

**Snapshot:** `ai_endpoint_guard_phase2_hardened.zip` extracted from the user's `Antivirus.zip` into this workspace. The original outer archive was not modified.

**Audit date:** 2026-12-23

## Executive summary

The hardened Phase 2 code is present and implements a local, read-only file identifier: bounded hashing, shallow format inspection, filename/extension observations, and evidence persistence. It does not implement malware detection, validated risk scoring, runtime monitoring, quarantine, or a production UI. The `classify` command maps an arbitrary supplied score through provisional policy; it is not a detector. The modules for Watchdog, correlation, quarantine, AI explanation, and ML are placeholders.

OS identity was corrected after review. `winver`, `Get-ComputerInfo.OsName`, and `systeminfo` identify **Windows 11 Home Single Language 26H2 build 26300.10251**. `Get-ComputerInfo.WindowsProductName` and the registry ProductName field misleadingly say Windows 10. Tests ran as a non-administrator with Python 3.13.5. After a test-only portability fix, pytest reported **134 passed, 10 skipped, and 1,109 subtests passed**; unittest reported **144 tests run, OK, 10 skipped**. Junction, ADS, NUL, long-path, and bidi filename checks were performed. Symlink and OneDrive placeholder validation remain unavailable. See `docs/windows_validation.md` for details. This is one Windows configuration, not general Windows support.

No production implementation code was changed. Milestone 1 made a test-only portability correction in `tests/unit/test_config_and_policy.py` and added the Windows results to `docs/windows_validation.md` and `docs/MILESTONE_1_REPORT.md`.

## Current capabilities

- CLI: `version`, `show-config`, `classify <score>`, `verify-log <path>`, and `identify <path> [-r] [--db <sqlite-path>]`.
- `identify` reads but does not execute scanned files; it hashes content and makes limited structural/type observations. Statuses distinguish complete, limited, incomplete, unstable, skipped, and failed scans.
- SHA-256 is the primary file identity. MD5 and SHA-1 are also computed for IOC compatibility.
- File observations include format/extension mismatches and filename tricks. Script checks are heuristic.
- Findings are stored in SQLite with append-only triggers intended to prevent accidental changes. Decision records use a JSONL SHA-256 hash chain with inter-process append locking.
- Configuration is YAML, with packaged defaults and the `ENDPOINTGUARD_CONFIG`, `ENDPOINTGUARD_THRESHOLDS`, and `ENDPOINTGUARD_DATA_DIR` overrides.

Absence of findings does not mean a file is safe. A recognized signature or plausible structure is not a benign verdict.

## Package and module inventory

- `src/endpointguard/cli.py`: command-line parsing, reporting, exit behavior, and command dispatch.
- `gatekeeper/scanner`: traversal, file opening, status handling, limits, identification pipeline, and evidence creation.
- `gatekeeper/file_detector`: content format recognition and claimed-extension/name analysis.
- `gatekeeper/hashing`: streaming SHA-256, SHA-1, and MD5 hashing with size/deadline limits.
- `evidence/ids.py`, `store.py`, `decision_log.py`: evidence IDs, SQLite storage, and decision-log verification/appending.
- `core/config`: YAML loading, validation, defaults, and provisional threshold policy.
- `core/schemas`: Finding, Event, and Decision data contracts.
- `core/risk`: deterministic mapping of a supplied score into configured bands/actions; no score generation or calibration.
- Empty or placeholder packages: `ai` (including explanation/prompts/validator), `api`, `correlation`, `ml` (evaluation/features/models/training), `quarantine`, and `watchdog` (collectors/normalizers).
- `tests/`: synthetic fixture builders and 9 unit test modules covering CLI, config/policy, schemas, hashing/detection, scanner/store, and hardening cases.
- `configs/`: example defaults and thresholds. `docs/`: three ADRs and the Windows validation plan. `data/`, `frontend/`, and `research/` contain placeholders only.

## CLI workflows

`identify` classifies and hashes without executing or extracting files. It can scan one path or traverse a directory, optionally recursively, and optionally persist findings to SQLite. Exit codes documented in the code/ADR are 0 for complete or complete-limited, 1 for a failed item, 2 for usage/configuration errors, 3 for coverage gaps (incomplete/unstable/skipped), and 4 for evidence-store failure.

`classify` accepts a score as input and prints the configured level/action. The default policy contains a `QUARANTINE` action for the highest band, but this is only a policy display; there is no quarantine workflow. Treating this as actual malware detection or file response would overstate the implementation.

## Data flow

The scanner checks a path, opens a regular file with available platform safeguards, hashes through one file handle, then performs bounded detection and extension/name analysis. It builds typed Findings for observations and may persist findings atomically to SQLite. Decision-log entries are separately appended as JSONL records linked by a SHA-256 hash chain. Incomplete/failed/skipped outcomes without a SHA-256 identity do not have persisted scan-run records.

## Configuration

Defaults are packaged under `src/endpointguard/core/config/defaults/`; example copies are in `configs/`. Packaged defaults set `max_file_size_mb` to 256 MB, `max_hash_size_mb` to 1,024 MB, and a 30-second per-file analysis budget. Files above the content-analysis limit can still be hashed; files beyond the hash limit are incomplete without an identity. Thresholds are experimental/provisional and are not calibrated against a dataset.

## Test results and environment

Environment: Windows PowerShell, **Python 3.13.5**, 64-bit Windows package wheels. Dependencies were installed using `python -m pip install -e ".[dev]"` from the declared project metadata. Installed versions reported by pip: PyYAML 6.0.5 and pytest 9.2.0.

- Final pytest after the test-only home-path correction: **134 passed, 10 skipped, 1,109 subtests passed**.
- Final unittest (`python -X dev -W error -m unittest discover -s tests -t .`): **144 tests ran, OK, 10 skipped**.
- The counts agree: both run the same top-level test methods; pytest shows 134 passed + 10 skipped while unittest shows 144 discovered methods with 10 skipped. Pytest also reports 1,109 nested `subTest` cases separately.
- SQLite locking investigation: the separate-connection constructor test failed in 8/8 repeated sandbox runs and 3/8 repeated host-temp runs. Tracebacks locate the failure at `PRAGMA journal_mode=WAL` during concurrent initialization. This is an intermittent product risk, not just a sandbox artifact.

The skipped tests are chiefly POSIX-only features (`O_NOFOLLOW`, FIFO, `/proc`, chmod permissions) or Windows symlink creation unavailable without suitable privileges/Developer Mode. Full skip reasons are printed by `pytest -rs`.

## Platform support

This audit executed the suite on one Windows 11 Home Single Language 26H2 build 26300.10251 environment and ran selected manual filesystem checks. Junction, ADS, reserved-device, long-path, and bidi-name cases were checked; symlink creation and OneDrive placeholders were unavailable. SQLite WAL initialization remains intermittently locked during concurrent first-time store creation. Other Windows configurations and Unicode normalization remain unexamined. No general Windows support claim is justified.

## Security controls and limits

Observed in source/docs: final-component symlink/reparse checks; opened-handle validation; one-handle hashing/detection; size and deadline budgets; bounded PE/archive metadata checks; per-file error containment; parameterized SQL; atomic finding batches; append-only SQLite triggers; and locked hash-chain log appends.

Limits documented in the code/ADRs: parent path components remain exposed to path-swap races; hardlink swaps are not detected; metadata checks cannot prove bytes stayed unchanged; parser work is in-process without an OS sandbox or memory cap; archive extraction and nested traversal are absent; ZIP64 is not inspected; several formats receive only magic-byte checks; scripts use heuristics; polyglots use first-match classification; and the hash chain is tamper-evident, not tamper-proof. Whole-chain rewrite and trailing-record deletion are not caught without an externally anchored head hash.

Repository hygiene: `.gitignore` excludes data contents, databases, samples, quarantine files, and Python build artifacts. The outer `Antivirus.zip` is present as an untracked file at the repository root and is not ignored. It should remain uncommitted and be kept outside the working tree per the handoff's archive-preservation instruction. A text scan found no embedded credential-like values; this is not a substitute for a dedicated secret scanner. No evidence database or malware sample was found in the extracted snapshot.

## Findings and questions

### Milestone 1 disposition

1. The `test_defaults_load` fixture now supplies an explicit home path while clearing configuration overrides. The assertion checks the expected default directory. This is a test-only portability correction.
2. The SQLite lock is reproducible both in the sandbox and on host temp storage. `PRAGMA journal_mode=WAL` races during concurrent store initialization. No production code was changed; a separate fix should serialize initialization or retry the transition and add a regression test.
3. OS identity is Windows 11 Home Single Language 26H2 build 26300.10251; prior Windows 10 label was wrong and came from stale product-name metadata.
4. Manual validation is partial: symlink creation required privilege/Developer Mode and was unavailable; OneDrive Files On-Demand was unavailable. The validation report records POSIX and Windows-specific skipped tests.

### Product-owner decisions and next steps

1. Confirm first Windows versions/editions to support. This run only covered Windows 11 Home Single Language 26H2 build 26300.10251.
2. Decide CLI-only versus a future desktop UI, offline-only versus optional hash-only reputation, local-only versus managed devices, retention/data collection, and whether ML is justified after a validated dataset exists.
3. Keep changes incremental and review this Milestone 1 report before starting Milestone 2.

## Files inspected and commands run

Inspected the README, `pyproject.toml`, `.gitignore`, all non-empty source modules, YAML defaults/examples, all ADRs, the Windows validation plan, synthetic test fixture builder, and test modules (including suite execution and targeted inspection of the failing cases). Enumerated all files in `src/`, `tests/`, `configs/`, and `docs/`. Searched source/docs for TODO/FIXME markers, placeholders, verdict/response language, and credential-like patterns without printing credential values.

Commands: archive inventory via PowerShell/.NET ZIP APIs; `python --version`; `python -m pip install -e ".[dev]"`; `python -m pytest -q`; `python -m pytest -q -rs`; `python -m unittest discover -s tests -t . -v`; `python -X dev -W error -m unittest discover -s tests -t .`; manual `endpointguard identify` checks; `rg --files`; `rg -n` targeted content search; and `git status --short`.
