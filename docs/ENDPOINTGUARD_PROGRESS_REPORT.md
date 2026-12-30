# EndpointGuard Project Progress Report

**Report date:** 2026-12-24  
**Project:** EndpointGuard / Shieldline  
**Current stage:** Milestone 2 foundation — protocol acceptance

**Current status:** Protocol contract acceptance criteria passed; worker process isolation and parser implementation are not connected or implemented. **Milestone 2 is not earned.**

## Delivery versus acceptance

Project rule: a commit records delivered code or documentation; a milestone is earned only after its acceptance criteria pass and supporting evidence is recorded. Milestone 1 is product-owner approved with its results preserved below. Milestone 2 remains in progress and not earned; its commits record delivered design and protocol foundation only.

## Executive summary

The Phase 2 EndpointGuard scanner and its evidence components were preserved. Milestone 1 verified the available Windows host and fixed a concurrent SQLite WAL initialization race. Milestone 2 produced a STRIDE threat model, data-flow diagram, attack-surface register, trust-boundary design, proposed parser-worker architecture, Windows enforcement plan, resource-budget proposal, requirements, ADR, and updated technical debt.

After product-owner direction to begin with a safe foundation, a bounded parser-worker request/response protocol was added. It is not connected to a process or to the scanner. No complex parser, malware detection, archive extraction, quarantine, or remediation was implemented.

## Milestone 1: Windows validation and SQLite initialization

### Verified platform

- Windows 11 Home Single Language, version 26H2, build 26300.10251.
- General Availability Channel; no local Insider enrollment was identified.
- Python 3.13.5, standard non-administrator account.
- Windows validation covers this one available configuration only; Windows 10 and other Windows 11 configurations remain unvalidated.
- Unsupported or unavailable cases remain explicit: POSIX-only tests, symlink creation without the required privilege/Developer Mode, and OneDrive Files On-Demand placeholders.

### SQLite race and fix

Concurrent first-time `EvidenceStore` constructors could race at `PRAGMA journal_mode=WAL`. SQLite could return `database is locked` immediately from the journal-mode transition even with a connection timeout. The fix checks the persisted journal mode, skips an already completed WAL setup, and retries transient busy/locked results with bounded exponential backoff. It fails closed if WAL cannot be established; schema and evidence behavior were preserved.

### Recorded verification

- Pre-fix initialization race: 8/8 sandbox runs and 3/8 host-temp runs failed in the thread case; synchronized process regression reproduced it as well.
- Post-fix: 100/100 host stress rounds with 8 simultaneous initializers each passed WAL and integrity checks.
- Post-fix: 10/10 synchronized multiprocess stress rounds with 4 processes each passed.
- Concurrent decision-log append test passed with 90 records and a valid hash chain.
- Pytest: 139 passed, 10 skipped, 1,109 subtests passed.
- Unittest: 149 tests, OK, 10 skipped.

### SQLite fix commit

`ea13b6bd20af8262e15eaa99e48e07597b41c57d` — `fix: retry transient WAL initialization locks`.

## Milestone 2: threat model and architecture design

The design package covers:

- STRIDE threat model, including file/path spoofing, content/evidence tampering, disclosure, denial of service, and parser privilege abuse.
- Data-flow diagram with untrusted input, coordinator, current checks, staged input, proposed worker, IPC, SQLite evidence store, decision log, and operator output.
- Attack surface and trust boundaries.
- File identity and TOCTOU analysis, including path replacement, hardlink mutation, and source mutation during staging.
- Proposed Windows AppContainer/restricted identity and Job Object launch order, access restrictions, child-process containment, network/file denial tests, and teardown.
- Proposed initial budgets: 256 MiB input, 512 MiB worker memory, 25 seconds worker CPU and 30 seconds wall time per file, one worker, 1 MiB response, 256 findings, 15 minutes per scan, 256 MiB staging, and 30 worker-eligible files per scan. These are provisional and require representative measurements.
- Evidence-integrity terminology distinguishing tamper detection, application-level tamper resistance, and externally verifiable tamper evidence. External anchoring remains a future decision.
- Security requirements, acceptance criteria, ADR 0004, and updated debt register.

The design does not claim AppContainer and Job Objects alone form a complete sandbox. It requires fail-closed behavior when restrictions cannot be established and does not permit unrestricted parser fallback.

## Implemented protocol foundation

Files:

- `src/endpointguard/gatekeeper/parser_worker/protocol.py`
- `src/endpointguard/gatekeeper/parser_worker/__init__.py`
- `tests/unit/test_parser_worker_protocol.py`

The protocol defines `input_sha256` as the digest of the **complete staged input** and `input_size` as its complete length. The future worker must independently hash the entire stage even when the parser reads only a prefix. `bytes_consumed` separately records bytes consumed by the parser. In protocol v1, partial parser consumption is `incomplete` with a reason code and the actual count; the full-stage digest must still match. Complete responses must report parser consumption equal to input size.

The codec enforces the current protocol limits and rejects malformed/unknown schemas, duplicate JSON keys, excessive nesting, invalid protocol-version types, invalid text/control characters, non-finite numbers, excessive findings/attributes, oversized payloads, and request/parser/digest/count mismatches. Protocol v1 requires complete responses to report parser consumption equal to the full input length. Non-complete responses require a reason code and cannot contain findings.

Important limits of the foundation:

- The worker-reported digest is a claim, not attestation. A compromised worker can lie about what it read.
- Parser ID/version fields are not authentication. Future IPC needs an OS-protected local channel and separate executable identity verification.
- The codec is not connected to IPC, a worker process, staging, AppContainer, Job Objects, or scan-status mapping.
- No parser or verdict logic uses this contract today.

## Current verification and known issue

**Host environment:** Windows 11 Home Single Language, version 26H2, OS build 26300.10251; Python 3.13.5; standard non-administrator account. Commands ran from the repository root through host execution outside the sandbox, using the host filesystem and normal host temporary directory.

| Verification | Exact command | Result |
|---|---|---|
| Isolated Windows file-replacement race regression | `python -m unittest tests.unit.test_hardening_scanner.RaceAndSymlinkTests.test_file_replaced_by_other_regular_file_is_flagged_unstable -v` | 1 test passed. |
| Full unittest suite | `python -m unittest discover -s tests -t .` | 161 tests ran; OK; 10 skipped. |
| Full pytest suite | `python -m pytest -q -rs` | 151 passed, 10 skipped, 1,127 subtests passed. |
| Protocol unit tests | Included in both full suites | 12 protocol tests passed. |
| Static and documentation checks | `python -m py_compile src/endpointguard/gatekeeper/parser_worker/protocol.py src/endpointguard/gatekeeper/parser_worker/__init__.py`; `git diff --check`; consistency search for digest/consumption wording | Compilation and whitespace checks passed; no stale protocol wording remained after the documentation correction. |

An earlier run inside the sandbox failed because its virtual temp path rejected the race test's `os.replace` before scanner identity validation. The isolated test and both full suites pass on the host filesystem. No scanner code or race assertion was changed. The ten skipped cases remain documented POSIX, symlink-permission/availability, and Windows-invalid-filename cases.

## Current technical debt highlights

- Parser worker process isolation and coordinator integration are not implemented.
- Source staging ACL, digest lifecycle, worker process creation, and enforcement tests remain to be built.
- Ordinary copying from a mutable source handle cannot prove a coherent point-in-time snapshot against every concurrent mutation.
- Whole-scan budgets and the proposed worker budgets need product review and measurement.
- Windows network/file access denial, Job Object limits, process-tree handling, teardown, and fail-closed behavior remain unverified in implementation.
- Existing filesystem race limitations, Windows support breadth, POSIX skips, OneDrive/symlink gaps, and evidence anchoring limitations remain documented.

## Git history and traceability

- `2c77d3a` — original Phase 2 baseline, preserved.
- `1505d2c` — Milestone 1 Windows correction report.
- `ea13b6b` — SQLite WAL initialization race fix and regression tests.
- `77d037e` — Milestone 2 threat-model and architecture documentation package.
- `29231ba` — architecture review corrections: byte identity, DFD, Windows enforcement plan, resource policy, and evidence terms.
- `2dc3e0d` — initial bounded parser protocol foundation.
- `6d675fe` — protocol strictness, parser identity binding, adversarial tests, and updated documentation.
- `22614d1` — protocol acceptance record and resolved host regression results.
- `8511420` — consolidated project progress report.
- `9aa2878` — delivery-versus-acceptance policy.
- `6cedb1e` — clarified complete staged-input digest versus parser-consumed byte count and recorded exact host verification commands.

The project is tracked in the public [Shieldline GitHub repository](https://github.com/sharma-create/Shieldline). The untracked local `Antivirus.zip` was not committed or pushed.

## Next work boundary

The next implementation work should remain limited to proving the isolation foundation: stage input from a coordinator-opened handle, enforce a per-job ACL, implement suspended Windows worker creation and Job Object/AppContainer restrictions, establish protected local IPC, map protocol failures to incomplete/failed scan status, and verify enforcement. No parser should be connected until those controls pass the documented acceptance plan. Malware detection, archive extraction, quarantine, and remediation remain outside the approved scope.
