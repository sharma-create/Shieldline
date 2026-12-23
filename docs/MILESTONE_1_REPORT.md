# Milestone 1 Final Report: Windows Compatibility and SQLite Initialization

**Date:** 2026-12-23  
**Status:** Requested SQLite race fixed and stress-tested on the host filesystem. Milestone 1 is ready for product-owner approval; validation remains limited to one Windows configuration.

## Verified platform

The host is **Windows 11 Home Single Language, version 26H2, build 26300.10251**, Python 3.13.5, running under a standard non-administrator account. `winver`, `Get-ComputerInfo.OsName`, and `systeminfo` agree. `Get-ComputerInfo.WindowsProductName` and the registry ProductName still return a stale Windows 10 label.

Microsoft lists build 26300.10251 in the Windows 11 26H2 **General Availability Channel**. Local Windows Insider enrollment keys were absent or empty. This host was not identified as an Insider build. [Microsoft release information](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information)

## SQLite root cause and fix

Concurrent constructors all attempted `PRAGMA journal_mode=WAL` while the database was still in its default journal mode. SQLite sometimes returned `database is locked` immediately from this journal-mode transition, despite the connection timeout. Eight-thread initialization failed 8/8 times in the sandbox and 3/8 times on host temp storage before the fix. A synchronized four-process regression also reproduced the failure.

`EvidenceStore` now checks the persisted journal mode first and skips configuration when the database is already in WAL mode. If another constructor is making the one-time transition, it retries only transient busy/locked results with exponential backoff, capped at 100 ms and bounded by 30 seconds. Non-lock errors still fail immediately. If WAL cannot be established by the deadline, initialization raises `EvidenceError`; it does not fall back to a weaker journal mode. Schema creation, ID allocation, append-only finding triggers, and transactions are unchanged.

A process-local mutex would not cover multiple processes. A cross-process sidecar lock would add platform-specific lock handling and lock-file lifecycle concerns. Because SQLite persists WAL mode in the database, the implementation instead checks that state and retries the idempotent transition; the synchronized process regression verifies this choice across processes.

## Verification results

- Before fix: synchronized thread and subprocess regression tests both failed with `database is locked` at WAL initialization.
- After fix: both regression tests pass.
- **100/100 host stress rounds:** each used 8 simultaneous first-time connections to a fresh database. All 800 IDs were unique; all 800 findings committed; every database reported WAL mode and `PRAGMA integrity_check = ok`.
- **10/10 synchronized multiprocess stress rounds:** each used 4 processes racing to initialize a fresh database, allocate IDs, and write findings. All passed database integrity checks.
- Concurrent decision-log append test: passed; its 90 appended records verified as a valid SHA-256 hash chain.
- Full pytest: **139 passed, 10 skipped, 1,109 subtests passed**.
- Full unittest: **149 tests ran, OK, 10 skipped**.

The two runners execute the same top-level methods. Pytest splits them into 139 passed and 10 skipped. Unittest reports 149 discovered methods with 10 skipped. Pytest separately reports the 1,109 nested `subTest` variations. The runner totals are equivalent.

The ten Windows skips remain documented: POSIX FIFO, `/proc`, chmod, and `O_NOFOLLOW` cases; symlink tests needing privilege/Developer Mode; and Windows-invalid control-character filenames. Manual checks confirmed junctions are skipped without traversal, ADS and `NUL` are skipped, a 358-character path completes, and bidi filename evidence is emitted. Real symlink creation and OneDrive Files On-Demand placeholders were unavailable.

## Outstanding risks and technical debt

1. The 30-second WAL retry deadline can still fail closed under sustained contention or unsupported storage. Host stress passed, but only the current Windows filesystem was used.
2. Symlink and OneDrive placeholder behavior remain unverified on this host.
3. Windows 10 and other Windows 11 editions/builds remain untested.
4. Parent-path-component swaps, hardlink swaps, in-process parser isolation, and external anchoring of the decision-log head remain known project limitations from the baseline.
5. This project remains a read-only Phase 2 research prototype, not malware detection or response software.

The new [technical debt register](TECHNICAL_DEBT.md) tracks these items and the closed initialization race.

## Git traceability

- `2c77d3a` — original hardened Phase 2 baseline, preserved unchanged.
- `1505d2c` — Milestone 1 OS correction and validation documentation.
- `ea13b6bd20af8262e15eaa99e48e07597b41c57d` (`ea13b6b`) — SQLite WAL initialization fix and regression tests.

## Milestone 1 completion

Windows identity, filesystem checks, test-runner coverage, and the concurrent SQLite initialization issue have been documented and tested. No malware detection, quarantine, or automatic remediation was added. Milestone 1 was approved by the product owner. Milestone 2 design documents were subsequently prepared; parser isolation implementation remains pending its separate product-owner review.
