# ADR 0003: Phase 2 security hardening

Status: implemented; pending user review. Amends ADR 0002 (where they differ, this ADR wins).
Baseline before changes: 59 tests passing. After: 144 tests (85 new), see "Validation".

## Confirmed defects fixed (each reproduced before the fix, each covered by a test)
| # | Defect | Fix |
|---|---|---|
| P1 | TOCTOU: `lstat()` then `open(path)`; a file swapped for a symlink after the check was followed and hashed | open with `O_NOFOLLOW` (+`O_NONBLOCK`, `O_CLOEXEC`, `O_BINARY`); validate the *opened handle* with `fstat()` (regular file, not reparse point); compare (st_dev, st_ino) with the earlier `lstat()` |
| P2 | `max_file_size_mb` only set a flag; `analysis_timeout_s` was never enforced | two distinct limits (below); deadline enforced inside the hashing loop |
| P3 | zip central directory fully loaded before the entry cap was checked (57 MB for an 8.5 MB file) | EOCD record validated first (entry count, directory size/offset); zipfile is not invoked if limits are exceeded |
| P4 | "PE" validation accepted a header-only stub and `NumberOfSections=60000` | full header-chain validation with bounds checks |
| P5 | unreadable directories silently dropped from recursive scans | errors surfaced as FAILED entries; exit code 1 |
| P6 | concurrent decision-log appends forked the hash chain | inter-process lock around read-last-hash + append |
| P7 | store leaked its connection on init failure, raised raw sqlite errors, committed findings one by one | connection closed on failure, all errors wrapped in `EvidenceError`, atomic `add_findings` |
| P8 | any unexpected exception aborted the whole scan | contained per file; reported as FAILED (`internal_error:<Type>`) |

## Behavior changes (documented corrections, not silent)
* **Scan status** (`ScanStatus`): complete / complete_limited / incomplete / unstable / skipped / failed.
  `FileReport` defaults to FAILED. No status or field means "safe": this phase produces evidence, never verdicts.
* **Limits.** `scanner.max_file_size_mb` = CONTENT-ANALYSIS limit (above it only bounded header checks run; the
  file is still hashed). `scanner.max_hash_size_mb` (new, default 1024) = HASHING limit (above it the file is not
  hashed, so no identity exists and status is INCOMPLETE). `analysis_timeout_s` is a per-file wall-clock budget
  for hashing; exceeding it yields INCOMPLETE, never a partial hash. Config validation rejects nonsensical values.
* **CLI exit codes** for `identify`: 0 all files COMPLETE/COMPLETE_LIMITED; 1 any FAILED; 2 usage/config error;
  3 no failures but at least one INCOMPLETE/UNSTABLE/SKIPPED (coverage gap); 4 evidence-store failure.
  CHANGED: a skipped symlink used to exit 0.
* **PE validation is stricter**: header-chain failures classify as `dos_mz` with a `reason`; section raw data
  beyond EOF keeps the PE type but adds `structure_warnings` and a `file_detector.pe_structure_anomaly` finding.
  This is classification of structure, not a claim of maliciousness (truncated downloads look the same).
* zip note for a missing End-of-Central-Directory is `no_end_of_central_directory` (was `corrupt_or_unreadable_zip`).
* New evidence sources: `file_detector.pe_structure_anomaly`, `file_detector.control_characters_in_filename`,
  `scanner.limitations` (weight 0). More bidi/format characters are flagged (LRM, RLM, ALM).
* Evidence DB: UPDATE/DELETE on `findings` are blocked by triggers (applied in place to existing v1 DBs).
  This prevents ACCIDENTAL overwrite only; anyone with write access to the DB file can drop the triggers.
* Test fixtures: `make_pe()` now builds a structurally complete PE (the old stub was the P4 defect).

## Interfaces preserved
`Finding`/`Event`/`Decision` schemas, risk levels, thresholds, `scan_file`/`iter_files` signatures
(`iter_files` gained an optional `on_error`), `EvidenceStore.add_finding`, all other CLI commands and the
existing JSON report keys (new keys were only added).

## Per-format validation depth (do not read more into these than is here)
| Format | Depth |
|---|---|
| PE | structural: DOS header, e_lfanew, signature, COFF, optional header size/magic, data-directory count, section table and raw-data bounds. NOT validated: RVAs, imports, resources, overlay, certificates (later phase) |
| ZIP / OOXML / JAR | structural for the End-of-Central-Directory and entry NAMES only. Nothing is decompressed or extracted; nested archives are not opened; zip64 is recognized but not inspected |
| LNK | 20-byte header signature only |
| OLE, PDF, RTF, PNG, JPEG, GIF, BMP, RAR, 7z, gzip, CAB, ISO, ELF | magic bytes only (BMP also a length plausibility check). A signature identifies a format; it does not validate the file or say it is safe |
| Scripts (ps1/bat/vbs/js/sh) | heuristic pattern counts; can be wrong in both directions |

## Platform status
| Capability | Linux (tested) | Windows (NOT tested by the authors) |
|---|---|---|
| final-component symlink refusal | `O_NOFOLLOW` | no `O_NOFOLLOW`; relies on `lstat` reparse-attribute rejection + inode identity check |
| junctions / other reparse points | n/a | rejected via `FILE_ATTRIBUTE_REPARSE_POINT` (logic unit-tested with a simulated attribute only). OneDrive-style placeholder files are also reparse points and would be SKIPPED |
| ADS (`file:stream`) and device names (`NUL`, `CON`...) | n/a | rejected before any filesystem access (logic tested by simulation) |
| decision-log locking | `fcntl.flock` | `msvcrt.locking` branch is written but UNTESTED |
| SQLite WAL | works | expected to work; not verified |

## Known limitations and residual risks (carry into the final write-up)
* TOCTOU is narrowed, not eliminated. Parent-directory components are not protected (a directory swapped for a
  symlink mid-path is followed by the OS); a hardlink swap is not detectable. Metadata comparison cannot prove a
  file was unchanged, and type detection reads after hashing, so on an in-place-modified file the type may not
  describe the hashed bytes (the scan is then marked UNSTABLE).
* Findings are keyed by SHA-256, so scans with no hash (INCOMPLETE/FAILED/SKIPPED) are reported by the CLI but
  have NO persisted evidence record. A persisted scan-run log is future work.
* The hash chain gives tamper-evidence only: whole-chain rewrite and deletion of the latest records are undetectable
  without an externally anchored head hash.
* Parsing is still in-process and bounded by byte limits, not by an OS-level sandbox or memory cap. The roadmap's
  isolated-subprocess analyzer is not part of this phase. `zipfile` central-directory memory is bounded by a 2 MiB cap.
* Polyglots are classified as the first matching format. Archives are never recursed into.
* NTFS 8.3 short names, Unicode normalization and Windows long-path (`\\?\`) behavior were not examined.
* Passing tests do not prove the absence of vulnerabilities.
