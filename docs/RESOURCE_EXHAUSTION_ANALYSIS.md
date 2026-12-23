# Resource Exhaustion Threat Analysis

## Current limits and gaps

The scanner configuration currently includes `max_file_size_mb=256`, `max_hash_size_mb=1024`, and `analysis_timeout_s=30`. These are application-level guards. The analysis timeout is principally associated with hashing; it is not an OS-enforced CPU deadline for parser code, and there is no memory-limited parser process. SQLite's WAL initialization retry is bounded to 30 seconds and fails closed.

Directory traversal currently has no global file-count, total-byte, traversal-depth, or whole-scan deadline budget. There is no archive extraction or nested parser today. A malicious tree can therefore create excessive path operations even where per-file byte checks exist. Do not interpret per-file ceilings as an overall scan resource guarantee.

## Threats and proposed mitigations

| Resource | Attack | Existing state | Required design/acceptance control |
|---|---|---|---|
| CPU | Pathological parser input, regex behavior, decompression | Current file detector has bounded checks; parser has no OS CPU cap | Per-job wall clock plus OS-enforced worker CPU/time policy; terminate job and report incomplete. |
| Memory | Crafted structure/expansion drives allocations | No worker memory boundary | Job/process memory cap; allocation failure or cap event is incomplete; test cap enforcement. |
| Disk | Large staged input, expanded archive, excessive logs | No staging/archive parser | Cap staged bytes and aggregate temporary bytes; no archive extraction initially; bounded logs and cleanup. |
| Handles/processes | Leaks, worker spawning, parallel scan flood | No worker yet; no stated global concurrency cap | Job process-count limit, close inherited handles, coordinator concurrency cap, guaranteed teardown. |
| IPC/output | Worker floods output or emits deeply nested data | No worker protocol yet | Strict response byte, item, string, nesting, and read deadline bounds; parse incrementally or reject before allocation. |
| Traversal | Huge/deep tree or repeated paths | No global budget | Define maximum files, depth, aggregate inspected bytes, and wall-clock scan budget; report partial/incomplete explicitly. |
| Database contention | Concurrent writes or initialization | Initialization lock fixed and tested; serialized evidence writes remain a finite local resource | Preserve bounded SQLite behavior and transaction checks; surface persistent contention as failure. |

## Fail-safe semantics

Any global budget, worker resource limit, cancellation, staging failure, partial input, malformed output, or cleanup failure must be visible in scan status. A stopped or partial analysis cannot become “clean.” Resource controls must bound both one job and aggregate concurrent jobs; per-worker limits alone do not prevent many workers from exhausting the host.

## Decisions needed before implementation

Define global scan budgets and initial worker concurrency with measured product requirements. Select per-parser limits after a format-specific threat review. Confirm supported Windows versions and whether required Job Object/AppContainer controls are available and enforceable there. Until those choices are accepted and tested, the project must not add complex parsers.
