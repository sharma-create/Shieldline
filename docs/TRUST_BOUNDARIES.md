# Trust Boundaries

## Boundary 1: Operator and local configuration → coordinator

Operator arguments and user-editable configuration may be malformed or overbroad. Treat path inputs and configured limits as untrusted values. Parse and range-check them before traversal. The operator is assumed authorized to run the tool; this does not establish a security principal for audit purposes.

## Boundary 2: Host file system → coordinator

Names, paths, metadata, directory structure, and file contents are hostile. Reparse points, hardlinks, changing parent directories, and concurrent mutation can invalidate path-based assumptions. Current checks do not guarantee stable identity across all parent components. Proposed coordinator opens the selected source once and copies from that handle to a private stage; the worker never receives or resolves the source path. Path replacement after open cannot redirect that handle. Hardlink or other in-place mutation during copying can still change source bytes; coordinator checks identity/size/last-write before and after and marks observed change incomplete. Those metadata checks are not proof of a coherent point-in-time snapshot. The staged digest defines exactly which bytes the worker parses.

## Boundary 3: Coordinator → proposed parser worker

This is the central proposed security boundary. The worker is considered compromiseable by its input. It must run with a dedicated AppContainer/restricted identity, no network capabilities, and read-only access only to its staged input and explicitly required runtime resources. Coordinator creates it suspended, assigns it to a configured Job Object before resume, and uses an explicit handle list. The job caps process count at one, disallows breakaway, applies memory/time limits, and kills processes on close. Worker returns only bounded structured data; coordinator verifies request ID, parser identity/version, the worker-reported `input_sha256` for the entire staged input, and the separate `bytes_consumed` parser count. That digest is a worker claim, not attestation: a compromised worker can lie. Returned findings/status remain untrusted and cannot themselves constitute a malware verdict. Worker cannot write the database, decision log, stage, or source file. Setup failure means no resume and no unrestricted fallback.

Candidate Windows controls and launch order are detailed in `SECURE_PARSING_ARCHITECTURE.md`. AppContainer plus Job Object are defense-in-depth primitives, not a complete sandbox guarantee and not protection against kernel/admin compromise. Network and host-file-system denials require active adversarial verification on every supported Windows target. [AppContainer process launch](https://learn.microsoft.com/windows/win32/secauthz/implementing-an-appcontainer), [Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects).

## Boundary 4: Coordinator → evidence store and decision log

The coordinator is trusted to serialize results and preserve transactional semantics. Evidence terminology matters: **tamper detection** means a hash chain or integrity check can reveal some changes when a trusted prior head is available; **tamper resistance** means access controls or append-only behavior make changes harder for specified actors; **externally verifiable tamper evidence** means a separate trusted party can validate a signed/anchored checkpoint. Current SQLite integrity checks and append-only triggers protect application invariants, not against a same-user/admin who replaces files. The decision-log chain has no external anchor, so complete replacement or tail deletion may escape detection. External anchoring remains a future design choice.

## Boundary 5: Worker result → user-visible status

Only validated, digest-correlated responses can inform a finding. Timeouts, crashes, malformed replies, unsupported format, resource-limit events, and partial reads must be reported as incomplete/failed. A missing result cannot be interpreted as clean. User-facing output must distinguish “not detected by available checks” from a security guarantee.

## Trust boundary decisions still requiring review

- Whether future implementation should retain the proposed stage or prove a controlled read-only handle alternative. Stage gives stable worker bytes after close and a digest-defined request; source mutation while copying can still create a mixed snapshot. Handle transport avoids disk copy but may let hardlink/source writers mutate the same object during parse. Both require digest verification; only a filesystem snapshot/exclusive mechanism can justify a coherent source-snapshot claim.
- Whether worker lifetime is one process per file or a reused pool. One process per file reduces cross-input state but costs startup; pools improve throughput but increase persistence and cross-job contamination risks. Initial design proposes one process per file until measured and reviewed.
- Supported Windows versions/builds and behavior when AppContainer/job enforcement cannot be established. Fail closed for parser-dependent results; never silently run unrestricted.
