# Trust Boundaries

## Boundary 1: Operator and local configuration → coordinator

Operator arguments and user-editable configuration may be malformed or overbroad. Treat path inputs and configured limits as untrusted values. Parse and range-check them before traversal. The operator is assumed authorized to run the tool; this does not establish a security principal for audit purposes.

## Boundary 2: Host file system → coordinator

Names, paths, metadata, directory structure, and file contents are hostile. Reparse points, hardlinks, changing parent directories, and concurrent mutation can invalidate path-based assumptions. The current checks narrow some final-component risks but do not guarantee stable identity across all parent components. A future worker must not receive a path that it can resolve broadly; the coordinator must broker the exact bounded input.

## Boundary 3: Coordinator → proposed parser worker

This is the central proposed security boundary. The worker is considered compromiseable by its input. It must run with less authority than the coordinator, have no network access, receive only one bounded read-only input per job, and return only bounded structured data. The coordinator validates the response and makes all status/evidence decisions. The worker cannot write the database, decision log, or source file.

Candidate Windows controls are an AppContainer/low-privilege token with explicitly absent network capabilities and a Job Object for process, memory, and time/resource limits. Microsoft documents AppContainer process launch and Job Object resource limits, but exact achievable guarantees and supported OS matrix must be proven in implementation. These mechanisms are not a blanket sandbox guarantee and do not protect against kernel/admin compromise. [AppContainer process launch](https://learn.microsoft.com/windows/win32/secauthz/implementing-an-appcontainer), [Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects).

## Boundary 4: Coordinator → evidence store and decision log

The coordinator is trusted to serialize results and preserve transactional semantics. The evidence store and log are local user data; same-user access can tamper with them. SQLite integrity and append-only triggers protect application invariants, not against a privileged or same-user actor who can replace files. The log's hash chain is not externally anchored.

## Boundary 5: Worker result → user-visible status

Only validated, digest-correlated responses can inform a finding. Timeouts, crashes, malformed replies, unsupported format, resource-limit events, and partial reads must be reported as incomplete/failed. A missing result cannot be interpreted as clean. User-facing output must distinguish “not detected by available checks” from a security guarantee.

## Trust boundary decisions still requiring review

- Whether coordinator-to-worker input uses a duplicated read-only handle or a private staged copy. Handle passing better preserves object identity but requires careful Windows handle inheritance/access-mode semantics; staging is portable and easy to cap, but adds disk I/O, ACL, cleanup, and identity verification obligations.
- Whether worker lifetime is one process per file or a reused pool. One process per file reduces cross-input state but costs startup; pools improve throughput but increase persistence and cross-job contamination risks. Initial design proposes one process per file until measured and reviewed.
- Supported Windows versions/builds and behavior when AppContainer/job enforcement cannot be established. Fail closed for parser-dependent results; never silently run unrestricted.
