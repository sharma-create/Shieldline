# Secure Parsing Architecture (Proposed)

**Decision state:** Proposed; awaiting product-owner review. No worker, parser, archive handling, or malware detection is implemented by this document.

## Design goals

- Keep current Phase 2 behavior working.
- Treat all file bytes and metadata as hostile.
- Contain parser compromise and resource exhaustion to a disposable worker where Windows supports the required controls.
- Preserve evidence integrity by making the coordinator authoritative for input identity, digest, status, and persistence.
- Fail closed: uncertainty or worker failure is incomplete/failed, not benign.

## Proposed components and flow

1. Coordinator validates invocation and current scan policy.
2. Coordinator opens/identifies the file, applies the existing input byte ceiling, and computes the digest from the exact bytes to be analyzed.
3. Coordinator provides a bounded read-only input to a fresh worker. Preferred initial lifecycle is one worker process per file. Whether to use a duplicated restricted handle or private staging file remains a decision because Windows handle semantics and staging ACL/cleanup both need proof.
4. Worker parses only the supplied input. It receives no general path, database/log access, network capability, or remediation interface. Archive extraction and nested parsing remain disabled until separately budgeted and reviewed.
5. Worker returns a versioned schema: request ID, input digest, parser identity/version, terminal status, bounded findings/coverage metadata, and resource/failure indicators. No raw file content or arbitrary output path.
6. Coordinator enforces IPC byte/time limits, validates schema and digest, maps only known statuses, and persists through existing evidence paths. Worker output is data, never executable policy.
7. Worker is terminated and handles/temp files are closed/removed regardless of success. Cleanup failure is observable and does not change a failed parse into success.

## Isolation candidate

On Windows, evaluate an AppContainer or equivalent restricted token with no network capabilities and minimum file access, plus a Job Object to constrain process tree, memory, execution time, and process count. Microsoft documents the relevant primitives, but deployment packaging, handle access, nested-job constraints, and supported-build behavior must be experimentally verified. If the OS cannot establish the required restrictions, parser-dependent operation must be unavailable or return incomplete; never fall back to unrestricted in-process parsing. AppContainer and Job Object are candidate primitives, not proof of a complete sandbox.

## Response and integrity rules

- Response schema has a version and strict maximum length/count/depth.
- Coordinator binds every response to the request ID and digest it computed for the exact input.
- Unknown status, parser crash, deadline, resource-limit termination, protocol error, or digest mismatch => `failed`/`incomplete` with reason; no clean inference.
- No worker writes evidence or changes source files.
- Logs retain safe metadata and failure reason, not unbounded raw parser output or file content.
- Keep current lightweight checks and findings behavior unchanged until worker implementation has parity tests.

## Trade-offs and open choices

| Choice | Benefit | Cost / unresolved risk |
|---|---|---|
| One process per file (proposed first) | Clean process state, simple timeout/teardown | Startup overhead; throughput unknown |
| Handle-based read-only input | Avoids a second full copy and can retain object identity | Windows inheritance/access mask must be proven; passing a handle must not broaden access |
| Private staged copy | Simple bounded seekable input and worker ACL scope | Extra I/O/disk; stale data and cleanup; source may change while copied unless identity/digest semantics are explicit |
| AppContainer + Job Object | OS-enforced access and resource limits | Deployment complexity and platform variation; does not eliminate kernel/OS vulnerabilities |
| No archive parsing initially | Avoids expansion/recursion complexity | Lower coverage until separately approved and budgeted |

## Required implementation proof before parser release

Demonstrate enforced access denials and no network, worker process-tree containment, memory/time/process limits, clean teardown, bounded protocol, hostile-response rejection, digest correlation, and unchanged Phase 2 regression results on each supported Windows target. Add adversarial and fuzz tests for each approved parser only after the worker boundary is approved. No numeric parser budgets are fixed here; each parser needs a justified per-format budget and global scan budget.
