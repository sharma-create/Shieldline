# Secure Parsing Architecture (Proposed)

**Decision state:** Design is conditionally approved. The bounded request/response protocol foundation is implemented in `gatekeeper/parser_worker/protocol.py`; process launch, input staging/ACLs, parsers, archive handling, malware detection, and response features are not implemented.

## Decision summary

For the first approved parser implementation, use a private per-job staged byte snapshot and a disposable worker per file. The worker receives read-only access to only its stage plus required executable/runtime resources. It does not receive the original path, database/log access, network capability, or remediation interface. A controlled read-only source handle remains an alternative only if Windows access-mask and handle-inheritance behavior can be proven safer and simpler than staging.

The coordinator is authoritative for source opening, staging, digest, metadata, result validation, final status, and evidence persistence. The worker is treated as compromiseable. Any input/read/hash mismatch, setup failure, limit event, timeout, crash, invalid response, or cleanup failure is failed/incomplete, never clean. There is no unrestricted parser fallback.

## Exact byte and identity contract

1. The coordinator opens the selected source once using the existing safe-open policy and records volume/file identity where available, size, and last-write metadata. Worker code never resolves the original path.
2. The coordinator copies from that open handle to a unique stage created with an explicit restrictive DACL for the coordinator and the specific worker AppContainer SID. Stage names are random and are not derived from user-controlled names. The stage is on a configured local volume, not a network share or user-selected directory.
3. While writing the stage, the coordinator computes SHA-256 over the exact bytes successfully written. It verifies byte count and expected size, flushes the stage, closes every writable handle, then grants/uses read-only worker access. Stage ACL and handle access are checked before launch. Any short read, write failure, size overflow, or observed source identity/size/last-write change makes the request incomplete.
4. Worker independently hashes the exact byte stream it consumes and returns that digest, byte count, request ID, and terminal status. It must not report a complete parse if its parser consumed fewer bytes than the request specifies unless the response explicitly says incomplete.
5. Coordinator compares worker digest and byte count with its staged-input digest/length, validates request ID and schema, and only then accepts findings. Mismatch, replay, stale request, truncated input, or malformed status is failed/incomplete; no findings from that response become a clean decision.
6. Coordinator deletes the stage after worker exit and handle closure. Cleanup failure is recorded as a failure and triggers safe cleanup retry; stage data is not evidence and is not retained for successful scans.

### Staging versus controlled handle transport

| Property | Private staged copy (proposed) | Controlled read-only handle (alternative) |
|---|---|---|
| Bytes being parsed | Fixed byte sequence after coordinator closes the writer; digest calculated over the staged bytes and rechecked by worker | Same object is read by worker, but contents can change through coordinator/source aliases while worker reads unless a snapshot/lock exists |
| Path replacement | Original path is no longer used after coordinator open; replacement cannot redirect the stage | Original path is not reopened if the exact handle is duplicated; path replacement does not redirect that handle |
| In-place source mutation / hardlink | Mutation during copy can cause a mixed read; metadata changes are detected where observable, and the exact staged sequence is still unambiguously hashed. Mutation after stage completion cannot alter stage if ACL/handles are correct. | A hardlink or another writer can mutate the same file object during parsing; digest-before/after can detect many changes but cannot guarantee a stable snapshot. |
| Security boundary | Worker gets read-only access to a single random stage, with explicit ACL; staging creator and cleaner remain trusted | Worker receives a duplicated handle with `FILE_READ_DATA` and minimum required rights, no write/delete; handle inheritance and access mask must be proven |
| Resource cost | Additional sequential I/O and up to one input-size of temporary disk | No duplicate full-file disk use; may require reliable seek/rewind semantics |
| Main trade-off | Strong worker-input stability after staging, but does not prove the source was a coherent point-in-time snapshot during copy | Strong source object identity, weaker stability if concurrent mutation cannot be excluded |

The staging approach binds the result to the snapshot bytes, not necessarily to a perfect instantaneous view of a changing source file. To claim a coherent source snapshot, the implementation must use a supported filesystem snapshot or another proven source-stability mechanism. Metadata-before/after checks are useful detection, not proof against every concurrent mutation. Hardlinks and path replacement are explicitly covered by tests.

## Windows worker creation, enforcement, and teardown

Implementation must prove these controls on every supported Windows target. AppContainer and Job Objects are useful primitives, not a complete sandbox guarantee.

1. Create or load a dedicated AppContainer profile with no network capabilities. Build an explicit capability list; do not grant internet/client/server capabilities. Set ACLs so the worker identity can read only the staged input and required executable/runtime files, and cannot access the source tree, unrelated user data, SQLite database, decision log, or writable locations other than any explicitly isolated scratch directory (prefer none).
2. Build `STARTUPINFOEX` with `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` for the AppContainer. Set `bInheritHandles=FALSE` and, if any handles are needed, use an explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` containing only the stage read handle and IPC endpoints. Avoid inherited environment secrets and current-directory access to user data.
3. Create the process suspended (`CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT`). Before it can execute, create/configure a Job Object and assign the suspended worker to it. If assignment or any AppContainer/access setup fails, terminate the still-suspended process and report incomplete; never resume outside the job or relaunch unrestricted.
4. Configure the job before resume: active process limit 1; no breakaway flags; kill all job processes when the job handle closes; per-process/job committed-memory limits; per-job user-mode execution-time limit; and a completion port or equivalent monitoring for limit events. Apply UI restrictions where available. Resume only after verifying job assignment and expected worker token/AppContainer identity. Do not grant child-process capability; job process limit and no-breakaway containment provide defense if the worker attempts child creation.
5. Use a wall-clock watchdog in the coordinator in addition to Job Object CPU time. On deadline or protocol failure, terminate the job, wait for process exit, close IPC and input handles, verify the process is gone, then clean the stage. Treat forced termination and any uncertain cleanup as incomplete/failed.
6. No worker reuse initially. A fresh process/job per file limits cross-input state. Worker concurrency is globally capped at one until measured and reapproved.

Job limits are not equivalent to a full CPU scheduler quota on all Windows versions. The implementation must document which resource fields are enforced versus monitored and fail closed if a required limit is unavailable. AppContainer defaults, inherited handles, access to runtime dependencies, parent-job interactions, OS build support, and filesystem ACL behavior require platform-specific validation.

## Network and host-file-system verification plan

- From a deliberately malicious test worker, attempt DNS, TCP/UDP loopback, and outbound connections. Verify denial at the OS boundary, not just absence of networking code. Verify no network capability is present in the token/capability configuration.
- Attempt reads of unrelated user files, source paths outside the staged file, profile directories, secrets, and the evidence DB/log. Attempt writes/deletes to source, DB/log, app installation, and unrelated directories. Each must fail with access denied; intended stage read must succeed; expected runtime file access must be enumerated.
- Attempt source path replacement, rename, hardlink mutation during staging, and source mutation after staging. Confirm that the worker's bytes always match the staged digest; observed changes during copy result in incomplete status; post-stage source mutation cannot change worker input.
- Attempt worker child process launch, breakaway, handle enumeration/use, and writing beyond the scratch boundary. Verify process count/Job Object behavior and that no child survives worker termination.
- Deliberately exceed memory, CPU, wall time, response-byte, findings, staging, and concurrency limits. Verify bounded host resource use and explicit incomplete/failed status.
- Repeat launch/assignment/teardown under access-denied, unsupported-build, crash, forced-kill, and cleanup-error cases. There must be no path that resumes a worker without restrictions.

These tests verify the designed policy; they do not claim isolation until implementation has passed them on the supported matrix.

## Response contract and evidence integrity

The implemented protocol foundation has a versioned request with request ID, parser ID/version, `input_sha256` for the complete staged input, and `input_size` for its full length. It contains no path or file bytes. Its response includes request ID, parser ID/version, worker-reported full-stage SHA-256, `bytes_consumed` as the count consumed by the parser, terminal state, bounded finding records, and a bounded reason code for non-complete states. When implemented, the worker must hash the complete staged input independently of the parser's reads. If the parser consumes only a prefix, it returns `status=incomplete`, a reason code, and the shorter parser count while still returning the digest of every staged byte. The coordinator verifies that full-stage digest against its own digest. Protocol v1 requires a `complete` response to report parser consumption equal to `input_size`. This contract is not yet connected to IPC or a process launcher.

The worker digest is a claim from the worker, not cryptographic attestation that the worker truly consumed or parsed those bytes. Coordinator comparison can detect disagreement and protocol bugs; a compromised worker can lie. The worker boundary reduces authority and resource access, while returned facts remain untrusted input to the coordinator. The design must never treat parser status or findings as a malware verdict.

The JSON codec does not authenticate the sender. `parser_id` and `parser_version` are correlation fields, not proof of process identity or executable integrity. A future launcher must bind the IPC endpoint to the expected worker process using OS-protected inherited handles or a private ACL-protected local channel, and verify the launched executable identity separately. This protocol is not suitable for network transport.

Coordinator must validate schema before allocation based on response values, match IDs/digest/count, and own all evidence writes. Any protocol error must map to a failed/incomplete scan status; this mapping remains implementation work.

Evidence terms:

- **Tamper detection:** current hash chains can detect certain interior edits when a trusted prior hash/head is available. SQLite integrity checks detect structural corruption, not an authorized-looking rewrite.
- **Tamper resistance:** append-only triggers and application transactions discourage or block ordinary application-level updates; local same-user or administrator access can still replace/alter database and log files. Current controls are not strong tamper resistance against those actors.
- **Externally verifiable tamper evidence:** requires a separately trusted, independently retained checkpoint/signature or remote anchor. The present log has no such anchor, so whole-log replacement and tail truncation may evade detection. External anchoring remains a future evidence-design decision.

## Scope and compatibility

No malware detection, quarantine, remediation, archive extraction, or complex parser is part of this design update. Existing Phase 2 lightweight behavior remains the parity baseline. The implementation must not change it until the worker architecture is separately approved and verified.
