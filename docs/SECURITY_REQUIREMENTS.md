# Security Requirements and Acceptance Criteria

These requirements govern a future parser-isolation implementation. They are design acceptance criteria, not claims of current capability.

| ID | Requirement | Acceptance evidence |
|---|---|---|
| SEC-01 | Preserve Phase 2 behavior and do not mutate inspected source files. | Existing pytest/unittest suites remain green; source hashes and file metadata are unchanged in read-only tests. |
| SEC-02 | Treat paths, file metadata, bytes, configuration, and worker response as untrusted. | Negative tests cover malformed config, reparse/path races, invalid protocol, unknown fields/statuses, and hostile output. |
| SEC-03 | Do not give a parser worker unrestricted access to host paths, evidence storage, or decision logs. | AppContainer identity/ACL tests prove worker cannot read unrelated locations or write protected evidence paths. |
| SEC-04 | Worker has no network access and cannot escape resource/process limits through child processes. | Network-denial and process-tree/job-limit tests pass on every supported Windows target; worker entry instrumentation proves Job Object assignment preceded resume. |
| SEC-05 | Enforce finite input, output, time, memory, process/handle, and aggregate concurrency budgets. | Boundary tests exceed each proposed budget in `RESOURCE_EXHAUSTION_ANALYSIS.md` and show bounded resource use, worker termination, and incomplete/failed status. Values require review and representative measurements. |
| SEC-06 | Bind worker results to the exact coordinator-staged bytes and request. | `input_sha256` from coordinator and worker both covers the complete stage; `bytes_consumed` separately counts parser reads. Mismatch, replay, stale response, source mutation, and stage mutation tests are rejected. |
| SEC-07 | Worker protocol is versioned and bounded; only known statuses and bounded fields are accepted. | Schema tests cover truncation, oversized values, deep nesting, unknown versions, and output floods without coordinator crash. |
| SEC-08 | Worker crash, timeout, memory limit, unsupported format, partial read, and setup failure never become a clean verdict. | Fault injection asserts visible `failed`/`incomplete` status and no successful clean result. |
| SEC-09 | Coordinator alone owns evidence persistence and keeps transactional integrity. | Concurrent write tests, evidence-chain validation, and database integrity checks pass after success and failure paths. |
| SEC-10 | Temporary inputs and worker handles are scoped to a job and cleaned on all exits. | Success/crash/kill/reboot-recovery tests verify restrictive ACLs, no stale readable data, and cleanup reporting. |
| SEC-11 | Resource exhaustion is bounded at scan and job level. | Large/deep tree, concurrent scan, and pathological parser tests demonstrate global budgets and honest partial status. |
| SEC-12 | Security controls fail closed when OS isolation cannot be established. | Simulated unsupported/denied isolation setup prevents parser execution and returns explicit incomplete status. |
| SEC-15 | Do not claim coherent source snapshot semantics without a filesystem snapshot or other proven source-stability mechanism. | Documentation and status distinguish exact staged-byte binding from point-in-time source identity; mutation/hardlink tests confirm observed changes are incomplete. |
| SEC-16 | Distinguish tamper detection, application-level tamper resistance, and externally verifiable tamper evidence. | Evidence design states current database/hash-chain limits and leaves external anchoring as a future decision. |
| SEC-17 | Treat worker-reported digest, status, and findings as untrusted claims; protocol validation is not parser attestation. | Threat model and code document the limitation; coordinator never treats worker status/findings alone as a malware verdict. |
| SEC-13 | Evidence and output do not expose unnecessary file contents. | Review and tests confirm no raw content in logs/output and safe handling of control characters and long metadata. |
| SEC-14 | New parsing features are not added before isolation acceptance. | Architecture review approves boundary and acceptance evidence; per-format parser budgets and tests approved before each parser. |

## Release gate

Product-owner approval of this design is required before implementing the worker boundary. A later implementation review must close SEC-03 through SEC-12 with evidence on supported Windows configurations. No malware detection, quarantine, or automatic remediation is part of these requirements.
