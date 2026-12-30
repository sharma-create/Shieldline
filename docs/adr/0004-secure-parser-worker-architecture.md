# ADR 0004: Secure Parser Worker Architecture

- **Status:** Conditionally approved; bounded protocol foundation implemented, OS worker implementation in progress
- **Date:** 2026-12-23; updated 2026-12-24 after architecture review
- **Scope:** Future complex parsers; current Phase 2 behavior remains unchanged.

The protocol foundation commit records delivery only. Milestone 2 is not earned until its security and compatibility acceptance criteria pass with recorded evidence.

## Context

Parsing attacker-controlled file bytes in the CLI process shares the invoking user's privilege and resource boundary. Existing application-level file/time guards are not an OS-enforced parser CPU or memory boundary. Review requires a clear binding between parsed bytes and coordinator digest, Windows process setup/containment, an actual data-flow model, evidence-integrity terminology, and justified initial resource policy.

## Proposed decision

Use a disposable worker per file, initially one worker at a time. Coordinator opens the source once and copies from that handle to a private per-job staged byte snapshot. `input_sha256` is the digest of the **complete staged input**, and `input_size` is the complete staged byte length. Coordinator hashes every staged byte. When implemented, the worker must independently hash the **entire staged input**, including bytes the parser does not consume, and return that full-input digest with the request ID and bounded findings. `bytes_consumed` is a separate count of bytes the parser itself consumed; it is not the length used to compute `input_sha256`.

For protocol v1, if the parser consumes fewer bytes than `input_size`, the worker returns `status=incomplete`, a bounded `reason_code`, the actual `bytes_consumed`, and the independently computed digest of the entire stage. The coordinator still requires that digest to equal its digest of the entire stage. A partial parse therefore does not weaken whole-input digest verification, but its findings are not accepted as a complete result. A `complete` response must report `bytes_consumed == input_size`. Any digest/request mismatch, observed source mutation, short input read/hash, timeout, setup/limit/protocol/cleanup failure is failed/incomplete. The worker never receives or resolves the original path and never writes evidence.

The stage is created with a restrictive per-job DACL and no shared writable handle after completion. Path replacement after source open cannot redirect the source handle. A hardlink or other writer can mutate source bytes during staging; identity/size/last-write checks catch observable changes, but ordinary staging cannot prove a coherent point-in-time source snapshot. It does ensure the worker parses the exact staged sequence identified by the digest. A controlled read-only handle is an alternative, but allows the same underlying file object to be mutated through hardlinks unless source snapshot/locking is proven. Do not claim coherent source snapshot semantics without such proof.

## Windows enforcement sequence

1. Create a dedicated AppContainer profile with no network capabilities; set explicit ACLs for stage read and only required executable/runtime resources. Deny source, unrelated profile files, database/log, and arbitrary writes.
2. Prepare `STARTUPINFOEX` with AppContainer security capabilities and an explicit handle list; set handle inheritance false and pass only required stage/IPC handles.
3. Create the worker suspended with extended startup info. Configure Job Object limits before assignment: active process count one, no breakaway, kill-on-job-close, process/job memory ceilings, and job CPU-time ceiling.
4. Assign the suspended worker to the job, verify token/AppContainer and job membership, then resume. Any failure before resume terminates the suspended process and returns incomplete; no unrestricted fallback.
5. Enforce an independent coordinator wall watchdog; on timeout terminate job, wait for exit, close handles, and remove stage. One worker/job per input; no pool.

These controls are defense in depth, not a complete sandbox guarantee. Job limits available/enforced by each supported Windows build, network denial, handle policy, runtime access, process-tree containment, and teardown must be actively tested. Required controls unavailable means parser execution is disabled.

## Initial resource policy

Use the proposed interactive profile from `RESOURCE_EXHAUSTION_ANALYSIS.md`: 256 MiB input; 512 MiB worker memory; 25 seconds worker CPU and 30 seconds wall time per file; one active worker; 1 MiB IPC response; 256 findings per file; 15-minute aggregate scan; 256 MiB staging; 30 worker-eligible files per scan. The input/time ceilings align with current 256 MiB/30-second settings; memory gives a bounded two-times-input working allowance without archives; remaining caps bound aggregate exposure and output. These are provisional pilot limits and require representative benign/adversarial measurements before implementation acceptance. Over-limit work is incomplete, never silently truncated or clean.

## Evidence integrity decision

The worker digest protects byte-to-result binding, not persistent evidence from a local actor. SQLite integrity checks and decision-log hash chains provide limited tamper detection; append-only triggers provide application-level tamper resistance, not resistance to same-user/admin replacement. There is no external trusted checkpoint, so no externally verifiable tamper evidence is claimed. External anchoring is deferred to a future evidence-design decision.

## Alternatives

- **In-process parser:** rejected for complex hostile formats; no privilege/resource separation.
- **Persistent pool:** deferred; reduces launch cost but retains state across hostile inputs.
- **Controlled read-only source handle:** avoids stage I/O and retains object identity but concurrent writers/hardlinks can mutate the same object during parse; handle rights/transfer must be proven.
- **Private immutable stage:** selected as initial proposal because closed stage bytes are stable and digest-addressable; costs disk I/O and cannot prove source point-in-time coherence while copying.
- **Container/VM only:** not baseline due deployment/support uncertainty; revisit if AppContainer/job controls fail requirements.

## Verification plan

- Assert worker token/AppContainer identity, job membership before first instruction, one-process/no-breakaway behavior, memory/time limits, and kill-on-close.
- Test DNS, loopback, TCP/UDP outbound attempts and unrelated-file/DB/log read/write attempts; expected accesses succeed only for stage and required runtime.
- Replace source path, rename source, mutate through a hardlink during staging, mutate source after staging, inject short reads, and tamper with staged input. Verify digest equality or explicit incomplete/failure.
- Test child-process attempt, IPC flood, malformed/stale response, worker crash, timeout, OOM, ACL failure, unsupported OS enforcement, and cleanup failure.
- Test each resource threshold below/at/above; measure peak memory/CPU/time/disk and preserve Phase 2 test coverage and behavior.

## Approval gate and exclusions

The bounded protocol types/codec in `src/endpointguard/gatekeeper/parser_worker/protocol.py` are the first implementation foundation. They are not connected to a worker and do not enforce staging, AppContainer, Job Object, ACL, resource, or scan-status behavior. The protocol field definition requires `input_sha256` to represent the complete stage and keeps `bytes_consumed` separate; there is not yet a worker to perform the independent full-stage hash. A worker-reported digest is not attestation; a compromised worker can lie, so its output remains untrusted. Parser IDs are not authentication; future IPC needs an OS-protected local channel and separate executable identity verification. Coordinator integration and Windows isolation are still required before any parser can run. No malware detection, archive extraction, quarantine, or remediation is included. Existing Phase 2 baseline is unchanged.
