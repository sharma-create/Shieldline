# Milestone 2: Threat Model

**Status:** Design for product-owner review; no new parser or security controls implemented.

**Scope:** Existing local EndpointGuard CLI and proposed future parser worker. Complex parsing is not in scope for implementation in this milestone package.

## System and security goals

EndpointGuard is a local, read-only file inspection prototype. The operator starts the CLI; it enumerates paths, reads file bytes, runs current lightweight checks, and persists findings and decision records locally. There is no network service in the current design. File names, paths, metadata, and contents are untrusted. Configuration is user-controlled and may be malformed or unexpectedly large. The user's files should not be modified by inspection. Evidence integrity and host availability must be preserved.

Assets: host availability; inspected file confidentiality; correct file identity and inspection status; finding and evidence integrity; policy/configuration integrity; database and decision-log availability; operator-visible result accuracy.

Trust assumptions: Windows kernel and OS security boundary are trusted; administrator/kernel compromise is out of scope. The invoking user and their local configuration are trusted to launch the tool but may encounter hostile files. Same-user malicious processes can race paths or alter user-writable evidence and are not fully contained by the current prototype. Remote attackers have no direct network entry point in the current product.

## STRIDE analysis

| STRIDE | Threat scenario | Current controls/evidence | Residual risk and design response |
|---|---|---|---|
| Spoofing | Path replacement, reparse point, hard link, or parent-directory swap redirects analysis to a different file. | Final-component checks and junction skip behavior; manual junction check passed. | Proposed coordinator opens once and stages from that handle; worker never re-resolves a path. Path replacement after open cannot redirect it. Identity metadata checks cover observable source changes; parent/hardlink races remain current limitations. |
| Tampering | Source mutates while staging/parsing, response is replayed or altered, or local actor alters evidence. | Current stream hashing, SQLite transactions/triggers, decision-log hash chain. | Coordinator and future worker independently hash the complete stage; `bytes_consumed` separately reports parser reads. Mutation during source copy can still produce a byte sequence without point-in-time snapshot semantics; observed identity/size/time change or full-stage digest mismatch is failed/incomplete. The worker digest is a claim, not attestation. Local evidence lacks strong resistance or external anchoring. |
| Repudiation | Operator cannot establish who ran an inspection or prove a complete historical record. | Local findings and decision records exist. | No externally anchored log head, authenticated actor attribution, or scan-run completeness record. State these limits in result status and evidence design. |
| Information disclosure | Malicious input or parser leaks file contents, paths, or metadata to another process or network. | Current CLI is local-only; no content-retention claim is made. | Proposed stage ACL grants only the worker SID read access to one job input; AppContainer has no network capabilities. Denial tests and stage cleanup remain unimplemented. |
| Denial of service | Huge files, many paths, pathological parser input, disk exhaustion, lock contention, or output floods consume resources. | Current per-file settings: 256 MiB content, 1024 MiB hashing, 30-second per-file analysis; SQLite initialization retry is bounded. | Proposed initial profile: 512 MiB worker memory, 25s CPU/30s wall, one worker, 1 MiB response, 256 findings, 15-minute/30-eligible-file scan, 256 MiB staging. These are review proposals, not active controls; directory traversal still lacks a global bound. |
| Elevation of privilege | Malformed file exploits a parser, accesses unrelated files/network, spawns descendants, or escapes limits. | No complex parser has been added. | Proposed AppContainer with no network capabilities, minimum ACLs, suspended process creation, Job Object assignment before resume, no breakaway, active process limit one, and kill-on-close. Verify access denial and failure paths; primitives alone are not a complete sandbox. |

## Abuse cases to include in future verification

1. Path replaced between enumeration and open; reparse-point, hardlink, and parent-directory races.
2. Truncated, malformed, deeply nested, cyclic, oversized, or adversarial parser input.
3. Worker timeout, crash, memory/CPU cap, process creation attempt, output flood, and forged/mismatched response.
4. Simultaneous scans exhausting worker slots, staging disk, open handles, or evidence writes.
5. Same-user edit/truncation of SQLite or decision-log files, to measure and document evidence guarantees.

## Scope exclusions

No malware detection, quarantine, remediation, archive extraction, or network lookup is authorized by this design package. The worker proposal is a containment boundary only and cannot make an unsupported verdict safe.
