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
| Spoofing | A path, reparse point, hard link, or parent-directory swap causes a different object to be inspected than the operator selected. | Final-component checks and junction skip behavior; manual junction check passed. | Parent path swaps and hardlink races remain. Future coordinator must open and identify input before delegation; worker receives bytes/handle, never an arbitrary path. |
| Tampering | File content changes during inspection; a local actor alters findings or decision log. | Hashing uses a stream; SQLite transactional schema and append-only triggers; decision log uses a hash chain. | File identity race boundaries remain. A hash chain has no external head anchor and same-user database/log rewriting is possible. Correlate worker output with coordinator-computed digest and preserve fail-closed transaction semantics. |
| Repudiation | Operator cannot establish who ran an inspection or prove a complete historical record. | Local findings and decision records exist. | No externally anchored log head, authenticated actor attribution, or scan-run completeness record. State these limits in result status and evidence design. |
| Information disclosure | Malicious input or parser leaks file contents, paths, or metadata to another process or network. | Current CLI is local-only; no content-retention claim is made. | Parsers currently share CLI privilege. Proposed worker has no network capability and receives only bounded input; output/logging must avoid raw content and bound sensitive metadata. Temp-file ACL/cleanup is an open design item. |
| Denial of service | Huge files, many paths, pathological parser input, decompression bombs, lock contention, or output floods consume CPU, memory, disk, handles, or time. | Existing per-file `max_file_size_mb=256`, `max_hash_size_mb=1024`, `analysis_timeout_s=30`; SQLite initialization bounded retry. | Current timeout is not an OS-enforced parser CPU/memory limit; recursive traversal has no global file-count/byte/depth/deadline budget. Worker job limits, bounded IPC, concurrency cap, and scan-wide budgets are required before complex parsers. |
| Elevation of privilege | Malformed file exploits parser running with CLI user's rights, accesses other user data, spawns descendants, or escapes resource controls. | No complex parser has been added. | Current in-process architecture has no isolation boundary. Proposed low-privilege, no-network worker plus OS-enforced process/resource controls; verify behavior on supported Windows builds before use. |

## Abuse cases to include in future verification

1. Path replaced between enumeration and open; reparse-point, hardlink, and parent-directory races.
2. Truncated, malformed, deeply nested, cyclic, oversized, or adversarial parser input.
3. Worker timeout, crash, memory/CPU cap, process creation attempt, output flood, and forged/mismatched response.
4. Simultaneous scans exhausting worker slots, staging disk, open handles, or evidence writes.
5. Same-user edit/truncation of SQLite or decision-log files, to measure and document evidence guarantees.

## Scope exclusions

No malware detection, quarantine, remediation, archive extraction, or network lookup is authorized by this design package. The worker proposal is a containment boundary only and cannot make an unsupported verdict safe.
