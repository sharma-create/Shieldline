# Attack Surface Register

| Surface | State | Attacker-controlled input / exposure | Main risk | Planned handling / evidence |
|---|---|---|---|---|
| CLI arguments and paths | Current | Arbitrary path strings, options, device/stream syntax | Path confusion, traversal, invalid resource scope | Validate options and reject unsupported device/ADS cases; preserve current behavior. |
| Directory enumeration | Current | Directory entries, reparse points, large trees | Traversal race, unbounded work | Junction is skipped; global count/depth/total-byte/deadline budgets remain debt TD-009. |
| File open and stream | Current | Mutable file and metadata; hardlinks and parent path changes | TOCTOU, unexpected bytes, resource use | Existing checks and hash; document races TD-007. Do not send path alone to worker. |
| Lightweight checks | Current | File bytes and names | CPU/regex abuse, false status | Existing per-file limits; no claim of malware classification. |
| Configuration | Current | Local YAML/config values | Oversized/invalid values, unsafe limits | Validate types/ranges; audit config bounds as implementation work. |
| SQLite store | Current | Concurrent writers, local user access | Locking, integrity/availability, same-user tamper | WAL race fixed in `ea13b6bd20af8262e15eaa99e48e07597b41c57d`; local ACL/retention debt TD-011. |
| Decision log | Current | Local writable file and concurrent appends | Rewrite/tail deletion, disclosure | Hash-chain detects interior edits; no external head anchor (TD-008). |
| Console/output | Current | Attacker-controlled names and finding values | Terminal control/escape injection, excessive output | Sanitize and bound presentation; include in implementation acceptance. |
| Parser process boundary | Proposed | Malformed content sent to parser | Code execution, privilege abuse, host DoS | No worker currently. Proposed restricted worker with no network, limited input/output and OS resource controls; pending review. |
| Worker IPC | Proposed | Worker can emit arbitrary/malformed/huge data | Coordinator crash, spoofed finding/status | Versioned schema, strict bounds, digest correlation, timeout; reject unknown fields/statuses. |
| Staging area / temporary input | Proposed | Copied bytes and lifecycle | Confidentiality, disk exhaustion, stale files, ACL error | Choose handle vs private stage only after review; unique per-job location, strict ACL and cleanup are design requirements. |
| Archive/nested parsing | Not present / prohibited for now | Compressed entries, recursion, expansion ratio | Decompression bomb, recursion and disk exhaustion | Do not implement before isolation approval; future explicit entry, expansion, depth, and total-output budgets. |

The register covers product-owned interfaces and trust transitions. OS/kernel and administrator compromise are excluded from this prototype threat model. No row implies the proposed control is implemented.
