# Resource Exhaustion Threat Analysis and Proposed Budget

**State:** Proposed initial interactive profile; no limits implemented for a worker. Values below are decision inputs for review and must be validated against representative benign files before parser implementation.

## Current behavior

Current defaults are `max_file_size_mb=256`, `max_hash_size_mb=1024`, and `analysis_timeout_s=30`. The 256 MiB content-analysis ceiling is the relevant current upper bound for worker input. The 30-second per-file deadline is an application-level budget spanning current hashing/analysis; it is not an OS-enforced parser CPU or memory limit. There is no worker memory boundary or scan-wide deadline/file-count budget. Archive extraction is absent.

## Proposed initial worker profile

| Resource | Proposed limit | Rationale and trade-off |
|---|---:|---|
| Input size per worker | 256 MiB | Reuses the existing content-analysis ceiling; larger files already do not receive full content analysis. Avoids silently changing the current supported input range. This is a byte ceiling, not a format-specific complexity guarantee. |
| Worker committed memory | 512 MiB per process and job | Two times the existing 256 MiB input ceiling provides bounded room for parser state and working buffers without permitting unbounded expansion. Archives are excluded. A format whose ordinary parse exceeds this profile is incomplete until measured evidence justifies a reviewed change. |
| CPU time | 25 seconds of worker user-mode time; 30-second coordinator wall deadline per file | Aligns with the existing 30-second per-file analysis budget while reserving roughly five seconds for startup, IPC, and teardown. Job Object time is not a hard wall clock, so the coordinator watchdog is authoritative for elapsed time. |
| Worker count | 1 active worker per scan; 1 worker process per file | Matches the current serial execution model and prevents attacker-controlled fan-out. No pool or parallel worker mode until throughput and aggregate-memory behavior are measured. |
| IPC response size | 1 MiB total per request, including framing | Bounds coordinator memory and output flood. Paired with at most 256 findings and bounded fields in the protocol below. Anything larger is rejected as incomplete, not truncated into a success. |
| Findings count | 256 per input file | Compact evidence should be summarized rather than allowing a single file to generate unbounded records. The bound pairs with the 1 MiB response ceiling (about 4 KiB average allowance per record including framing); excess findings produce explicit incomplete status. |
| Aggregate scan duration | 15 minutes per interactive scan | Proposed initial operator-facing ceiling: 30 seconds per file times 30 worst-case worker slots. This is a pilot assumption, not a throughput guarantee. On expiry, stop scheduling, terminate active work, and report partial/incomplete. Product owner may set a different operational target after representative runs. |
| Staging disk consumption | 256 MiB total per scan | One worker and one staged file at a time means the temporary input cannot exceed the existing per-file ceiling. No archive expansion or retained stage. Refuse a job if the configured staging volume cannot reserve/provide the needed capacity; do not spill to an uncontrolled location. |
| Whole-scan file count | 30 worker-eligible files per interactive scan | Derived from the 15-minute ceiling divided by the 30-second per-file upper bound. Files beyond the cap are not queued and make the scan partial/incomplete. Directory enumeration work itself also needs a separate bounded traversal policy before production claims. |

The memory, finding, scan, and file-count values are proposed conservative pilot ceilings rather than measured product requirements. Their rationale and failure behavior are explicit; validate using representative clean inputs and adversarial fixtures, then adjust only through reviewed evidence. `max_hash_size_mb=1024` remains a separate current hashing setting and does not increase worker input beyond 256 MiB.

## Failure rules

- A limit, timeout, cancellation, OOM, IPC flood, staging exhaustion, or cleanup failure stops the relevant work and reports failed/incomplete.
- Never silently truncate input, output, findings, or queued files and then report complete.
- Per-worker limits and scan-wide limits both apply. Worker count one makes aggregate memory/disk bounds simple; any concurrency increase must recalculate aggregate caps.
- Staging bytes are removed after worker termination. If cleanup cannot be confirmed, do not start another worker and surface the error.
- Numeric limits are policy values, not proof of parser safety. Format-specific complexity and nested structures still need review; archive extraction remains prohibited.

## Acceptance evidence

Exercise each ceiling at just below, exactly at, and above the limit. Record peak process/job memory, elapsed and CPU time, worker/process count, temporary disk bytes, response bytes, finding count, and scan status. Verify no worker continues after timeout, no stage remains after ordinary termination, no over-limit result is treated as clean, and existing Phase 2 results remain unchanged. Baseline performance measurements on representative Windows configurations are required before changing these proposed values.
