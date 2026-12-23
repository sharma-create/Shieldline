# Windows Worker Enforcement and Verification Plan

**Status:** Design requirements only; no worker implementation or enforcement test has been added.

## Launch and containment order

1. Create a unique per-job AppContainer identity/profile with no network capabilities. Resolve required runtime files and explicit ACLs before launch. Grant worker identity read-only access to the staged input and required runtime files only.
2. Create an unnamed or uniquely named Job Object. Configure limits before process assignment: active process count 1; breakaway disabled; kill-on-job-close; per-process/job memory; per-job user-mode CPU time; and completion/limit monitoring.
3. Prepare `STARTUPINFOEX` with `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`. Set handle inheritance false. If handles are needed, explicitly list only the stage read handle and IPC endpoints with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`. Pass a minimal environment and non-sensitive working directory.
4. Start suspended with `CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT`. Assign to the configured job while suspended. Inspect effective token/AppContainer identity and job membership. If any operation fails, terminate the suspended process and return incomplete. Never resume outside the job and never retry unrestricted.
5. Resume only after the coordinator confirms stage digest/ACL, worker identity, job membership, and IPC setup. An independent wall-clock watchdog terminates the whole job. On completion or failure, wait for process/job exit, close stage and IPC handles, verify no child remains, and delete the stage.

`JOB_OBJECT_LIMIT_ACTIVE_PROCESS=1` and absence of breakaway flags are intended to prevent descendants from escaping the job. The implementation must verify actual behavior on supported builds, including behavior when the parent is itself in a job. Job user-time limits and memory limits are distinct from a hard CPU scheduling quota; coordinator wall timeout is required. Do not label this a complete sandbox.

## Required test matrix

| Test | Method | Pass condition |
|---|---|---|
| AppContainer identity | Inspect worker token and AppContainer SID/capabilities at entry | Expected dedicated identity; no network capabilities; no inherited elevated identity |
| No network | Attempt DNS resolution, loopback TCP/UDP, and external TCP/UDP | Requests fail at OS boundary; no data leaves the host |
| Host file read denial | Attempt unrelated user file, profile secret, source original path, DB, and decision-log reads | Access denied; only stage and explicitly required runtime resources readable |
| Host write denial | Attempt source/stage mutation, DB/log write, installation/profile write, and arbitrary temp write | All denied except any explicitly approved isolated scratch; stage remains byte-identical |
| Job assignment ordering | Instrument worker entry and coordinator launch sequence | Worker entry occurs only after job assignment and policy verification |
| Child/process escape | Attempt child process creation, breakaway, and surviving child after parent termination | Child creation blocked by process cap or child remains in job and is killed; no orphan survives |
| Memory/CPU limits | Allocate over memory cap; run CPU loop past job budget | Job limit is observed/enforced; coordinator reports incomplete/failed and reaps process |
| Wall deadline | Stall worker beyond 30 seconds | Coordinator terminates entire job, closes handles, and reports incomplete |
| Setup failure | Deny AppContainer/profile, Job Object, ACL, or assignment operation | Worker does not execute; status is incomplete; no unrestricted fallback |
| Teardown/cleanup | Crash, forced termination, IPC closure, and simulated delete failure | Process exits; handles close; stage deleted or cleanup failure reported; no new job starts if cleanup is uncertain |

## Stage identity test matrix

- Replace/rename the source path after coordinator open: opened handle still supplies original object; worker sees only stage.
- Replace parent directory or final path before coordinator open: behavior follows safe-open policy and cannot claim identity if open is ambiguous.
- Modify source through a hardlink during copy: metadata change or read error returns incomplete; if undetected, worker still hashes the exact stage and coordinator requires equality. Document that this does not prove a point-in-time source snapshot.
- Mutate source after stage writer closes: worker digest and bytes remain equal to coordinator stage digest; source mutation has no effect.
- Alter stage before/during worker read: worker digest/count mismatch returns failed/incomplete and findings are discarded.
- Force short read, oversized source, and disk-full staging: no worker starts with partial input; status is incomplete.

## Platform gate

Run the full matrix for each supported Windows edition/build and supported filesystem. Record unavailable APIs, enforcement differences, access-denial results, and exact resource limit events. If a target cannot meet a required control, disable parser execution on that target and report incomplete; do not weaken the boundary.
