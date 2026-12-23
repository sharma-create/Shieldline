# Technical Debt Register

Updated: 2026-12-23, Milestone 2 design review package.

| ID | Area | Status | Evidence / current handling | Remaining work |
|---|---|---|---|---|
| TD-001 | SQLite first-time WAL initialization | Fixed; monitor | `EvidenceStore` reads current journal mode and applies bounded retry with exponential backoff for transient `BUSY`/`LOCKED`. 100 host thread-stress rounds and 10 synchronized four-process rounds passed; database integrity was checked every round. | Revalidate on supported Windows configurations and storage types. Initialization fails closed after 30 seconds if WAL cannot be enabled. |
| TD-002 | Windows symlink/reparse behavior | Open | Junction handling was manually checked and skipped without traversal. Symlink creation was unavailable because privilege/Developer Mode was not enabled. | Run symlink swap and dangling-link cases in a permitted non-admin Developer Mode setup. |
| TD-003 | OneDrive Files On-Demand placeholders | Open | No placeholder was available on the validation host. | Test placeholder and reparse behavior if OneDrive is in the support scope. |
| TD-004 | Windows platform breadth | Open | Verified only on Windows 11 Home Single Language 26H2 build 26300.10251, General Availability Channel, Python 3.13.5. | Select supported Windows 10/11 editions and repeat the validation matrix on each. |
| TD-005 | POSIX-only scanner coverage | Open | Ten test cases skip on this Windows host for FIFO, `/proc`, chmod, `O_NOFOLLOW`, symlink privilege, or invalid Windows filename reasons. | Retain Linux CI coverage and keep every platform skip visible in reports. |
| TD-006 | Parser isolation and resource boundaries | Design proposed; implementation blocked on product-owner review | Parsing is bounded in-process; there is no OS sandbox or memory-limited parser worker. Proposed worker boundary and controls are documented in `SECURE_PARSING_ARCHITECTURE.md` and ADR 0004. | Obtain approval, prove Windows enforcement and failure behavior, then implement before adding complex parsers. |
| TD-007 | Filesystem race boundaries | Open | Final-component checks narrow races; parent directory swaps and hardlink swaps remain outside the current guarantee. | Threat-model and test these paths before broadening support claims. |
| TD-008 | Decision-log anchoring | Open | Hash chain detects interior edits but has no externally anchored head; complete rewrite or tail deletion can evade detection. | Decide whether an external checkpoint is warranted in the evidence milestone. |
| TD-009 | Whole-scan resource budgets | Open | Per-file size/hash/time guards exist, but no global file-count, total-byte, traversal-depth, or whole-scan deadline budget is defined. | Product decision and bounded traversal design before production-scale scanning. |
| TD-010 | Worker input staging and ACL lifecycle | Open | No worker or staging area exists. File identity can race across parent path components; staging adds disk I/O, cleanup, and ACL concerns. | Select and review handle-based input or private staged-copy design before implementation. |
| TD-011 | Evidence store and decision-log access control/retention | Open | Local evidence is not externally anchored; deployment ACL and retention policy are not defined by this prototype. | Define local-user threat assumptions, ACLs, retention, and recovery expectations. |

TD-001 is fixed in commit `ea13b6bd20af8262e15eaa99e48e07597b41c57d`, following the preserved baseline `2c77d3a`. Milestone 2 entries describe proposed design or open debt; none claims parser isolation is implemented.
