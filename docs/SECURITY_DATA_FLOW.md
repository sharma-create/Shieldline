# Security Data Flow Diagram

**Status:** Proposed worker and IPC elements are design-only. Solid edges show current flows; dashed edges show proposed flows. `TB` labels identify trust boundaries.

```mermaid
flowchart LR
  OP[Operator]
  CFG[(Local configuration)]
  subgraph TB1[TB1: invocation and policy]
    CO[Coordinator / CLI]
  end
  FS[(Untrusted host file system\npaths, metadata, source bytes)]
  subgraph TB2[TB2: untrusted file input]
    ST[(Private per-job staged byte snapshot\nproposed, max 256 MiB)]
  end
  subgraph TB3[TB3: restricted worker process boundary]
    W[Disposable parser worker\nAppContainer + Job Object proposed]
  end
  IPC[[Bounded IPC\nrequest ID + digest + response schema]]
  CUR[Current hash and lightweight checks]
  RES[Coordinator validates and combines statuses]
  EV[(SQLite evidence database)]
  DL[(Decision log / hash chain)]
  OUT[Operator output]

  OP -->|arguments / request| CO
  CFG -->|validated settings| CO
  FS -->|open by coordinator; read bytes| CO
  CO -->|current Phase 2 path| CUR
  CUR -->|current findings/status| RES
  CO -.->|copy bytes from opened source handle; hash exact staged bytes| ST
  ST -.->|read-only brokered input| W
  CO -.->|request ID, expected digest, bounded request| IPC
  W -.->|bounded typed response, worker digest| IPC
  IPC -.->|response bytes| RES
  RES -->|validated finding/status| EV
  RES -->|validated decision event| DL
  EV --> OUT
  DL --> OUT
  CO --> OUT
```

## Flow semantics

1. The coordinator receives untrusted paths and opens the source itself. Path lookup ends at this boundary; the worker is never allowed to resolve the user's original path. Current Phase 2 checks remain on their existing branch.
2. Proposed preferred transport is a private staged copy produced by reading the already-open source handle. The coordinator hashes the complete bytes written to staging, flushes/closes its write handle, then grants the worker read access to that per-job object. The worker independently hashes the entire staged input and returns that full-input digest. `bytes_consumed` is a separate parser-read count.
3. The coordinator accepts a complete parse result only if request/parser identity matches, the worker's full-stage digest equals the coordinator's full-stage digest, parser consumption meets protocol v1's complete condition, and response schema/size are valid. A digest mismatch or partial stage read is failed/incomplete. If the parser itself consumes only part of the fully hashed stage, return `incomplete` with a reason and the lower `bytes_consumed`; still verify the full-stage digest. It is not a clean result.
4. The coordinator alone writes evidence and decision records. The worker has no DB/log path, no write channel to those stores, no arbitrary output path, and no remediation interface.
5. Output distinguishes complete, incomplete, and failed analysis. A worker failure cannot silently disappear or become a clean outcome.

## Source mutation and identity limits

Opening the source once prevents later path replacement from redirecting the coordinator's read to a different path target. A rename/replacement of that path after open does not change the opened handle. Hardlinks refer to the same underlying file object; mutations through another link can still occur while bytes are copied. The staged byte sequence and its digest bind exactly what the worker parses, even if it is not a coherent point-in-time source snapshot.

The coordinator records file identity/size/last-write metadata before and after staging and treats observed changes, short reads, or read errors as incomplete. Metadata checks cannot prove that no in-place mutation occurred on every filesystem. If stronger source-snapshot semantics are required, use a supported filesystem snapshot or an approved exclusive/locking mechanism; do not claim that ordinary staging makes the source immutable. Worker digest mismatch always fails closed.
