# Security Data Flow Diagram

**Legend:** Solid edges/components are current Phase 2 behavior. Dashed edges are a proposed Milestone 2 design only and do not exist in the implementation.

```mermaid
flowchart LR
  O[Operator] -->|CLI arguments| C[EndpointGuard CLI / coordinator]
  CFG[(Local configuration)] -->|policy and limits| C
  FS[(Host file system: untrusted names, metadata, bytes)] -->|enumerated paths / opened bytes| C
  C --> H[Hash and lightweight current checks]
  H -->|current result| F[Finding model]
  F --> DB[(SQLite evidence store)]
  F --> LOG[(Append-only decision log / hash chain)]
  C --> OUT[Console result]
  DB --> OUT
  LOG --> OUT
  C -.->|bounded read-only input + digest| W[Proposed restricted parser worker]
  W -.->|bounded typed response + digest| C
  W -.->|no network; no arbitrary host path| X[Restricted OS boundary]
```

## Current flow notes

1. The operator controls invocation and local configuration.
2. The host file system supplies attacker-controlled path names, metadata, and bytes. Traversal and file checks execute in the current process.
3. Current hashing/lightweight checks produce findings; evidence is stored locally in SQLite and the decision log. The console reports status.
4. Existing file-size/hash/time controls are application checks. There is no isolated parser process, OS memory cap, or scan-wide traversal budget.

## Proposed flow notes (not implemented)

The coordinator should resolve/open an input and calculate a digest, then give a worker only a bounded read-only input channel. Worker response should be versioned, schema-validated, size-limited, and bound to the input digest. The worker must not choose paths, write evidence, or make remediation decisions. Worker timeout/crash/malformed output yields `incomplete` or `failed`, never a clean result. Data staging, ACLs, and cleanup need an approved design.
