# ADR 0001: Phase 1 foundations

Status: accepted (pending user review). Date: 2026-10-08.

## Decisions
1. **Stdlib + PyYAML only in core.** Schemas are frozen dataclasses with explicit
   validation (`SchemaError`), not pydantic. Rationale: smaller attack surface for a
   security tool, no build dependencies. Trade-off: more hand-written validation.
   FastAPI (Phase 11) brings pydantic anyway; schemas can be mirrored at the API edge.
2. **Immutable records.** Finding/Event/Decision are frozen: evidence cannot be
   mutated after creation.
3. **Evidence IDs (`EV-000001`)** are mandatory on Finding/Event; Decisions list the
   IDs they rely on. Phase 9's explanation validator depends on this.
4. **Decision policy lives only in `thresholds.yaml`**, validated at load
   (contiguous ascending bands ending at 100; every level mapped to an action).
   Bad policy raises `ConfigError`; it never falls back silently.
   Only CRITICAL maps to QUARANTINE by default. All values are PROVISIONAL.
5. **Hash-chained decision log** (JSONL) for tamper-evidence. It is NOT tamper-proof:
   an attacker who can rewrite the file can rebuild the chain. Anchoring the head
   hash externally is a possible later improvement.
6. **`core/log` instead of `core/logging`** to avoid confusion with the stdlib module.
   `core/models` -> `core/schemas` as agreed in Phase 0.
7. **Test runner:** tests use `unittest` style so they run under both `unittest` and `pytest`.

## Known limitations
- Evidence ID counter is in-memory; Phase 2+ must persist it (SQLite) to avoid
  collisions across restarts.
- `DecisionLog.append` re-reads the file to find the last hash (O(n)); fine for the
  prototype, cache the head hash if profiling shows it matters.
- No file-locking for multiple writer processes.
- Not yet run on Windows; path handling uses `pathlib` throughout so it should work.
