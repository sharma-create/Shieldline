# ADR 0004: Secure Parser Worker Architecture

- **Status:** Proposed — product-owner review required before implementation
- **Date:** 2026-12-23
- **Scope:** Future complex parsers; current Phase 2 lightweight checks remain unchanged.

## Context

Parsing attacker-controlled file bytes in the CLI process exposes the invoking user's authority and shares its memory/availability boundary. Existing per-file size/hash/time guards do not provide OS-enforced parser CPU or memory isolation. Adding complex parsers without a worker boundary would expand the impact of parser vulnerabilities and resource exhaustion.

## Proposed decision

Use a coordinator-owned, disposable worker per file as the initial design. The coordinator opens/identifies and hashes the exact bounded input, supplies read-only bytes through a reviewed handle or private staging mechanism, and retains authority over status and evidence. Worker candidate isolation is a restricted Windows AppContainer/token with no network capabilities plus Job Object limits. The worker returns a bounded, versioned, digest-bound response. Any setup, protocol, timeout, crash, resource, or correlation failure is incomplete/failed. No unrestricted fallback.

The input transport choice remains open pending prototype evidence: duplicated read-only handle versus private staged copy. Archive extraction and nested parsing are excluded. No parser is implemented by this ADR.

## Alternatives considered

- **In-process parser:** rejected for complex hostile formats because it shares coordinator privilege and process resource limits.
- **Persistent worker pool:** deferred. It may reduce startup cost but retains state across hostile inputs and makes cross-job contamination harder to reason about.
- **One process per file:** proposed first. It isolates state and teardown at the cost of startup overhead.
- **Private staged copy:** simple and bounded for a worker, but adds I/O, disk/ACL/cleanup risk and requires explicit source-to-copy identity semantics.
- **Handle-based input:** minimizes duplicate storage and can preserve object identity, but Windows handle passing/access semantics must be proven and constrained.
- **Container/VM-only isolation:** not selected as a baseline because availability, packaging, and deployment requirements are unknown; can be revisited if AppContainer plus job controls do not meet the threat model.

## Trade-offs and consequences

- Better containment requires platform-specific launch and access-control code and supported-build testing.
- Resource caps may reject legitimate large/complex files; rejected work must be reported as incomplete, never clean.
- Per-job limits need scan-wide aggregate budgets to avoid worker multiplication attacks.
- AppContainer and Job Objects provide useful OS primitives but are not a complete guarantee against kernel/OS compromise.
- Existing Phase 2 code and results remain the compatibility baseline; the worker must not change its behavior before approval and parity testing.

## Approval gate

Before implementation, product owner reviews the STRIDE model, DFD, attack surface, trust boundaries, resource budget policy, and acceptance criteria. After approval, implementation must prove isolation and failure semantics on each supported Windows target and keep the existing test suite green. Malware detection, quarantine, and automatic remediation remain outside this ADR.
