# EndpointGuard (research prototype)

Layered, explainable Windows endpoint-defense prototype: pre-execution file
analysis (Gatekeeper) + runtime behavior monitoring (Watchdog) + correlation +
risk scoring + evidence-grounded explanations.

**Status: Phase 2 (file identification, hashing, evidence) implemented and security-hardened; see `docs/adr/0003-phase2-security-hardening.md`.** No risk scoring or malware detection exists yet. Windows behavior is untested (`docs/windows_validation.md`).
This is a research project, not a replacement for commercial antivirus.

## Quick start
    pip install -e ".[dev]"
    pytest                      # or: PYTHONPATH=src python -m unittest discover -s tests -t .
    endpointguard version
    endpointguard show-config
    endpointguard classify 85   # -> CRITICAL -> QUARANTINE (policy 0.1-provisional)

    endpointguard identify path/to/file_or_dir [-r] [--db evidence.db]

`identify` is read-only: it hashes and identifies content, reports claimed-vs-actual
type mismatches and filename tricks, and emits evidence findings. It never executes files,
never follows symlinks, and never calls a file "safe". Each file gets a `status`
(complete / complete_limited / incomplete / unstable / skipped / failed).
Exit codes: 0 ok, 1 a file FAILED, 2 usage/config error, 3 coverage gap (incomplete/unstable/skipped), 4 evidence-DB failure.

## Configuration
Packaged defaults, overridable via `ENDPOINTGUARD_CONFIG` (YAML), `ENDPOINTGUARD_THRESHOLDS`
(full policy replacement) and `ENDPOINTGUARD_DATA_DIR`. See `configs/*.example.yaml`.

## Safety
Never store or execute malware samples in this repo or on the host.
Use isolated VMs with snapshots. `data/` is gitignored.

## Layout
See `docs/adr/` for decisions. Phase roadmap is in the project master prompt.
