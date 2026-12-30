# Milestone 2 Foundation: Regression Resolution and Protocol Acceptance

**Scope:** Existing Phase 2 regression verification plus the isolated parser-worker message contract.  
**Decision:** Protocol contract acceptance criteria passed. This is not acceptance of staging, a worker process, Windows isolation, parser implementation, or Milestone 2 as a whole.

## Acceptance criteria and evidence

| Criterion | Result | Evidence |
|---|---|---|
| Protocol requests carry only bounded metadata, not paths or file bytes. | Pass | Request round-trip test asserts content/path are not present; decoder rejects unknown fields. |
| Protocol version, request ID, parser ID/version, digest, and size are validated. | Pass | Unit tests cover malformed IDs/digests, invalid parser identity/version, non-integer protocol versions, and input size boundaries. |
| `input_sha256` means the digest of the complete staged input; `bytes_consumed` separately means parser-consumed bytes. | Contract documented; worker behavior not implemented | The protocol field semantics are now explicit in ADR 0004. No worker exists to independently hash the complete stage yet. |
| Worker hashes the entire stage independently, even if the parser consumes only part. | Not implemented; required before process integration | Future worker must hash all `input_size` bytes independently of parser reads and return that digest. The coordinator must compare it to the full-stage digest. Current codec only validates response claims. |
| Complete responses bind to the exact request identity and expected full-stage digest and claim full parser consumption. | Pass at codec-contract level | Unit tests reject request/parser/digest mismatch, partial complete responses, and consumption beyond requested size. This does not prove a worker really read or parsed those bytes. |
| Partial parser consumption is explicit without weakening digest verification. | Pass at protocol-contract level; execution not implemented | Protocol v1 represents partial consumption as `status=incomplete`, non-null `reason_code`, and `bytes_consumed < input_size`. `input_sha256` must still match the complete staged-input digest. Non-complete responses cannot carry findings. |
| Non-complete response semantics are explicit and cannot silently produce findings. | Pass | Non-complete status requires a bounded reason code and rejects findings. Unknown status fails. |
| Untrusted response JSON is bounded and strict. | Pass | Tests cover oversized payloads, excessive nesting, duplicate keys, unknown fields, invalid UTF-8, non-finite values, and invalid controls. |
| Finding and response output are bounded. | Pass | Enforced 256 findings, 16 attributes per finding, 512-character attribute text, and 1 MiB complete response ceiling; tests exercise over-limit cases. |
| Existing regression suite passes on the host filesystem. | Pass | Host pytest and unittest results below; replacement-race test passes outside the sandbox. |
| No worker or parser is connected by this task. | Pass | Changes are limited to protocol code/tests and report/debt documentation. Existing scanner code is unchanged. |

## Regression resolution

The replacement-race test failed inside the sandbox because its `os.replace` operation ran against a virtual sandbox temp path and Windows returned a device-path error before scanner identity validation. Running the isolated test against the host filesystem passed. The complete suites also pass on the host filesystem. No scanner code or assertion was changed to hide the failure.

### Exact host verification environment and commands

All commands below were run from the repository root on the host, outside the sandbox, using the normal host temporary filesystem. Environment: Windows 11 Home Single Language 26H2, OS build 26300.10251; Python 3.13.5; standard non-administrator account. The elevated host-execution path was used so the race test did not target the sandbox's virtual temp path.

| Purpose | Exact command | Result |
|---|---|---|
| Isolated file-replacement regression | `python -m unittest tests.unit.test_hardening_scanner.RaceAndSymlinkTests.test_file_replaced_by_other_regular_file_is_flagged_unstable -v` | 1 test passed. |
| Full unittest suite | `python -m unittest discover -s tests -t .` | 161 tests ran; OK; 10 skipped. |
| Full pytest suite | `python -m pytest -q -rs` | 151 passed, 10 skipped, 1,127 subtests passed. |

The protocol-only tests are included in both full-suite totals; 12 protocol tests pass. The two runners report their top-level counts differently because pytest lists passing and skipped items separately, while unittest reports discovered methods including skips.

## Current test results

- `python -m pytest -q -rs`: **151 passed, 10 skipped, 1,127 subtests passed**.
- `python -m unittest discover -s tests -t .`: **161 tests ran, OK, 10 skipped**.
- The ten skips remain the documented Windows limitations: POSIX FIFO, `/proc`, `chmod`, `O_NOFOLLOW`, symlink permission/availability, and control characters invalid in Windows filenames.

## Protocol limitations

- Worker-reported digest and consumed-byte count are claims, not attestation. A compromised worker can lie.
- Parser ID/version are correlation fields, not process authentication.
- The codec has no transport, authentication, staging, OS isolation, or scan-status integration.
- No parser, malware detection, archive extraction, quarantine, or remediation exists in this scope.

## Gate outcome

**Protocol contract: accepted for future isolated integration.** Before connecting it to a process, separately implement and verify private staging, OS-protected local IPC, AppContainer/restricted identity, Job Object enforcement before resume, network and host-file access denials, teardown, and fail-closed scan-status mapping. Until those criteria pass, the protocol must remain disconnected. **Milestone 2 is not earned.**
