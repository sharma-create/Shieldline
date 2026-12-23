# Milestone 1 Review-Correction Report

**Date:** 2026-12-23  
**Milestone status:** Windows validation is documented for the one available configuration. A reproducible SQLite initialization race remains open; this report does not claim complete Windows support.

## Verified operating system

The previous report incorrectly called this host Windows 10. The OS was rechecked with the `winver` dialog, `Get-ComputerInfo`, and `systeminfo`:

- `winver`: **Windows 11 Home Single Language, Version 26H2 (OS Build 26300.10251)**.
- `Get-ComputerInfo`: `OsName = Microsoft Windows 11 Home Single Language`, `OsVersion = 10.0.26300`, `OsBuildNumber = 26300`, `WindowsEditionId = CoreSingleLanguage`.
- `systeminfo` reports Windows 11 Home Single Language, build 26300.
- `Get-ComputerInfo.WindowsProductName` and the registry `ProductName` still say “Windows 10 Home Single Language.” These conflict with the `winver` dialog, `Get-ComputerInfo.OsName`, and `systeminfo`, so they were treated as stale labels.
- Python 3.13.5; standard non-administrator account.

## Test results and runner counts

- `python -m pytest -q -rs`: **134 passed, 10 skipped, 1,109 subtests passed**.
- `python -X dev -W error -m unittest discover -s tests -t .`: **144 tests ran, OK, 10 skipped**.

The runners execute the same test modules and methods. Pytest's summary divides the 144 top-level test items into 134 passed and 10 skipped. Unittest reports 144 discovered methods, of which 10 were skipped. The 1,109 `subTest` cases are nested variations within test methods and are reported separately by pytest. These counts are consistent; they do not indicate different top-level coverage.

One test-only portability issue was corrected: the default-config test now preserves an explicit home directory while clearing configuration overrides. No production implementation code was changed.

## SQLite locking investigation

The eight-thread separate-connection initialization test failed in **8 of 8** repeated sandbox runs and **3 of 8** repeated host-temp runs. The exception traceback points to `PRAGMA journal_mode=WAL` in `EvidenceStore.__init__`, where concurrent connections initialize the same new database. The likely cause is a race while switching the database into WAL mode; the configured connection timeout does not prevent the pragma from immediately returning `database is locked` in these runs.

This is a reproducible initialization race, not only a sandbox artifact. The full suite passed in two later host runs, so the failure is intermittent. The production code is unchanged in this correction. Track the race as an outstanding risk; a separate fix should serialize initialization or add a bounded retry around the WAL transition and include a regression test.

## Windows filesystem results

- NTFS junction: skipped as a reparse point and not traversed.
- ADS path: skipped with `alternate_data_stream_path_rejected` (exit code 3).
- Reserved device `NUL`: skipped with `reserved_device_name` (exit code 3).
- 358-character path: complete.
- Bidi override filename: produced `file_detector.bidi_override_in_filename` evidence.
- Symbolic link: not manually tested because creation required administrator privilege or Developer Mode, unavailable in this account.
- OneDrive Files On-Demand placeholder: unavailable on this host.
- The 10 skipped automated cases include POSIX FIFO, `/proc`, chmod and `O_NOFOLLOW` coverage; symlink creation without required privilege/Developer Mode; and Windows-invalid control-character filenames.

See [windows_validation.md](windows_validation.md) for the full support matrix and command record.

## Outstanding risks

1. **SQLite WAL initialization race:** concurrent first-time connections can fail with `database is locked`; it reproduced on host storage as well as in the sandbox.
2. **Symlink handling:** no real Windows symlink was tested on this account.
3. **OneDrive reparse placeholders:** Files On-Demand placeholder behavior remains unverified.
4. **Platform coverage:** only Windows 11 Home Single Language 26H2 build 26300.10251 was tested. Windows 10 and other Windows 11 configurations remain untested.
5. **POSIX cases:** 10 platform-dependent cases are skipped on Windows, with reasons listed in the validation plan.
6. **Product scope:** EndpointGuard remains a read-only research prototype with no malware detection engine, runtime monitoring, validated risk scoring, or quarantine.

## Comparison with deployed antivirus products

EndpointGuard currently records static observations when someone runs the CLI. Microsoft Defender documents continuous scanning, cloud-delivered protection, automatic protection updates, and quarantine/remediation workflows. Bitdefender describes continuous scanning of accessed files and email. EndpointGuard does not currently provide comparable active protection or response capabilities. ([Microsoft Defender overview](https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-antivirus/), [Microsoft cloud protection](https://learn.microsoft.com/en-us/windows/security/threat-protection/microsoft-defender-antivirus/utilize-microsoft-cloud-protection-microsoft-defender-antivirus), [Microsoft remediation](https://learn.microsoft.com/defender-endpoint/defender-endpoint-false-positives-negatives), [Bitdefender support](https://www.bitdefender.com/consumer/support/answer/13450/))

## Git traceability

The original hardened Phase 2 snapshot is preserved as the first commit, `2c77d3a` (`baseline: import hardened phase 2 snapshot`). The OS correction, test-only portability fix, and updated reports are committed separately. The outer `Antivirus.zip` was not changed or committed.

## Next step

Milestone 2 has not started. The SQLite race needs a separate reviewed fix; this correction only documents its cause and limitation. Keep all future detection and response work out of scope until its planned milestones.
