# Windows Validation — Completed for the Available Configuration

Windows validation has been completed for the one available configuration documented below. The
following historical procedure is retained for repeat validation on additional targets (Python 3.10+;
use an ordinary, NON-admin user for permission tests):

```powershell
python -m venv .venv ; .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m unittest discover -s tests -t . -v        # or: pytest
python -X dev -W error -m unittest discover -s tests -t .
```
Expected: all tests pass; tests that need POSIX features (FIFOs, `O_NOFOLLOW`, `chmod`) are SKIPPED with a
reason. Any FAILURE on Windows is a real finding: please report it rather than editing the test.
In particular watch `ConcurrencyTests.test_decision_log_concurrent_appends_keep_chain_valid` (exercises the
untested `msvcrt` lock path) and the SQLite concurrency tests.

## Manual checks (create the cases, then run `endpointguard identify <path>`)
```powershell
mkdir t ; cd t
"hello" | Out-File a.txt -Encoding ascii
cmd /c mklink link.txt a.txt                 # symlink (needs admin or Developer Mode)
mkdir real ; "x" | Out-File real\b.txt -Encoding ascii
cmd /c mklink /J junc real                   # junction
cmd /c "echo hidden > a.txt:stream"          # alternate data stream
cd .. ; endpointguard identify t -r ; echo $LASTEXITCODE
endpointguard identify "t\a.txt:stream" ; endpointguard identify NUL
```
Expected (unverified): `link.txt` and `junc` SKIPPED, the junction NOT descended into, `a.txt` COMPLETE,
the ADS path and `NUL` SKIPPED, exit code 3. Record the actual results.

## Linux reproduction (what was run for this report)
```bash
pip install -e ".[dev]"   # or: export PYTHONPATH=$PWD/src
python -m unittest discover -s tests -t . -v
python -X dev -W error -m unittest discover -s tests -t .
```
Run once as root and once as an unprivileged user (two permission tests are skipped for root).

## Completed Windows results (Codex review correction, 2026-12-23)

The OS identity was checked with the `winver` dialog, PowerShell `Get-ComputerInfo`, and `systeminfo`:

- `winver`: **Windows 11 Home Single Language, Version 26H2 (OS Build 26300.10251)**.
- `Get-ComputerInfo`: `OsName = Microsoft Windows 11 Home Single Language`, `OsVersion = 10.0.26300`, `OsBuildNumber = 26300`, `WindowsEditionId = CoreSingleLanguage`.
- `systeminfo`: `Microsoft Windows 11 Home Single Language`, `10.0.26300`, build 26300.
- Environment: Python 3.13.5, standard non-administrator account.
- `Get-ComputerInfo.WindowsProductName` and `HKLM\...\CurrentVersion\ProductName` returned the stale label `Windows 10 Home Single Language`; this conflicts with `winver`, `Get-ComputerInfo.OsName`, and `systeminfo`. The report uses the mutually consistent Windows 11 identity and records the stale field rather than relying on it.
- **Release channel:** Microsoft lists build 26300.10251 as a Windows 11 26H2 **General Availability Channel** update. The local Windows Insider `UI\Selection` and `Account` keys are absent, and the `Applicability` values are empty; no local Insider enrollment was found. See [Microsoft's Windows 11 release information](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information).

After the test-only default-home fixture correction and SQLite WAL initialization fix:

- `python -m pytest -q -rs`: **139 passed, 10 skipped, 1,109 subtests passed**.
- `python -X dev -W error -m unittest discover -s tests -t .`: **Ran 149 tests; OK (skipped=10)**.

These runners execute the same test modules and test methods. Pytest reports 139 passing test items plus 10 skipped items; unittest reports 149 discovered test methods, including the 10 skipped methods. The 1,109 `subTest` cases are reported separately by pytest and are nested case variations inside those methods, not an extra 1,109 top-level tests. The two summary counts are therefore consistent, not different coverage totals.

### SQLite initialization lock investigation

Before the fix, the concurrency test failed in **8/8** sandbox runs and **3/8** equivalent host-temp runs. The traceback identified `PRAGMA journal_mode=WAL` during concurrent store initialization. Constructors raced to switch a new database from its default journal mode into WAL; `sqlite3.connect(timeout=30)` did not stop the pragma from returning `database is locked` immediately. This was a reproducible initialization race, not merely a sandbox artifact.

`EvidenceStore` now checks the persisted journal mode first and skips the transition when the database is already in WAL mode. Concurrent first-time transitions retry transient busy/locked outcomes with exponential backoff capped at 100 ms and a 30-second deadline. Other SQLite errors still fail immediately; failure to establish WAL before the deadline raises `EvidenceError` and does not fall back to a different journal mode.

After the fix, the synchronized thread and process regression tests pass. **100/100 host stress rounds** each opened a new DB through 8 simultaneous connections, wrote 8 findings with unique IDs, and verified WAL mode plus `PRAGMA integrity_check = ok`. **10/10 process stress rounds** each started 4 synchronized processes against a fresh DB and verified unique IDs, persisted findings, and database integrity. The full suites passed with the totals above. The concurrent decision-log test also passed and verified 90 records in a valid hash chain.

### Manual platform checks and coverage gaps

As the non-admin user, checks with harmless text files found:

| Case | Result |
|---|---|
| Ordinary file | `complete` |
| NTFS junction | `skipped` as `reparse_point_not_followed`; scanner did not descend into the junction |
| Symbolic link | Not tested manually: creation returned “Administrator privilege required”; tests skip this case because the account lacks the required privilege/Developer Mode |
| ADS path | Explicit stream path reported `skipped` with `alternate_data_stream_path_rejected` (exit 3) |
| Reserved device `NUL` | `skipped` with `reserved_device_name` (exit 3) |
| 358-character path | `complete` |
| Bidi override filename | Produced `file_detector.bidi_override_in_filename` evidence |
| OneDrive Files On-Demand placeholder | Not available on this host |

The 10 skipped test cases remain explicit: POSIX FIFO, `/proc`, chmod, and `O_NOFOLLOW` cases; symlink creation without privilege/Developer Mode; and control characters invalid in Windows filenames. This single Windows 11 configuration does not establish support for Windows 10 or other Windows 11 editions/builds.

### Support matrix

| Platform/configuration | Status | Evidence / gaps |
|---|---|---|
| Windows 11 Home Single Language 26H2 build 26300.10251, General Availability Channel, Python 3.13.5, non-admin | Partially validated | Full test suites pass; WAL race fixed and stress-tested. Junction, ADS, NUL, long path, and bidi-name checks performed. Symlink and OneDrive placeholder unavailable. |
| Windows 10 editions/builds | Not validated | Earlier report incorrectly labeled this host Windows 10; no Windows 10 run has been performed. |
| Other Windows 11 editions/builds | Not validated | No run on those configurations. |
| Linux | Prior result only | Handoff reports 142 passed and 2 skipped; not rerun here. |

Do not claim general Windows support. Re-run on the product-owner-selected Windows versions, and repeat symlink and OneDrive checks if those environments are in scope.
