# Validating Phase 2 on Windows

Nothing in this project has been executed on Windows by its authors. Run these in PowerShell
(Python 3.10+; use an ordinary, NON-admin user for the permission tests):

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
