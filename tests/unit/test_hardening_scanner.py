"""Adversarial scanner tests. Race tests are made deterministic by hooking os.lstat /
hash_stream. Platform-dependent tests are skipped with an explicit reason, not faked."""
import contextlib, dataclasses, errno, hashlib, io, json, os, signal, stat, tempfile, unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from endpointguard.cli import main
from endpointguard.core.config import ConfigError, load_config
from endpointguard.evidence import EvidenceIdGenerator
from endpointguard.gatekeeper import scanner
from endpointguard.gatekeeper.hashing import FileHashes
from endpointguard.gatekeeper.scanner import FileReport, ScanStatus, iter_files, scan_file
from tests.fixtures import builders as b

IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
HAS_NOFOLLOW = hasattr(os, "O_NOFOLLOW")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.d = Path(self.tmp.name)
        self.cfg = load_config(); self.ids = EvidenceIdGenerator()

    def tearDown(self):
        self.tmp.cleanup()

    def w(self, name, data):
        p = self.d / name; p.write_bytes(data); return p

    def scan(self, p, cfg=None):
        return scan_file(p, cfg or self.cfg, self.ids)

    def with_cfg(self, **kw):
        return dataclasses.replace(self.cfg, **kw)

    def sources(self, rep):
        return {f.source for f in rep.findings}

    def swap_after_lstat(self, target, action):
        real, done = os.lstat, []
        def hook(p, *a, **k):
            r = real(p, *a, **k)
            if str(p) == str(target) and not done:
                done.append(1); action()
            return r
        return mock.patch("os.lstat", hook)


class StatusTests(Base):
    def test_default_status_is_pessimistic(self):
        self.assertIs(FileReport("p", "n").status, ScanStatus.FAILED)

    def test_clean_scan_is_complete_with_full_hash(self):
        r = self.scan(self.w("a.exe", b.make_pe()))
        self.assertEqual((r.status, r.hash_complete, r.stable), (ScanStatus.COMPLETE, True, True))

    def test_unrecognized_binary_is_limited_not_complete(self):
        r = self.scan(self.w("x.bin", bytes(range(256)) * 4))
        self.assertEqual(r.status, ScanStatus.COMPLETE_LIMITED); self.assertIn("unrecognized_format", r.limitations)

    def test_uninspected_archive_is_limited(self):
        r = self.scan(self.w("a.zip", b"PK\x03\x04" + b"\0" * 40))
        self.assertEqual(r.status, ScanStatus.COMPLETE_LIMITED)
        self.assertTrue(any(l.startswith("archive_not_inspected") for l in r.limitations))
        self.assertIn("scanner.limitations", self.sources(r))

    def test_malformed_pe_is_complete_but_has_evidence(self):
        r = self.scan(self.w("a.exe", b.make_pe(nsec_field=96)))
        self.assertIn("file_detector.malformed_pe", self.sources(r))

    def test_pe_structure_anomaly_finding(self):
        r = self.scan(self.w("a.exe", b.make_pe(section_raw_oob=True)))
        self.assertIn("file_detector.pe_structure_anomaly", self.sources(r))


class LimitTests(Base):
    def test_oversize_for_analysis_still_hashes_correctly_and_skips_archive_parsing(self):
        data = b.make_zip({"a.txt": b"x"}); p = self.w("big.zip", data)
        cfg = self.with_cfg(max_file_size_mb=0)
        with mock.patch("zipfile.ZipFile", side_effect=AssertionError("must not parse")):
            r = self.scan(p, cfg)
        self.assertEqual(r.hashes.sha256, hashlib.sha256(data).hexdigest())
        self.assertEqual(r.status, ScanStatus.COMPLETE_LIMITED)
        self.assertTrue(r.oversize); self.assertIn("content_analysis_limited_oversize", r.limitations)
        self.assertLessEqual({"scanner.oversize", "scanner.limitations"}, self.sources(r))

    def test_hash_limit_is_distinct_and_yields_incomplete_without_identity(self):
        r = self.scan(self.w("a.bin", b"abc"), self.with_cfg(max_file_size_mb=0, max_hash_size_mb=0))
        self.assertEqual((r.status, r.incomplete_reason), (ScanStatus.INCOMPLETE, "exceeds_hash_limit"))
        self.assertIsNone(r.hashes); self.assertIsNone(r.entity); self.assertEqual(r.findings, [])

    def test_empty_file_never_exceeds_limits(self):
        r = self.scan(self.w("e.bin", b""), self.with_cfg(max_file_size_mb=0, max_hash_size_mb=0))
        self.assertEqual(r.status, ScanStatus.COMPLETE)

    def test_timeout_is_enforced_and_reported_incomplete(self):
        calls = [0]
        def clock():
            calls[0] += 1
            return 0.0 if calls[0] == 1 else 1e9
        with mock.patch("time.monotonic", clock):
            r = self.scan(self.w("a.bin", b"abc"))
        self.assertEqual((r.status, r.incomplete_reason, r.hashes), (ScanStatus.INCOMPLETE, "timeout", None))

    def test_config_validation(self):
        for text in ("scanner:\n  analysis_timeout_s: 0\n", "scanner:\n  max_file_size_mb: -1\n",
                     "scanner:\n  max_hash_size_mb: 1\n  max_file_size_mb: 5\n"):
            with self.subTest(text), self.assertRaises(ConfigError):
                load_config(str(self.w("c.yaml", text.encode())))
            (self.d / "c.yaml").unlink()


class RaceAndSymlinkTests(Base):
    @unittest.skipUnless(HAS_NOFOLLOW, "platform lacks O_NOFOLLOW (Windows): see ADR 0003 for the weaker guarantee")
    def test_symlink_swapped_in_after_lstat_is_not_followed(self):
        secret = self.w("secret.txt", b"TOP SECRET"); target = self.w("a.txt", b"hello")
        def action():
            target.unlink(); os.symlink(secret, target)
        with self.swap_after_lstat(target, action):
            r = self.scan(target)
        self.assertEqual((r.status, r.skipped_reason), (ScanStatus.SKIPPED, "symlink_not_followed"))
        self.assertIsNone(r.hashes)

    def test_file_replaced_by_other_regular_file_is_flagged_unstable(self):
        target = self.w("a.txt", b"original"); other = self.w("other.txt", b"replacement")
        with self.swap_after_lstat(target, lambda: os.replace(other, target)):
            r = self.scan(target)
        self.assertEqual(r.status, ScanStatus.UNSTABLE)
        self.assertIn("path_identity_changed_between_check_and_open", r.limitations)
        self.assertIn("scanner.unstable_file", self.sources(r))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX FIFOs unavailable")
    def test_fifo_is_skipped_and_never_blocks(self):
        fifo = self.d / "pipe"; os.mkfifo(fifo)
        signal.alarm(10)
        try:
            r = self.scan(fifo)
            self.assertEqual(r.skipped_reason, "not_a_regular_file")
            target = self.w("t.txt", b"x")
            def action():
                target.unlink(); os.mkfifo(target)
            with self.swap_after_lstat(target, action):
                r2 = self.scan(target)          # race: regular file -> FIFO; open() must not hang
            self.assertEqual(r2.status, ScanStatus.SKIPPED)
        finally:
            signal.alarm(0)

    @unittest.skipUnless(hasattr(os, "symlink"), "symlinks unavailable")
    def test_symlink_and_dangling_symlink_skipped(self):
        t = self.w("t.exe", b.make_pe())
        try:
            os.symlink(t, self.d / "l.exe"); os.symlink(self.d / "nope", self.d / "dangling")
        except (OSError, NotImplementedError):
            self.skipTest("cannot create symlinks (Windows needs privilege/dev mode)")
        for n in ("l.exe", "dangling"):
            self.assertEqual(self.scan(self.d / n).skipped_reason, "symlink_not_followed")

    def test_reparse_point_is_rejected_from_lstat_attributes(self):
        # Simulated: real reparse points exist only on NTFS. Verifies the attribute logic, not NTFS itself.
        fake = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_ino=1, st_dev=1, st_size=3,
                               st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        with mock.patch("os.lstat", return_value=fake):
            self.assertEqual(self.scan(self.d / "j.bin").skipped_reason, "reparse_point_not_followed")

    def test_windows_ads_and_device_names_rejected_without_touching_filesystem(self):
        with mock.patch.object(scanner, "_IS_WINDOWS", True), mock.patch("os.lstat", side_effect=AssertionError):
            for n, why in [("a.txt:hidden", "alternate_data_stream_path_rejected"), ("NUL.txt", "reserved_device_name"),
                           ("con", "reserved_device_name"), ("COM1", "reserved_device_name")]:
                with self.subTest(n):
                    self.assertEqual(self.scan(self.d / n).skipped_reason, why)

    def test_linked_directory_is_reported_and_not_descended(self):
        (self.d / "sub").mkdir(); (self.d / "sub" / "b.txt").write_bytes(b"b")
        try:
            os.symlink(self.d / "sub", self.d / "linkdir")
        except (OSError, NotImplementedError):
            self.skipTest("cannot create symlinks")
        names = [p.name for p in iter_files(self.d, recursive=True)]
        self.assertEqual(names.count("b.txt"), 1); self.assertIn("linkdir", names)
        self.assertEqual(self.scan(self.d / "linkdir").skipped_reason, "symlink_not_followed")


class ModificationDuringScanTests(Base):
    def run_with_mutation(self, name, data, mutate):
        p = self.w(name, data); real = scanner.hash_stream
        def wrapped(fh, *a, **k):
            h = real(fh, *a, **k); mutate(p); return h
        with mock.patch.object(scanner, "hash_stream", wrapped):
            return self.scan(p)

    def test_append_during_scan(self):
        r = self.run_with_mutation("a.bin", b"original", lambda p: p.write_bytes(b"original+appended"))
        self.assertEqual((r.status, r.stable), (ScanStatus.UNSTABLE, False))
        self.assertIn("scanner.unstable_file", self.sources(r))

    def test_truncate_during_scan(self):
        r = self.run_with_mutation("a.bin", b"original", lambda p: p.write_bytes(b"x"))
        self.assertEqual(r.status, ScanStatus.UNSTABLE)

    def test_same_size_rewrite_with_new_mtime(self):
        def mutate(p):
            p.write_bytes(b"ORIGINAL"); os.utime(p, ns=(10**9, 10**9))
        self.assertEqual(self.run_with_mutation("a.bin", b"original", mutate).status, ScanStatus.UNSTABLE)

    def test_short_read_is_not_reported_as_complete_hash(self):
        p = self.w("a.bin", b"0123456789")
        short = FileHashes("0" * 64, "0" * 40, "0" * 32, 4)
        with mock.patch.object(scanner, "hash_stream", return_value=short):
            r = self.scan(p)
        self.assertEqual((r.hash_complete, r.status), (False, ScanStatus.UNSTABLE))


class ErrorHandlingTests(Base):
    def test_permission_denied_is_failed_not_clean(self):
        p = self.w("a.txt", b"x")
        with mock.patch("os.open", side_effect=PermissionError(errno.EACCES, "Permission denied")):
            r = self.scan(p)
        self.assertEqual(r.status, ScanStatus.FAILED); self.assertIn("cannot open", r.error); self.assertEqual(r.findings, [])

    @unittest.skipIf(IS_ROOT or os.name == "nt", "chmod-based unreadable file needs a non-root POSIX user")
    def test_real_unreadable_file(self):
        p = self.w("a.txt", b"x"); p.chmod(0)
        try:
            self.assertEqual(self.scan(p).status, ScanStatus.FAILED)
        finally:
            p.chmod(0o600)

    def test_interrupted_read_is_failed_with_no_hash(self):
        p = self.w("a.txt", b"x")
        with mock.patch.object(scanner, "hash_stream", side_effect=OSError(errno.EIO, "Input/output error")):
            r = self.scan(p)
        self.assertEqual(r.status, ScanStatus.FAILED); self.assertIsNone(r.hashes); self.assertEqual(r.findings, [])

    def test_unexpected_parser_exception_fails_visibly_and_keeps_hash_only(self):
        p = self.w("a.txt", b"x")
        with mock.patch.object(scanner, "detect_type", side_effect=RuntimeError("boom")):
            r = self.scan(p)
        self.assertEqual(r.status, ScanStatus.FAILED); self.assertTrue(r.error.startswith("internal_error:"))
        self.assertEqual(r.findings, []); self.assertIsNotNone(r.hashes)

    def test_file_descriptor_is_closed_on_failure(self):
        p = self.w("a.txt", b"x")
        before = len(os.listdir("/proc/self/fd")) if os.path.isdir("/proc/self/fd") else None
        for _ in range(50):
            with mock.patch.object(scanner, "detect_type", side_effect=RuntimeError("boom")):
                self.scan(p)
        if before is None:
            self.skipTest("/proc/self/fd unavailable")
        self.assertLessEqual(len(os.listdir("/proc/self/fd")), before + 2)

    def test_missing_path_is_failed(self):
        self.assertEqual(self.scan(self.d / "nope").status, ScanStatus.FAILED)

    def test_walk_errors_are_surfaced_not_dropped(self):
        errs = []
        with mock.patch("os.scandir", side_effect=PermissionError(errno.EACCES, "denied")):
            files = list(iter_files(self.d, recursive=True, on_error=errs.append))
        self.assertEqual(files, []); self.assertEqual(len(errs), 1)

    @unittest.skipIf(IS_ROOT or os.name == "nt", "needs non-root POSIX")
    def test_real_unreadable_directory_reported_by_cli(self):
        sub = self.d / "locked"; sub.mkdir(); (sub / "x").write_bytes(b"x"); sub.chmod(0)
        try:
            code, out = run_cli("identify", str(self.d), "-r")
        finally:
            sub.chmod(0o700)
        self.assertEqual(code, 1); self.assertTrue(any(r["status"] == "failed" for r in json.loads(out)))


class UnicodeFilenameTests(Base):
    def test_unicode_name_with_spoofed_content(self):
        r = self.scan(self.w("résumé_文档_😀.pdf", b.make_pe()))
        self.assertTrue(r.claim.mismatch); self.assertEqual(r.status, ScanStatus.COMPLETE)
        json.loads(json.dumps(r.to_dict()))

    def test_same_content_different_names_same_sha256(self):
        a = self.scan(self.w("one.bin", b"same")); c = self.scan(self.w("двa.bin", b"same"))
        self.assertEqual(a.hashes.sha256, c.hashes.sha256)

    def test_misleading_filename_characters_are_flagged(self):
        for name, flag in [("report\u202egpj.exe", "bidi_override_in_filename"), ("a\u200e.exe", "bidi_override_in_filename"),
                           ("a\u2066b.exe", "bidi_override_in_filename"), ("a\x1b[31m.txt", "control_characters_in_filename")]:
            with self.subTest(repr(name)):
                from endpointguard.gatekeeper.file_detector import assess_claim, detect_type
                info = detect_type(io.BytesIO(b"hello"), 5)
                self.assertIn(flag, assess_claim(name, info).flags)

    @unittest.skipIf(os.name == "nt", "control characters are not valid in Windows filenames")
    def test_json_output_never_contains_raw_control_or_bidi_characters(self):
        self.w("bad\x1b[31m\u202e.txt", b"x")
        code, out = run_cli("identify", str(self.d))
        self.assertTrue(all(c not in out for c in ("\x1b", "\u202e")))


def run_cli(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = main(list(argv))
    return code, out.getvalue()


class CliExitCodeTests(Base):
    def test_exit_codes(self):
        self.w("ok.exe", b.make_pe())
        self.assertEqual(run_cli("identify", str(self.d))[0], 0)
        self.assertEqual(run_cli("identify", str(self.d / "missing"))[0], 1)

    def test_incomplete_is_exit_3_never_0(self):
        self.w("a.bin", b"abc")
        cfg = self.w("c.yaml", b"scanner:\n  max_hash_size_mb: 0\n  max_file_size_mb: 0\n")
        code, out = run_cli("--config", str(cfg), "identify", str(self.d / "a.bin"))
        self.assertEqual((code, json.loads(out)[0]["status"]), (3, "incomplete"))

    @unittest.skipUnless(hasattr(os, "symlink"), "symlinks unavailable")
    def test_skipped_symlink_is_exit_3(self):
        t = self.w("t.txt", b"x")
        try:
            os.symlink(t, self.d / "l.txt")
        except (OSError, NotImplementedError):
            self.skipTest("cannot create symlinks")
        self.assertEqual(run_cli("identify", str(self.d / "l.txt"))[0], 3)

    def test_show_config_exposes_both_limits(self):
        cfg = json.loads(run_cli("show-config")[1])
        self.assertLessEqual({"max_file_size_mb", "max_hash_size_mb"}, set(cfg))


if __name__ == "__main__":
    unittest.main()
