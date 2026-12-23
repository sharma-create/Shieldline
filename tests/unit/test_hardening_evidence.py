"""Evidence-store and decision-log hardening tests."""
import contextlib, io, json, os, sqlite3, subprocess, sys, tempfile, threading, time, unittest
from pathlib import Path
from unittest import mock

import endpointguard
from endpointguard.cli import main
from endpointguard.core.schemas import Action, Decision, Finding, RiskLevel
from endpointguard.evidence import (DecisionLog, DecisionLogError, EvidenceError, EvidenceIdGenerator,
                                    EvidenceStore)
from endpointguard.evidence import store as store_mod
from tests.fixtures import builders as b

SRC = str(Path(endpointguard.__file__).resolve().parent.parent)


def run_cli(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = main(list(argv))
    return code, out.getvalue()


class StoreBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.d = Path(self.tmp.name); self.db = self.d / "e.db"

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def mk(store, entity="file:sha256:ab", title="t"):
        return Finding(store.next_id(), entity, "t.src", "static", title, {"k": 1}, 5)


class WalModeTests(unittest.TestCase):
    @staticmethod
    def mode_cursor(value):
        cursor = mock.Mock()
        cursor.fetchone.return_value = (value,)
        return cursor

    def test_existing_wal_mode_is_not_reconfigured(self):
        conn = mock.Mock()
        conn.execute.return_value = self.mode_cursor("wal")
        store_mod._ensure_wal_mode(conn)
        conn.execute.assert_called_once_with("PRAGMA journal_mode")

    def test_transient_lock_retries_then_observes_other_initializer(self):
        conn = mock.Mock()
        conn.execute.side_effect = [
            self.mode_cursor("delete"),
            sqlite3.OperationalError("database is locked"),
            self.mode_cursor("wal"),
        ]
        with mock.patch.object(store_mod.time, "sleep") as sleep:
            store_mod._ensure_wal_mode(conn)
        self.assertEqual(conn.execute.call_count, 3)
        sleep.assert_called_once()

    def test_wal_retry_is_bounded(self):
        conn = mock.Mock()
        conn.execute.side_effect = [
            self.mode_cursor("delete"),
            sqlite3.OperationalError("database is locked"),
        ]
        with mock.patch.object(store_mod, "BUSY_TIMEOUT_S", 0):
            with self.assertRaisesRegex(sqlite3.OperationalError, "timed out enabling WAL"):
                store_mod._ensure_wal_mode(conn)
        self.assertEqual(conn.execute.call_count, 2)

    def test_non_lock_errors_are_not_retried(self):
        conn = mock.Mock()
        conn.execute.side_effect = [
            self.mode_cursor("delete"),
            sqlite3.OperationalError("disk I/O error"),
        ]
        with self.assertRaisesRegex(sqlite3.OperationalError, "disk I/O error"):
            store_mod._ensure_wal_mode(conn)
        self.assertEqual(conn.execute.call_count, 2)


class PersistenceTests(StoreBase):
    def test_records_survive_close_and_reopen(self):
        with EvidenceStore(self.db) as s:
            f = self.mk(s); s.add_finding(f)
        with EvidenceStore(self.db) as s:
            self.assertEqual(s.get_finding(f.id), f); self.assertEqual(s.count(), 1)

    def test_rescan_never_overwrites_earlier_evidence(self):
        with EvidenceStore(self.db) as s:
            first = self.mk(s, title="first"); s.add_finding(first)
            second = self.mk(s, title="second"); s.add_finding(second)
            self.assertEqual(s.get_finding(first.id).title, "first"); self.assertEqual(s.count(), 2)

    def test_batch_is_atomic(self):
        with EvidenceStore(self.db) as s:
            existing = self.mk(s); s.add_finding(existing)
            batch = [self.mk(s), self.mk(s), existing]       # last one duplicates an ID
            with self.assertRaises(EvidenceError):
                s.add_findings(batch)
            self.assertEqual(s.count(), 1)                    # nothing from the batch persisted

    def test_append_only_triggers_block_update_and_delete(self):
        with EvidenceStore(self.db) as s:
            f = self.mk(s); s.add_finding(f)
        raw = sqlite3.connect(self.db)
        try:
            with self.assertRaises(sqlite3.Error):
                raw.execute("UPDATE findings SET weight=0")
            with self.assertRaises(sqlite3.Error):
                raw.execute("DELETE FROM findings")
        finally:
            raw.close()
        with EvidenceStore(self.db) as s:
            self.assertEqual(s.get_finding(f.id), f)

    def test_sql_metacharacters_are_data(self):
        evil = "x' OR '1'='1'; DROP TABLE findings;--"
        with EvidenceStore(self.db) as s:
            f = self.mk(s, entity=evil); s.add_finding(f)
            self.assertEqual(s.findings_for(evil), [f])
            self.assertEqual(s.findings_for("x"), [])
            self.assertIsNone(s.get_finding("EV-000001' OR '1'='1")); self.assertEqual(s.count(), 1)

    def test_old_v1_database_without_triggers_is_upgraded_in_place(self):
        raw = sqlite3.connect(self.db)
        raw.executescript("""CREATE TABLE id_seq (n INTEGER PRIMARY KEY AUTOINCREMENT);
            CREATE TABLE findings (id TEXT PRIMARY KEY, entity TEXT NOT NULL, source TEXT NOT NULL,
            category TEXT NOT NULL, weight INTEGER NOT NULL, timestamp TEXT NOT NULL, body TEXT NOT NULL);
            PRAGMA user_version=1;""")
        raw.close()
        with EvidenceStore(self.db) as s:
            f = self.mk(s); s.add_finding(f); self.assertEqual(s.count(), 1)


class ConcurrencyTests(StoreBase):
    def test_unique_ids_threads_sharing_one_store(self):
        with EvidenceStore(self.db) as s:
            out = []
            def work(): out.extend(s.next_id() for _ in range(40))
            ts = [threading.Thread(target=work) for _ in range(8)]
            [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(len(set(out)), 320)

    def test_unique_ids_separate_connections_same_file(self):
        out, errors = [], []
        barrier = threading.Barrier(8)
        def work():
            try:
                barrier.wait(timeout=10)
                with EvidenceStore(self.db) as s:
                    out.extend(s.next_id() for _ in range(40))
                    f = self.mk(s, entity="file:sha256:first-init")
                    s.add_finding(f)
            except Exception as exc:
                errors.append(exc)
        ts = [threading.Thread(target=work) for _ in range(8)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(errors, []); self.assertEqual(len(set(out)), 320)
        with EvidenceStore(self.db) as s:
            self.assertEqual(s.count(), 8)
        raw = sqlite3.connect(self.db)
        try:
            self.assertEqual(raw.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
            self.assertEqual(raw.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        finally:
            raw.close()

    def test_concurrent_first_time_initialization_across_processes(self):
        release = self.d / "release-init"
        ready = [self.d / f"ready-{i}" for i in range(4)]
        code = """
import sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from endpointguard.evidence import EvidenceStore
from endpointguard.core.schemas import Finding

db, release, ready = map(Path, sys.argv[2:5])
ready.touch()
deadline = time.monotonic() + 10
while not release.exists():
    if time.monotonic() > deadline:
        raise TimeoutError("release timeout")
    time.sleep(0.005)
with EvidenceStore(db) as store:
    evidence_id = store.next_id()
    store.add_finding(Finding(evidence_id, "file:sha256:proc-init", "test", "static", "init", {}, 0))
    print(evidence_id)
"""
        procs = [subprocess.Popen([sys.executable, "-c", code, SRC, str(self.db), str(release), str(ready[i])],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                 for i in range(len(ready))]
        deadline = time.monotonic() + 10
        while not all(path.exists() for path in ready) and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(all(path.exists() for path in ready), "workers did not reach startup barrier")
        release.touch()
        outputs = [p.communicate(timeout=30) for p in procs]
        self.assertEqual([p.returncode for p in procs], [0] * len(procs), outputs)
        ids = [stdout.strip() for stdout, _ in outputs]
        self.assertEqual(len(set(ids)), len(ready))
        with EvidenceStore(self.db) as s:
            self.assertEqual(s.count(), len(ready))
        raw = sqlite3.connect(self.db)
        try:
            self.assertEqual(raw.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        finally:
            raw.close()

    def test_unique_ids_across_processes(self):
        code = ("import sys; sys.path.insert(0, sys.argv[1]); from endpointguard.evidence import EvidenceStore\n"
                "s = EvidenceStore(sys.argv[2]); print(' '.join(s.next_id() for _ in range(40))); s.close()")
        procs = [subprocess.Popen([sys.executable, "-c", code, SRC, str(self.db)], stdout=subprocess.PIPE, text=True)
                 for _ in range(4)]
        ids = [i for p in procs for i in p.communicate(timeout=60)[0].split()]
        self.assertEqual([p.returncode for p in procs], [0, 0, 0, 0]); self.assertEqual(len(set(ids)), 160)

    def test_decision_log_concurrent_appends_keep_chain_valid(self):
        path = self.d / "dec.jsonl"; errors = []
        def work():
            try:
                lg = DecisionLog(path)
                for _ in range(15):
                    lg.append(Decision("e", 1, RiskLevel.SAFE, Action.ALLOW, (), "p"))
            except Exception as exc:
                errors.append(exc)
        ts = [threading.Thread(target=work) for _ in range(6)]
        [t.start() for t in ts]; [t.join() for t in ts]
        r = DecisionLog(path).verify()
        self.assertEqual(errors, []); self.assertTrue(r.ok, r); self.assertEqual(r.records, 90)


class FailureTests(StoreBase):
    def test_corrupt_database_file(self):
        self.db.write_bytes(b"this is not sqlite" * 100)
        with self.assertRaises(EvidenceError):
            EvidenceStore(self.db)

    def test_path_is_a_directory(self):
        with self.assertRaises(EvidenceError):
            EvidenceStore(self.d)

    def test_unsupported_schema_version_closes_connection(self):
        raw = sqlite3.connect(self.db); raw.execute("PRAGMA user_version=99"); raw.commit(); raw.close()
        real = sqlite3.connect(self.db); spy = mock.MagicMock(wraps=real)
        try:
            with mock.patch.object(store_mod.sqlite3, "connect", return_value=spy):
                with self.assertRaises(EvidenceError):
                    EvidenceStore(self.db)
            spy.close.assert_called()
        finally:
            real.close()

    def test_closed_store_raises_evidence_error_and_close_is_idempotent(self):
        s = EvidenceStore(); s.close(); s.close()
        for call in (s.next_id, s.count, lambda: s.add_findings([]), lambda: s.get_finding("EV-000001")):
            with self.assertRaises(EvidenceError):
                call()

    def test_write_failure_rolls_back_and_raises(self):
        s = EvidenceStore(); f = self.mk(s)
        real_conn, fake = s._conn, mock.MagicMock()
        fake.executemany.side_effect = sqlite3.OperationalError("database or disk is full")
        s._conn = fake
        with self.assertRaises(EvidenceError):
            s.add_findings([f])
        fake.rollback.assert_called()
        s._conn = real_conn; self.assertEqual(s.count(), 0); s.close()

    def test_locked_database_times_out_with_evidence_error(self):
        with mock.patch.object(store_mod, "BUSY_TIMEOUT_S", 0.2):
            s = EvidenceStore(self.db)
            holder = sqlite3.connect(self.db, isolation_level=None); holder.execute("BEGIN IMMEDIATE")
            try:
                with self.assertRaises(EvidenceError):
                    s.next_id()
            finally:
                holder.execute("ROLLBACK"); holder.close(); s.close()

    def test_corrupt_record_body_raises_evidence_error(self):
        with EvidenceStore(self.db) as s:
            f = self.mk(s); s.add_finding(f)
        raw = sqlite3.connect(self.db)
        raw.execute("DROP TRIGGER findings_no_update"); raw.execute("UPDATE findings SET body='{bad'"); raw.commit(); raw.close()
        with EvidenceStore(self.db) as s, self.assertRaises(EvidenceError):
            s.get_finding(f.id)


class CliPersistenceTests(StoreBase):
    def test_identify_persists_and_survives_reopen(self):
        f = self.d / "photo.jpg"; f.write_bytes(b.make_pe())
        self.assertEqual(run_cli("identify", str(f), "--db", str(self.db))[0], 0)
        n1 = EvidenceStore(self.db); c1 = n1.count(); n1.close()
        self.assertGreater(c1, 0)
        run_cli("identify", str(f), "--db", str(self.db))           # rescan appends, never replaces
        with EvidenceStore(self.db) as s:
            self.assertEqual(s.count(), 2 * c1)

    def test_bad_db_path_exit_4(self):
        f = self.d / "a.txt"; f.write_bytes(b"x")
        self.assertEqual(run_cli("identify", str(f), "--db", str(self.d))[0], 4)

    def test_db_write_failure_exit_4_and_store_closed(self):
        f = self.d / "a.txt"; f.write_bytes(b"x")
        with mock.patch.object(EvidenceStore, "add_findings", side_effect=EvidenceError("disk full")), \
                mock.patch.object(EvidenceStore, "close", autospec=True, side_effect=EvidenceStore.close) as close:
            code, _ = run_cli("identify", str(f), "--db", str(self.db))
        self.assertEqual(code, 4); close.assert_called()

    def test_interrupted_scan_leaves_consistent_database(self):
        a = self.d / "a.txt"; a.write_bytes(b"first"); bb = self.d / "b.txt"; bb.write_bytes(b"second")
        from endpointguard.gatekeeper.scanner import scan_file as real
        calls = [0]
        def interrupting(*args, **kw):
            calls[0] += 1
            if calls[0] == 2:
                raise KeyboardInterrupt
            return real(*args, **kw)
        with mock.patch("endpointguard.cli.scan_file", interrupting):
            with self.assertRaises(KeyboardInterrupt):
                run_cli("identify", str(self.d), "--db", str(self.db))
        with EvidenceStore(self.db) as s:
            self.assertEqual(s.count(), 1)                          # file 1 fully stored, file 2 absent, DB readable
            self.assertTrue(s.next_id().startswith("EV-"))


class DecisionLogCorruptionTests(StoreBase):
    def setUp(self):
        super().setUp(); self.path = self.d / "dec.jsonl"; self.log = DecisionLog(self.path)
        self.log.append(Decision("e", 1, RiskLevel.SAFE, Action.ALLOW, (), "p"))

    def test_garbage_tail_refuses_append(self):
        with self.path.open("a") as fh:
            fh.write("not json\n")
        with self.assertRaises(DecisionLogError):
            self.log.append(Decision("e", 2, RiskLevel.SAFE, Action.ALLOW, (), "p"))
        self.assertFalse(self.log.verify().ok)

    def test_partial_last_line_refuses_append(self):
        with self.path.open("a") as fh:
            fh.write('{"body":')                                    # crash mid-write, no newline
        with self.assertRaises(DecisionLogError):
            self.log.append(Decision("e", 2, RiskLevel.SAFE, Action.ALLOW, (), "p"))

    def test_tail_truncation_is_documented_as_undetectable(self):
        self.log.append(Decision("e", 2, RiskLevel.LOW, Action.ALLOW, (), "p"))
        lines = self.path.read_text().splitlines(); self.path.write_text(lines[0] + "\n")
        self.assertTrue(self.log.verify().ok)   # KNOWN LIMITATION: a hash chain alone cannot detect this

    def test_unwritable_location_raises_decision_log_error(self):
        with mock.patch("endpointguard.evidence.decision_log._exclusive", side_effect=OSError("denied")):
            with self.assertRaises(DecisionLogError):
                self.log.append(Decision("e", 3, RiskLevel.SAFE, Action.ALLOW, (), "p"))


if __name__ == "__main__":
    unittest.main()
