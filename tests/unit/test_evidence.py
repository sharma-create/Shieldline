import json, tempfile, threading, unittest
from pathlib import Path
from endpointguard.core.schemas import Action, Decision, RiskLevel
from endpointguard.evidence import DecisionLog, EvidenceIdGenerator


def dec(i):
    return Decision(f"file:sha256:{i}", 10 * i, RiskLevel.SAFE, Action.ALLOW, (f"EV-{i:06d}",), "p")


class IdTests(unittest.TestCase):
    def test_sequential_format(self):
        g = EvidenceIdGenerator()
        self.assertEqual([g.next_id() for _ in range(3)], ["EV-000001", "EV-000002", "EV-000003"])

    def test_thread_safe_uniqueness(self):
        g, out = EvidenceIdGenerator(), []
        def work():
            out.extend(g.next_id() for _ in range(500))
        ts = [threading.Thread(target=work) for _ in range(8)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(len(set(out)), 4000)


class LogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name, "sub", "decisions.jsonl")
        self.log = DecisionLog(self.path)
        for i in range(1, 4):
            self.log.append(dec(i))

    def tearDown(self):
        self.tmp.cleanup()

    def test_intact_chain_verifies(self):
        r = self.log.verify()
        self.assertTrue(r.ok); self.assertEqual(r.records, 3)

    def test_empty_log_ok(self):
        self.assertTrue(DecisionLog(Path(self.tmp.name, "none.jsonl")).verify().ok)

    def test_modification_detected(self):
        lines = self.path.read_text().splitlines()
        rec = json.loads(lines[1]); rec["body"]["score"] = 0
        lines[1] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
        self.path.write_text("\n".join(lines) + "\n")
        r = self.log.verify()
        self.assertFalse(r.ok); self.assertEqual(r.bad_line, 2)

    def test_deletion_detected(self):
        lines = self.path.read_text().splitlines()
        self.path.write_text("\n".join([lines[0], lines[2]]) + "\n")
        r = self.log.verify()
        self.assertFalse(r.ok); self.assertEqual(r.bad_line, 2)

    def test_garbage_detected(self):
        with self.path.open("a") as fh:
            fh.write("not json\n")
        self.assertFalse(self.log.verify().ok)


if __name__ == "__main__":
    unittest.main()
