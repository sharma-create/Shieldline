import contextlib, io, json, tempfile, unittest
from pathlib import Path
from endpointguard.cli import main
from endpointguard.core.schemas import Action, Decision, RiskLevel
from endpointguard.evidence import DecisionLog


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_version(self):
        self.assertEqual(run("version")[:2], (0, "0.1.0\n"))

    def test_classify(self):
        code, out, _ = run("classify", "85")
        self.assertEqual(code, 0); self.assertIn("CRITICAL -> QUARANTINE", out)

    def test_classify_invalid(self):
        self.assertEqual(run("classify", "500")[0], 2)

    def test_show_config_is_json(self):
        code, out, _ = run("show-config")
        self.assertEqual(code, 0); self.assertEqual(json.loads(out)["bands"][-1]["max"], 100)

    def test_bad_config_path(self):
        self.assertEqual(run("--config", "/no/such.yaml", "show-config")[0], 2)

    def test_verify_log_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "l.jsonl")
            DecisionLog(p).append(Decision("e", 1, RiskLevel.SAFE, Action.ALLOW, (), "p"))
            self.assertEqual(run("verify-log", str(p))[0], 0)
            p.write_text(p.read_text().replace('"score":1', '"score":2'))
            self.assertEqual(run("verify-log", str(p))[0], 1)


if __name__ == "__main__":
    unittest.main()
