import os, tempfile, unittest
from pathlib import Path
from unittest import mock
from endpointguard.core.config import ConfigError, load_config, parse_thresholds
from endpointguard.core.risk import action_for, classify
from endpointguard.core.schemas import Action, RiskLevel

GOOD = {
    "policy_version": "t",
    "bands": [{"level": l, "max": m} for l, m in
              [("SAFE", 20), ("LOW", 40), ("SUSPICIOUS", 60), ("HIGH", 80), ("CRITICAL", 100)]],
    "actions": {"SAFE": "ALLOW", "LOW": "ALLOW", "SUSPICIOUS": "WARN", "HIGH": "WARN", "CRITICAL": "QUARANTINE"},
}


class ConfigTests(unittest.TestCase):
    def test_defaults_load(self):
        # Keep an explicit home directory when clearing configuration overrides.
        # On Windows pathlib.Path.home() depends on USERPROFILE; clearing the
        # whole environment otherwise fails before configuration can be tested.
        home = Path.home()
        with mock.patch.dict(os.environ, {"HOME": str(home), "USERPROFILE": str(home)}, clear=True):
            cfg = load_config()
        self.assertEqual(cfg.thresholds.bands[-1].max, 100)
        self.assertEqual(cfg.data_dir, home / ".endpointguard")

    def test_env_data_dir_override(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"ENDPOINTGUARD_DATA_DIR": d}):
            self.assertEqual(load_config().data_dir, Path(d))

    def test_user_file_overrides_nested_value(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "c.yaml"); p.write_text("scanner:\n  analysis_timeout_s: 5\n")
            cfg = load_config(str(p))
        self.assertEqual(cfg.analysis_timeout_s, 5)
        self.assertEqual(cfg.max_file_size_mb, 256)  # untouched default survives

    def test_missing_file_is_error(self):
        with self.assertRaises(ConfigError):
            load_config("/nonexistent/x.yaml")

    def test_invalid_thresholds_rejected(self):
        bad = [
            {**GOOD, "bands": GOOD["bands"][:-1]},
            {**GOOD, "bands": [dict(b, max=50) for b in GOOD["bands"]]},
            {**GOOD, "bands": GOOD["bands"][:-1] + [{"level": "CRITICAL", "max": 99}]},
            {**GOOD, "actions": {**GOOD["actions"], "SAFE": "DELETE"}},
            {"policy_version": "x"},
        ]
        for raw in bad:
            with self.subTest(raw=raw), self.assertRaises(ConfigError):
                parse_thresholds(raw)


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.t = parse_thresholds(GOOD)

    def test_boundaries(self):
        cases = {0: RiskLevel.SAFE, 20: RiskLevel.SAFE, 21: RiskLevel.LOW, 40: RiskLevel.LOW,
                 41: RiskLevel.SUSPICIOUS, 60: RiskLevel.SUSPICIOUS, 61: RiskLevel.HIGH,
                 80: RiskLevel.HIGH, 81: RiskLevel.CRITICAL, 100: RiskLevel.CRITICAL}
        for score, level in cases.items():
            with self.subTest(score=score):
                self.assertEqual(classify(score, self.t), level)

    def test_invalid_scores(self):
        for s in (-1, 101, 5.5, True, "9"):
            with self.subTest(s=s), self.assertRaises(ValueError):
                classify(s, self.t)

    def test_only_critical_quarantines(self):
        acts = {l: action_for(l, self.t) for l in RiskLevel}
        self.assertEqual([l for l, a in acts.items() if a is Action.QUARANTINE], [RiskLevel.CRITICAL])


if __name__ == "__main__":
    unittest.main()
