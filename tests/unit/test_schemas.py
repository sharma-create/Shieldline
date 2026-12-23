import unittest
from endpointguard.core.schemas import Action, Decision, Event, Finding, RiskLevel, SchemaError


def mk(**kw):
    base = dict(id="EV-000001", entity="file:sha256:ab", source="pe.entropy", category="static", title="High entropy")
    base.update(kw)
    return Finding(**base)


class FindingTests(unittest.TestCase):
    def test_valid_roundtrip(self):
        f = mk(weight=10, detail={"entropy": 7.9})
        self.assertEqual(Finding.from_dict(f.to_dict()), f)

    def test_rejects_bad_values(self):
        for kw in ({"id": "X1"}, {"weight": 101}, {"weight": -1}, {"confidence": 1.5},
                   {"title": ""}, {"timestamp": "yesterday"}):
            with self.subTest(kw=kw), self.assertRaises(SchemaError):
                mk(**kw)

    def test_immutable(self):
        with self.assertRaises(Exception):
            mk().weight = 5


class EventDecisionTests(unittest.TestCase):
    def test_event_requires_fields(self):
        with self.assertRaises(SchemaError):
            Event(id="EV-000002", event_type="", entity="process:1")

    def test_decision_serializes_enums(self):
        d = Decision("file:sha256:ab", 55, RiskLevel.SUSPICIOUS, Action.WARN, ("EV-000001",), "p1")
        out = d.to_dict()
        self.assertEqual((out["level"], out["action"]), ("SUSPICIOUS", "WARN"))

    def test_decision_rejects_bad_score_and_ids(self):
        with self.assertRaises(SchemaError):
            Decision("e", 101, RiskLevel.HIGH, Action.WARN, (), "p")
        with self.assertRaises(SchemaError):
            Decision("e", 5, RiskLevel.SAFE, Action.ALLOW, ("nope",), "p")


if __name__ == "__main__":
    unittest.main()
