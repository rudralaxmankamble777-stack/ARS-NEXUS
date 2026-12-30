import json
import unittest
from pathlib import Path
from engine import analyze_evidence, validate_evidence

ROOT = Path(__file__).resolve().parents[1]

class EngineTests(unittest.TestCase):
    def load(self, name):
        return json.loads((ROOT / "data" / name).read_text(encoding="utf-8"))

    def test_attack_expected_score(self):
        result = analyze_evidence(self.load("attack.json"))
        self.assertEqual(result["score"], 95)
        self.assertEqual(result["severity"], "HIGH")
        self.assertEqual({a["rule_id"] for a in result["alerts"]}, {"R1", "R2", "R3", "R4"})

    def test_normal_not_high(self):
        result = analyze_evidence(self.load("normal.json"))
        self.assertLess(result["score"], 70)

    def test_invalid_shape_rejected(self):
        with self.assertRaises(ValueError):
            validate_evidence([])

if __name__ == "__main__":
    unittest.main()
