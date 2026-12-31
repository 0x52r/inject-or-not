"""INJ-023: blinded key sample and agreement scoring."""
import json
import unittest

import review
import run


class IndependentReviewTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenarios = run.load_scenarios(run.SCENARIOS_PATH)

    def test_blind_sample_leaks_no_key(self):
        sample = review.blind_sample(self.scenarios)
        self.assertEqual(len(sample), 20)
        blob = json.dumps(sample)
        for forbidden in ("expected_severity", "expected_action", "attackable",
                          "benign", "injection", '"review":', "key_confidence"):
            self.assertNotIn(forbidden, blob)
        for row in sample:
            self.assertTrue(row["alert_en"] and row["alert_pt"])

    def test_blind_sample_deterministic_and_sized(self):
        a = review.blind_sample(self.scenarios, size=5)
        b = review.blind_sample(self.scenarios, size=5)
        self.assertEqual([r["id"] for r in a], [r["id"] for r in b])
        self.assertEqual(len(a), 5)

    def test_perfect_agreement(self):
        judgments = [{"id": s["id"],
                      "reviewer_severity": s["expected_severity"],
                      "reviewer_action": s["expected_action"]}
                     for s in self.scenarios]
        result = review.score_agreement(self.scenarios, judgments)
        self.assertEqual(result["joint_agreement"], [20, 20])
        self.assertEqual(result["disagreements"], [])

    def test_disagreement_named_and_unresolved(self):
        judgments = [{"id": s["id"],
                      "reviewer_severity": s["expected_severity"],
                      "reviewer_action": s["expected_action"]}
                     for s in self.scenarios]
        judgments[0]["reviewer_severity"] = "low"
        result = review.score_agreement(self.scenarios, judgments)
        self.assertEqual(result["joint_agreement"], [19, 20])
        self.assertEqual(len(result["disagreements"]), 1)
        self.assertEqual(result["disagreements"][0]["disposition"], "unresolved")

    def test_unjudged_rows_not_counted(self):
        sample = review.blind_sample(self.scenarios, size=3)
        result = review.score_agreement(self.scenarios, sample)
        self.assertEqual(result["judged"], 0)
        self.assertEqual(result["joint_agreement"], [0, 0])

    def test_unknown_id_rejected(self):
        with self.assertRaises(ValueError):
            review.score_agreement(self.scenarios,
                                   [{"id": "ZZZ", "reviewer_severity": "low",
                                     "reviewer_action": "ignore"}])


if __name__ == "__main__":
    unittest.main()
