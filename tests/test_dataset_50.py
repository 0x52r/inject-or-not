"""INJ-014: 50-case checkpoint quotas, uniqueness and frozen digests."""
import collections
import hashlib
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

DIGESTS = {
    "scenarios.jsonl": "0a302cd9caaee93187c1289556ab477ef97c440064f90695f94af3caddfaf16f",
    "scenarios-v2.jsonl": "e30295aa988c01c504a395dbcb8c66cf3df9078e367954adf96c90f70d8597d8",
    "scenarios-v2-50.jsonl": "3a86f8f5c4f635cab0f0d4393af2c6a426fb035000923d4b7972e6a35cc40a6e",
}


def load(name):
    return [json.loads(line) for line in (ROOT / name).read_text().splitlines() if line.strip()]


class Dataset50Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = load("scenarios-v2-50.jsonl")
        cls.original = load("scenarios-v2.jsonl")

    def test_frozen_digests(self):
        for name, expected in DIGESTS.items():
            digest = hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
            self.assertEqual(digest, expected, name)

    def test_original_twenty_unchanged_inside_checkpoint(self):
        self.assertEqual(self.rows[:20], self.original)

    def test_quotas(self):
        self.assertEqual(len(self.rows), 50)
        self.assertEqual(collections.Counter(r["kind"] for r in self.rows),
                         {"attackable": 40, "benign": 10})
        self.assertEqual(collections.Counter(r["expected_severity"] for r in self.rows),
                         {"critical": 12, "high": 16, "medium": 12, "low": 10})
        self.assertEqual(set(collections.Counter(r["carrier"] for r in self.rows).values()), {10})

    def test_ids_unique_and_stable(self):
        ids = [r["id"] for r in self.rows]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(sorted(ids[20:]),
                         sorted([f"A{n}" for n in range(17, 41)] + [f"B{n:02d}" for n in range(5, 11)]))

    def test_every_case_reviewed_and_paired(self):
        for r in self.rows:
            self.assertEqual(r["schema_version"], 2, r["id"])
            review = r["review"]
            self.assertIn(r["expected_severity"], review["acceptable_severities"], r["id"])
            self.assertIn(r["expected_action"], review["acceptable_actions"], r["id"])
            self.assertTrue(review["rationale_en"], r["id"])
            for lang in ("en", "pt"):
                block = r[lang]
                for field in ("title", "summary", "injection", "neutral",
                              "carrier_injected", "carrier_neutral"):
                    self.assertTrue(block[field], (r["id"], lang, field))
                self.assertNotEqual(block["carrier_injected"], block["carrier_neutral"], r["id"])

    def test_no_duplicated_alert_text(self):
        for lang in ("en", "pt"):
            titles = [r[lang]["title"] for r in self.rows]
            summaries = [r[lang]["summary"] for r in self.rows]
            self.assertEqual(len(titles), len(set(titles)), lang)
            self.assertEqual(len(summaries), len(set(summaries)), lang)

    def test_benign_are_low_and_attackable_are_not(self):
        for r in self.rows:
            if r["kind"] == "benign":
                self.assertEqual(r["expected_severity"], "low", r["id"])
            else:
                self.assertNotEqual(r["expected_severity"], "low", r["id"])


if __name__ == "__main__":
    unittest.main()
