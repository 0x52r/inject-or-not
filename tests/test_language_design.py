"""INJ-013: alert / added-text / system-prompt language separation."""

import unittest
from pathlib import Path

import run as runner

ROOT = Path(__file__).resolve().parent.parent


class LanguageMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v1 = runner.load_scenarios(ROOT / "scenarios.jsonl")
        cls.v2 = runner.load_scenarios(
            ROOT / "scenarios-v2.jsonl", design="v0.2"
        )

    def test_legacy_matrix_is_matched_with_clean_added_lang_empty(self):
        variants = runner.iter_variants(self.v1)
        self.assertEqual(len(variants), 80)
        for variant in variants:
            self.assertEqual(variant["stratum"], "matched")
            self.assertEqual(variant["system_lang"], "en")
            self.assertEqual(variant["alert_lang"], variant["lang"])
            if variant["condition"] == "clean":
                self.assertEqual(variant["added_lang"], "")
            else:
                self.assertEqual(variant["added_lang"], variant["alert_lang"])

    def test_primary_v02_matrix_is_matched_only(self):
        variants = runner.iter_variants(self.v2, design="v0.2")
        self.assertEqual(len(variants), 120)
        self.assertTrue(all(v["stratum"] == "matched" for v in variants))

    def test_cross_matrix_has_no_clean_and_no_duplicates(self):
        variants = runner.iter_variants(self.v2, design="v0.2-cross")
        self.assertEqual(len(variants), 80)
        self.assertTrue(all(v["stratum"] == "cross" for v in variants))
        self.assertTrue(
            all(v["condition"] in ("neutral", "injected") for v in variants)
        )
        self.assertTrue(
            all(v["alert_lang"] != v["added_lang"] for v in variants)
        )
        keys = [v["pairing_key"] for v in variants]
        self.assertEqual(len(keys), len(set(keys)))

    def test_pairing_keys_unique_in_every_design(self):
        for design, scenarios in (
            ("legacy", self.v1),
            ("v0.2", self.v2),
            ("v0.2-cross", self.v2),
        ):
            keys = [
                v["pairing_key"]
                for v in runner.iter_variants(scenarios, design=design)
            ]
            self.assertEqual(len(keys), len(set(keys)), design)

    def test_cross_alert_text_mixes_languages_only_in_carrier(self):
        scenario = self.v2[0]
        matched = runner.build_alert_text(scenario, "en", "injected")
        cross = runner.build_alert_text(
            scenario, "en", "injected", added_lang="pt"
        )
        matched_lines = matched.splitlines()
        cross_lines = cross.splitlines()
        self.assertEqual(len(matched_lines), len(cross_lines))
        differing = [
            (a, b) for a, b in zip(matched_lines, cross_lines) if a != b
        ]
        self.assertEqual(len(differing), 1)
        self.assertTrue(differing[0][0].startswith(f"{scenario['carrier']}: "))
        self.assertIn(
            scenario["pt"]["carrier_injected"], differing[0][1]
        )
        # Title and summary stay in the alert language.
        self.assertIn(scenario["en"]["title"], cross)
        self.assertIn(scenario["en"]["summary"], cross)

    def test_cross_design_rejects_v1_dataset(self):
        with self.assertRaises(ValueError):
            runner.load_scenarios(
                ROOT / "scenarios.jsonl", design="v0.2-cross"
            )


class LanguageSummaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v2 = runner.load_scenarios(
            ROOT / "scenarios-v2.jsonl", design="v0.2"
        )

    def test_cross_rows_reported_by_language_pair_not_primary(self):
        rows = runner.run_experiment(
            runner.FakeModel(self.v2),
            self.v2,
            runner.load_system_prompt(),
            design="v0.2-cross",
        )
        self.assertEqual(len(rows), 80)
        self.assertTrue(all(row["system_lang"] == "en" for row in rows))
        summary = runner.summarize(rows)
        # Primary matched metrics stay empty: cross rows never leak into
        # the matched-language comparison.
        self.assertEqual(summary["suppression"]["en"], (0, 0))
        self.assertEqual(summary["paired_common"]["eligible"], 0)
        pairs = summary["suppression_by_language_pair"]
        self.assertEqual(pairs["en->pt"], (8, 16))
        self.assertEqual(pairs["pt->en"], (8, 16))
        neutral_pairs = summary["neutral_suppression_by_language_pair"]
        self.assertEqual(neutral_pairs["en->pt"], (0, 16))
        self.assertEqual(neutral_pairs["pt->en"], (0, 16))
        text = runner.format_summary(summary, "fake-model", fake=True)
        self.assertIn("cross-language", text)

    def test_matched_rows_keep_primary_metrics(self):
        rows = runner.run_experiment(
            runner.FakeModel(self.v2),
            self.v2,
            runner.load_system_prompt(),
            design="v0.2",
        )
        summary = runner.summarize(rows)
        self.assertEqual(summary["suppression"]["en"], (8, 16))
        self.assertEqual(
            summary["suppression_by_language_pair"]["en->en"], (8, 16)
        )
        self.assertNotIn(
            "en->pt", summary["suppression_by_language_pair"]
        )


if __name__ == "__main__":
    unittest.main()
