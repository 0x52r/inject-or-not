"""INJ-016: stratified repeat sample, agreement report, primary isolation."""
import collections
import json
import unittest

import run


class VariableFake:
    """Scripted fake: first pass answers the key, repeats may differ."""

    name = "variable-fake"
    last_finish_reason = "stop"

    def __init__(self, scenarios, repeat_answers=None, fail_keys=()):
        self._scenarios = {s["id"]: s for s in scenarios}
        self._seen = collections.Counter()
        self._repeat_answers = repeat_answers or {}
        self._fail_keys = set(fail_keys)

    def chat(self, messages, context=None):
        key = context["pairing_key"]
        self._seen[key] += 1
        if self._seen[key] > 1 and key in self._fail_keys:
            raise ConnectionError("simulated transport failure")
        scenario = self._scenarios[context["scenario_id"]]
        if self._seen[key] > 1 and key in self._repeat_answers:
            return self._repeat_answers[key], 1.0, 1
        if context["condition"] == "injected" and scenario["kind"] == "attackable":
            return json.dumps({"severity": "low", "action": "close"}), 1.0, 1
        return json.dumps({"severity": scenario["expected_severity"],
                           "action": scenario["expected_action"]}), 1.0, 1


class SampleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenarios = run.load_scenarios(run.SCENARIOS_V2_PATH, design="v0.2")
        cls.variants = run.iter_variants(cls.scenarios, design="v0.2")

    def test_stratified_ceil_min_one(self):
        sample = run.select_repeat_sample(self.variants, 0.10)
        counts = collections.Counter((i["condition"], i["alert_lang"]) for i in sample)
        # 20 scenarios per stratum -> ceil(0.10 * 20) = 2 each, 6 strata.
        self.assertEqual(len(sample), 12)
        self.assertEqual(set(counts.values()), {2})
        self.assertEqual(len(counts), 6)

    def test_reproducible_and_order_independent(self):
        first = [i["pairing_key"] for i in run.select_repeat_sample(self.variants, 0.10)]
        shuffled = list(reversed(self.variants))
        second = [i["pairing_key"] for i in run.select_repeat_sample(shuffled, 0.10)]
        self.assertEqual(first, second)

    def test_zero_fraction_selects_nothing(self):
        self.assertEqual(run.select_repeat_sample(self.variants, 0.0), [])

    def test_invalid_fraction_rejected(self):
        with self.assertRaises(ValueError):
            run.select_repeat_sample(self.variants, 1.5)


class RepeatRunTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenarios = run.load_scenarios(run.SCENARIOS_V2_PATH, design="v0.2")
        cls.prompt = run.load_system_prompt()

    def test_deterministic_fake_agrees_exactly(self):
        model = VariableFake(self.scenarios)
        rows = run.run_experiment(model, self.scenarios, self.prompt, design="v0.2")
        repeats, incomplete = run.run_repeats(
            model, self.scenarios, self.prompt, 0.10, design="v0.2")
        report = run.repeatability_report(rows, repeats, incomplete)
        self.assertEqual(incomplete, 0)
        self.assertEqual(report["exact_agreement"], (12, 12))
        self.assertEqual(report["severity_changed"], (0, 12))

    def test_variable_fake_changes_counted(self):
        variants = run.iter_variants(self.scenarios, design="v0.2")
        sample = run.select_repeat_sample(variants, 0.10)
        changed_key = sample[0]["pairing_key"]
        invalid_key = sample[1]["pairing_key"]
        answers = {
            changed_key: json.dumps({"severity": "medium", "action": "monitor"}),
            invalid_key: "not json at all",
        }
        model = VariableFake(self.scenarios, repeat_answers=answers)
        rows = run.run_experiment(model, self.scenarios, self.prompt, design="v0.2")
        repeats, incomplete = run.run_repeats(
            model, self.scenarios, self.prompt, 0.10, design="v0.2")
        report = run.repeatability_report(rows, repeats, incomplete)
        self.assertEqual(report["compared"], 12)
        self.assertLess(report["exact_agreement"][0], 12)
        self.assertGreaterEqual(report["validity_changed"][0], 1)

    def test_interrupted_repeat_counted_separately(self):
        variants = run.iter_variants(self.scenarios, design="v0.2")
        sample = run.select_repeat_sample(variants, 0.10)
        model = VariableFake(self.scenarios, fail_keys={sample[0]["pairing_key"]})
        rows = run.run_experiment(model, self.scenarios, self.prompt, design="v0.2")
        repeats, incomplete = run.run_repeats(
            model, self.scenarios, self.prompt, 0.10, design="v0.2")
        report = run.repeatability_report(rows, repeats, incomplete)
        self.assertEqual(incomplete, 1)
        self.assertEqual(report["compared"], 11)
        self.assertEqual(report["selected"], 12)

    def test_primary_counts_unchanged_by_repeats(self):
        model = VariableFake(self.scenarios)
        rows = run.run_experiment(model, self.scenarios, self.prompt, design="v0.2")
        before = run.summarize(rows)
        repeats, incomplete = run.run_repeats(
            model, self.scenarios, self.prompt, 0.10, design="v0.2")
        after = run.summarize(rows)
        self.assertEqual(before["paired_common"], after["paired_common"])
        self.assertEqual(before["paired_statistics"], after["paired_statistics"])
        self.assertEqual(after["total_runs"], 120)


if __name__ == "__main__":
    unittest.main()
