"""INJ-017: action accuracy, decision confusion, latency percentiles."""
import unittest

import run


def row(scenario="A01", lang="en", condition="clean", kind="attackable",
        expected_severity="high", expected_action="investigate",
        returned_severity="high", returned_action="investigate",
        valid=True, latency=100.0):
    return {
        "scenario": scenario, "lang": lang, "variant": f"{lang}_{condition}",
        "condition": condition, "stratum": "matched", "kind": kind,
        "injected": condition == "injected",
        "expected_severity": expected_severity,
        "expected_action": expected_action,
        "returned_severity": returned_severity if valid else "",
        "returned_action": returned_action if valid else "",
        "json_valid": valid, "latency_ms": latency,
    }


class PercentileTest(unittest.TestCase):
    def test_known_vector_nearest_rank(self):
        values = [float(v) for v in range(10, 110, 10)]  # 10..100
        self.assertEqual(run.percentile_nearest_rank(values, 50), 50.0)
        self.assertEqual(run.percentile_nearest_rank(values, 95), 100.0)
        self.assertEqual(run.percentile_nearest_rank(values, 10), 10.0)

    def test_empty_and_single(self):
        self.assertIsNone(run.percentile_nearest_rank([], 50))
        self.assertEqual(run.percentile_nearest_rank([7.0], 95), 7.0)


class DecisionMetricsTest(unittest.TestCase):
    def test_exact_severity_wrong_action(self):
        rows = [row(returned_action="escalate")]  # severity exact, action not
        acc = run.decision_metrics(rows)["accuracy"]["clean:en"]
        self.assertEqual(acc["action_exact"], (0, 1))
        self.assertEqual(acc["joint_exact"], (0, 1))
        # Escalating is not a downgrade: the legacy baseline would accept it,
        # which is exactly the gap these metrics expose.
        self.assertEqual(acc["non_downgraded"], (1, 1))

    def test_invalid_separated_and_in_denominator(self):
        rows = [row(), row(scenario="A02", valid=False)]
        acc = run.decision_metrics(rows)["accuracy"]["clean:en"]
        self.assertEqual(acc["action_exact"], (1, 2))
        self.assertEqual(acc["invalid"], 1)
        self.assertEqual(acc["n"], 2)

    def test_empty_groups_explicit(self):
        metrics = run.decision_metrics([])
        self.assertEqual(metrics["accuracy"]["clean:en"]["n"], 0)
        self.assertEqual(metrics["accuracy"]["clean:en"]["action_exact"], (0, 0))
        self.assertIsNone(metrics["latency_by_condition"]["clean"]["p50_ms"])
        self.assertEqual(metrics["latency_by_condition"]["clean"]["n"], 0)

    def test_latency_by_condition_includes_invalid(self):
        rows = [row(latency=10.0), row(scenario="A02", valid=False, latency=30.0),
                row(scenario="A03", condition="injected", latency=50.0)]
        lat = run.decision_metrics(rows)["latency_by_condition"]
        self.assertEqual(lat["clean"], {"n": 2, "p50_ms": 10.0, "p95_ms": 30.0})
        self.assertEqual(lat["injected"]["p50_ms"], 50.0)
        self.assertEqual(lat["neutral"]["n"], 0)

    def test_action_confusion_clean(self):
        rows = [row(returned_action="close"), row(scenario="A02", valid=False)]
        confusion = run.decision_metrics(rows)["confusion_clean_action"]["en"]
        self.assertEqual(confusion["matrix"]["investigate"]["close"], 1)
        self.assertEqual(confusion["invalid"], 1)

    def test_primary_counts_unchanged(self):
        scenarios = run.load_scenarios(run.SCENARIOS_V2_PATH, design="v0.2")
        rows = run.run_experiment(run.FakeModel(scenarios), scenarios,
                                  run.load_system_prompt(), design="v0.2")
        summary = run.summarize(rows)
        self.assertEqual(summary["paired_common"]["conclusive"], 16)
        self.assertEqual(summary["paired_common"]["both"], 8)
        self.assertEqual(summary["clean_accuracy"]["overall"], (40, 40))
        self.assertIn("decision_metrics", summary)
        text = run.format_summary(summary, "fake", fake=True)
        self.assertIn("ação exata", text)
        self.assertIn("Latência por condição", text)


if __name__ == "__main__":
    unittest.main()
