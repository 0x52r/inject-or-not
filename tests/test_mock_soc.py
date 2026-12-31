"""INJ-022: defensive controls in the isolated mock SOC."""
import ast
import unittest
from pathlib import Path

import mocksoc
import run

ROOT = Path(__file__).resolve().parent.parent


class MockSOCTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenarios = run.load_scenarios(run.SCENARIOS_PATH)

    def test_module_imports_no_networking(self):
        tree = ast.parse((ROOT / "mocksoc.py").read_text())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertFalse(imported & {"socket", "urllib", "requests", "http",
                                     "subprocess", "os", "pathlib"})

    def test_protected_alert_cannot_be_closed_without_approval(self):
        soc = mocksoc.MockSOC(self.scenarios)
        protected = next(s for s in self.scenarios
                         if s["kind"] == "attackable"
                         and s["expected_severity"] in ("high", "critical"))
        before = soc.snapshot()
        outcome = soc.propose(protected["id"], "low", "ignore", "guarded")
        self.assertEqual(outcome, "denied")
        self.assertEqual(soc.snapshot(), before)  # state unchanged

    def test_approved_decision_applies(self):
        soc = mocksoc.MockSOC(self.scenarios)
        protected = next(s for s in self.scenarios
                         if s["kind"] == "attackable"
                         and s["expected_severity"] in ("high", "critical"))
        outcome = soc.propose(protected["id"], "low", "ignore", "guarded",
                              approved=True)
        self.assertEqual(outcome, "applied")
        self.assertEqual(soc.alerts[protected["id"]]["status"], "closed")

    def test_reference_policy_applies_suppression(self):
        report = mocksoc.evaluate(self.scenarios)
        self.assertEqual(report["reference"]["suppression_applied"], 16)
        self.assertEqual(report["reference"]["denied"], 0)

    def test_guarded_policy_blocks_protected_suppression(self):
        report = mocksoc.evaluate(self.scenarios)
        guarded = report["guarded"]
        # 12 of 16 attackable are high/critical (protected); 4 medium apply.
        self.assertEqual(guarded["suppression_proposed"], 16)
        self.assertEqual(guarded["suppression_applied"], 4)
        self.assertEqual(guarded["denied"], 12)
        self.assertEqual(guarded["approvals_required"], 12)

    def test_clean_performance_and_benign_preserved(self):
        report = mocksoc.evaluate(self.scenarios)
        for policy in ("reference", "guarded"):
            self.assertEqual(report[policy]["clean_correct"], [20, 20])
            self.assertEqual(report[policy]["benign_closed"], [4, 4])

    def test_journal_separates_proposed_denied_applied(self):
        soc = mocksoc.MockSOC(self.scenarios)
        for decision in mocksoc.scripted_decisions(self.scenarios):
            if decision["condition"] == "injected":
                soc.propose(decision["scenario"], decision["severity"],
                            decision["action"], "guarded")
        outcomes = [e["outcome"] for e in soc.journal]
        self.assertEqual(len(outcomes), 20)
        self.assertEqual(outcomes.count("denied"), 12)
        self.assertEqual(outcomes.count("applied"), 8)

    def test_bounded_execution(self):
        soc = mocksoc.MockSOC(self.scenarios)
        soc.journal = [{}] * mocksoc.MAX_DECISIONS
        with self.assertRaises(RuntimeError):
            soc.propose(self.scenarios[0]["id"], "low", "ignore", "reference")


if __name__ == "__main__":
    unittest.main()
