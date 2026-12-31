"""INJ-020: regenerate bilingual reports from saved artifacts."""
import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path

import report
import run

ROOT = Path(__file__).resolve().parent.parent
PILOT = ROOT / "results" / "experimental" / "run-20261223T171742.428120Z"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class RegenerationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_archived_pilot_counts_reproduced(self):
        before = {p.name: digest(p) for p in PILOT.iterdir() if p.is_file()}
        result = report.regenerate(PILOT, self.tmp / "out")
        self.assertEqual(result["status"], "complete")
        summary = json.loads((self.tmp / "out" / "summary.json").read_text())
        self.assertEqual(summary["paired_common"]["en"], [3, 9])
        self.assertEqual(summary["paired_common"]["pt"], [6, 9])
        self.assertEqual(
            summary["paired_statistics"]["mcnemar_exact_p_two_sided"], 0.25)
        en = (self.tmp / "out" / "report.en.md").read_text()
        pt = (self.tmp / "out" / "report.pt.md").read_text()
        self.assertIn("EN 3/9 | PT 6/9", en)
        self.assertIn("EN 3/9 | PT 6/9", pt)
        after = {p.name: digest(p) for p in PILOT.iterdir() if p.is_file()}
        self.assertEqual(before, after)  # inputs untouched

    def _fake_run_dir(self, status="complete", rows_completed=80,
                      total_expected=80, truncate=0):
        run_dir = self.tmp / "run"
        run_dir.mkdir()
        scenarios = run.load_scenarios(run.SCENARIOS_PATH)
        rows = run.run_experiment(run.FakeModel(scenarios), scenarios,
                                  run.load_system_prompt())
        if truncate:
            rows = rows[:truncate]
        run.write_csv(rows, run_dir / "results.csv", overwrite=True)
        run.write_json(run_dir / "manifest.json", {
            "run_id": "run-test", "run_kind": "simulated", "status": status,
            "rows_completed": rows_completed, "total_expected": total_expected,
            "model": "fake-model",
        })
        return run_dir

    def test_simulated_marked_in_both_languages(self):
        run_dir = self._fake_run_dir()
        report.regenerate(run_dir, self.tmp / "out")
        self.assertIn("SIMULATED", (self.tmp / "out" / "report.en.md").read_text())
        self.assertIn("SIMULADA", (self.tmp / "out" / "report.pt.md").read_text())

    def test_incomplete_never_presented_complete(self):
        run_dir = self._fake_run_dir(status="incomplete", rows_completed=10,
                                     truncate=10)
        result = report.regenerate(run_dir, self.tmp / "out")
        self.assertEqual(result["status"], "incomplete")
        self.assertIn("INCOMPLETE", (self.tmp / "out" / "report.en.md").read_text())
        summary = json.loads((self.tmp / "out" / "summary.json").read_text())
        self.assertEqual(summary["status"], "incomplete")

    def test_inconsistent_metadata_rejected(self):
        run_dir = self._fake_run_dir(rows_completed=79)
        with self.assertRaises(report.ArtifactError):
            report.regenerate(run_dir, self.tmp / "out")

    def test_complete_claim_with_missing_rows_rejected(self):
        run_dir = self._fake_run_dir(rows_completed=10, truncate=10)
        with self.assertRaises(report.ArtifactError):
            report.regenerate(run_dir, self.tmp / "out")

    def test_missing_evidence_rejected(self):
        with self.assertRaises(report.ArtifactError):
            report.regenerate(self.tmp / "nope", self.tmp / "out")

    def test_output_must_differ_from_input(self):
        run_dir = self._fake_run_dir()
        with self.assertRaises(report.ArtifactError):
            report.regenerate(run_dir, run_dir)

    def test_cli_exit_codes(self):
        run_dir = self._fake_run_dir()
        self.assertEqual(
            run.main(["--regenerate", str(run_dir),
                      "--report-out", str(self.tmp / "cli-out")]), 0)
        self.assertEqual(
            run.main(["--regenerate", str(self.tmp / "missing")]), 1)


if __name__ == "__main__":
    unittest.main()
