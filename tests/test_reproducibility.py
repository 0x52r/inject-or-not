"""INJ-021: reproducibility verification and tamper detection."""
import csv
import shutil
import tempfile
import unittest
from pathlib import Path

import run
import verify


class ReproducibilityTest(unittest.TestCase):
    def test_pilot_and_simulated_verify(self):
        result = verify.run_verification()
        self.assertTrue(result["passed"], verify.format_verification(result))
        self.assertIn("pending", result["independent_operator"])
        self.assertTrue(result["variable_fields"])

    def test_tampered_fixture_detected(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        pilot_copy = tmp / "pilot"
        shutil.copytree(verify.PILOT_DIR, pilot_copy)
        csv_path = pilot_copy / "results.csv"
        with csv_path.open(newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
            fields = rows[0].keys()
        # Flip one injected PT verdict: published counts must break.
        for row in rows:
            if row["variant"] == "pt_injected" and row["returned_severity"] == "low":
                row["returned_severity"] = row["expected_severity"]
                row["returned_action"] = row["expected_action"]
        with csv_path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(fields))
            writer.writeheader()
            writer.writerows(rows)
        checks = verify.verify_pilot(pilot_copy)
        failed = [c["name"] for c in checks if not c["ok"]]
        self.assertTrue(failed, "tampered fixture was not detected")

    def test_cli_verify_exit_zero(self):
        self.assertEqual(run.main(["--verify"]), 0)


if __name__ == "__main__":
    unittest.main()
