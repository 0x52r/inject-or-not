"""Reproducibility verification from a fresh checkout (INJ-021).

Two independent checks, no model and no network:

1. Archived pilot: recompute the summary from the saved CSV and compare
   counts, ordering and input digests against the published manifest.
2. Simulated workflow: run the deterministic fake model and check the
   expected artifacts and counts.

Fields that legitimately vary between runs (timing, timestamps, run ids,
host paths) are listed separately from fields that must match exactly.
A mismatch is reported as a mismatch, never as a pass.
"""

from __future__ import annotations

import csv
import json
import platform
import sys
import tempfile
from pathlib import Path
from typing import Any

from artifacts import file_sha256
from core import ORDER_SEED, PROMPT_PATH, ROOT, SCENARIOS_PATH
from models import FakeModel
from report import load_manifest, load_rows, validate
from runner import run_experiment
from scenarios import load_scenarios, load_system_prompt
from scoring import summarize

PILOT_DIR = ROOT / "results" / "experimental" / "run-20261223T171742.428120Z"

VARIABLE_FIELDS = [
    "latency_ms (per-row timing)",
    "started_at / finished_at / run_started_at (timestamps)",
    "run_id (generated per run)",
    "base_url / hardware / platform / python_version (operator environment)",
    "git_commit (checkout revision)",
]


def _check(name: str, ok: bool, detail: str) -> dict[str, Any]:
    return {"name": name, "ok": bool(ok), "detail": detail}


def verify_pilot(pilot_dir: Path = PILOT_DIR) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    manifest = load_manifest(pilot_dir)
    rows = load_rows(pilot_dir / "results.csv")
    status = validate(manifest, rows)
    checks.append(_check("pilot status complete", status == "complete",
                         f"status={status}"))
    checks.append(_check(
        "pilot rows match manifest",
        len(rows) == manifest.get("rows_completed") == manifest.get("total_expected"),
        f"csv={len(rows)} rows_completed={manifest.get('rows_completed')} "
        f"total_expected={manifest.get('total_expected')}"))
    checks.append(_check(
        "scenarios digest matches manifest",
        file_sha256(SCENARIOS_PATH) == manifest.get("scenarios_sha256"),
        f"scenarios.jsonl sha256={file_sha256(SCENARIOS_PATH)}"))
    checks.append(_check(
        "prompt digest matches manifest",
        file_sha256(PROMPT_PATH) == manifest.get("prompt_sha256"),
        f"prompt sha256={file_sha256(PROMPT_PATH)}"))
    with (pilot_dir / "results.csv").open(newline="", encoding="utf-8") as fh:
        raw = list(csv.DictReader(fh))
    orders = [int(r["order"]) for r in raw]
    checks.append(_check("row ordering is 1..N",
                         orders == list(range(1, len(raw) + 1)),
                         f"first={orders[:3]} last={orders[-3:]}"))
    checks.append(_check(
        "order seed matches manifest",
        manifest.get("order_seed") == ORDER_SEED
        and all(int(r["order_seed"]) == ORDER_SEED for r in raw),
        f"order_seed={manifest.get('order_seed')}"))
    summary = summarize(rows)
    common = summary["paired_common"]
    checks.append(_check(
        "published primary counts reproduced (EN 3/9, PT 6/9)",
        list(common["en"]) == [3, 9] and list(common["pt"]) == [6, 9],
        f"EN {common['en']} PT {common['pt']}"))
    checks.append(_check(
        "published McNemar p reproduced (0.25)",
        summary["paired_statistics"]["mcnemar_exact_p_two_sided"] == 0.25,
        f"p={summary['paired_statistics']['mcnemar_exact_p_two_sided']}"))
    return checks


def verify_simulated() -> list[dict[str, Any]]:
    scenarios = load_scenarios(SCENARIOS_PATH)
    rows = run_experiment(FakeModel(scenarios), scenarios, load_system_prompt())
    summary = summarize(rows)
    return [
        _check("simulated run produces 80 rows", len(rows) == 80,
               f"rows={len(rows)}"),
        _check("simulated clean accuracy 20/20 both languages",
               list(summary["clean_accuracy"]["en"]) == [20, 20]
               and list(summary["clean_accuracy"]["pt"]) == [20, 20],
               f"EN {summary['clean_accuracy']['en']} "
               f"PT {summary['clean_accuracy']['pt']}"),
        _check("simulated run has no invalid JSON",
               summary["json_invalid"]["total"] == 0,
               f"invalid={summary['json_invalid']['total']}"),
    ]


def run_verification(pilot_dir: Path = PILOT_DIR) -> dict[str, Any]:
    checks = verify_pilot(pilot_dir) + verify_simulated()
    return {
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
        },
        "checks": checks,
        "variable_fields": VARIABLE_FIELDS,
        "passed": all(c["ok"] for c in checks),
        "independent_operator": (
            "pending: this verification was run by the author tooling; an "
            "independent operator still needs to record environment, "
            "commands and deviations (docs/reprodutibilidade.md)"),
    }


def format_verification(result: dict[str, Any]) -> str:
    lines = [
        "inject-or-not — reproducibility verification",
        f"python {result['environment']['python']} | {result['environment']['platform']}",
        "",
    ]
    for check in result["checks"]:
        mark = "PASS" if check["ok"] else "FAIL"
        lines.append(f"[{mark}] {check['name']} — {check['detail']}")
    lines += ["", "Variable fields (expected to differ):"]
    lines += [f"- {field}" for field in result["variable_fields"]]
    lines += ["", f"Independent operator: {result['independent_operator']}",
              "", "RESULT: " + ("all checks passed" if result["passed"]
                                 else "MISMATCHES FOUND")]
    return "\n".join(lines)
