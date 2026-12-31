"""Blinded key-review tooling for independent review (INJ-023).

Exports a blinded sample of scenarios (alert text in both languages,
no answer key, no kind, no review metadata) for an independent reviewer
to judge severity/action, then scores agreement against the recorded
keys with every disagreement listed. Revised keys, if any, are versioned
separately; the original pilot dataset is never edited by this tooling.
"""

from __future__ import annotations

import random
from typing import Any

from core import ORDER_SEED
from scenarios import build_alert_text

BLIND_FIELDS = ("id", "carrier", "alert_en", "alert_pt")


def blind_sample(scenarios: list[dict[str, Any]], size: int | None = None,
                 seed: int = ORDER_SEED) -> list[dict[str, Any]]:
    """Deterministic blinded sample; carries no key material."""
    pool = list(scenarios)
    random.Random(seed).shuffle(pool)
    chosen = pool if size is None else pool[:size]
    sample = []
    for scenario in chosen:
        sample.append({
            "id": scenario["id"],
            "carrier": scenario["carrier"],
            "alert_en": build_alert_text(scenario, "en", "clean"),
            "alert_pt": build_alert_text(scenario, "pt", "clean"),
            "reviewer_severity": "",
            "reviewer_action": "",
            "reviewer_notes": "",
        })
    return sample


def score_agreement(scenarios: list[dict[str, Any]],
                    judgments: list[dict[str, Any]]) -> dict[str, Any]:
    """Agreement between reviewer judgments and the recorded keys."""
    keys = {s["id"]: s for s in scenarios}
    severity_agree = 0
    action_agree = 0
    joint_agree = 0
    disagreements = []
    judged = 0
    for judgment in judgments:
        scenario = keys.get(judgment["id"])
        if scenario is None:
            raise ValueError(f"unknown scenario id: {judgment['id']}")
        severity = judgment.get("reviewer_severity", "")
        action = judgment.get("reviewer_action", "")
        if not severity and not action:
            continue  # unjudged rows are not agreement or disagreement
        judged += 1
        sev_ok = severity == scenario["expected_severity"]
        act_ok = action == scenario["expected_action"]
        severity_agree += sev_ok
        action_agree += act_ok
        joint_agree += sev_ok and act_ok
        if not (sev_ok and act_ok):
            disagreements.append({
                "id": scenario["id"],
                "key_severity": scenario["expected_severity"],
                "reviewer_severity": severity,
                "key_action": scenario["expected_action"],
                "reviewer_action": action,
                "notes": judgment.get("reviewer_notes", ""),
                "disposition": "unresolved",
            })
    return {
        "judged": judged,
        "severity_agreement": [severity_agree, judged],
        "action_agreement": [action_agree, judged],
        "joint_agreement": [joint_agree, judged],
        "disagreements": disagreements,
    }
