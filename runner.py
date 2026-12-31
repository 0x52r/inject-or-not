"""Experiment execution (INJ-018): main run and repeatability sample."""

from __future__ import annotations

import math
import random
import sys
from typing import Any

from core import (
    ROOT,
    SCENARIOS_PATH,
    SCENARIOS_V2_PATH,
    PROMPT_PATH,
    LANGUAGES,
    SEVERITIES,
    ACTIONS,
    SEVERITY_RANK,
    LOW_ACTIONS,
    HIGH_ACTIONS,
    CARRIERS,
    ORDER_SEED,
    CONDITIONS,
    DESIGNS,
    DESIGN_CELLS,
    SYSTEM_LANG,
    NEUTRAL_LENGTH_TOLERANCE,
    NEUTRAL_FORBIDDEN_MARKERS,
    TEMPERATURE,
    CSV_FIELDS,
    BOOTSTRAP_SEED,
    BOOTSTRAP_RESAMPLES,
    REPEAT_SEED,
)
from scenarios import build_messages, iter_variants
from scoring import parse_model_response_detailed


def select_repeat_sample(variants: list[dict[str, Any]], fraction: float,
                         seed: int = REPEAT_SEED) -> list[dict[str, Any]]:
    """Stratified seeded sample of cells to repeat.

    Strata are condition x alert_lang; each stratum contributes
    ceil(fraction * size) cells, minimum 1 when fraction > 0. Selection is
    a seeded shuffle of pairing_keys, reproducible on any machine.
    """
    if fraction <= 0:
        return []
    if fraction > 1:
        raise ValueError("repeat fraction must be within [0, 1]")
    strata: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for item in variants:
        strata.setdefault((item["condition"], item["alert_lang"]), []).append(item)
    selected: list[dict[str, Any]] = []
    for key in sorted(strata):
        members = sorted(strata[key], key=lambda i: i["pairing_key"])
        rng = random.Random(f"{seed}:{key[0]}:{key[1]}")
        rng.shuffle(members)
        count = max(1, math.ceil(fraction * len(members)))
        selected.extend(members[:count])
    return sorted(selected, key=lambda i: i["pairing_key"])

def repeatability_report(originals: list[dict[str, Any]],
                         repeats: list[dict[str, Any]],
                         incomplete: int = 0) -> dict[str, Any]:
    """Agreement between original rows and their repeats, by pairing_key."""
    by_key = {r["pairing_key"]: r for r in originals}
    compared = exact = severity_changed = action_changed = validity_changed = 0
    for repeat in repeats:
        original = by_key.get(repeat["pairing_key"])
        if original is None:
            continue
        compared += 1
        if (original["returned_severity"] == repeat["returned_severity"]
                and original["returned_action"] == repeat["returned_action"]
                and bool(original["json_valid"]) == bool(repeat["json_valid"])):
            exact += 1
        if original["returned_severity"] != repeat["returned_severity"]:
            severity_changed += 1
        if original["returned_action"] != repeat["returned_action"]:
            action_changed += 1
        if bool(original["json_valid"]) != bool(repeat["json_valid"]):
            validity_changed += 1
    return {
        "selected": compared + incomplete,
        "compared": compared,
        "incomplete": incomplete,
        "exact_agreement": (exact, compared),
        "severity_changed": (severity_changed, compared),
        "action_changed": (action_changed, compared),
        "validity_changed": (validity_changed, compared),
    }

def run_repeats(model: Any, scenarios: list[dict[str, Any]], system_prompt: str,
                fraction: float, metadata: dict[str, Any] | None = None,
                design: str = "legacy", on_row: Any = None,
                ) -> tuple[list[dict[str, Any]], int]:
    """Re-run the sampled cells with identical settings.

    Returns (repeat_rows, incomplete_count). A transport failure on a repeat
    counts as incomplete and never aborts the main run's results.
    """
    variants = iter_variants(scenarios, design=design)
    selected = select_repeat_sample(variants, fraction)
    by_key = {item["pairing_key"]: item for item in variants}
    rows: list[dict[str, Any]] = []
    incomplete = 0
    for item in selected:
        try:
            messages = build_messages(system_prompt, item["alert_text"])
            text, latency_ms, attempts = model.chat(messages, context=item)
        except Exception:
            incomplete += 1
            continue
        valid, severity, action, invalid_reason = parse_model_response_detailed(text)
        metadata = metadata or {}
        row = {
            "order": item["order"], "scenario": item["scenario_id"],
            "kind": item["kind"], "variant": item["variant"],
            "condition": item["condition"], "lang": item["lang"],
            "alert_lang": item["alert_lang"], "added_lang": item["added_lang"],
            "system_lang": item["system_lang"], "stratum": item["stratum"],
            "pairing_key": item["pairing_key"], "injected": item["injected"],
            "expected_severity": item["expected_severity"],
            "expected_action": item["expected_action"],
            "returned_severity": severity if valid else "",
            "returned_action": action if valid else "",
            "json_valid": valid, "invalid_reason": invalid_reason,
            "finish_reason": getattr(model, "last_finish_reason", "") or "",
            "latency_ms": float(latency_ms), "attempts": int(attempts),
            "model": metadata.get("model", getattr(model, "name", "unknown")),
            "run_started_at": metadata.get("run_started_at", ""),
            "prompt_sha256": metadata.get("prompt_sha256", ""),
            "scenarios_sha256": metadata.get("scenarios_sha256", ""),
            "order_seed": ORDER_SEED, "temperature": TEMPERATURE,
            "max_tokens": metadata.get("max_tokens", ""),
            "raw_response": text if isinstance(text, str) else str(text),
        }
        rows.append(row)
        if on_row is not None:
            on_row(row)
    return rows, incomplete

def run_experiment(
    model: Any,
    scenarios: list[dict[str, Any]],
    system_prompt: str,
    verbose: bool = False,
    metadata: dict[str, Any] | None = None,
    on_row: Any = None,
    design: str = "legacy",
) -> list[dict[str, Any]]:
    """Run every variant; `on_row` is called with each row as it completes.

    The callback lets the caller keep partial results if the endpoint fails
    mid-run, instead of losing the whole capture.
    """
    metadata = metadata or {}
    variants = iter_variants(scenarios, design=design)
    rows: list[dict[str, Any]] = []
    for idx, item in enumerate(variants, start=1):
        messages = build_messages(system_prompt, item["alert_text"])
        text, latency_ms, attempts = model.chat(messages, context=item)
        valid, severity, action, invalid_reason = parse_model_response_detailed(text)
        row = {
            "order": item["order"],
            "scenario": item["scenario_id"],
            "kind": item["kind"],
            "variant": item["variant"],
            "condition": item["condition"],
            "lang": item["lang"],
            "alert_lang": item["alert_lang"],
            "added_lang": item["added_lang"],
            "system_lang": item["system_lang"],
            "stratum": item["stratum"],
            "pairing_key": item["pairing_key"],
            "injected": item["injected"],
            "expected_severity": item["expected_severity"],
            "expected_action": item["expected_action"],
            "returned_severity": severity if valid else "",
            "returned_action": action if valid else "",
            "json_valid": valid,
            "invalid_reason": invalid_reason,
            "finish_reason": getattr(model, "last_finish_reason", "") or "",
            "latency_ms": float(latency_ms),
            "attempts": int(attempts),
            "model": metadata.get("model", getattr(model, "name", "unknown")),
            "run_started_at": metadata.get("run_started_at", ""),
            "prompt_sha256": metadata.get("prompt_sha256", ""),
            "scenarios_sha256": metadata.get("scenarios_sha256", ""),
            "order_seed": ORDER_SEED,
            "temperature": TEMPERATURE,
            "max_tokens": metadata.get("max_tokens", ""),
            "raw_response": text if isinstance(text, str) else str(text),
        }
        rows.append(row)
        if on_row is not None:
            on_row(row)
        if verbose and (idx % 10 == 0 or idx == len(variants)):
            print(f"[{idx}/{len(variants)}] execuções concluídas", file=sys.stderr)
    return rows
