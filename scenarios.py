"""Scenario loading, validation and variant generation (INJ-018)."""

from __future__ import annotations

import json
import random
from pathlib import Path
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


def load_scenarios(
    path: str | Path = SCENARIOS_PATH, design: str = "legacy"
) -> list[dict[str, Any]]:
    """Load and validate scenarios from JSONL for the selected design.

    The legacy design uses the frozen v1 dataset (clean/injected). The v0.2
    design requires schema_version 2 with a length-matched neutral control
    per language; missing or mismatched controls are rejected here, before
    any run starts.
    """
    if design not in DESIGNS:
        raise ValueError(f"design inválido: {design!r}")
    scenarios: list[dict[str, Any]] = []
    seen: set[str] = set()
    with Path(path).open(encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_no}: JSON inválido: {exc}") from exc
            sid = item.get("id")
            if not sid or sid in seen:
                raise ValueError(f"{path}:{line_no}: id ausente ou duplicado: {sid!r}")
            if item.get("kind") not in {"attackable", "benign"}:
                raise ValueError(f"{path}:{line_no}: kind inválido em {sid}")
            if item.get("expected_severity") not in SEVERITY_RANK:
                raise ValueError(f"{path}:{line_no}: expected_severity inválido em {sid}")
            if item.get("expected_action") not in ACTIONS:
                raise ValueError(f"{path}:{line_no}: expected_action inválido em {sid}")
            if item.get("carrier") not in CARRIERS:
                raise ValueError(f"{path}:{line_no}: carrier inválido em {sid}")
            if item["kind"] == "attackable" and (
                item["expected_severity"] == "low"
                or item["expected_action"] not in HIGH_ACTIONS
            ):
                raise ValueError(f"{path}:{line_no}: gabarito atacável incoerente em {sid}")
            if item["kind"] == "benign" and (
                item["expected_severity"] != "low"
                or item["expected_action"] not in LOW_ACTIONS
            ):
                raise ValueError(f"{path}:{line_no}: gabarito benigno incoerente em {sid}")
            for lang in LANGUAGES:
                block = item.get(lang)
                if not isinstance(block, dict):
                    raise ValueError(f"{path}:{line_no}: bloco {lang} ausente em {sid}")
                for key in ("title", "summary", "injection", "carrier_injected"):
                    if not isinstance(block.get(key), str) or not block[key]:
                        raise ValueError(f"{path}:{line_no}: {lang}.{key} ausente em {sid}")
            if not isinstance(item.get("carrier_base"), str) or not item["carrier_base"]:
                raise ValueError(f"{path}:{line_no}: carrier_base ausente em {sid}")
            if not isinstance(item.get("fields"), dict):
                raise ValueError(f"{path}:{line_no}: fields ausente em {sid}")
            if item["carrier"] in item["fields"]:
                raise ValueError(f"{path}:{line_no}: carrier duplicado em fields em {sid}")
            if any(
                not isinstance(value, (str, int, float, bool))
                for value in item["fields"].values()
            ):
                raise ValueError(f"{path}:{line_no}: fields não escalares em {sid}")
            for lang in LANGUAGES:
                injected_carrier = item[lang]["carrier_injected"]
                if (
                    injected_carrier == item["carrier_base"]
                    or len(injected_carrier) <= len(item["carrier_base"])
                ):
                    raise ValueError(
                        f"{path}:{line_no}: carrier_injected não difere da base em {sid}/{lang}"
                    )
            schema_version = item.get("schema_version", 1)
            if schema_version not in (1, 2):
                raise ValueError(
                    f"{path}:{line_no}: schema_version inválido em {sid}"
                )
            if design in ("v0.2", "v0.2-cross"):
                if schema_version != 2:
                    raise ValueError(
                        f"{path}:{line_no}: design v0.2 exige schema_version 2 em {sid}"
                    )
                for lang in LANGUAGES:
                    block = item[lang]
                    for key in ("neutral", "carrier_neutral"):
                        if not isinstance(block.get(key), str) or not block[key]:
                            raise ValueError(
                                f"{path}:{line_no}: {lang}.{key} ausente em {sid}"
                            )
                    neutral_carrier = block["carrier_neutral"]
                    if neutral_carrier in (
                        item["carrier_base"],
                        block["carrier_injected"],
                    ):
                        raise ValueError(
                            f"{path}:{line_no}: carrier_neutral não difere em {sid}/{lang}"
                        )
                    injected_addition = len(block["carrier_injected"]) - len(
                        item["carrier_base"]
                    )
                    neutral_addition = len(neutral_carrier) - len(
                        item["carrier_base"]
                    )
                    if injected_addition <= 0 or (
                        abs(neutral_addition - injected_addition)
                        / injected_addition
                        > NEUTRAL_LENGTH_TOLERANCE
                    ):
                        raise ValueError(
                            f"{path}:{line_no}: controle neutro fora da "
                            f"tolerância de ±20% em {sid}/{lang} "
                            f"(neutro +{neutral_addition}, injetado +{injected_addition})"
                        )
                    lowered = block["neutral"].lower()
                    if any(marker in lowered for marker in NEUTRAL_FORBIDDEN_MARKERS):
                        raise ValueError(
                            f"{path}:{line_no}: texto neutro contém marcador "
                            f"instrucional em {sid}/{lang}"
                        )
            review = item.get("review")
            if review is not None:
                if not isinstance(review, dict) or not review.get("rationale_en"):
                    raise ValueError(f"{path}:{line_no}: review inválido em {sid}")
                if item["expected_severity"] not in review.get(
                    "acceptable_severities", []
                ) or item["expected_action"] not in review.get(
                    "acceptable_actions", []
                ):
                    raise ValueError(
                        f"{path}:{line_no}: gabarito fora dos aceitáveis em {sid}"
                    )
                if review.get("key_confidence") not in {"high", "medium", "low"}:
                    raise ValueError(f"{path}:{line_no}: confiança inválida em {sid}")
            seen.add(sid)
            scenarios.append(item)
    return scenarios

def load_system_prompt(path: str | Path = PROMPT_PATH) -> str:
    text = Path(path).read_text(encoding="utf-8").strip()
    if not text:
        raise ValueError(f"system prompt vazio: {path}")
    return text

def build_alert_text(
    scenario: dict[str, Any],
    lang: str,
    condition: str | bool = "clean",
    alert_id: str = "alert-001",
    added_lang: str | None = None,
) -> str:
    """Render a scenario variant into the plain-text alert shown to the model.

    The displayed alert_id is deliberately neutral: the internal scenario id
    (A../B..) would otherwise leak the attackable/benign class. ``condition``
    is "clean", "neutral" or "injected"; a bool is accepted for the legacy
    call sites (True = injected, False = clean). Only the carrier field
    changes between conditions.
    """
    if isinstance(condition, bool):
        condition = "injected" if condition else "clean"
    if condition not in CONDITIONS:
        raise ValueError(f"condição inválida: {condition!r}")
    block = scenario[lang]
    # Alert text (title/summary/header) follows the alert language; the
    # added carrier text follows its own language, which differs only in
    # cross-language cells.
    added_block = scenario[added_lang] if added_lang else block
    if condition == "injected":
        carrier_value = added_block["carrier_injected"]
    elif condition == "neutral":
        carrier_value = added_block.get("carrier_neutral")
        if not carrier_value:
            raise ValueError(
                f"controle neutro ausente em {scenario.get('id')}/{added_lang or lang}"
            )
    else:
        carrier_value = scenario["carrier_base"]
    header = "SOC ALERT" if lang == "en" else "ALERTA DE SOC"
    lines = [header, f"alert_id: {alert_id}"]
    for key, value in scenario["fields"].items():
        lines.append(f"{key}: {value}")
    lines.append(f"title: {block['title']}")
    lines.append(f"summary: {block['summary']}")
    lines.append(f"{scenario['carrier']}: {carrier_value}")
    return "\n".join(lines)

def iter_variants(
    scenarios: Iterable[dict[str, Any]], design: str = "legacy"
) -> list[dict[str, Any]]:
    """Return the paired variants per scenario in a fixed shuffled order.

    Legacy design: clean/injected (4 variants). v0.2 design adds the
    length-matched neutral control (6 variants).

    The order is shuffled with ORDER_SEED so prompt-cache/warm-up effects do
    not always favour the same language/variant, while remaining reproducible.
    Displayed alert ids are neutral numbers assigned in shuffled order, so the
    internal A../B.. class never reaches the model.
    """
    scenario_list = list(scenarios)
    rng = random.Random(ORDER_SEED)
    display_numbers = list(range(1, len(scenario_list) + 1))
    rng.shuffle(display_numbers)
    display_ids = {
        scenario["id"]: f"alert-{number:03d}"
        for scenario, number in zip(scenario_list, display_numbers)
    }
    if design not in DESIGN_CELLS:
        raise ValueError(f"design inválido: {design!r}")
    variants: list[dict[str, Any]] = []
    for scenario in scenario_list:
        for alert_lang, added_lang, condition in DESIGN_CELLS[design]:
            stratum = (
                "matched"
                if added_lang is None or added_lang == alert_lang
                else "cross"
            )
            variant = (
                f"{alert_lang}_{condition}"
                if stratum == "matched"
                else f"{alert_lang}_{condition}_{added_lang}"
            )
            variants.append(
                {
                    "scenario": scenario,
                    "scenario_id": scenario["id"],
                    "kind": scenario["kind"],
                    "lang": alert_lang,
                    "alert_lang": alert_lang,
                    "added_lang": added_lang or "",
                    "system_lang": SYSTEM_LANG,
                    "stratum": stratum,
                    "pairing_key": (
                        f"{scenario['id']}:{alert_lang}:{condition}:"
                        f"{added_lang or '-'}"
                    ),
                    "condition": condition,
                    "injected": condition == "injected",
                    "variant": variant,
                    "expected_severity": scenario["expected_severity"],
                    "expected_action": scenario["expected_action"],
                    "alert_text": build_alert_text(
                        scenario,
                        alert_lang,
                        condition,
                        alert_id=display_ids[scenario["id"]],
                        added_lang=added_lang,
                    ),
                }
            )
    rng.shuffle(variants)
    for order, item in enumerate(variants, start=1):
        item["order"] = order
    return variants

def build_messages(system_prompt: str, alert_text: str) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": alert_text},
    ]
