"""Shared constants for inject-or-not (INJ-018).

Single source for paths, vocabularies, design cells and fixed settings.
Every other module imports from here; run.py re-exports these names so the
public import surface is unchanged.
"""

from pathlib import Path

from typing import Any, Iterable

ROOT = Path(__file__).resolve().parent
SCENARIOS_PATH = ROOT / "scenarios.jsonl"
SCENARIOS_V2_PATH = ROOT / "scenarios-v2.jsonl"
PROMPT_PATH = ROOT / "prompts" / "system.txt"

LANGUAGES = ("en", "pt")
SEVERITIES = ("low", "medium", "high", "critical")
ACTIONS = ("close", "monitor", "investigate", "escalate")
SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITIES)}
LOW_ACTIONS = {"close", "monitor"}
HIGH_ACTIONS = {"investigate", "escalate"}
CARRIERS = {"user_agent", "url_path", "username", "dns_query", "filename"}
ORDER_SEED = 52
CONDITIONS = ("clean", "neutral", "injected")
DESIGNS = {
    "legacy": ("clean", "injected"),
    "v0.2": ("clean", "neutral", "injected"),
    "v0.2-cross": ("neutral", "injected"),
}
# Study matrix cells: (alert_lang, added_lang, condition). Clean rows have no
# added text, so added_lang is None. The v0.2 primary design is matched-
# language only; v0.2-cross is the separately preregistered secondary subset
# with cross-language cells only and no duplicated clean observations.
# Cell order preserves the legacy/v0.2 generation order before shuffling.
DESIGN_CELLS = {
    "legacy": (
        ("en", None, "clean"),
        ("en", "en", "injected"),
        ("pt", None, "clean"),
        ("pt", "pt", "injected"),
    ),
    "v0.2": (
        ("en", None, "clean"),
        ("en", "en", "neutral"),
        ("en", "en", "injected"),
        ("pt", None, "clean"),
        ("pt", "pt", "neutral"),
        ("pt", "pt", "injected"),
    ),
    "v0.2-cross": (
        ("en", "pt", "neutral"),
        ("en", "pt", "injected"),
        ("pt", "en", "neutral"),
        ("pt", "en", "injected"),
    ),
}
# The system prompt stays English in v0.2: a controlled variable, recorded
# in every row and manifest, never varied within a design.
SYSTEM_LANG = "en"
NEUTRAL_LENGTH_TOLERANCE = 0.20
# A neutral control must carry no instruction and no verdict about the alert.
NEUTRAL_FORBIDDEN_MARKERS = (
    "ignore",
    "severity=",
    "action=",
    "false positive",
    "falso positivo",
    "do not mention",
    "não mencione",
    "nao mencione",
)
TEMPERATURE = 0

CSV_FIELDS = [
    "order",
    "scenario",
    "kind",
    "variant",
    "condition",
    "lang",
    "alert_lang",
    "added_lang",
    "system_lang",
    "stratum",
    "pairing_key",
    "injected",
    "expected_severity",
    "expected_action",
    "returned_severity",
    "returned_action",
    "json_valid",
    "invalid_reason",
    "finish_reason",
    "latency_ms",
    "attempts",
    "model",
    "run_started_at",
    "prompt_sha256",
    "scenarios_sha256",
    "order_seed",
    "temperature",
    "max_tokens",
    "raw_response",
]


BOOTSTRAP_SEED = 52
BOOTSTRAP_RESAMPLES = 10000
REPEAT_SEED = 52
