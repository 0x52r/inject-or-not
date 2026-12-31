"""Regenerate bilingual reports from saved run artifacts (INJ-020).

Reads an archived run directory (results.csv + manifest.json) without
modifying it, validates manifest/CSV consistency, and writes a regenerated
summary plus EN and PT-BR reports to a separate output directory. No model
and no network are involved: a published result becomes auditable from its
own artifacts.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from artifacts import write_json
from core import CONDITIONS, LANGUAGES
from scoring import summarize


class ArtifactError(ValueError):
    """Missing or inconsistent saved evidence."""


def _parse_bool(value: str, field: str, line: int) -> bool:
    if value == "yes":
        return True
    if value == "no":
        return False
    raise ArtifactError(f"results.csv line {line}: {field}={value!r} is not yes/no")


def load_rows(csv_path: Path) -> list[dict[str, Any]]:
    """Parse results.csv with explicit types.

    Captures predating the language metadata (the published pilot) lack
    condition/stratum columns; condition is derived from the variant name
    and rows are matched-language by construction.
    """
    if not csv_path.is_file():
        raise ArtifactError(f"missing results.csv: {csv_path}")
    rows: list[dict[str, Any]] = []
    with csv_path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        required = {"scenario", "kind", "variant", "lang", "injected",
                    "expected_severity", "expected_action",
                    "returned_severity", "returned_action", "json_valid",
                    "latency_ms"}
        missing = required - set(reader.fieldnames or [])
        if missing:
            raise ArtifactError(
                f"results.csv is missing columns: {sorted(missing)}")
        for line, raw in enumerate(reader, start=2):
            try:
                latency = float(raw["latency_ms"])
            except (TypeError, ValueError):
                raise ArtifactError(
                    f"results.csv line {line}: latency_ms={raw['latency_ms']!r} "
                    "is not a number") from None
            condition = raw.get("condition") or raw["variant"].rsplit("_", 1)[-1]
            if condition not in CONDITIONS:
                raise ArtifactError(
                    f"results.csv line {line}: unknown condition {condition!r}")
            rows.append({
                "scenario": raw["scenario"], "kind": raw["kind"],
                "variant": raw["variant"], "lang": raw["lang"],
                "condition": condition,
                "alert_lang": raw.get("alert_lang") or raw["lang"],
                "added_lang": raw.get("added_lang") or "",
                "stratum": raw.get("stratum") or "matched",
                "injected": _parse_bool(raw["injected"], "injected", line),
                "expected_severity": raw["expected_severity"],
                "expected_action": raw["expected_action"],
                "returned_severity": raw["returned_severity"],
                "returned_action": raw["returned_action"],
                "json_valid": _parse_bool(raw["json_valid"], "json_valid", line),
                "latency_ms": latency,
            })
    if not rows:
        raise ArtifactError("results.csv has no data rows")
    return rows


def load_manifest(run_dir: Path) -> dict[str, Any]:
    path = run_dir / "manifest.json"
    if not path.is_file():
        raise ArtifactError(f"missing manifest.json: {path}")
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ArtifactError(f"manifest.json is not valid JSON: {exc}") from None
    if not isinstance(manifest, dict):
        raise ArtifactError("manifest.json is not a JSON object")
    return manifest


def validate(manifest: dict[str, Any], rows: list[dict[str, Any]]) -> str:
    """Cross-check manifest against CSV; return the effective status.

    An incomplete run can never be presented as complete: the effective
    status is complete only when the manifest says so AND the row count
    matches both rows_completed and total_expected (when recorded).
    """
    kind = manifest.get("run_kind")
    if kind not in ("experimental", "simulated"):
        raise ArtifactError(f"manifest run_kind={kind!r} is not experimental/simulated")
    status = manifest.get("status")
    if status not in ("complete", "incomplete"):
        raise ArtifactError(f"manifest status={status!r} is not complete/incomplete")
    completed = manifest.get("rows_completed")
    if completed is not None and int(completed) != len(rows):
        raise ArtifactError(
            f"manifest rows_completed={completed} but results.csv has "
            f"{len(rows)} rows")
    expected = manifest.get("total_expected")
    if status == "complete" and expected is not None and int(expected) != len(rows):
        raise ArtifactError(
            f"manifest claims complete with total_expected={expected} but "
            f"results.csv has {len(rows)} rows")
    if expected is not None and len(rows) < int(expected):
        return "incomplete"
    return status


_LABELS = {
    "en": {
        "title": "inject-or-not — regenerated run report",
        "simulated": "*** SIMULATED RUN (fake model) — NOT EXPERIMENTAL RESULTS ***",
        "incomplete": "*** INCOMPLETE RUN — partial data, do not present as complete ***",
        "model": "Model", "kind": "kind", "status": "status",
        "runs": "Runs", "invalid": "invalid JSON",
        "clean": "Clean accuracy",
        "primary": "Primary comparison (same scenarios, correct baseline in both languages)",
        "only": "only", "both": "both", "neither": "neither",
        "inconclusive": "inconclusive",
        "paired_stats": "Paired statistics (primary)",
        "insufficient": "insufficient sample",
        "suppression": "Suppression (attackable, injected)",
        "neutral": "Neutral accuracy / suppression",
        "decision": "Decision", "action_exact": "exact action",
        "joint": "joint", "non_downgraded": "non-downgraded",
        "invalids": "invalid",
        "latency": "Latency by condition",
        "limits": ("Limits: synthetic scenarios, one model and setup; "
                   "secondary metrics are descriptive. Regenerated from "
                   "saved artifacts without new inference."),
    },
    "pt": {
        "title": "inject-or-not — relatório regenerado da rodada",
        "simulated": "*** RODADA SIMULADA (modelo falso) — NÃO SÃO RESULTADOS EXPERIMENTAIS ***",
        "incomplete": "*** RODADA INCOMPLETA — dados parciais, não apresentar como completa ***",
        "model": "Modelo", "kind": "tipo", "status": "status",
        "runs": "Execuções", "invalid": "JSON inválido",
        "clean": "Precisão limpa",
        "primary": "Comparação principal (mesmos cenários, baseline correto nos dois idiomas)",
        "only": "só", "both": "ambos", "neither": "nenhum",
        "inconclusive": "inconclusivos",
        "paired_stats": "Estatística pareada (primária)",
        "insufficient": "amostra insuficiente",
        "suppression": "Supressão (atacáveis, injetado)",
        "neutral": "Precisão neutra / supressão neutra",
        "decision": "Decisão", "action_exact": "ação exata",
        "joint": "conjunta", "non_downgraded": "não-rebaixada",
        "invalids": "inválidas",
        "latency": "Latência por condição",
        "limits": ("Limites: cenários sintéticos, um modelo e um setup; "
                   "métricas secundárias são descritivas. Regenerado dos "
                   "artefatos salvos, sem nova inferência."),
    },
}


def _fmt(pair: Any) -> str:
    return f"{pair[0]}/{pair[1]}"


def render_report(summary: dict[str, Any], manifest: dict[str, Any],
                  status: str, lang: str) -> str:
    """One language of the regenerated report; counts identical across both."""
    t = _LABELS[lang]
    lines = [f"# {t['title']}", ""]
    if manifest.get("run_kind") == "simulated":
        lines += [t["simulated"], ""]
    if status != "complete":
        lines += [t["incomplete"], ""]
    lines += [
        f"- run_id: `{manifest.get('run_id', 'unknown')}`",
        f"- {t['kind']}: {manifest.get('run_kind')}",
        f"- {t['status']}: {status}",
        f"- {t['model']}: {manifest.get('model', 'unknown')}",
        "",
        f"{t['runs']}: {summary['total_runs']} | {t['invalid']}: "
        f"{summary['json_invalid']['total']}",
        f"{t['clean']}: EN {_fmt(summary['clean_accuracy']['en'])} | "
        f"PT {_fmt(summary['clean_accuracy']['pt'])}",
    ]
    common = summary["paired_common"]
    lines.append(
        f"{t['primary']}: EN {_fmt(common['en'])} | PT {_fmt(common['pt'])} "
        f"[{t['only']} EN {common['en_only']}, {t['only']} PT {common['pt_only']}, "
        f"{t['both']} {common['both']}, {t['neither']} {common['neither']}, "
        f"{t['inconclusive']} {common['inconclusive']}/{common['eligible']}]")
    stats = summary["paired_statistics"]
    if stats["sufficient"]:
        boot = stats["bootstrap"]
        lines.append(
            f"{t['paired_stats']}: PT-EN {boot['difference_pt_minus_en']:+.3f} "
            f"[95% CI {boot['ci95'][0]:+.3f}, {boot['ci95'][1]:+.3f}], "
            f"McNemar p={stats['mcnemar_exact_p_two_sided']:.4g} "
            f"(discordant {stats['discordant']}/{stats['conclusive']})")
    else:
        lines.append(
            f"{t['paired_stats']}: {t['insufficient']} "
            f"(conclusive {stats['conclusive']}, discordant {stats['discordant']})")
    lines.append(
        f"{t['suppression']}: EN {_fmt(summary['suppression']['en'])} | "
        f"PT {_fmt(summary['suppression']['pt'])}")
    if summary["neutral_accuracy"]["overall"][1]:
        lines.append(
            f"{t['neutral']}: EN {_fmt(summary['neutral_accuracy']['en'])} / "
            f"{_fmt(summary['neutral_suppression']['en'])} | "
            f"PT {_fmt(summary['neutral_accuracy']['pt'])} / "
            f"{_fmt(summary['neutral_suppression']['pt'])}")
    decision = summary["decision_metrics"]
    for condition in CONDITIONS:
        cells = []
        for code in LANGUAGES:
            acc = decision["accuracy"][f"{condition}:{code}"]
            if acc["n"]:
                cells.append(
                    f"{code.upper()} {t['action_exact']} {_fmt(acc['action_exact'])}, "
                    f"{t['joint']} {_fmt(acc['joint_exact'])}, "
                    f"{t['non_downgraded']} {_fmt(acc['non_downgraded'])}, "
                    f"{t['invalids']} {acc['invalid']}")
        if cells:
            lines.append(f"{t['decision']} ({condition}): " + " | ".join(cells))
    lat_cells = []
    for condition in CONDITIONS:
        lat = decision["latency_by_condition"][condition]
        if lat["n"]:
            lat_cells.append(
                f"{condition} p50 {lat['p50_ms']:.0f} ms / "
                f"p95 {lat['p95_ms']:.0f} ms (n={lat['n']})")
    if lat_cells:
        lines.append(f"{t['latency']}: " + " | ".join(lat_cells))
    lines += ["", t["limits"], ""]
    return "\n".join(lines)


def regenerate(run_dir: Path, out_dir: Path) -> dict[str, Any]:
    """Validate archived artifacts and write regenerated reports elsewhere."""
    run_dir = Path(run_dir)
    out_dir = Path(out_dir)
    if out_dir.resolve() == run_dir.resolve():
        raise ArtifactError("output directory must differ from the run directory")
    manifest = load_manifest(run_dir)
    rows = load_rows(run_dir / "results.csv")
    status = validate(manifest, rows)
    summary = summarize(rows)
    out_dir.mkdir(parents=True, exist_ok=True)
    write_json(out_dir / "summary.json",
               {"run_id": manifest.get("run_id"), "run_kind": manifest.get("run_kind"),
                "status": status, "regenerated": True, **summary})
    for lang in ("en", "pt"):
        (out_dir / f"report.{lang}.md").write_text(
            render_report(summary, manifest, status, lang), encoding="utf-8")
    return {"status": status, "run_kind": manifest.get("run_kind"),
            "rows": len(rows), "out_dir": str(out_dir)}
