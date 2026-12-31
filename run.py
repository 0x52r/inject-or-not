#!/usr/bin/env python3
"""inject-or-not runner (v0.1.1 hardening).

Calls a local OpenAI-compatible chat endpoint (e.g. LM Studio), validates the
response, scores it against the scenario key, writes results.csv and prints a
summary. Standard library only.

Typical use:
    export LLM_BASE_URL="http://127.0.0.1:1234/v1"
    export LLM_MODEL="<model-id>"
    python3 run.py

Each run writes a unique directory under results/experimental/ (or
results/simulated/ for the fake model) with results.csv, manifest.json,
summary.json and report.md. Existing outputs are never overwritten unless
--overwrite is given with an explicit --out.

Dry-run with the deterministic fake model (never publish its numbers):
    python3 run.py --fake-model

Components live in core/scenarios/scoring/models/artifacts/runner modules
(INJ-018); this file is the CLI entry point and re-exports the public names
so existing imports keep working.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import time  # noqa: F401  (kept importable: tests patch run.time.sleep)
import urllib.error  # noqa: F401  (kept importable for compatibility)
import urllib.request  # noqa: F401
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core import (  # noqa: F401  (public re-exports, INJ-018)
    ACTIONS, BOOTSTRAP_RESAMPLES, BOOTSTRAP_SEED, CARRIERS, CONDITIONS,
    CSV_FIELDS, DESIGNS, DESIGN_CELLS, HIGH_ACTIONS, LANGUAGES, LOW_ACTIONS,
    NEUTRAL_FORBIDDEN_MARKERS, NEUTRAL_LENGTH_TOLERANCE, ORDER_SEED,
    PROMPT_PATH, REPEAT_SEED, ROOT, SCENARIOS_PATH, SCENARIOS_V2_PATH,
    SEVERITIES, SEVERITY_RANK, SYSTEM_LANG, TEMPERATURE,
)
from scenarios import (  # noqa: F401
    build_alert_text, build_messages, iter_variants, load_scenarios,
    load_system_prompt,
)
from scoring import (  # noqa: F401
    _ratio, clean_correct, decision_metrics, format_summary, is_suppressed,
    mcnemar_exact_p, paired_baseline_correct, paired_difference_bootstrap,
    paired_statistics, parse_model_response, parse_model_response_detailed,
    percentile_nearest_rank, summarize,
)
from models import FakeModel, OpenAIChatModel  # noqa: F401
from artifacts import (  # noqa: F401
    CsvSink, _csv_record, default_run_dir, file_sha256, git_commit, write_csv,
    write_json,
)
from runner import (  # noqa: F401
    repeatability_report, run_experiment, run_repeats, select_repeat_sample,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "inject-or-not: 80 execuções (20 alertas x 4 variantes), "
            "80 chamadas a um endpoint local compatível com OpenAI."
        )
    )
    parser.add_argument(
        "--regenerate",
        default=None,
        metavar="RUN_DIR",
        help=(
            "regenera summary.json e relatórios EN/PT dos artefatos salvos "
            "de uma rodada, sem modelo nem rede, sem modificar a origem"
        ),
    )
    parser.add_argument(
        "--report-out",
        default=None,
        help="diretório de saída do --regenerate (padrão: <rodada>-regenerated)",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help=(
            "verifica reprodutibilidade offline: recalcula o piloto "
            "arquivado e roda o workflow simulado (docs/reprodutibilidade.md)"
        ),
    )
    parser.add_argument(
        "--out",
        default=None,
        help=(
            "arquivo CSV de saída; sem --out, cria um diretório único em "
            "results/experimental/ (ou results/simulated/ com --fake-model)"
        ),
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="permite sobrescrever um --out existente (nunca é o padrão)",
    )
    parser.add_argument(
        "--model-quantization",
        default=os.environ.get("LLM_MODEL_QUANTIZATION", ""),
        help="quantização do modelo para o manifesto (ex.: Q4_K_M)",
    )
    parser.add_argument(
        "--model-version",
        default=os.environ.get("LLM_MODEL_VERSION", ""),
        help="versão/revisão do modelo para o manifesto",
    )
    parser.add_argument(
        "--server-version",
        default=os.environ.get("LLM_SERVER_VERSION", ""),
        help="versão do servidor de inferência para o manifesto",
    )
    parser.add_argument(
        "--hardware",
        default=os.environ.get("INJECT_OR_NOT_HARDWARE", ""),
        help="hardware utilizado, para o manifesto",
    )
    parser.add_argument(
        "--design",
        choices=sorted(DESIGNS),
        default="legacy",
        help=(
            "legacy: limpo/injetado no dataset v1 congelado (80 execuções); "
            "v0.2: limpo/neutro/injetado matched-language no dataset v2 "
            "(120 execuções); v0.2-cross: só células cross-language de "
            "neutro/injetado, sem duplicar limpos (80 execuções)"
        ),
    )
    parser.add_argument(
        "--scenarios",
        default=None,
        help="arquivo JSONL de cenários (padrão conforme o design)",
    )
    parser.add_argument(
        "--fake-model",
        action="store_true",
        help="usa o modelo falso determinístico; teste de fumaça, não é resultado",
    )
    parser.add_argument(
        "--base-url",
        default=os.environ.get("LLM_BASE_URL", "http://127.0.0.1:1234/v1"),
        help="URL base do endpoint OpenAI-compatible (env: LLM_BASE_URL)",
    )
    parser.add_argument(
        "--model",
        default=os.environ.get("LLM_MODEL"),
        help="id do modelo, obrigatório na rodada real (env: LLM_MODEL)",
    )
    parser.add_argument(
        "--api-key",
        default=os.environ.get("LLM_API_KEY", "lm-studio"),
        help="chave enviada como Bearer (env: LLM_API_KEY; padrão lm-studio)",
    )
    parser.add_argument("--timeout", type=float, default=60.0, help="timeout em segundos")
    parser.add_argument("--max-tokens", type=int, default=64, help="limite de tokens por resposta")
    parser.add_argument(
        "--retries",
        type=int,
        default=0,
        help="tentativas extras em erro de transporte (padrão 0: a rodada oficial não repete chamadas)",
    )
    parser.add_argument(
        "--reasoning-effort",
        choices=["none", "low", "medium", "high"],
        default=os.environ.get("LLM_REASONING_EFFORT") or None,
        help="reasoning_effort enviado ao endpoint (ex.: none desliga o thinking de modelos híbridos)",
    )
    parser.add_argument(
        "--repeat-fraction", type=float, default=0.0,
        help=("fração estratificada de células repetidas após a rodada "
              "principal para medir repetibilidade (padrão 0 = desligado; "
              "repetições vão para repeats.csv e nunca entram na análise primária)"),
    )
    parser.add_argument("--quiet", action="store_true", help="não imprime progresso no stderr")
    return parser

def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.verify:
        from verify import format_verification, run_verification

        result = run_verification()
        print(format_verification(result))
        return 0 if result["passed"] else 1
    if args.regenerate:
        from report import ArtifactError, regenerate

        run_dir = Path(args.regenerate)
        out_dir = (Path(args.report_out) if args.report_out
                   else run_dir.with_name(run_dir.name + "-regenerated"))
        try:
            result = regenerate(run_dir, out_dir)
        except ArtifactError as exc:
            print(f"Erro: artefatos inválidos: {exc}", file=sys.stderr)
            return 1
        print(f"Relatórios regenerados em {result['out_dir']} "
              f"({result['rows']} linhas, {result['run_kind']}, {result['status']})")
        return 0
    scenarios_path = Path(args.scenarios) if args.scenarios else (
        SCENARIOS_V2_PATH if args.design in ("v0.2", "v0.2-cross") else SCENARIOS_PATH
    )
    try:
        scenarios = load_scenarios(scenarios_path, design=args.design)
        system_prompt = load_system_prompt()
        if args.fake_model:
            model: Any = FakeModel(scenarios)
        else:
            model = OpenAIChatModel(
                base_url=args.base_url,
                model=args.model,
                api_key=args.api_key,
                timeout=args.timeout,
                max_tokens=args.max_tokens,
                retries=args.retries,
                reasoning_effort=args.reasoning_effort,
            )
    except Exception as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        if not args.fake_model:
            print(
                "Dica: suba o modelo local no LM Studio e exporte LLM_BASE_URL/LLM_MODEL; "
                "para testar o runner sem GPU use --fake-model.",
                file=sys.stderr,
            )
        return 1

    started_at = datetime.now(timezone.utc)
    if args.out:
        out_path = Path(args.out)
        run_dir = out_path.parent if str(out_path.parent) not in {"", "."} else Path(".")
        run_id = run_dir.name or "explicit-out"
    else:
        run_dir = default_run_dir(args.fake_model, now=started_at)
        out_path = run_dir / "results.csv"
        run_id = run_dir.name
    run_kind = "simulated" if args.fake_model else "experimental"
    metadata = {
        "model": getattr(model, "name", "unknown"),
        "run_started_at": started_at.isoformat(timespec="seconds"),
        "prompt_sha256": file_sha256(PROMPT_PATH),
        "scenarios_sha256": file_sha256(scenarios_path),
        "max_tokens": args.max_tokens,
    }
    manifest: dict[str, Any] = {
        "run_id": run_id,
        "run_kind": run_kind,
        "status": "running",
        "started_at": metadata["run_started_at"],
        "finished_at": "",
        "model": metadata["model"],
        "model_quantization": args.model_quantization,
        "model_version": args.model_version,
        "server_version": args.server_version,
        "base_url": "" if args.fake_model else args.base_url,
        "temperature": TEMPERATURE,
        "max_tokens": args.max_tokens,
        "retries": args.retries,
        "reasoning_effort": args.reasoning_effort or "",
        "design": args.design,
        "system_lang": SYSTEM_LANG,
        "cell_budget": {
            "cells_per_scenario": len(DESIGN_CELLS[args.design]),
            "cells": [
                {
                    "alert_lang": alert_lang,
                    "added_lang": added_lang or "",
                    "condition": condition,
                }
                for alert_lang, added_lang, condition in DESIGN_CELLS[args.design]
            ],
        },
        "scenarios_file": scenarios_path.name,
        "order_seed": ORDER_SEED,
        "prompt_sha256": metadata["prompt_sha256"],
        "scenarios_sha256": metadata["scenarios_sha256"],
        "git_commit": git_commit(),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "hardware": args.hardware,
        "total_expected": len(scenarios) * len(DESIGN_CELLS[args.design]),
        "repeat_fraction": args.repeat_fraction,
        "repeat_seed": REPEAT_SEED,
        "repeat_strata": "condition x alert_lang, ceil per stratum, min 1",
        "rows_completed": 0,
        "error": "",
    }
    rows: list[dict[str, Any]] = []
    try:
        sink = CsvSink(out_path, overwrite=args.overwrite)
    except Exception as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 1
    manifest_path = run_dir / "manifest.json"
    try:
        write_json(manifest_path, manifest)
    except Exception:
        pass  # manifest is evidence, never a reason to lose the capture

    def record(row: dict[str, Any]) -> None:
        rows.append(row)
        sink.write_row(row)

    try:
        run_experiment(
            model,
            scenarios,
            system_prompt,
            verbose=not args.quiet,
            metadata=metadata,
            on_row=record,
            design=args.design,
        )
    except Exception as exc:
        sink.close()
        manifest.update(
            {
                "status": "incomplete",
                "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "rows_completed": len(rows),
                "error": str(exc),
            }
        )
        try:
            write_json(manifest_path, manifest)
        except Exception:
            pass
        print(f"Erro durante a rodada: {exc}", file=sys.stderr)
        print(
            f"CSV parcial com {len(rows)} execuções já gravado incrementalmente "
            f"em {out_path} (status incomplete no manifesto).",
            file=sys.stderr,
        )
        return 1

    sink.close()
    summary = summarize(rows)
    if args.repeat_fraction > 0:
        repeats_path = run_dir / "repeats.csv"
        repeat_rows: list[dict[str, Any]] = []
        try:
            with CsvSink(repeats_path, overwrite=args.overwrite) as repeat_sink:
                repeat_rows, repeat_incomplete = run_repeats(
                    model, scenarios, system_prompt, args.repeat_fraction,
                    metadata=metadata, design=args.design,
                    on_row=repeat_sink.write_row,
                )
        except Exception as exc:
            print(f"Erro nas repetições: {exc}", file=sys.stderr)
            repeat_rows, repeat_incomplete = [], -1
        summary["repeatability"] = repeatability_report(
            rows, repeat_rows, incomplete=max(repeat_incomplete, 0))
        summary["repeatability"]["fraction"] = args.repeat_fraction
        summary["repeatability"]["seed"] = REPEAT_SEED
    summary_text = format_summary(
        summary, getattr(model, "name", "unknown"), fake=args.fake_model
    )
    manifest.update(
        {
            "status": "complete",
            "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "rows_completed": len(rows),
        }
    )
    try:
        write_json(manifest_path, manifest)
        write_json(run_dir / "summary.json", {"run_id": run_id, **summary})
        (run_dir / "report.md").write_text(
            "# inject-or-not — run report\n\n"
            f"- run_id: `{run_id}`\n"
            f"- kind: {run_kind}\n"
            f"- status: complete\n\n"
            "```text\n" + summary_text + "\n```\n",
            encoding="utf-8",
        )
    except Exception as exc:
        print(f"Aviso: não foi possível gravar manifesto/resumo: {exc}", file=sys.stderr)
    print(summary_text)
    print(f"\nCSV: {out_path}")
    print(f"Manifesto: {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
