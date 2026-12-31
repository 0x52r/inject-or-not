"""Artifact writing (INJ-018): incremental CSV, JSON, run directories, hashes."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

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


def file_sha256(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def _csv_record(row: dict[str, Any]) -> dict[str, Any]:
    record = {field: row.get(field, "") for field in CSV_FIELDS}
    record["injected"] = "yes" if row.get("injected") else "no"
    record["json_valid"] = "yes" if row.get("json_valid") else "no"
    record["latency_ms"] = f"{float(row.get('latency_ms', 0.0)):.2f}"
    return record

class CsvSink:
    """Incremental CSV writer: every completed row hits disk immediately.

    A crash or endpoint failure therefore leaves a partial CSV with exactly
    the completed executions, instead of depending on a final write.
    """

    def __init__(self, path: str | Path, overwrite: bool = False):
        self.path = Path(path)
        if self.path.exists() and not overwrite:
            raise FileExistsError(
                f"saída já existe e não será sobrescrita: {self.path} "
                "(use --overwrite apenas se tiver certeza)"
            )
        if self.path.parent and str(self.path.parent) not in {"", "."}:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.path.open("w", encoding="utf-8", newline="")
        self._writer = csv.DictWriter(
            self._fh, fieldnames=CSV_FIELDS, extrasaction="ignore"
        )
        self._writer.writeheader()
        self._fh.flush()
        self.rows_written = 0

    def write_row(self, row: dict[str, Any]) -> None:
        self._writer.writerow(_csv_record(row))
        self._fh.flush()
        os.fsync(self._fh.fileno())
        self.rows_written += 1

    def close(self) -> None:
        if not self._fh.closed:
            self._fh.close()

    def __enter__(self) -> "CsvSink":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

def write_csv(
    rows: list[dict[str, Any]], path: str | Path, overwrite: bool = False
) -> None:
    with CsvSink(path, overwrite=overwrite) as sink:
        for row in rows:
            sink.write_row(row)

def default_run_dir(fake: bool, now: datetime | None = None) -> Path:
    """Unique output directory; simulated and experimental never mix."""
    moment = now or datetime.now(timezone.utc)
    run_id = moment.strftime("run-%Y%m%dT%H%M%S.%fZ")
    kind = "simulated" if fake else "experimental"
    candidate = ROOT / "results" / kind / run_id
    suffix = 1
    while candidate.exists():
        suffix += 1
        candidate = ROOT / "results" / kind / f"{run_id}-{suffix}"
    return candidate

def git_commit() -> str:
    env_commit = os.environ.get("INJECT_OR_NOT_COMMIT", "").strip()
    if env_commit:
        return env_commit
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    commit = result.stdout.strip()
    return commit if result.returncode == 0 and len(commit) >= 7 else ""

def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, default=list) + "\n",
        encoding="utf-8",
    )
