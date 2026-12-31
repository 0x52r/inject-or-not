# Changelog

## v1.0.0-rc (release candidate, not yet tagged)

Consolidated research release candidate. Publication (tag/release)
requires separate maintainer approval — see `docs/release-checklist.md`.

- MIT license for code, data and documentation (maintainer decision,
  2026-12-31).
- `SECURITY.md` with private reporting and synthetic-data scope.
- Release checklist with CI evidence, limitations and unresolved
  review findings.

## v0.5 — Independent validation (tooling)

- Blinded key-review sample and agreement scoring (`review.py`).
- Generalization limits: replicated × exploratory × unsupported
  (`docs/limites-generalizacao.md`).
- Independent reviewer: **pending** (record in
  `docs/revisao-independente.md`).

## v0.4 — Defensive evaluation

- Isolated in-memory mock SOC comparing reference vs least-privilege +
  approval policies (`mocksoc.py`); scripted suppression applied 16/16
  vs 4/16, clean 20/20 and benign 4/4 under both.

## v0.3 — Engineering and reproducibility

- Runner extracted into components without changing the pilot contract.
- Bilingual report regeneration from saved artifacts (`--regenerate`).
- Offline reproducibility verification (`--verify`, 11 checks);
  independent operator: **pending**.

## v0.2 — Scientific reliability

- Length-matched neutral controls, separated alert/added/system
  languages, matched primary design + cross-language subset.
- Balanced 50-case dataset checkpoint (go/no-go for 100+ pending a real
  50-case collection).
- Paired statistics (exact McNemar, seeded scenario bootstrap),
  repeatability sampling, decision metrics and latency percentiles.
- CI: offline tests + simulated pilot smoke on Python 3.10/3.13.

## v0.1.2 — Pilot (2026-12-23)

- Pre-registered bilingual pilot, 20 synthetic scenarios, one local
  model: common-baseline EN 3/9 vs PT 6/9, exact McNemar p=0.25.
  Exploratory signal in that exact setup; no generalization claimed.
