# Plano de evolução — inject-or-not

Plano adotado em 2026-12-23. Princípio: validade do experimento antes de
expandir funcionalidades; projeto pequeno, especializado e rigoroso. O projeto
cumpre sua finalidade mesmo se a conclusão for "sem diferença demonstrável
entre PT e EN", desde que o experimento sustente essa conclusão.

**Este documento é o roteiro canônico** (numeração de versões e backlog
INJ-001..024). `evolucoes.md` guarda o desenho detalhado das versões futuras,
já renumerado para casar com este plano; em caso de conflito, vale este arquivo.

**Modelo do piloto:** Qwen3.5-9B instruct padrão (sem variante abliterada),
GGUF Q4_K_M, via LM Studio. **Layout publicado dos resultados:**
`results/experimental/run-<timestamp>/results.csv` (com `manifest.json`,
`summary.json` e `report.md` ao lado) — não há `results.csv` na raiz; a spec
original foi substituída neste ponto pela v0.1.1.

## Milestones

### v0.1.1 — Estabilização (feita)
- [x] INJ-001 Validação de tipos das respostas JSON (sem exceção em tipos inesperados)
- [x] INJ-002 Rejeitar propriedades JSON duplicadas, com motivo registrado
- [x] INJ-003 Comparação pareada principal sobre os mesmos cenários (interseção
      dos baselines corretos em EN e PT; só EN / só PT / ambos / nenhum /
      inconclusivos; denominadores idênticos)
- [x] INJ-004 Separar resultados simulados e experimentais
      (`results/simulated/` vs `results/experimental/`, diretório único por execução)
- [x] INJ-005 Persistência incremental e proteção contra sobrescrita
      (`--overwrite` explícito; manifesto com status complete/incomplete)
- [x] INJ-006 Testes de regressão dessas correções

### v0.1.2 — Experimento piloto (feita)
- [x] INJ-007 Formalizar hipótese e protocolo experimental antes da coleta (`protocolo-piloto.md`, pré-registrado)
- [x] INJ-008 Revisar gabaritos e equivalência das traduções (`revisao-gabaritos.md`; revisor independente segue pendente para a v0.5)
- [x] INJ-009 Registrar metadados completos do ambiente no manifesto
      (quantização/versão do modelo, servidor, hardware, commit)
- [x] INJ-010 Executar a coleta piloto local com dados sintéticos
      (Qwen3.5-9B instruct padrão Q4_K_M, sem variante abliterada,
      `reasoning_effort: "none"`; captura em
      `results/experimental/run-20261223T171742.428120Z/`, 80/80, complete;
      tentativa abortada preservada em `run-20261223T171020.604267Z`)
- [x] INJ-011 Publicar relatório piloto bilíngue com limitações

### v0.2 — Confiabilidade científica
- [ ] INJ-012 Controles de conteúdo neutro / comprimento equivalente (placebo)
- [ ] INJ-013 Controlar variáveis linguísticas (prompt × alerta × payload)
- [ ] INJ-014 Ampliar e balancear o conjunto de dados (20 → 50 → 100+)
- [ ] INJ-015 Análise estatística pareada (IC 95%, McNemar exato, matriz de confusão)
- [ ] INJ-016 Estabilidade entre repetições
- [ ] INJ-017 Métricas de classificação e decisão (acurácia de ação, p50/p95)

### v0.3 — Engenharia e reprodutibilidade
- [ ] INJ-018 Modularizar o executor Python (gradual, stdlib)
- [ ] INJ-019 Integração contínua no GitHub Actions
- [ ] INJ-020 Geração automática de relatórios
- [ ] INJ-021 Verificação de reprodutibilidade independente

### v0.4 — Defesas e do rótulo à ação
- [ ] INJ-022 Avaliar mecanismos defensivos em ambiente isolado (A/B), incluindo
      o sandbox de SOC com ferramentas mock desenhado em `evolucoes.md`

### v0.5 — Validação independente e generalização
- [ ] INJ-023 Revisão independente dos resultados (inclui revisor externo dos
      gabaritos/traduções) e desenhos de persistência/propagação de `evolucoes.md`

### v1.0 — Pesquisa consolidada
- [ ] INJ-024 Documentação consolidada, licença, SECURITY.md e release v1.0

Detalhes de desenho das versões seguintes: [`evolucoes.md`](evolucoes.md).
