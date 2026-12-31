# Reprodutibilidade — checklist do segundo operador

Objetivo: determinar o que outro pesquisador consegue reproduzir de um
checkout limpo, sem sobrescrever a evidência publicada e sem confundir
reprodução exata com nova medição.

## O que é reproduzível sem modelo nem rede

1. **Cálculos arquivados** — o resumo do piloto publicado é recalculado do
   `results.csv` salvo e comparado com o manifesto (contagens, ordem,
   digests de entrada).
2. **Workflow simulado** — o modelo falso determinístico roda o pipeline
   inteiro e produz os artefatos esperados.

Comando único, de um checkout limpo:

```bash
python3 run.py --verify
```

Saída esperada: todas as checagens `PASS`, `RESULT: all checks passed`,
exit 0. Qualquer divergência sai como `FAIL` nomeado e exit 1 — nunca
como aprovação.

## Checklist do operador independente

Registre, num arquivo ou issue próprios:

- [ ] Revisão do checkout (`git rev-parse HEAD`) e origem (clone limpo,
      sem arquivos locais herdados)
- [ ] Ambiente: versão do Python, sistema operacional, hardware
- [ ] Comandos exatos executados, na ordem
- [ ] Saída completa do `--verify` (não só o resultado final)
- [ ] Digests observados: `scenarios.jsonl` e prompt, comparados com o
      manifesto do piloto
- [ ] Desvios: qualquer diferença de contagem, ordem, hash ou
      pré-requisito faltando — explícita, mesmo que pareça menor
- [ ] Tempo total e qualquer passo que exigiu decisão sua

## Campos variáveis (esperado diferir)

`latency_ms`, timestamps (`started_at`, `finished_at`, `run_started_at`),
`run_id`, `base_url`, `hardware`, `platform`, `python_version`,
`git_commit`. Todo o resto — contagens, ordem das linhas, digests,
settings registrados (temperatura, max_tokens, seed de ordem) — tem que
bater exato.

## Reprodução exata × nova medição

- **Reprodução exata**: recalcular dos artefatos salvos e rodar o
  simulado. É o que o `--verify` cobre.
- **Nova medição**: rodar inferência real de novo, mesmo com o mesmo
  modelo e settings. Produz números novos; deve ser identificada como
  replicação separada, com manifesto próprio, nunca como "o piloto
  reproduzido". Só com autorização e hardware/modelo registrados
  (quantização, revisão do servidor, settings fixos do protocolo).

## Estado atual

- Verificação do autor executada em checkout limpo: todas as checagens
  passaram (piloto EN 3/9, PT 6/9, p=0,25; digests conferem; simulado
  80 linhas).
- **Operador independente: pendente.** Ninguém além do autor rodou este
  checklist ainda; até lá, a reprodução independente não está afirmada.
