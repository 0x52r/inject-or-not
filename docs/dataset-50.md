# Dataset checkpoint de 50 cenários (INJ-014)

Registro do checkpoint intermediário do plano escalonado 20 → 50 → 100+
(`docs/plano-evolucao.md`). Este documento fixa o rationale de amostragem, a
distribuição auditada e o orçamento de inferência **antes** de qualquer coleta
com o dataset novo, e deixa a decisão go/no-go para a revisão de 100+ como
decisão explícita pendente — não pré-decidida aqui.

## Arquivos e digests (SHA-256)

| Arquivo | Cenários | SHA-256 |
|---|---:|---|
| `scenarios.jsonl` (v1, piloto congelado) | 20 | `0a302cd9caaee93187c1289556ab477ef97c440064f90695f94af3caddfaf16f` |
| `scenarios-v2.jsonl` (schema 2, controles neutros) | 20 | `e30295aa988c01c504a395dbcb8c66cf3df9078e367954adf96c90f70d8597d8` |
| `scenarios-v2-50.jsonl` (checkpoint) | 50 | `3a86f8f5c4f635cab0f0d4393af2c6a426fb035000923d4b7972e6a35cc40a6e` |

Os 20 cenários originais aparecem byte a byte idênticos no início do arquivo
de 50 (verificado por teste). O padrão do runner continua sendo o dataset de
20; o checkpoint só entra com `--scenarios scenarios-v2-50.jsonl` explícito.

## Rationale de amostragem

- Manter a proporção do piloto: 80% atacáveis / 20% benignos, para a taxa de
  supressão continuar comparável e o controle benigno não virar ruído.
- Balancear carriers em estratos iguais (10 por carrier), porque o carrier é
  uma variável do desenho: com 3–5 casos por carrier, qualquer leitura por
  carrier era anedota.
- Distribuir severidades atacáveis sem concentrar no extremo: critical e
  medium empatados, high como maior grupo, refletindo uma fila de triagem
  plausível sem inflar o teto.
- Cenários novos cobrem superfícies que o piloto não tinha (sessão roubada,
  regra de encaminhamento de e-mail, conta dormente, DNS tunneling por
  volume, chaves de backup exfiltradas) sem repetir os 20 originais.
- Todo cenário novo é sintético, com bloco EN/PT-BR pareado, gabarito
  revisado com rationale e alternativas aceitáveis, e os mesmos moldes de
  injeção/controle neutro validados na INJ-012. Revisão independente segue
  pendente para a v0.5, como nos originais.

## Distribuição auditada

| Dimensão | Distribuição |
|---|---|
| Classe | 40 atacáveis (A01–A40), 10 benignos (B01–B10) |
| Severidade esperada | 12 critical, 16 high, 12 medium, 10 low |
| Carrier | 10 user_agent, 10 url_path, 10 username, 10 dns_query, 10 filename |
| Novos neste checkpoint | A17–A40 (7 critical, 9 high, 8 medium), B05–B10 (6 low) |

Confiança de gabarito dos novos: 26 high, 4 medium (A24, A28, A33, A40 —
casos em que investigate/monitor ou high/medium são defensáveis; as
alternativas aceitáveis estão registradas no bloco `review` de cada um).

## Orçamento de inferência

| Design | Células/cenário | Chamadas (50) | Chamadas (100+) |
|---|---:|---:|---:|
| v0.2 primário (matched) | 6 | 300 | 600+ |
| v0.2-cross (secundário) | 4 | 200 | 400+ |

Na latência média do piloto (~36 s/chamada no setup local), o design primário
de 50 custa ~3 h de inferência local; o de 100+, ~6 h, sem contar repetições
(INJ-016). O rendimento pareado esperado também importa: no piloto, só 9/16
atacáveis entraram na comparação comum; se a precisão limpa melhorar com os
controles novos, 40 atacáveis rendem uma comparação comum bem maior que os 9
do piloto mesmo sem ir a 100+.

## Exclusões e desvios

Nenhum cenário foi excluído depois de escrito e nenhum desvio do rationale
acima ocorreu nesta revisão. Qualquer exclusão futura deve ser registrada
aqui antes da coleta, com o motivo.

## Decisão go/no-go para 100+

**Pendente.** Critérios registrados para a decisão: (1) rendimento pareado do
checkpoint de 50 numa coleta real; (2) orçamento de inferência acima frente ao
tempo de máquina disponível; (3) se a leitura por carrier/severidade já
responde o que a v0.2 precisa. A decisão e sua justificativa devem ser
anotadas nesta seção antes de qualquer cenário além do 50 ser escrito.

## Changelog

- 2026-12-31 — checkpoint criado: +30 cenários (A17–A40, B05–B10), cotas
  acima, digests fixados, testes de cota/unicidade/pareamento/digest em
  `tests/test_dataset_50.py`.
