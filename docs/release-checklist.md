# Release checklist — v1.0.0-rc

Estado: **release candidate preparado; publicação não aprovada.**
Nenhuma tag ou release sai sem aprovação separada do mantenedor.

## Evidência

- [x] CI verde (Python 3.10 e 3.13): testes offline + piloto simulado
  em todo push/PR.
- [x] Testes offline de checkout limpo: suíte completa passando.
- [x] `--verify` 11/11: contagens do piloto (EN 3/9, PT 6/9, p=0,25),
  digests e ordem reconciliados com o manifesto publicado.
- [x] Links internos da documentação validados.
- [x] Revisão de dados sensíveis: apenas dados sintéticos; nenhum
  identificador pessoal nos cenários, issues ou artefatos.
- [x] Licença aprovada pelo mantenedor: MIT para código, dados e docs
  (2026-12-31).

## Limitações e achados não resolvidos (visíveis no release)

- Operador independente da verificação de reprodutibilidade: pendente.
- Revisor independente de gabaritos/tradução: pendente.
- Coleta real no desenho v0.2 ainda não executada; go/no-go para
  dataset 100+ pendente após coleta de 50.
- Conclusões limitadas ao setup do piloto
  (`docs/limites-generalizacao.md`).
- Resultados simulados e experimentais identificados separadamente em
  todos os relatórios.

## Portão de publicação

- [ ] Aprovação explícita do mantenedor para tag `v1.0.0` e release.
- [ ] Notas de release conferidas contra este checklist e o CHANGELOG.
