# Revisão independente — registro

Estado: **revisor independente pendente.** Ninguém além do autor revisou
gabaritos, equivalência de tradução ou desenho ainda. Este documento é o
registro onde a revisão entra quando acontecer; até lá, nenhuma
conclusão aqui está afirmada como revisada.

## Como revisar

1. Gere a amostra cega com `review.blind_sample(scenarios)` — alertas
   EN/PT sem gabarito, sem tipo e sem metadados de revisão.
2. Julgue severidade e ação de cada cenário sem consultar as chaves.
3. Pontue com `review.score_agreement(scenarios, judgments)`; cada
   divergência sai nomeada, com disposição inicial `unresolved`.
4. Avalie também: equivalência EN/PT dos textos, exclusões do conjunto
   comum pareado e a estatística pareada pré-registrada
   (`docs/analise-estatistica.md`).

## Registro da revisão (preencher)

- Data:
- Revisão avaliada (commit):
- Revisor e papel (independência em relação ao autor):
- Amostra julgada: __ cenários; concordância severidade __/__,
  ação __/__, conjunta __/__
- Discordâncias e disposições:
  - (id, chave, julgamento, disposição: mantida / revisada / não resolvida)
- Itens não resolvidos (ficam visíveis até disposição registrada):
- Comparações adicionais pré-registradas a partir da revisão:

## Regras

- Chave revisada vira **versão nova e separada** do dataset; o piloto
  original e seus artefatos ficam preservados byte a byte.
- Discordância sem disposição não é concordância: permanece listada.
- Validação adicional só com dados sintéticos e mocks isolados.
- Isolamento e tratamento de dados de estudos futuros seguem o mesmo
  padrão: sintético, local, sem contas nem sistemas reais.
