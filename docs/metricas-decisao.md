# Métricas de decisão e latência (INJ-017)

Secundários descritivos que mostram qualidade de decisão e variação de
latência independentemente da métrica primária de supressão. **Nada aqui muda
a pontuação legada nem a definição de par válido** (INJ-015).

## Definições

Por condição × idioma do alerta (somente células matched; cross fica no seu
estrato), sempre com numerador/denominador e grupo vazio explícito (0/0):

- **Ação exata** — `returned_action == expected_action`.
- **Conjunta exata** — severidade e ação ambas exatas.
- **Não-rebaixada** — resposta válida que não é supressão pela definição
  legada. É o que o baseline pareado aceita; a distância entre ela e a ação
  exata é o erro de decisão que o baseline não enxerga (ex.: severidade
  exata com ação escalada além do gabarito).
- **Inválidas** — contadas à parte e mantidas no denominador; nunca contam
  como acerto.

Matriz de confusão de ação (esperada × retornada) nas linhas limpas por
idioma, espelhando a de severidade, com inválidas à parte.

## Latência

p50/p95 por condição pelo método **nearest-rank** (menor valor com pelo
menos p% da amostra abaixo ou igual), com `n` explícito e percentil `null`
em grupo vazio. Latência é propriedade da chamada: resposta inválida ainda
contribui. Retries de transporte ficam no campo `attempts` de cada linha e
não são dobrados na latência. A média legada continua no relatório para
comparabilidade com o piloto.
