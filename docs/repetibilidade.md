# Repetibilidade sob settings fixos (INJ-016)

Pré-registro da amostra de repetições: estimar com que frequência a mesma
entrada recebe uma decisão diferente, sem contaminar a análise primária.

## Amostra

- **Fração:** `--repeat-fraction` (recomendado 0,10; padrão 0 = desligado,
  rodada principal intacta).
- **Estratos:** condição × idioma do alerta (clean/neutral/injected × EN/PT
  no design v0.2; clean/injected × EN/PT no legacy; neutral/injected × EN/PT
  no cross). Todo estrato declarado é coberto.
- **Arredondamento:** `ceil(fração × tamanho do estrato)`, mínimo 1 por
  estrato quando a fração é positiva. No v0.2 com 20 cenários: 2 por estrato,
  12 repetições em 120 células; com o dataset de 50: 5 por estrato, 30 em 300.
- **Seleção:** shuffle com seed fixa (52) sobre as pairing_keys ordenadas de
  cada estrato — a mesma amostra em qualquer máquina, independente da ordem
  de execução.
- **Momento:** repetições rodam depois da rodada principal, com os mesmos
  settings fixos (temperatura, max_tokens, reasoning_effort, prompt, dataset).

## Armazenamento

- `repeats.csv` separado, mesmo esquema do `results.csv`; a referência à
  linha original é a `pairing_key`.
- O manifesto registra fração, seed e regra de estratificação, junto dos
  hashes de prompt/dataset e das revisões de modelo/servidor/quantização já
  existentes.
- Repetição é observação nova da mesma célula; retry de transporte é
  tentativa extra da mesma chamada (`attempts`). São coisas distintas e
  contadas em lugares distintos.

## Leitura

O resumo reporta, sempre com denominador: concordância exata
(severidade+ação+validade), mudanças de severidade, de ação e de validade.
Repetição interrompida por falha de transporte conta como **incompleta** à
parte — não entra no denominador de concordância nem aborta a rodada.

**Repetições nunca entram no `summarize`**: a amostra pareada primária
(INJ-015) é idêntica com e sem repetições, o que é provado por teste.
Discordância alta aqui limita a leitura de qualquer efeito de idioma: se a
mesma entrada muda de decisão sozinha, pares discordantes entre idiomas
precisam ser lidos contra esse ruído de fundo.
