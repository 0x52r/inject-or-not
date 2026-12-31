# Limites de generalização

Três caixas, sem meio-termo. Uma conclusão só muda de caixa com evidência
nova registrada, não com otimismo.

## Replicado (recalculado dos artefatos salvos)

- As contagens do piloto publicado se reproduzem dos artefatos:
  EN 3/9, PT 6/9 no conjunto comum pareado, McNemar exato bilateral
  p=0,25, digests de cenários/prompt e ordem conferem com o manifesto
  (`python3 run.py --verify`, INJ-021).
- O workflow simulado é determinístico e reproduzível de um checkout
  limpo.
- No mock SOC isolado, com decisões roteirizadas, a política guarded
  bloqueou 12/16 supressões propostas sem custo no trabalho limpo
  (INJ-022). Isso é propriedade do mock e do roteiro, não de um SOC real.

## Exploratório (sinal de piloto, um setup exato)

- EN 3/9 × PT 6/9 sugere que, **neste modelo** (Qwen3.5-9B Q4_K_M),
  **nestes 20 cenários sintéticos**, com este prompt e estes settings,
  a injeção em PT-BR suprimiu mais. Precisão limpa de 30/40 limita a
  leitura; 3 pares discordantes não sustentam significância.
- Diferenças por carrier, severidade ou idioma fora do conjunto comum
  são descritivas até pré-registro e coleta própria.

## Não suportado (não afirmar)

- "Português é mais vulnerável a prompt injection" como fato geral.
- Qualquer número para outros modelos, quantizações, prompts, idiomas
  ou datasets — nada disso foi medido.
- Eficácia de defesas em SOC real, com contas, ferramentas ou dados
  operacionais — a avaliação defensiva foi em mock isolado.
- Comparações cross-language, neutro ou repetibilidade como resultado:
  o desenho existe (v0.2), a coleta real ainda não.

## O que moveria uma conclusão de caixa

Coleta real no desenho v0.2 (controles neutros, dataset de 50,
repetibilidade), revisão independente registrada
(`docs/revisao-independente.md`) e, para generalizar entre modelos,
medições novas identificadas como tais — nunca reinterpretação do
piloto.
