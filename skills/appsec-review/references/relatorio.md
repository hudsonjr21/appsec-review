# Modelo do SECURITY-REPORT.md

Salve na raiz do projeto e sugira adicioná-lo ao `.gitignore` (o relatório descreve como atacar o sistema).

```markdown
# Relatório de segurança · <projeto>
Data: AAAA-MM-DD · Revisor: <agente/modelo> · Commit: <hash curto>
Stack: <ex.: Next.js 15, Prisma, PostgreSQL, nginx, Cloudflare> · Escopo: <repo inteiro | API | servidor | site no ar>

## Resumo
| Crítico | Alto | Médio | Baixo |
|---|---|---|---|
| 0 | 0 | 0 | 0 |

**Pode subir?** Não (há críticos) · Sim, com ressalvas · Sim
<2–3 frases: o maior risco e o que resolver primeiro>

## Achados

### C1 · <título curto> · CRÍTICO
- **Onde:** `src/app/api/pedidos/[id]/route.ts:14`
- **Referência:** OWASP API1:2023 (BOLA) · W25 A01 · checklist X1
- **Evidência:**
  ```ts
  const pedido = await prisma.pedido.findUnique({ where: { id: params.id } });
  ```
- **Impacto:** qualquer usuário logado lê pedidos de outros trocando o ID.
- **Como provar:** `TOKEN_B=... bash scripts/authz-test.sh /api/pedidos/<id-de-A>` → 200.
- **Correção proposta:**
  ```ts
  const pedido = await prisma.pedido.findFirst({ where: { id: params.id, userId: user.id } });
  ```
- **Esforço:** baixo · **Status:** pendente

### A1 · ... · ALTO

## Checklist
| # | Item | Status | Achado |
|---|---|---|---|
| 1 | Autenticação de verdade | OK | — |
| X1 | IDOR/BOLA | Achado | C1 |
| ... | ... | N/A (motivo) | — |

## Varreduras
| Ferramenta | Resultado |
|---|---|
| scan.sh | 3 avisos (ver C2, M1, B1) |
| npm audit | 1 alta (pacote x@1.2, corrigida em 1.3) |
| gitleaks | 0 / não instalado |

## Fora do escopo / não verificado
<o que não deu para checar e por quê; inclua a lista "Não foi verificado" do scan.sh e as pastas que não foram lidas>

## Próximos passos
1. Corrigir C1 e C2 (aguardando aprovação)
2. ...
```

## Regras do relatório
- Nunca cole segredo: `sk_l****` em `.env.local:3`.
- Ordene por gravidade; IDs estáveis (C1, A1, M1, B1) para o usuário responder "corrige C1 e A2".
- Cada achado com arquivo:linha, evidência, impacto, como provar e correção.
- Seja honesto sobre o que não foi verificado. "OK" exige evidência (arquivo lido ou teste feito); a varredura sem aviso não é evidência.
- Depois das correções, mude o status para "corrigido" com a prova (comando e resultado).
