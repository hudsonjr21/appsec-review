# Relatório de segurança · vulnerable-app (exemplo)
Data: 2026-12-24 · Revisor: agente com appsec-review · Commit: exemplo
Stack: Node.js, Express, JWT, Multer · Escopo: repositório inteiro + site local

## Resumo
| Crítico | Alto | Médio | Baixo |
|---|---|---|---|
| 9 | 9 | 7 | 2 |

**Pode subir?** Não. Autorização quebrada (IDOR e admin aberto), JWT sem verificação e injeções de SQL e de comando permitem tomar o sistema inteiro. Corrija primeiro C1 a C4.

## Achados (recorte)

### C1 · JWT aceito sem verificar assinatura · CRÍTICO
- **Onde:** `server.js:38`
- **Referência:** API2:2023 · W25 A07 · checklist 1b
- **Evidência:** `const payload = jwt.decode(token);`
- **Impacto:** qualquer pessoa monta um token com `sub: 3` e vira admin.
- **Como provar:** token com payload `{"sub":3}` e assinatura qualquer em `GET /api/admin/users` → 200.
- **Correção proposta:**
  ```js
  const payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] });
  ```
  e `expiresIn: "15m"` no `jwt.sign`; `JWT_SECRET` com 48 bytes aleatórios no `.env`.
- **Esforço:** baixo · **Status:** pendente

### C2 · IDOR em pedidos · CRÍTICO
- **Onde:** `server.js:62`
- **Referência:** API1:2023 · W25 A01 · checklist X1
- **Evidência:** `orders.find((x) => x.id === Number(req.params.id))`
- **Impacto:** usuário B lê o pedido 101 da usuária A.
- **Como provar:** `authz-test.sh /api/orders/101` → B recebe 200.
- **Correção proposta:** `orders.find((x) => x.id === id && x.userId === req.user.id)`; 404 quando não achar.
- **Status:** pendente

### C3 · Rota de admin sem checagem de papel · CRÍTICO
- **Onde:** `server.js:67` · API5:2023 · checklist 9
- **Correção proposta:** `if (req.user.role !== "admin") return res.status(403).end();`

### C4 · Command injection em `/api/convert` · CRÍTICO
- **Onde:** `server.js:93` · W25 A05 · checklist 10
- **Como provar:** `GET /api/convert?file=x;id` executa `id` no servidor.
- **Correção proposta:** `execFile("convert", [arquivoValidado, "out.png"])` com nome validado por allowlist.

### A1 · Login sem rate limit · ALTO
- **Onde:** `server.js:45` · API4:2023 · checklist 12
- **Como provar:** 40 tentativas seguidas, nenhuma 429.
- **Correção proposta:** `express-rate-limit` com 10 tentativas por 15 min em `/api/login` + limite na borda.

*(demais achados seguem o mesmo formato)*

## Checklist (recorte)
| # | Item | Status | Achado |
|---|---|---|---|
| 1 | Autenticação de verdade | Achado | C1 |
| 5 | Hash nas senhas | Achado | C6 |
| 9 | Rotas de admin trancadas | Achado | C3 |
| 12 | Limite de requisições | Achado | A1 |
| 13 | CORS restrito | Achado | A4 |
| 14 | Cabeçalhos de segurança | Achado | M1 |
| X1 | IDOR/BOLA | Achado | C2 |
| 3 | Banco protegido | N/A | banco em memória |

## Varreduras
| Ferramenta | Resultado |
|---|---|
| scan.sh | 8 alertas fortes, 25 avisos |
| authz-test.sh | 2 falhas (IDOR, BFLA) |
| npm audit | rodar após `npm install` |

## Fora do escopo
Servidor de produção (não existe), regras de negócio além do checkout.

## Próximos passos
1. Aprovar correção de C1 a C4.
2. Depois, altos (A1 a A9) e headers.
