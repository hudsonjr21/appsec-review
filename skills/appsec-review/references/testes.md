# Testes de autorização e de API

Rode só contra ambientes seus (local, homologação ou produção sua). Nunca contra sistemas de terceiros sem autorização por escrito.

## Preparação
- Dois usuários comuns (A e B) e, se houver, um admin. Pegue os tokens/cookies de cada um (DevTools → Network → header `Authorization` ou `Cookie`).
- Uma lista das rotas (do código ou do Swagger/OpenAPI).
- Com A, crie um recurso de cada tipo (pedido, arquivo, perfil, mensagem) e anote os IDs.

## Matriz de autorização (BOLA/IDOR e BFLA)
Para cada rota com ID, preencha:

| Rota | Sem token | Usuário A (dono) | Usuário B | Admin |
|---|---|---|---|---|
| GET /api/pedidos/:id | 401 | 200 | **403/404** | 200 |
| PUT /api/pedidos/:id | 401 | 200 | **403/404** | 200 |
| DELETE /api/pedidos/:id | 401 | 200/204 | **403/404** | 200/204 |
| GET /api/admin/usuarios | 401 | **403** | **403** | 200 |

Qualquer 200 em negrito-esperado-403 é Crítico.

### Script pronto
`scripts/authz-test.sh` automatiza a matriz para GET (seguro, não altera dados). Para PUT/DELETE, rode só em homologação com `--write`.
```bash
BASE=https://homolog.exemplo.com \
TOKEN_A="Bearer eyJ..." TOKEN_B="Bearer eyJ..." \
bash scripts/authz-test.sh /api/pedidos/123 /api/arquivos/abc admin:/api/admin/usuarios
```
Passe só rotas de recursos que pertencem a A. Marque rotas de admin com `admin:` (A e B devem receber 403). Rotas do próprio usuário, como `/api/me`, ficam de fora porque cada um vê os próprios dados.
Para sessão por cookie use `COOKIE_A="session=..."` e `COOKIE_B=...`.

## Teste de autenticação
```bash
# sem token
curl -s -o /dev/null -w "%{http_code}\n" $BASE/api/me                       # 401
# token adulterado (troque um caractere da assinatura)
curl -s -o /dev/null -w "%{http_code}\n" -H "Authorization: Bearer ${TOKEN_A%?}x" $BASE/api/me   # 401
# alg none: header {"alg":"none"} + payload sem assinatura
curl -s -o /dev/null -w "%{http_code}\n" -H "Authorization: Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0." $BASE/api/me  # 401
```

## Mass assignment e exposição de dados
```bash
curl -s -X PATCH $BASE/api/me -H "Authorization: $TOKEN_A" -H 'content-type: application/json' \
  -d '{"nome":"teste","role":"admin","isAdmin":true,"credits":999999}'
curl -s $BASE/api/me -H "Authorization: $TOKEN_A"     # role/credits não podem ter mudado; sem hash/tokens na resposta
```

## Limites
```bash
# rate limit no login → deve aparecer 429
for i in $(seq 1 40); do curl -s -o /dev/null -w "%{http_code}\n" -X POST $BASE/api/login \
  -H 'content-type: application/json' -d '{"email":"x@x.com","password":"errada"}'; done | sort | uniq -c
# body grande → 413
head -c 2000000 /dev/zero | tr '\0' 'a' | curl -s -o /dev/null -w "%{http_code}\n" -X POST $BASE/api/contato \
  -H 'content-type: application/json' --data-binary @-
# paginação sem teto
curl -s "$BASE/api/produtos?limit=100000" | head -c 300
```

## Injeção (rápido)
```bash
curl -s "$BASE/api/busca?q=%27"                       # erro de SQL na resposta = problema
curl -s -X POST $BASE/api/login -H 'content-type: application/json' \
  -d '{"email":{"$ne":null},"password":{"$ne":null}}'  # NoSQL: não pode logar
```

## Erros e métodos
```bash
curl -s $BASE/api/pedidos/nao-existe-%%%      # sem stack trace
curl -s -X TRACE -o /dev/null -w "%{http_code}\n" $BASE/   # 405/403
curl -s -X OPTIONS -i $BASE/api/x | grep -i allow
```

## Webhook de pagamento
```bash
curl -s -o /dev/null -w "%{http_code}\n" -X POST $BASE/api/webhook \
  -H 'content-type: application/json' -d '{"type":"payment.approved","data":{"id":"fake"}}'   # 400/401, nunca liberar
```

## Testes automatizados (recomendado)
Transforme a matriz em testes (Vitest/Jest + Supertest, Playwright request) e rode no CI:
```ts
it("B não lê pedido de A", async () => {
  const r = await request(app).get(`/api/pedidos/${pedidoA}`).set("Authorization", tokenB);
  expect([403, 404]).toContain(r.status);
});
```

## Ferramentas de varredura dinâmica (opcional)
- OWASP ZAP baseline: `docker run -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t https://homolog.exemplo.com`
- nuclei: `nuclei -u https://homolog.exemplo.com -severity medium,high,critical`
Só em alvos seus. São scanners: geram falso positivo e não substituem a revisão.
