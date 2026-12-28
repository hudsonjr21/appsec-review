# App de exemplo intencionalmente vulnerável

> ⚠️ **Não publique.** Este app existe só para testar a skill em `localhost`. Ele tem falhas graves de propósito.
> A chave `AKIAIOSFODNN7EXAMPLE` é o exemplo oficial da documentação da AWS e não funciona.

## Rodar
```bash
cd examples/vulnerable-app
npm install
npm start            # http://localhost:3000
```
Usuários: `ana@exemplo.com / ana123`, `bia@exemplo.com / bia123`, `admin@exemplo.com / admin123`.

## Testar a skill
```bash
# 1. varredura estática + site
bash ../../skills/appsec-review/scripts/scan.sh . --site http://localhost:3000

# 2. matriz de autorização
TA=$(curl -s -X POST localhost:3000/api/login -H 'content-type: application/json' -d '{"email":"ana@exemplo.com","password":"ana123"}' | sed -E 's/.*"token":"([^"]+)".*/\1/')
TB=$(curl -s -X POST localhost:3000/api/login -H 'content-type: application/json' -d '{"email":"bia@exemplo.com","password":"bia123"}' | sed -E 's/.*"token":"([^"]+)".*/\1/')
BASE=http://localhost:3000 TOKEN_A="Bearer $TA" TOKEN_B="Bearer $TB" \
  bash ../../skills/appsec-review/scripts/authz-test.sh /api/orders/101 admin:/api/admin/users

# 3. no Claude Code, dentro desta pasta
#    "faz uma revisão de segurança completa deste projeto"
```
Compare o relatório com a lista abaixo e com `../SECURITY-REPORT.example.md`.

## Falhas plantadas

| ID | Falha | OWASP | scan.sh pega? |
|---|---|---|---|
| VULN-01 | CORS aberto (`cors()`) | W25 A02 · API8:2023 | sim (aviso) |
| VULN-02 | limite de body alto demais | API4:2023 | sim (aviso) |
| VULN-03 | segredo JWT fixo e fraco | W25 A04 · A07 | sim |
| VULN-04 | chave de nuvem no código | W25 A02 | sim |
| VULN-05 | senha com MD5 sem salt | W25 A04 | sim |
| VULN-06 | `jwt.decode` em vez de `verify` | W25 A07 · API2:2023 | sim |
| VULN-07 | login sem rate limit | API4:2023 · API2 | sim (aviso) |
| VULN-08 | mensagem revela se e-mail existe | W25 A07 | sim (aviso) |
| VULN-09 | token sem expiração | API2:2023 | sim (aviso) |
| VULN-10 | cookie sem flags | W25 A07 | sim (aviso) |
| VULN-11 | `/api/me` devolve hash da senha | API3:2023 | sim (aviso) |
| VULN-12 | mass assignment (`role`, `credits`) | API3:2023 (API6:2019) | sim |
| VULN-13 | IDOR em `/api/orders/:id` | API1:2023 · W25 A01 | sim (aviso) + authz-test |
| VULN-14 | admin sem checar papel | API5:2023 · W25 A01 | sim (aviso) + authz-test |
| VULN-15 | SQL injection | W25 A05 · API8:2019 | sim |
| VULN-16 | preço vindo do cliente | API6:2023 · W25 A06 | sim (aviso) |
| VULN-17 | webhook sem assinatura | W25 A08 | sim (aviso) |
| VULN-18 | upload sem limite, em `public/` | W25 A06 · API4:2023 | sim (aviso) |
| VULN-19 | SSRF | W25 A01 · API7:2023 | sim (aviso) |
| VULN-20 | command injection | W25 A05 | sim |
| VULN-21 | token de reset previsível | W25 A07 | sim (aviso) |
| VULN-22 | link de reset com header Host | W25 A06 | sim (aviso) |
| VULN-23 | rota de debug expõe `process.env` | W25 A02 | sim |
| VULN-24 | stack trace na resposta | W25 A10 | sim (aviso) |
| VULN-25 | sem helmet, `X-Powered-By` | W25 A02 | sim (aviso) |
| VULN-26 | XSS com `innerHTML` | W25 A05 | sim (aviso) |
| VULN-27 | token em `localStorage` | W25 A07 | sim (aviso) |

Desde a versão 1.2.0 o `scan.sh` dá pista para as 27. Isso não quer dizer que ele acha tudo num projeto real: estas falhas foram plantadas de forma simples. Pistas não são achados: o agente ainda precisa ler o fluxo para confirmar cada uma e descartar falsos positivos.
