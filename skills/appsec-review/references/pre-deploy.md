# Checklist final antes do deploy

Marque cada linha. Qualquer item Crítico aberto = não subir.

## Código
- [ ] Toda rota sensível exige login no servidor (1)
- [ ] Toda rota com ID filtra pelo dono (X1)
- [ ] Rotas de admin checam papel no servidor (9)
- [ ] Entrada validada por schema; campos extras recusados (6, X2)
- [ ] Resposta não devolve hash, tokens nem dados de outros (X2)
- [ ] Nenhuma consulta com concatenação; sem `exec`/`eval` com input (10)
- [ ] Sem `dangerouslySetInnerHTML`/`innerHTML` com input não sanitizado (7)
- [ ] Senhas com argon2id ou bcrypt cost ≥ 10 (5)
- [ ] JWT com algoritmo fixo, `exp` curto e segredo forte (1b)
- [ ] Reset de senha com token aleatório, expiração e uso único (17)
- [ ] Preço/total calculado no servidor; webhook com assinatura verificada (19)
- [ ] Upload com limite de tamanho, tipo por magic bytes e nome aleatório (18)
- [ ] Fetch de URL do usuário protegido contra SSRF; redirecionamento só para dentro do site (X3)
- [ ] Recursos com IA: login, limite de custo, saída tratada como entrada de usuário (X9)
- [ ] Erros retornam mensagem genérica; nada "falha aberto" (20, X5)

## Configuração
- [ ] `.env*` fora do Git; app valida variáveis no boot (11)
- [ ] Nenhum segredo com prefixo público nem no bundle (2)
- [ ] Histórico do Git varrido; chaves vazadas revogadas (24, 25)
- [ ] `NODE_ENV=production` / debug desligado; sem rotas de teste (20)
- [ ] CORS com lista de origens (13)
- [ ] Headers de segurança e CSP (ao menos Report-Only) (14)
- [ ] Cookies `HttpOnly; Secure; SameSite` (15)
- [ ] Proteção CSRF em rotas com cookie (16)
- [ ] Rate limit em login, cadastro, reset, e-mail/SMS e IA (12)
- [ ] Source maps fora da produção (23)

## Dependências
- [ ] `npm audit --omit=dev` (ou equivalente) sem Alto/Crítico sem justificativa (21)
- [ ] Framework na versão com as correções de segurança mais recentes (21)
- [ ] Pacotes sem uso removidos; lockfile commitado (22, X4)

## Servidor e borda
- [ ] HTTPS com redirect e HSTS; Cloudflare em Full (strict), se usar (4)
- [ ] Banco e Redis inacessíveis de fora, inclusive portas publicadas pelo Docker; usuário do banco sem superpoderes (3)
- [ ] `.env`, `.git`, backups e `.map` dão 403/404 no site no ar (23)
- [ ] SSH só com chave, firewall, fail2ban, atualizações automáticas
- [ ] App em `127.0.0.1` atrás do proxy, rodando sem root

## Operação
- [ ] Logs de login, admin e pagamentos, sem dados sensíveis (8)
- [ ] Alerta para picos de erro e falhas de login (8)
- [ ] Backup do banco testado (restore)
- [ ] Endpoints antigos e staging desligados ou protegidos (X6)
- [ ] `scan.sh` rodado e relatório atualizado (26, 27)
