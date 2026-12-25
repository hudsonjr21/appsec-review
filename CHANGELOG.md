# Changelog

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e [SemVer](https://semver.org/lang/pt-BR/).

## [1.1.0] - 2026-12-25
### Adicionado
- `scan.sh`: avisos para limite de body alto demais (o padrão do express, 100kb, não gera aviso), `jwt.sign` sem `expiresIn`, rota de admin sem checagem de papel, resposta que devolve o objeto do usuário inteiro e mensagens de login que revelam se o usuário existe.
- `scan.sh`: mostra a versão do Next.js com o lembrete de conferir os avisos de segurança.
### Alterado
- `scan.sh`: `npm audit --package-lock-only` (não precisa de `node_modules`).
- `scan.sh`: ignora arquivos Markdown nas checagens de código (citam padrões de exemplo); a busca de segredos continua lendo Markdown.
- App de exemplo: tabela atualizada, o `scan.sh` agora aponta 26 das 27 falhas.
- Menos falso positivo, medido em 24 projetos reais (alertas fortes caíram de 66 para 3, e os 2 reais continuaram): ignora testes, QA, migrations, seeds, scripts e comentários nas checagens de código; ignora lockfiles; strings de conexão com variável `${...}` ou host local; `$queryRaw` com template (já parametrizado); `exec` só com interpolação; stack trace só fora de logger; mensagem de login só em arquivos de autenticação; webhook só em rotas de webhook; histórico do Git só com linhas curtas e chave no formato real.
- Revisão do PR: `jwt.sign` e todos os achados de segredo mascaram cada string entre aspas; o filtro de ruído olha só o nome do arquivo e o começo do código (uma rota `/api/test/` não some mais); voltam a ser detectados `child_process.exec(...)`, SQL concatenado com `params.`/`query.`, webhook em `app.all` e senha que começa com `$` em string de conexão. O filtro de ruído passa as expressões ao awk por `ENVIRON` (com `-v`, o gawk tirava as barras e descartava tudo); o histórico volta a pegar chave PEM atribuída a variável e ignora `node_modules`, `vendor` e `dist` versionados. Blade `{!!...!!}` volta a ser apontado também sem espaço (o par de fechamento separa do `{!!x}` do JSX). `eval(`/`exec(` no começo da linha, rota Flask `@app.route` de webhook e SQL concatenado com variável simples (`+ input`) voltam a ser apontados. Senha fixa em conexão com `localhost` ou serviço de contêiner (`db`, `postgres`...) vira aviso em vez de sumir; o histórico não corta linha longa que tenha cabeçalho PEM.
- bcrypt: aviso só abaixo de custo 10, que é o mínimo da OWASP; textos ajustados.
- md5/sha1 viram aviso (são exigidos em alguns padrões, como o QR Code da NFC-e).

## [1.0.0] - 2026-12-24
### Adicionado
- Skill `appsec-review` para Claude Code: regras, fluxo, gravidade e modos (rápida, API, servidor, deploy, PR).
- Checklist de 27 itens de pré-lançamento + 8 extras do OWASP, cada um com detectar, provar, corrigir e verificar.
- Mapa OWASP Top 10 (2021 e 2025) e OWASP API Security Top 10 (2019 e 2023).
- Guias de testes de API, headers e CSP, segredos e histórico do Git, dependências, logs, servidor e outras stacks.
- `scan.sh` (só leitura, Linux, macOS e Git Bash) e `authz-test.sh` (matriz BOLA/BFLA).
- `AGENTS.md` para Codex, Antigravity, Cursor e Gemini CLI.
- Instaladores `install.sh` e `install.ps1`.
- App de exemplo com 27 falhas plantadas e relatório de exemplo.
