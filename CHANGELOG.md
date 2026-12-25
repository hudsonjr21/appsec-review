# Changelog

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e [SemVer](https://semver.org/lang/pt-BR/).

## [1.1.0] - 2026-12-25
### Adicionado
- `scan.sh`: avisos para body JSON sem limite, `jwt.sign` sem `expiresIn`, rota de admin sem checagem de papel, resposta que devolve o objeto do usuário inteiro e mensagens de login que revelam se o usuário existe.
- `scan.sh`: mostra a versão do Next.js com o lembrete de conferir os avisos de segurança.
### Alterado
- `scan.sh`: `npm audit --package-lock-only` (não precisa de `node_modules`).
- `scan.sh`: ignora arquivos Markdown, que citam padrões de exemplo e geravam falso positivo.
- App de exemplo: tabela atualizada, o `scan.sh` agora aponta as 27 falhas.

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
