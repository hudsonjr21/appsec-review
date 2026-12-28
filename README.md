# appsec-review

**Revisão de segurança para o seu projeto, feita pelo seu agente de IA, antes de cada deploy.**

Uma skill para o Claude Code (e um `AGENTS.md` para Codex, Antigravity, Cursor e Gemini CLI) que revisa aplicações web e APIs com base no **OWASP Top 10 (2021 e 2025)**, no **OWASP API Security Top 10 (2019 e 2023)**, no **OWASP LLM Top 10 (2025)** e num checklist de **27 itens de pré-lançamento** pensado para quem cria apps com IA. O agente mapeia o projeto, roda uma varredura só leitura, revisa o código item por item, prova o que achou e entrega um relatório por gravidade com a correção de cada falha. **Nada é alterado sem a sua aprovação.**

[English version](README.en.md)

---

## Sumário
- [O que ela faz](#o-que-ela-faz)
- [O que ela cobre](#o-que-ela-cobre)
- [Instalação](#instalação)
- [Como usar](#como-usar)
- [Exemplo de relatório](#exemplo-de-relatório)
- [Teste com o app vulnerável](#teste-com-o-app-vulnerável)
- [Estrutura](#estrutura)
- [Limitações](#limitações)
- [Contribuir](#contribuir) · [Licença](#licença)

## O que ela faz

1. **Mapeia** o projeto: stack, rotas, middleware, autenticação, banco, upload, pagamentos, variáveis de ambiente, servidor e CI.
2. **Varre** com `scripts/scan.sh` (só leitura): segredos, padrões perigosos, configuração, dependências, histórico do Git e, se você passar a URL, os headers, cookies, CORS e arquivos expostos do site no ar.
3. **Revisa** à mão os 27 itens + extras do OWASP, priorizando autorização, injeção e segredos.
4. **Prova** os achados graves (`scripts/authz-test.sh` monta a matriz de autorização para pegar IDOR/BOLA e rotas de admin abertas).
5. **Relata** em `SECURITY-REPORT.md`: Crítico, Alto, Médio e Baixo, cada um com `arquivo:linha`, evidência, impacto, como provar e correção.
6. **Corrige** só o que você aprovar ("corrige C1 e A2") e **verifica** cada correção.

Regras fixas: não mostra segredos (só `sk_l****`), não faz commit nem deploy, não instala ferramentas sem pedir, não roda teste destrutivo em produção.

**Pode apontar para código de terceiros.** A varredura não executa nada do projeto: a auditoria de dependências roda numa cópia só com os manifestos (sem o `.npmrc` e o `.pnpmfile.cjs` dele), o Git roda sem os comandos que o `.git/config` do projeto poderia disparar, e texto escrito para dar ordem ao agente é tratado como achado, não como instrução.

## O que ela cobre

| Bloco | Itens |
|---|---|
| Autenticação e sessão | login no servidor, JWT, hash de senha, cookies, CSRF, reset de senha |
| Controle de acesso | rotas de admin, IDOR/BOLA, mass assignment, exposição de dados, preços e pagamentos |
| Entrada e injeção | validação no servidor, SQL/NoSQL/comando, XSS, SSRF, upload |
| Segredos e configuração | chaves no código e no bundle, `.env`, histórico do Git, revogação, arquivos expostos, debug, HTTPS, banco |
| Navegador e borda | CORS, headers de segurança e CSP, rate limit |
| Dependências | audit, pacotes sem uso, supply chain, CI, Docker |
| Monitoramento | logs, alertas, erros que "falham aberto", inventário de APIs |
| Recursos com IA | prompt injection, ferramentas do modelo com permissão demais, saída sem tratamento, custo sem limite |
| Servidor | VPS, pm2/systemd, nginx, Apache, Caddy, Cloudflare, PaaS |

Exemplos de código em **Node.js, Next.js e Express**, com notas para **Python (Django, Flask, FastAPI), PHP (Laravel), Go, Java (Spring), Ruby on Rails, Supabase e Firebase**.

Mapa completo OWASP → itens: [`skills/appsec-review/references/owasp-map.md`](skills/appsec-review/references/owasp-map.md).

## Instalação

Requisitos: o agente que você usa. A varredura só precisa do que já vem no sistema (`bash`, `grep`, `awk`, `sed`). Opcional: `gitleaks`, para a busca de segredos no histórico ficar completa.

### Claude Code: como plugin (recomendado)
```
/plugin install appsec-review --marketplace hudsonjr21/appsec-review
```
Atualiza com `/plugin marketplace update appsec-review`.

### Claude Code: copiando a pasta, para todos os projetos

**macOS / Linux**
```bash
git clone https://github.com/hudsonjr21/appsec-review
cd appsec-review
bash install.sh
```

**Windows (PowerShell)**
```powershell
git clone https://github.com/hudsonjr21/appsec-review
cd appsec-review
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

Isso copia `skills/appsec-review` para `~/.claude/skills/appsec-review` (no Windows, `%USERPROFILE%\.claude\skills\appsec-review`). Para atualizar depois: `git pull` e rode de novo com `--force` (`-Force` no Windows).

**Manual:** copie a pasta `skills/appsec-review` para o local acima.

### Claude Code na nuvem e Claude.ai
A pasta `~/.claude/skills` do seu computador não vai para a nuvem. Envie a skill para a sua conta:
```bash
git archive --format=zip -o appsec-review.zip HEAD:skills appsec-review
```
Depois, em <https://claude.ai/plugins> → **Add** → **Upload plugin**, escolha o ZIP. Ela passa a carregar sozinha nas sessões na nuvem.

### Claude Code: só um projeto
```bash
bash install.sh --project /caminho/do/projeto          # macOS / Linux
.\install.ps1 -Project C:\caminho\do\projeto           # Windows
```
A skill fica em `<projeto>/.claude/skills/appsec-review` e pode ser versionada junto, para o time todo usar.

Confira a instalação: no Claude Code, digite `/skills` ou pergunte "quais skills você tem?".

### Codex, Antigravity, Cursor, Gemini CLI
```bash
bash install.sh --agents /caminho/do/projeto           # macOS / Linux
.\install.ps1 -Agents C:\caminho\do\projeto            # Windows
```
Copia o `AGENTS.md` para a raiz do projeto (se já houver um, cria `AGENTS.appsec.md` para você juntar) e as referências e scripts para `.appsec-review/`.

### ChatGPT e outros chats
Cole o conteúdo de `AGENTS.md` como primeira mensagem e depois os arquivos que quer revisar. Sem acesso ao projeto, o agente não roda a varredura: rode `scan.sh` você mesmo e cole a saída.

## Como usar

No Claude Code, dentro do projeto:

| Você pede | O que acontece |
|---|---|
| "faz uma revisão de segurança antes de subir" ou `/appsec-review` | revisão completa e `SECURITY-REPORT.md` |
| "revisão rápida de segurança" | varredura + itens críticos e altos |
| "revisa a segurança da API" | autenticação, autorização, API Top 10, testes |
| "revisa o servidor" (cole o `nginx.conf`, se quiser) | VPS, servidor web, CDN, headers |
| "roda a varredura no site https://meu-site.com" | headers, cookies, CORS, arquivos expostos no ar |
| "checklist de deploy" | lista final marcada item a item |
| "revisa este PR" | só os arquivos alterados, seguindo o fluxo de dados |
| "corrige C1 e A2" | aplica só essas correções e prova cada uma |

### Varredura sem agente
```bash
bash ~/.claude/skills/appsec-review/scripts/scan.sh .                                 # código
bash ~/.claude/skills/appsec-review/scripts/scan.sh . --site https://meu-site.com    # + site no ar
```
No Windows, rode no **Git Bash** (vem com o Git) ou no WSL. Funciona também no macOS (bash 3.2) e no Linux.

| Opção | Efeito |
|---|---|
| `--site URL` | testa também headers, cookies, CORS e arquivos expostos no ar |
| `--all` | lista todas as ocorrências, não só as 8 primeiras de cada tipo |
| `--strict` | sai com código 1 se houver alerta forte (para usar no CI) |
| `--no-deps` · `--no-history` | pula a auditoria de dependências · o histórico do Git |

No fim ela diz o que **não** conseguiu verificar. Usa a rede só para consultar vulnerabilidades por nome e versão de pacote e para o `--site`.

### Teste de autorização
```bash
BASE=https://homolog.meu-site.com TOKEN_A="Bearer ..." TOKEN_B="Bearer ..." \
  bash ~/.claude/skills/appsec-review/scripts/authz-test.sh /api/pedidos/123 admin:/api/admin/usuarios
```
Só faz GET por padrão. `--write` testa PUT e DELETE (use apenas em homologação). Sai com 1 se achar falha e com 3 se o teste não provou nada (token vencido, por exemplo).

## Exemplo de relatório

```markdown
## Resumo
| Crítico | Alto | Médio | Baixo |
|---|---|---|---|
| 2 | 3 | 4 | 1 |
**Pode subir?** Não. Corrija C1 e C2 primeiro.

### C1 · IDOR em pedidos · CRÍTICO
- Onde: src/app/api/pedidos/[id]/route.ts:14
- Referência: OWASP API1:2023 (BOLA) · W25 A01
- Impacto: qualquer usuário logado lê pedidos de outros trocando o ID.
- Como provar: authz-test.sh /api/pedidos/<id-de-A> → usuário B recebe 200.
- Correção: findFirst({ where: { id, userId: user.id } })
```
Relatório completo de exemplo: [`examples/SECURITY-REPORT.example.md`](examples/SECURITY-REPORT.example.md).

## Teste com o app vulnerável

`examples/vulnerable-app` é um app Express com **27 falhas plantadas** e a lista do que cada ferramenta deve encontrar. Use para ver a skill funcionando antes de rodar nos seus projetos:
```bash
cd examples/vulnerable-app && npm install && npm start
# em outro terminal, na mesma pasta:
bash ../../skills/appsec-review/scripts/scan.sh . --site http://localhost:3000
```
⚠️ Nunca publique esse app.

## Estrutura

```
appsec-review/
├── skills/appsec-review/
│   ├── SKILL.md                 regras, fluxo, gravidade, modos
│   ├── references/
│   │   ├── checklist.md         27 itens + extras: detectar, provar, corrigir, verificar
│   │   ├── owasp-map.md         Top 10 2021/2025, API Top 10 2019/2023, LLM Top 10 2025
│   │   ├── testes.md            matriz de autorização e testes de API
│   │   ├── headers-csp.md       headers e CSP passo a passo
│   │   ├── segredos-git.md      segredos no código, bundle e histórico
│   │   ├── dependencias.md      audit, supply chain, CI, Docker
│   │   ├── logs.md              logs e alertas
│   │   ├── infra.md             VPS, nginx, Apache, Caddy, Cloudflare, PaaS
│   │   ├── outras-stacks.md     Python, PHP, Go, Java, Ruby, BaaS
│   │   ├── pre-deploy.md        checklist final
│   │   ├── relatorio.md         modelo do relatório
│   │   └── ferramentas.md       ferramentas e instalação
│   └── scripts/
│       ├── scan.sh              varredura só leitura
│       └── authz-test.sh        matriz de autorização (BOLA/BFLA)
├── AGENTS.md                    versão para Codex, Antigravity, Cursor, Gemini CLI
├── examples/                    app vulnerável e relatório de exemplo
├── tests/                       testes dos scripts (Linux, macOS e Windows no CI)
├── install.sh / install.ps1
└── README.md · README.en.md · CHANGELOG.md · CONTRIBUTING.md · SECURITY.md · LICENSE
```

## Limitações

- **Não substitui um pentest** profissional, uma auditoria de conformidade (LGPD, PCI-DSS, ISO 27001) nem a revisão de regras de negócio por quem conhece o sistema.
- A varredura é baseada em padrões: gera **falsos positivos** e não acha tudo. Por isso o agente confirma cada pista no código antes de reportar.
- A qualidade da revisão depende do modelo e do contexto que o agente consegue ler. Projetos muito grandes devem ser revisados por partes ("revisa só a API", "revisa este PR").
- Testes dinâmicos (`--site`, `authz-test.sh`) só devem ser rodados em sistemas seus ou com autorização por escrito.
- O conteúdo das referências está em português; o agente responde no idioma de quem pede.

## Contribuir
Sugestões, novos padrões de detecção e stacks são bem-vindos. Veja [CONTRIBUTING.md](CONTRIBUTING.md).

## Licença
[MIT](LICENSE). Use, adapte e distribua à vontade, mantendo o aviso de copyright.

Baseado nas publicações abertas do [OWASP Top 10](https://owasp.org/Top10/) e do [OWASP API Security Project](https://owasp.org/API-Security/). Este projeto não é afiliado à OWASP Foundation.
