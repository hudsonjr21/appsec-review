# Segredos: código, build e histórico do Git

## 1. No código atual
- `scripts/scan.sh` procura os prefixos mais comuns e atribuições fixas (`password = "..."`).
- Prefixos úteis: `sk_live_`/`rk_live_` (Stripe), `sk-proj-`/`sk-` (OpenAI), `sk-ant-` (Anthropic), `AKIA`/`ASIA` (AWS), `AIza` (Google), `ghp_`/`github_pat_` (GitHub), `glpat-` (GitLab), `npm_` (npm), `whsec_` (webhook do Stripe), `APP_USR-` (Mercado Pago), `$aact_` (Asaas), `re_` (Resend), `xoxb-`/`xoxp-` (Slack), `SG.` (SendGrid), `-----BEGIN ... PRIVATE KEY-----`, `sb_secret_` ou JWT com `service_role` (Supabase), strings de conexão com senha (`postgres://user:senha@`).

## 2. No que vai para o navegador
Variáveis com prefixo público entram no bundle: `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `PUBLIC_` (Astro/SvelteKit), `EXPO_PUBLIC_`. Depois do build:
```bash
rg -n "sk_live|sk-proj-|sk-ant-|AKIA|service_role|PRIVATE KEY" .next/static dist build out 2>/dev/null
```

## 3. No histórico do Git
Com ferramenta (recomendado):
```bash
gitleaks git . --redact -v                      # histórico inteiro
gitleaks git --pre-commit --staged --redact     # antes de commitar
trufflehog git file://. --only-verified         # confere se a chave ainda funciona
```
Sem ferramenta (busca manual):
```bash
git log -p --all -G 'sk_live_|AKIA[0-9A-Z]{16}|PRIVATE KEY|service_role|ghp_' --format='%h %ad %an' --date=short | head -100
git log --all --diff-filter=A --name-only --format='' | grep -E '(^|/)\.env' | sort -u    # .env que já foi commitado
```
Também confira: branches remotas, tags, forks, issues/PRs e logs de CI que imprimiram variáveis.

## 4. Achou um segredo: o que fazer
1. **Revogar** no painel do provedor (não basta apagar do código).
2. **Gerar** uma nova chave com escopo mínimo e, se possível, restrição de domínio/IP e limite de gasto.
3. **Atualizar** onde ela é usada: `.env` do servidor, CI, hospedagem (Vercel, Railway, Render...), Cloudflare.
4. **Reiniciar** o app (ex.: `pm2 restart <app> --update-env`, novo deploy).
5. **Auditar** o uso da chave antiga no painel (chamadas, cobranças, IPs).
6. **Opcional:** reescrever o histórico com `git filter-repo --replace-text` e forçar push. Isso não resolve sozinho: clones e caches continuam com a chave.
7. **Prevenir:** hook de pre-commit com gitleaks e gitleaks no CI. No GitHub, secret scanning e push protection são grátis em repositório público; em privado de conta pessoal não existem, então o gitleaks é a proteção.

## 5. Boas práticas
- `.env*` no `.gitignore`; `.env.example` só com nomes.
- Gerenciador de segredos quando crescer (Doppler, Infisical, 1Password CLI, AWS/GCP Secret Manager, Vault).
- Um segredo por ambiente; rotação periódica das chaves críticas.
