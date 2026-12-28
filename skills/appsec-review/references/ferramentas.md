# Ferramentas (todas usadas só para leitura)

| Ferramenta | Para quê | Comando |
|---|---|---|
| `scripts/scan.sh` | varredura rápida do projeto e do site no ar | `bash scan.sh . --site https://exemplo.com` |
| `scripts/authz-test.sh` | matriz de autorização (BOLA/BFLA) | ver `testes.md` |
| npm / pnpm / yarn audit | CVEs em dependências | `npm audit --omit=dev` |
| osv-scanner / trivy | CVEs multi-linguagem, imagens Docker | `osv-scanner scan source -r .` · `trivy fs .` |
| gitleaks | segredos no código e no histórico | `gitleaks git . --redact -v` (histórico) · `gitleaks dir . --redact` (arquivos) |
| trufflehog | segredos, confere se ainda valem | `trufflehog git file://. --only-verified` |
| semgrep | análise estática (injeção, XSS, JWT, crypto) | `semgrep scan --config p/owasp-top-ten --config p/javascript` |
| depcheck / knip | pacotes sem uso | `npx depcheck` · `npx knip` |
| bandit / pip-audit | Python | `bandit -r .` · `pip-audit -r requirements.txt` |
| composer audit | PHP | `composer audit` |
| OWASP ZAP / nuclei | varredura dinâmica (só em alvos seus) | ver `testes.md` |

## Instalação (peça autorização antes)
- **macOS:** `brew install gitleaks semgrep trufflehog osv-scanner trivy`
- **Windows:** `winget install Gitleaks.Gitleaks` · `pip install semgrep` (ou use WSL)
- **Linux:** gerenciador da distro, `pipx install semgrep`, binários oficiais do gitleaks/trivy no GitHub

O `scan.sh` funciona sem nenhuma delas: usa só o que já vem no sistema (`bash`, `grep`, `awk`, `sed`, `find`). Com o `gitleaks` instalado, a busca no histórico fica completa. No fim ele lista o que **não** conseguiu verificar: leve essa lista para o relatório.

Opções do `scan.sh`: `--site URL`, `--no-history`, `--no-deps`, `--all` (lista tudo, não só as 8 primeiras de cada tipo), `--strict` (sai com código 1 se houver alerta forte; para CI).
