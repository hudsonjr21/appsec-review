# Ferramentas (todas usadas só para leitura)

| Ferramenta | Para quê | Comando |
|---|---|---|
| `scripts/scan.sh` | varredura rápida do projeto e do site no ar | `bash scan.sh . --site https://exemplo.com` |
| `scripts/authz-test.sh` | matriz de autorização (BOLA/BFLA) | ver `testes.md` |
| npm / pnpm / yarn audit | CVEs em dependências | `npm audit --omit=dev` |
| osv-scanner / trivy | CVEs multi-linguagem, imagens Docker | `osv-scanner -r .` · `trivy fs .` |
| gitleaks | segredos no código e no histórico | `gitleaks detect --source . --redact -v` |
| trufflehog | segredos, confere se ainda valem | `trufflehog git file://. --only-verified` |
| semgrep | análise estática (injeção, XSS, JWT, crypto) | `semgrep scan --config p/owasp-top-ten --config p/javascript` |
| depcheck / knip | pacotes sem uso | `npx depcheck` · `npx knip` |
| bandit / pip-audit | Python | `bandit -r .` · `pip-audit` |
| composer audit | PHP | `composer audit` |
| OWASP ZAP / nuclei | varredura dinâmica (só em alvos seus) | ver `testes.md` |

## Instalação (peça autorização antes)
- **macOS:** `brew install gitleaks semgrep trufflehog osv-scanner trivy ripgrep`
- **Windows:** `winget install Gitleaks.Gitleaks BurntSushi.ripgrep.MSVC` · `pip install semgrep` (ou use WSL)
- **Linux:** gerenciador da distro, `pipx install semgrep`, binários oficiais do gitleaks/trivy no GitHub

O `scan.sh` funciona sem nenhuma delas (usa `grep`); com `rg` e `gitleaks` instalados, fica mais rápido e completo.
