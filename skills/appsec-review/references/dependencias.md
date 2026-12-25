# Dependências e cadeia de suprimentos

## 21. Vulnerabilidades conhecidas
| Ecossistema | Comando |
|---|---|
| npm | `npm audit --omit=dev` · `npm audit --json` |
| pnpm / yarn | `pnpm audit --prod` · `yarn npm audit` |
| Python | `pip-audit` · `pip-audit -r requirements.txt` |
| PHP | `composer audit` |
| Go | `govulncheck ./...` |
| Ruby | `bundle audit check --update` |
| Java | OWASP Dependency-Check, `mvn org.owasp:dependency-check-maven:check` |
| Multi | `osv-scanner -r .` · `trivy fs .` |

Como interpretar: priorize o que está em dependência de **produção**, que é **alcançável** pelo seu código e tem correção disponível. Atualize lendo o changelog; rode build e testes depois.

Frameworks: confira a versão do framework contra os avisos oficiais de segurança dele (por exemplo, a página de security advisories do Next.js no GitHub). Falhas em framework costumam ser as mais graves (bypass de middleware, execução remota).

## 22. Pacotes sem uso e suspeitos
- `npx depcheck` ou `npx knip` para achar pacotes sem uso; remova.
- Sinais de pacote suspeito: nome parecido com um famoso (`expres`, `reacct`), poucos downloads, criado há dias, script `postinstall`/`preinstall` que baixa algo, mantenedor trocado recentemente.
- `npm ci --ignore-scripts` em CI quando possível; `npm config set ignore-scripts true` e libere só quando precisar.
- Pacote indicado por IA: confira se existe e se é o oficial antes de instalar (ataque de "slopsquatting").

## X4. Integridade
- **Lockfile** commitado e `npm ci` (não `npm install`) no deploy.
- **CI/CD:** segredos só em variáveis protegidas; actions fixadas por SHA (`uses: actions/checkout@<sha>`); permissões mínimas (`permissions: contents: read`); não rodar workflow com segredos em PR de fork.
- **CDN:** `<script src="..." integrity="sha384-..." crossorigin="anonymous">` (SRI) ou hospede o arquivo.
- **Desserialização:** nunca `eval`/`node-serialize`/`pickle.loads`/`unserialize` em dado do usuário.
- **Updates automáticos:** Dependabot ou Renovate, com revisão antes do merge.
- **Docker:** imagem base oficial e pequena (`node:XX-alpine`/distroless), versão fixa, usuário não-root, `trivy image <img>`.
