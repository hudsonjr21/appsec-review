# Dependências e cadeia de suprimentos

## 21. Vulnerabilidades conhecidas
| Ecossistema | Comando |
|---|---|
| npm | `npm audit --omit=dev` · `npm audit --json` |
| pnpm / yarn / bun | `pnpm audit --prod` · `yarn npm audit` · `bun audit` |
| Python | `pip-audit -r requirements.txt` (sem o `-r`, ele audita o Python da máquina, não o projeto) |
| PHP | `composer audit` |
| Go | `govulncheck ./...` |
| Ruby | `bundle audit check --update` |
| Java | OWASP Dependency-Check, `mvn org.owasp:dependency-check-maven:check` |
| Multi | `osv-scanner scan source -r .` · `trivy fs .` |

Como interpretar: priorize o que está em dependência de **produção**, que é **alcançável** pelo seu código e tem correção disponível. Atualize lendo o changelog; rode build e testes depois.

Frameworks: confira a versão do framework contra os avisos oficiais de segurança dele (por exemplo, a página de security advisories do Next.js no GitHub). Falhas em framework costumam ser as mais graves (bypass de middleware, execução remota).

**Nunca confie em "versão segura" decorada**, nem a deste texto: consulte na hora. O `scan.sh` faz isso; à mão, para o Next.js:
```bash
curl -s -X POST -H 'content-type: application/json' -d '{"next":["15.5.0"]}' \
  https://registry.npmjs.org/-/npm/v1/security/advisories/bulk     # {} = nenhum aviso para essa versão
```
Exemplo de por que isso importa (28/12/2026): falhas críticas que permitem executar código no servidor sem login atingem o Next.js até 15.5.27 e até 16.4.0. As versões seguintes (15.5.28 e 16.4.1) fecharam as críticas, mas ainda têm falhas médias; sem nenhum aviso, só a partir de 15.5.29 e 16.4.5. As linhas 12, 13 e 14 não receberam correção.

**Ponto cego do `npm audit`:** ele ignora versões com sufixo. `multer 1.4.5-lts.x`, muito comum em projeto Express, sai como limpa, mas tem mais de 10 falhas altas de negação de serviço (em 28/12/2026, sem nenhum aviso só a partir da 2.5.0). O `scan.sh` consulta também a versão sem o sufixo; à mão, troque `1.4.5-lts.1` por `1.4.5` no comando acima.

**Projeto de terceiros ou recém-baixado:** não rode `npm install`, `npm test`, build nem o gerenciador de pacotes dentro dele antes de ler. `.npmrc` pode mandar suas variáveis de ambiente para outro servidor, `.pnpmfile.cjs` e scripts de `postinstall` executam código. O `scan.sh` audita numa cópia só com os manifestos.

## 22. Pacotes sem uso e suspeitos
- `npx depcheck` ou `npx knip` para achar pacotes sem uso; remova.
- Sinais de pacote suspeito: nome parecido com um famoso (`expres`, `reacct`), poucos downloads, criado há dias, script `postinstall`/`preinstall` que baixa algo, mantenedor trocado recentemente.
- `npm ci --ignore-scripts` em CI quando possível; `npm config set ignore-scripts true` e libere só quando precisar.
- pnpm ≥ 10.16: `minimumReleaseAge` no `pnpm-workspace.yaml` segura versões publicadas há poucas horas, que é quando os pacotes invadidos fazem estrago.
- Pacote indicado por IA: confira se existe e se é o oficial antes de instalar (ataque de "slopsquatting").

## X4. Integridade
- **Lockfile** commitado e `npm ci` (não `npm install`) no deploy.
- **CI/CD:** segredos só em variáveis protegidas; actions fixadas por SHA (`uses: actions/checkout@<sha>`); permissões mínimas (`permissions: contents: read`); não rodar workflow com segredos em PR de fork.
- **CDN:** `<script src="..." integrity="sha384-..." crossorigin="anonymous">` (SRI) ou hospede o arquivo.
- **Desserialização:** nunca `eval`/`node-serialize`/`pickle.loads`/`unserialize` em dado do usuário.
- **Updates automáticos:** Dependabot ou Renovate, com revisão antes do merge.
- **Docker:** imagem base oficial e pequena (`node:XX-alpine`/distroless), versão fixa, usuário não-root, `trivy image <img>`.
