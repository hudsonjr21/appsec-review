# Como contribuir

Obrigado por ajudar! Contribuições bem-vindas:
- novos padrões de detecção para o `scan.sh` (com um caso no `examples/vulnerable-app` que prove que funciona);
- correções e atualizações quando o OWASP ou um framework mudar;
- notas para outras stacks em `references/outras-stacks.md`;
- tradução das referências.

## Regras
1. **O `scan.sh` e o `authz-test.sh` continuam só leitura.** Nada que altere arquivos, instale pacotes ou faça requisições destrutivas.
2. Os scripts precisam rodar em **bash 3.2** (macOS), Linux e Git Bash: sem arrays associativos, `mapfile`, `grep -P` ou `sed -i` sem extensão.
3. Novo padrão = baixo falso positivo. Teste em pelo menos um projeto real além do app de exemplo.
4. Nada de segredos reais nos exemplos. Use valores de documentação (`AKIAIOSFODNN7EXAMPLE`) ou claramente falsos.
5. Cite a fonte (OWASP, documentação oficial) quando mudar uma recomendação.
6. Atualize o `CHANGELOG.md`.

## Processo
1. Abra uma issue descrevendo a ideia ou o problema.
2. Faça um fork, crie um branch (`feat/novo-padrao-x`) e abra o PR com: o que muda, como testou e a saída do `scan.sh` no app de exemplo.

## Reportar vulnerabilidade nos scripts
Veja [SECURITY.md](SECURITY.md).
