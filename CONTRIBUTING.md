# Como contribuir

Obrigado por ajudar! Contribuições bem-vindas:
- novos padrões de detecção para o `scan.sh` (com um caso `acha` e um `limpo` em `tests/scan.test.sh`);
- correções e atualizações quando o OWASP ou um framework mudar;
- notas para outras stacks em `references/outras-stacks.md`;
- tradução das referências.

## Regras
1. **O `scan.sh` e o `authz-test.sh` continuam só leitura.** Nada que altere arquivos, instale pacotes ou faça requisições destrutivas.
2. Os scripts precisam rodar em **bash 3.2** (macOS), Linux e Git Bash, com `awk` e `grep` do BSD: sem arrays associativos, `mapfile`, `grep -P`, `sed -i` sem extensão, nem `{n,m}` em expressão do awk.
3. **O projeto varrido é hostil até prova em contrário:** nada dele é executado, nenhuma configuração dele vale (`.npmrc`, `.git/config`...) e nenhum segredo sai inteiro na tela. `tests/scan.test.sh` confere isso.
4. Alerta forte (`!!`) é só para o que quase certamente é problema; na dúvida, aviso (`!`). Teste em pelo menos um projeto real além do app de exemplo.
5. Nada de segredos reais nos exemplos. Use valores de documentação (`AKIAIOSFODNN7EXAMPLE`) ou monte a chave falsa por concatenação, como nos testes.
6. Cite a fonte (OWASP, documentação oficial) quando mudar uma recomendação.
7. Atualize o `CHANGELOG.md`.

## Processo
1. Abra uma issue descrevendo a ideia ou o problema.
2. Faça um fork, crie um branch (`feat/novo-padrao-x`) rode `bash tests/scan.test.sh && bash tests/authz.test.sh` e abra o PR com: o que muda e como testou.

## Reportar vulnerabilidade nos scripts
Veja [SECURITY.md](SECURITY.md).
