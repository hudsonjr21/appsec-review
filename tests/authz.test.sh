#!/usr/bin/env bash
# Testes do authz-test.sh, sem rede: o curl é simulado e responde conforme a rota e o token.
#   bash tests/authz.test.sh
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ALVO="$(find "$ROOT" -name authz-test.sh -path '*/scripts/*' -not -path '*/node_modules/*' | head -1)"
T="$(mktemp -d "${TMPDIR:-/tmp}/authz-test.XXXXXX")" || exit 1
trap 'rm -rf "$T"' EXIT
FALHA=0; N=0
mkdir "$T/bin"; printf '#!/usr/bin/env bash\nARGS="%s"\n' "$T/args" > "$T/bin/curl"
cat >> "$T/bin/curl" <<'C'
echo "$*" >> "$ARGS"
cfg=$(cat); for u in "$@"; do :; done; rota="${u#http://api}"
case "$cfg" in *tokA*) q=A ;; *tokB*) q=B ;; *) q=- ;; esac
case "$rota:$q" in
  /aberta*) printf 200 ;;
  *:-) printf 401 ;;
  /idor*) printf 200 ;;
  /certa*:A) printf 200 ;;
  /certa*:B) printf 404 ;;
  /admin-ok*) printf 403 ;;
  /admin-ruim*) printf 200 ;;
  *) printf 401 ;;
esac
C
chmod +x "$T/bin/curl"
# caso CODIGO 'trecho esperado' TOKEN_A TOKEN_B rotas...
caso() {
  local cod="$1" txt="$2" a="$3" b="$4" saida rc; shift 4; N=$((N+1))
  saida=$(PATH="$T/bin:$PATH" BASE=http://api TOKEN_A="$a" TOKEN_B="$b" "${TEST_BASH:-bash}" "$ALVO" "$@"); rc=$?
  if [ "$rc" != "$cod" ] || ! printf '%s' "$saida" | grep -qF -- "$txt"; then FALHA=$((FALHA+1)); printf 'FALHOU  %s: código %s (esperado %s)\n%s\n' "$*" "$rc" "$cod" "$saida"; fi
}
caso 0 'ok' 'Bearer tokA' 'Bearer tokB' /certa/1 admin:/admin-ok
caso 1 'BOLA/IDOR' 'Bearer tokA' 'Bearer tokB' /idor/1
caso 1 'BFLA' 'Bearer tokA' 'Bearer tokB' admin:/admin-ruim
caso 1 'acessível sem login' 'Bearer tokA' 'Bearer tokB' /aberta/1
caso 3 'inconclusivo: A recebeu 401' 'Bearer vencido' 'Bearer tokB' /certa/1
caso 3 'token de B pode estar vencido' 'Bearer tokA' 'Bearer vencido' /certa/1
N=$((N+1)); if grep -q 'tokA' "$T/args"; then FALHA=$((FALHA+1)); echo "FALHOU  token apareceu na linha de comando do curl"; fi
N=$((N+1)); if grep -qE -- '-X (PUT|DELETE|POST)' "$T/args"; then FALHA=$((FALHA+1)); echo "FALHOU  escrita sem --write"; fi
printf '\n%d testes, %d falharam\n' "$N" "$FALHA"
[ "$FALHA" = 0 ]
