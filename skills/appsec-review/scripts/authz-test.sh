#!/usr/bin/env bash
# appsec-review · authz-test.sh
# Matriz de autorização (BOLA/IDOR e BFLA) para APIs SUAS.
# Por padrão só faz GET (não altera dados). Use --write apenas em homologação.
#
# Variáveis:
#   BASE      URL base, ex.: https://homolog.exemplo.com
#   TOKEN_A   header Authorization do dono dos recursos  (ex.: "Bearer eyJ...")
#   TOKEN_B   header Authorization de OUTRO usuário comum
#   COOKIE_A / COOKIE_B   alternativa para sessão por cookie (ex.: "session=...")
#   TOKEN_ADMIN / COOKIE_ADMIN   opcional
# Uso:
#   BASE=... TOKEN_A=... TOKEN_B=... bash authz-test.sh /api/pedidos/123 /api/admin/usuarios
#   bash authz-test.sh --write /api/pedidos/123      # também testa PUT e DELETE com B (homologação!)
#   Prefixe rotas de admin com "admin:" (ex.: admin:/api/admin/usuarios): A e B devem receber 403.
#   Passe só rotas de recursos que pertencem a A. Rotas do próprio usuário (/api/me) não entram.
# Saída: código 1 se houver falha, 3 se o teste não provou nada (token vencido, rota errada), 0 se passou.

set -u
WRITE=0
PATHS=""
for a in "$@"; do
  case "$a" in
    --write) WRITE=1 ;;
    -h|--help) sed -n '2,18p' "$0"; exit 0 ;;
    *) PATHS="$PATHS $a" ;;
  esac
done
: "${BASE:?defina BASE, ex.: BASE=https://homolog.exemplo.com}"
[ -z "$PATHS" ] && { echo "informe ao menos uma rota, ex.: /api/pedidos/123"; exit 1; }
BASE="${BASE%/}"

req() { # req METODO ROTA QUEM
  local m="$1" p="$2" who="$3" auth="" cookie=""
  case "$who" in
    A) auth="${TOKEN_A:-}"; cookie="${COOKIE_A:-}" ;;
    B) auth="${TOKEN_B:-}"; cookie="${COOKIE_B:-}" ;;
    ADMIN) auth="${TOKEN_ADMIN:-}"; cookie="${COOKIE_ADMIN:-}" ;;
  esac
  local args=(-gs -o /dev/null -m 15 -w '%{http_code}' -X "$m")
  [ "$m" != "GET" ] && args+=(-H 'Content-Type: application/json' --data '{}')
  # token e cookie vão pela entrada padrão: na linha de comando apareceriam na lista de processos
  { [ -n "$auth" ] && printf 'header = "Authorization: %s"\n' "$(escapa "$auth")"
    [ -n "$cookie" ] && printf 'header = "Cookie: %s"\n' "$(escapa "$cookie")"
    :
  } | curl -K - "${args[@]}" "$BASE$p"
}
escapa() { printf '%s' "$1" | sed 's/[\\"]/\\&/g'; }

verdict() { # verdict ESPERADO_NEGADO CODE
  case "$2" in
    401|403|404) echo "ok" ;;
    2*) echo "FALHA" ;;
    *) echo "verificar" ;;
  esac
}

printf "%-40s %-7s %-6s %-6s %-6s %-6s  %s\n" "rota" "método" "anon" "A" "B" "admin" "resultado"
FAIL=0; INCERTO=0; B_VALE=0
for entry in $PATHS; do
  ADMIN_ROUTE=0; p="$entry"
  case "$entry" in admin:*) ADMIN_ROUTE=1; p="${entry#admin:}";; esac
  METHODS="GET"; [ "$WRITE" = 1 ] && METHODS="GET PUT DELETE"
  for m in $METHODS; do
    anon=$(req "$m" "$p" NONE)
    if [ "$m" = "GET" ]; then a=$(req GET "$p" A); else a="-"; fi   # não altera com A
    b=$(req "$m" "$p" B)
    adm="-"; { [ -n "${TOKEN_ADMIN:-}" ] || [ -n "${COOKIE_ADMIN:-}" ]; } && [ "$m" = "GET" ] && adm=$(req GET "$p" ADMIN)
    case "$b" in 401|000) ;; *) B_VALE=1 ;; esac
    va=$(verdict x "$anon"); vb=$(verdict x "$b"); vA="ok"
    [ "$ADMIN_ROUTE" = 1 ] && [ "$a" != "-" ] && vA=$(verdict x "$a")
    res="ok"
    if [ "$ADMIN_ROUTE" = 1 ]; then
      { [ "$vb" = "FALHA" ] || [ "$vA" = "FALHA" ]; } && res="FALHA: usuário comum acessa rota de admin (BFLA)"
    else
      [ "$vb" = "FALHA" ] && res="FALHA: outro usuário acessa recurso de A (BOLA/IDOR)"
    fi
    [ "$va" = "FALHA" ] && res="FALHA: acessível sem login"   # o mais grave vence
    { [ "$va" = "verificar" ] || [ "$vb" = "verificar" ]; } && [ "$res" = "ok" ] && res="verificar manualmente"
    # se nem o dono consegue abrir, o "negado" dos outros não prova nada
    if [ "$ADMIN_ROUTE" = 0 ] && [ "$m" = "GET" ] && [ "$res" = "ok" ]; then
      case "$a" in 2*) ;; *) res="inconclusivo: A recebeu $a na própria rota (token vencido ou rota errada?)"; INCERTO=$((INCERTO+1)) ;; esac
    fi
    case "$res" in FALHA*) FAIL=$((FAIL+1)) ;; verificar*) INCERTO=$((INCERTO+1)) ;; esac
    printf "%-40s %-7s %-6s %-6s %-6s %-6s  %s\n" "$p" "$m" "$anon" "$a" "$b" "$adm" "$res"
  done
done
echo
echo "A deve receber 200 nas próprias rotas; anon e B devem receber 401/403/404."
echo "Rotas marcadas com admin: devem dar 403 para A e B, e 200 só para o admin."
if [ "$B_VALE" = 0 ]; then echo "B só recebeu 401: o token de B pode estar vencido. Confira antes de confiar no resultado."; INCERTO=$((INCERTO+1)); fi
if [ "$FAIL" -gt 0 ]; then echo "$FAIL falha(s) de autorização encontradas: trate como Crítico."; exit 1; fi
if [ "$INCERTO" -gt 0 ]; then echo "Teste inconclusivo: resolva os pontos acima e rode de novo."; exit 3; fi
exit 0
