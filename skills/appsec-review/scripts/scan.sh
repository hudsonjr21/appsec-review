#!/usr/bin/env bash
# appsec-review · scan.sh
# Varredura de segurança SÓ LEITURA: não altera, não instala e não executa código do projeto.
# Funciona em Linux, macOS (bash 3.2+) e Windows (Git Bash / WSL).
#
# Uso:
#   bash scan.sh [pasta-do-projeto] [--site https://seu-site] [--no-history] [--no-deps] [--all] [--strict]
# Exemplos:
#   bash scan.sh .
#   bash scan.sh ~/projetos/loja --site https://loja.exemplo.com
#   bash scan.sh . --all         # lista todas as ocorrências, não só as 8 primeiras
#   bash scan.sh . --strict      # sai com código 1 se houver alerta forte (para CI)
#
# Os resultados são PISTAS para revisão manual, não achados confirmados.
# Rede: só consulta vulnerabilidades por nome e versão de pacote (--no-deps desliga) e o --site.

set -u
export LC_ALL=C   # trabalha em bytes: acento casa igual em todo sistema e arquivo ISO-8859-1 não é pulado
umask 077         # os temporários podem conter trechos com segredo

DIR="."; SITE=""; DO_HISTORY=1; DO_DEPS=1; STRICT=0; MAX=8
while [ $# -gt 0 ]; do
  case "$1" in
    --site) [ $# -ge 2 ] || { echo "--site precisa de uma URL"; exit 2; }; SITE="$2"; shift 2 ;;
    --site=*) SITE="${1#--site=}"; shift ;;
    --no-history) DO_HISTORY=0; shift ;;
    --no-deps) DO_DEPS=0; shift ;;
    --all) MAX=100000; shift ;;
    --strict) STRICT=1; shift ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    -*) echo "opção desconhecida: $1 (veja --help)"; exit 2 ;;
    *) DIR="$1"; shift ;;
  esac
done
SITE="${SITE%/}"
case "$SITE" in ""|http://*|https://*) ;; *) echo "--site precisa começar com http:// ou https://"; exit 2 ;; esac
cd -- "$DIR" 2>/dev/null || { echo "Pasta não encontrada: $DIR"; exit 2; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/appsec.XXXXXX")" || { echo "não consegui criar pasta temporária"; exit 2; }
trap 'rm -rf "$WORK"' EXIT
trap 'exit 130' INT TERM
H="$WORK/h"   # ocorrências da checagem atual

have() { command -v "$1" >/dev/null 2>&1; }
if [ -t 1 ]; then R=$'\033[31m'; Y=$'\033[33m'; G=$'\033[32m'; B=$'\033[1m'; N=$'\033[0m'; else R=""; Y=""; G=""; B=""; N=""; fi
WARN=0; HIGH=0
section() { printf "\n%s== %s ==%s\n" "$B" "$1" "$N"; }
ok()   { printf "  %sok%s  %s\n" "$G" "$N" "$1"; }
warn() { printf "  %s!%s   %s\n" "$Y" "$N" "$1"; WARN=$((WARN+1)); }
bad()  { printf "  %s!!%s  %s\n" "$R" "$N" "$1"; HIGH=$((HIGH+1)); }
skip() { printf "  --  não verificado: %s\n" "$1"; printf '%s\n' "$1" >> "$WORK/skip"; }

# ---------------------------------------------------------------- expressões comuns
FF=$'\f'                       # separa as linhas originais dentro de um registro do índice
W="[[:space:]]*"; W1="[[:space:]]+"
Q="[\"'\`]"; NQ="[^\"'\`]"
P="[^A-Za-z0-9_.$FF]"          # começo de palavra
SECNAME='(password|passwd|pwd|senha|secret|segredo|api_?key|access_?key|private_?key|auth_?key|encryption_?key|token|chave_?(api|secreta|privada|acesso))'
AUTH='(auth([^o]|oriz|oris|$)|session|sess(a|ã)o|current_?user|get_?user|require_?(user|admin|login)|logged|logado|jwt|bearer|x-api-key|(verif|valid)[a-z]*_?api_?key|cron_?secret|guard|permiss|protect|clerk|is_?admin|signature|hmac|hottok|constructevent)'
# parecem login, mas são chamada a serviço externo ou só configuração
NAUTH="authorization$Q?$W:|checkout[.]sessions|sessionStorage|[.]use\($W(express)?session\(|cookieSession|passport[.](initialize|session)|clerkMiddleware\(\)"
CLIENTE='^([^:]*/)?(components|hooks|composables|stores?|public|client|frontend|assets)/[^:]*:'
# prefixos inconfundíveis de chaves reais (usado no código, no build, no histórico e no site);
# o último é o JWT do Supabase com "service_role" dentro, nas três formas possíveis em base64
KEYS='(sk|rk)_live_[0-9A-Za-z]{10,}|whsec_[0-9A-Za-z+/=]{20,}|sk-(proj|svcacct|admin)-[0-9A-Za-z_-]{20,}|sk-[0-9A-Za-z]{20}T3BlbkFJ[0-9A-Za-z]{20}|sk-ant-[0-9A-Za-z_-]{20,}|(AKIA|ASIA)[0-9A-Z]{16}|GOCSPX-[0-9A-Za-z_-]{20,}|gh[pousr]_[0-9A-Za-z]{36,}|github_pat_[0-9A-Za-z_]{22,}|glpat-[0-9A-Za-z_-]{20,}|xox[abeprs]-[0-9A-Za-z-]{10,}|hooks[.]slack[.]com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]{20,}|discord(app)?[.]com/api/webhooks/[0-9]{15,}/[0-9A-Za-z_-]{50,}|SG[.][0-9A-Za-z_-]{16,}[.][0-9A-Za-z_-]{16,}|re_[0-9A-Za-z]{8}_[0-9A-Za-z]{20,}|npm_[0-9A-Za-z]{36}|hf_[0-9A-Za-z]{34,}|gsk_[0-9A-Za-z]{40,}|do[opr]_v1_[0-9a-f]{64}|shp(at|ca|pa|ss)_[0-9a-f]{32}|APP_USR-[0-9]{10,}-[0-9]{6}-[0-9a-f]{32}-[0-9]+|sb_secret_[0-9A-Za-z_-]{20,}|[$]aact_[0-9A-Za-z_]{20,}|[0-9]{8,10}:AA[0-9A-Za-z_-]{33}|eyJ[0-9A-Za-z_-]+[.]eyJ[0-9A-Za-z_-]*(c2VydmljZV9yb2xl|NlcnZpY2Vfcm9sZ|zZXJ2aWNlX3JvbG)'
PEM='-----BEGIN ([A-Z]+ )*PRIVATE KEY( BLOCK)?-----'
URLCRED="(postgres(ql)?|mysql|mariadb|mongodb([+]srv)?|rediss?|amqps?|mssql|sqlserver|smtps?|https?)://[^]:/@[:space:]\"'\`<>{}\$[]*:[^]@/[:space:]\"'\`<>{}[]+@"

# ---------------------------------------------------------------- mascaramento
KP='(sk_live_|sk_test_|rk_live_|whsec_|sk-proj-|sk-svcacct-|sk-admin-|sk-ant-|AKIA|ASIA|AIza|GOCSPX-|gh[pousr]_|github_pat_|glpat-|xox[abeprs]-|SG[.]|npm_|hf_|gsk_|APP_USR-|sb_secret_|[$]aact_|eyJ)'
SN='([Pp]assword|PASSWORD|[Pp]asswd|PASSWD|[Ss]enha|SENHA|[Ss]ecret|SECRET|[Ss]egredo|SEGREDO|[Tt]oken|TOKEN|[Aa]pi_?[Kk]ey|API_?KEY|[Aa]ccess_?[Kk]ey|ACCESS_?KEY|[Pp]rivate_?[Kk]ey|PRIVATE_?KEY)'
C1=$'\302[\200-\237]'; BIDI=$'\342\200[\252-\256]|\342\201[\246-\251]'; TAGS=$'\363\240[\200\201][\200-\277]'
mask() {
  sed -E -e "s/${KP}[A-Za-z0-9_.\/+=:-]{4,}/\1****/g" \
    -e "s#(://[^:/@[:space:]\"'\`]*:)[^@/[:space:]]+@#\1****@#g" \
    -e "s/(${SN}[A-Za-z0-9_]*$Q?${W}[:=]+$W$Q)([^\"'\`\$]$NQ{0,3})$NQ*/\1\3****/g" \
    -e "s/($Q)([A-Za-z0-9_+=.]{4})[A-Za-z0-9_+=.]{16,}($Q)/\1\2****\3/g" \
    -e "s/([0-9a-f]{4})[0-9a-f]{4}(-[0-9a-f]{4}){3}-[0-9a-f]{12}/\1****/g"
}
# para linhas com segredo: mostra o nome e até 4 caracteres do primeiro valor; o resto da linha some
mask_secret() {
  mask | sed -E -e "/^[^:]*\.([mc]?[jt]sx?|vue|svelte|astro|php|py|go|java|kt|cs|rb):/!s/(${SN}[A-Za-z0-9_]*${W}[:=]$W)([^[:space:]\"'\`]{1,4})[^[:space:]\"'\`]*/\1\3****/g" \
    -e "s/^([^:]*:[0-9]+:$NQ*$Q$NQ{0,4}).*\$/\1****/"
}
# tira caracteres de controle e bidi: um projeto hostil poderia forjar a saída no terminal
limpa() {
  tr '\f' ' ' | tr -d '\000-\010\013-\037\177' | sed -E -e "s/$C1|$BIDI|$TAGS//g" |
    if [ "${1:-}" = s ]; then mask_secret; else mask; fi |
    awk 'length($0) > 200 { $0 = substr($0, 1, 200); sub(/[\300-\377][\200-\277]*$/, "") } { print }' 
}
# mostra NIVEL "rótulo" [s]  -> conta e lista o que está em $H (s = linha com segredo)
mostra() {
  local n; n=$(wc -l < "$H" | tr -d ' ')
  [ "$n" -gt 0 ] || return 0
  if [ "$1" = high ]; then bad "$2 ($n)"; else warn "$2 ($n)"; fi
  head -n "$MAX" "$H" | limpa "${3:-}" | sed 's/^/        /'
  [ "$n" -gt "$MAX" ] && echo "        ... e mais $((n-MAX)) (--all mostra todas)"
  return 0
}

# ---------------------------------------------------------------- git sem executar nada do repositório
# .git/config de um projeto baixado pode apontar textconv, fsmonitor, gpg ou ssh para um comando
export GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL=none GIT_TERMINAL_PROMPT=0 GIT_OPTIONAL_LOCKS=0
g() { git --no-pager -c core.fsmonitor=false -c log.showSignature=false -c core.quotePath=false "$@" 2>/dev/null; }
GIT=0
have git && g rev-parse --is-inside-work-tree >/dev/null && GIT=1

# ---------------------------------------------------------------- lista de arquivos e índice
EXDIRS="node_modules .next .nuxt .output .svelte-kit dist build out coverage .git vendor venv .venv __pycache__ .claude .appsec-review .turbo .vercel .yarn .pnpm-store .expo .gradle .terraform .cache Pods target"
set --
for d in $EXDIRS; do [ $# -gt 0 ] && set -- "$@" -o; set -- "$@" -name "$d"; done
find . -type d \( "$@" \) -prune -o -type f -print 2>/dev/null | grep '^\./' > "$WORK/tree"

# texto para a busca de segredos: tudo menos .env real, lockfile, mapa, minificado e mídia
grep -vE '/\.env($|[^/]*$)|\.min\.(js|css)$|\.map$|\.lockb?$|-lock\.(json|yaml)$|/npm-shrinkwrap\.json$|\.(png|jpe?g|gif|webp|avif|ico|svg|woff2?|ttf|eot|mp[34]|pdf|zip|gz|jar|so|dll|exe|wasm)$' "$WORK/tree" > "$WORK/text"
grep -E '/\.env\.(example|sample|template)$' "$WORK/tree" > "$WORK/envex"
cat "$WORK/envex" >> "$WORK/text"

# código: sem testes, QA, migrations, seeds e scripts, exceto quando a pasta é uma ROTA (app/api/test/route.ts vai para o ar)
grep -E '\.([mc]?[jt]sx?|vue|svelte|astro|php|py|rb|go|java|kt|cs|ejs|hbs|pug|html?|twig|erb|rules|ya?ml|toml|conf|ini)$|/(Dockerfile[^/]*|Caddyfile|_headers|\.htaccess|(vercel|firebase|serverless|config|settings|appsettings)[^/]*\.json)$' "$WORK/text" |
  grep -vE '/package\.json$' | awk '{
    q = $0; sub(/^\./, "", q)
    if (q ~ /\.(test|spec|stories|e2e|cy)\.[a-z]+$/ || q ~ /\/(__tests__|__mocks__|__fixtures__)\//) next
    if (q ~ /\/tests?\/[^\/]*test[^\/]*$/ || q ~ /\/test_[^\/]*\.py$/ || q ~ /_test\.(py|go)$/ || q ~ /\/seed(er)?\.[mc]?[jt]s$/) next
    sub(/\/(app|pages|routes|rotas|controllers)\/.*/, "/", q)
    if (q ~ /\/(test|tests|qa|e2e|fixtures|acceptance|migrations|seeds?|cli|scripts|cypress|playwright|\.storybook)\//) next
    print }' > "$WORK/src"

# Índice "arquivo:linha: código". Um comando quebrado em várias linhas (Prettier) vira um registro só,
# com \f no lugar da quebra; método encadeado na linha de baixo (.delete().eq(...)) também entra. Comentários saem: não podem gerar nem esconder achado.
cat > "$WORK/index.awk" <<'AWK'
function grava(   i, j, r, depth, bt, force, prox) {
  prox = 0
  for (i = n; i >= 1; i--) { P[i] = prox; if (L[i] != "") prox = i }
  for (i = 1; i <= n; i++) {
    if (L[i] == "") continue
    r = L[i]; depth = O[i]; bt = B[i]; force = X[i]
    for (j = P[i]; j && j - i <= 30 && length(r) < 3000; j = P[j]) {
      if (!(depth > 0 || bt || force || L[j] ~ /^[?]?[.][A-Za-z_$]/)) break
      r = r "\f" L[j]; depth += D[j]; if (B[j]) bt = !bt; force = X[j]
    }
    print F ":" i ": " r
  }
}
FNR == 1 {
  if (n) grava()
  F = FILENAME; sub(/^\.\//, "", F); blk = 0
  js = (F ~ /\.([mc]?[jt]sx?|vue|svelte|astro|php|go|java|kt|cs|rules)$/)
  hash = (F ~ /\.(py|rb|ya?ml|toml|conf|ini|php)$/ || F ~ /(Dockerfile[^\/]*|\.htaccess)$/)
}
{
  n = FNR; s = $0; L[n] = ""; D[n] = 0; O[n] = 0; B[n] = 0; X[n] = 0
  if (length(s) > 600) { longas++; next }
  gsub(/[\r\f\v]/, "", s); sub(/^[ \t]+/, "", s)
  if (js) {
    if (blk) { if (s !~ /\*\//) next; blk = 0; sub(/^.*\*\//, "", s) }
    if (s ~ /^[{]?\/\*/) { if (s !~ /\*\//) { blk = 1; next } sub(/^[{]?\/\*.*\*\/[}]?/, "", s) }
    if (s ~ /^(\/\/|\*)/) next
    sub(/[ \t]\/\/([ \t].*)?$/, "", s)
  }
  if (hash) { if (s ~ /^#[^[]/ || s == "#") next; sub(/[ \t]#[ \t].*$/, "", s) }
  sub(/[ \t]+$/, "", s)
  if (s == "") next
  t = s; if (js) { gsub(/\\`/, "", t); B[n] = gsub(/`/, "", t) % 2 }
  t = s; D[n] = gsub(/[(]/, "", t); D[n] -= gsub(/[)]/, "", t)
  t = s; sub(/^[]})]+/, "", t); O[n] = gsub(/[(]/, "", t); O[n] -= gsub(/[)]/, "", t)
  X[n] = (s ~ /(=|=>|[+]|[|][|]|[?][?]|&&)$/ || s ~ /Allow-Origin["'`],?$/)
  L[n] = s
}
END { if (n) grava(); if (longas) print longas > LONGAS }
AWK
tr '\n' '\0' < "$WORK/src" | xargs -0 awk -v LONGAS="$WORK/longas" -f "$WORK/index.awk" > "$WORK/code" 2>/dev/null

# code PADRAO [i]: registros em que o padrão COMEÇA na primeira linha (assim nada é contado duas vezes)
code() { grep "-aE${2:-}" "^[^:]*:[0-9]+:[^$FF]*($1)" "$WORK/code"; }
sem()  { grep -avE "$1"; }
semi() { grep -avEi "$1"; }
arqs() { cut -d: -f1 | sort -u; }
# em LISTA / fora LISTA: mantém (ou tira) os registros cujo arquivo está na lista
em()   { awk -F: -v L="$1" 'BEGIN { while ((getline x < L) > 0) s[x] } $1 in s'; }
fora() { awk -F: -v L="$1" 'BEGIN { while ((getline x < L) > 0) s[x] } !($1 in s)'; }
check() { code "$3" "${4:-}" > "$H"; mostra "$1" "$2" "${5:-}"; }
tem()   { grep -qE "$1" "$WORK/tree"; }
pkg_has() { grep -qE "\"$2\"$W:" "$1"; }

printf "%sappsec-review scan%s · %s · %s\n" "$B" "$N" "$(pwd)" "$(date '+%Y-%m-%d %H:%M')"
printf "ferramentas:"; for t in git npm gitleaks curl; do have $t && printf " %s=sim" "$t" || printf " %s=não" "$t"; done; echo

section "0. Projeto"
grep -E '/package\.json$' "$WORK/tree" | awk '{ print gsub(/\//, "/"), $0 }' | sort -n | cut -d' ' -f2- > "$WORK/pkgs"
STACK=""
while IFS= read -r p; do
  for k in next express fastify @nestjs/core react vue svelte prisma drizzle-orm mongoose @supabase/supabase-js firebase; do
    if pkg_has "$p" "$k"; then case " $STACK " in *" $k "*) ;; *) STACK="$STACK $k" ;; esac; fi
  done
done < "$WORK/pkgs"
tem '/(requirements[^/]*\.txt|pyproject\.toml)$' && STACK="$STACK python"
tem '/manage\.py$' && STACK="$STACK django"
tem '/composer\.json$' && STACK="$STACK php"
tem '/artisan$' && STACK="$STACK laravel"
tem '/go\.mod$' && STACK="$STACK go"
tem '/Gemfile$' && STACK="$STACK ruby"
tem '/(pom\.xml|build\.gradle(\.kts)?)$' && STACK="$STACK java"
tem '/(Dockerfile|(docker-)?compose[^/]*\.ya?ml)' && STACK="$STACK docker"
tem '/ecosystem\.config\.' && STACK="$STACK pm2"
echo "  stack:${STACK:- (não identificada)}"
echo "  $(wc -l < "$WORK/src" | tr -d ' ') arquivos de código · $(wc -l < "$WORK/pkgs" | tr -d ' ') package.json"
[ -s "$WORK/src" ] || skip "nenhum arquivo de código encontrado nesta pasta"
[ -s "$WORK/longas" ] && skip "$(cat "$WORK/longas") linha(s) com mais de 600 caracteres (código minificado) nas checagens de código"

section "1. Arquivos sensíveis e Git"
if [ $GIT = 1 ]; then
  g ls-files > "$WORK/tracked"
  grep -E '(^|/)\.env' "$WORK/tracked" | grep -vE '\.(example|sample|template|dist)$' > "$H"
  if [ -s "$H" ]; then mostra high ".env versionado no Git"; else ok "nenhum .env versionado"; fi
  { grep -iE '\.(p12|pfx|jks|keystore|ppk|kdbx|ovpn)$|(^|/)(id_(rsa|dsa|ecdsa|ed25519)|\.netrc|\.pgpass|\.htpasswd|service-?account[^/]*\.json|[^/]*firebase-adminsdk[^/]*\.json)$' "$WORK/tracked"
    grep -iE '\.(pem|key)$' "$WORK/tracked" | while IFS= read -r f; do grep -qE -e "$PEM" "./$f" 2>/dev/null && echo "$f"; done
    grep -E '(^|/)\.npmrc$' "$WORK/tracked" | while IFS= read -r f; do grep -qE '_(authToken|password|auth)=[^$]' "./$f" 2>/dev/null && echo "$f"; done
  } | sort -u > "$H"
  mostra high "certificado, chave ou credencial versionada no Git"
  grep -iE '\.(sqlite3?|db|dump|bak|rdb)$|\.sql\.gz$|(^|/)(dump|backup|bkp)[^/]*\.sql$' "$WORK/tracked" > "$H"
  mostra warn "banco ou backup versionado no Git: confira se tem dados pessoais"
  if g check-ignore -q .env; then ok ".env no .gitignore"; else warn ".env não está no .gitignore"; fi
else
  if [ -e .git ] && have git; then skip "o Git recusou ler este repositório (dono diferente ou corrompido); nada do Git foi checado"
  else skip "sem repositório Git aqui: .env versionado e histórico"; fi
  if [ -f .gitignore ] && grep -qE "^$W/?(\*\*/)?\.env" .gitignore; then ok ".env no .gitignore"; else warn ".env não aparece no .gitignore"; fi
fi
grep -iE '/(public|static|www|htdocs|public_html)/(.*/)?(\.env[^/]*|[^/]*\.(sql|bak|dump|sqlite3?|pem|key|p12|pfx|log|tar\.gz))$' "$WORK/tree" | sed 's#^\./##' > "$H"
mostra high "arquivo sensível dentro da pasta pública do site"
while IFS= read -r f; do
  grep -nE "^[A-Z0-9_]*(SECRET|TOKEN|PASSWORD|SENHA|KEY)[A-Z0-9_]*=[\"']?[^[:space:]\"'#<]{16,}" "$f" 2>/dev/null | grep -E '=.*[0-9]' | grep -E '=.*[A-Za-z]' |
    grep -viE '=.*(your|sua|seu|minha|xxx|change|exampl|exempl|sample|test|dummy|fake|placeholder|\.\.\.|gere|generate|localhost|0000|1234|public)' | sed "s#^#${f#./}:#"
done < "$WORK/envex" > "$H"
mostra warn ".env de exemplo parece ter valor real" s
tr '\n' '\0' < "$WORK/text" | xargs -0 grep -nHIE -e "$BIDI|$TAGS" /dev/null 2>/dev/null | sed 's#^\./##' > "$H"
mostra warn "caractere invisível ou bidi (pode esconder código ou instrução para IA)"

section "2. Segredos no código"
# uma passada só pelos arquivos; as checagens abaixo filtram o resultado
PUB="(NEXT_PUBLIC|NUXT_PUBLIC|VITE|REACT_APP|PUBLIC|EXPO_PUBLIC|GATSBY)_[A-Z0-9_]*(SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|SENHA|TOKEN|OPENAI|ANTHROPIC|GEMINI|GROQ|DEEPSEEK|RESEND|SENDGRID|TWILIO)"
ASSIGN="${SECNAME}[A-Za-z0-9_]*$Q?$W(:${W}string$W)?[:=]=?=?$W$Q$NQ*$Q"
YASSIGN="${SECNAME}[A-Za-z0-9_]*${W}[:=]${W}[\"']?[^[:space:]\"'\$<{(*%]{6,}"
tr '\n' '\0' < "$WORK/text" | xargs -0 grep -nHIEi -e "$KEYS|$PEM|$URLCRED|AIza[0-9A-Za-z_-]{35}|$PUB|$ASSIGN|$YASSIGN" /dev/null 2>/dev/null | sed 's#^\./##' > "$WORK/sec"
sec() { grep "-aE${2:-}" "^[^:]*:[0-9]+:.*($1)" "$WORK/sec"; }
RUIDO='^([^:]*/)?(test|tests|__tests__|__mocks__|qa|e2e|fixtures|seeds?|cypress|playwright|docs?)/|^[^:]*(\.(test|spec|stories)\.[a-z]+|/seed(er)?\.[jt]s|\.mdx?|\.env\.(example|sample|template)):'
# forte ROTULO: no código é alerta forte; em teste, exemplo ou documentação é só aviso
forte() {
  grep -avE "$RUIDO" "$WORK/f" > "$H"; mostra high "$1" s
  grep -aE "$RUIDO" "$WORK/f" > "$H"; mostra warn "$1, em teste ou documentação: confira se não é real" s
}
sec "(^|[^0-9A-Za-z_])($KEYS)" > "$WORK/f"; forte "chaves de API conhecidas"
sec "$PEM" | sem "PRIVATE KEY( BLOCK)?-----[\"'\`/)]" > "$WORK/f"; forte "chave privada"
sec "$URLCRED" | sem ':[$][A-Z_][A-Z0-9_]*@|\.github/workflows/' | semi '://[^@]*:(password|senha|pass|pwd|secret|changeme|x{3,}|[*]+|[.]{3}|(your|sua|minha)[_-]?(password|senha))@' > "$WORK/url"
LOCAL='@(localhost|127\.0\.0\.1|host\.docker\.internal|postgres|db|database|redis|mysql|mariadb|mongo|mongodb|rabbitmq)([:/]|$)'
grep -avE "$LOCAL" "$WORK/url" > "$WORK/f"; forte "string de conexão com senha fixa"
grep -aE "$LOCAL" "$WORK/url" | sem "$RUIDO" > "$H"; mostra warn "senha fixa em conexão com host local ou de contêiner: confira se não é a de produção" s
sec 'AIza[0-9A-Za-z_-]{35}' > "$H"; mostra warn "chave do Google (AIza): é pública no Firebase web, mas segredo no Gemini e no Maps; restrinja por domínio e API" s
# atribuições: tira variável, rota, URL, ternário, nome de campo e valor igual ao próprio nome (UPDATE_PASSWORD = 'UPDATE_PASSWORD')
awk 'length($0) <= 700' "$WORK/sec" | grep -aEi "^[^:]*:[0-9]+:.*${SECNAME}[A-Za-z0-9_]*$Q?$W(:${W}string$W)?[:=]=?=?$W${Q}[^\"'\`[:space:]]{6,}$Q" | sem "AIza|^([^:]*/)?package\.json:|[?]$W$Q$NQ*$Q$W:|typeof${W1}[^=!]*[=!]==?$W${Q}[a-z]+$Q" |
  semi "${SECNAME}[A-Za-z0-9_]*$Q?${W}[:=]=?=?$W$Q([$][{]|<|[{][{]|https?:|/|#|[.]|env\(|[$][A-Z_]+$Q|(your|sua|seu|change|troque|example|exemplo|placeholder|xxx)[^A-Za-z])" |
  semi "(token|key)[A-Za-z0-9_]*$Q?${W}[:=]=?=?$W${Q}[a-z_.:/@-]*(token|key|session|auth|bearer|jwt|refresh|access|reset)[a-z_.:/-]*$Q" |
  semi "(password|passwd|pwd|senha)[A-Za-z0-9_]*$Q?${W}[:=]=?=?$W$Q(current-|new-|confirm[a-z]*[-_]?)?(password|passwd|senha)([-_]?[a-z]+)?$Q" |
  awk '{ s = $0; sub(/^[^:]*:[0-9]+:/, "", s)
    if (match(s, /[A-Za-z0-9_]+["\047`]?[ \t]*[:=]+[ \t]*["\047`][^"\047`]*/)) { t = tolower(substr(s, RSTART, RLENGTH)); k = t; sub(/["\047` \t:=].*/, "", k); sub(/^.*["\047`]/, "", t); gsub(/[^a-z0-9]/, "", k); gsub(/[^a-z0-9]/, "", t); if (k == t) next }
    print }' > "$WORK/as"
{ cat "$WORK/as"
  # sem aspas: só em arquivo de configuração, fora de comentário (no shell, NOME=valor sem espaço)
  grep -aE '^[^:]*(\.(ya?ml|toml|conf|ini|properties|tf|sh)|Dockerfile[^:/]*):' "$WORK/sec" | grep -aEi "^[^:]*:[0-9]+:[^#]*$YASSIGN" | grep -aEiv "^[^:]*\.sh:[0-9]+:.*${SECNAME}[A-Za-z0-9_]*(:|$W1=|=$W1)" |
    semi "_FILE${W}[:=]|[:=]${W}[\"']?(/|true|false|null|none|required|optional|write|read|env[.(]|var[.]|local[.]|data[.]|module[.]|process[.]|core[.]|os[.]|getenv)|secrets[.]|^[.]github/.*[:=]${W}[\"']?(postgres|password|root|test|secret|example|changeme|admin)" |
    sem "${Q}[^\"'\`]{6,}$Q"
} | sort -u > "$WORK/as2"
# quem conhece o segredo que assina sessão ou token entra como qualquer usuário
ASSINA="((jwt|session|sess(a|ã)o|auth|cookie|encryption|signing|token)_?(secret|segredo)|(jwt|encryption|signing)_?(key|chave))[A-Za-z0-9_]*$Q?$W(:${W}string$W)?[:=]$W$Q"
grep -avE "$RUIDO" "$WORK/as2" | grep -aE '^[^:]*\.([mc]?[jt]sx?|vue|svelte|astro|php|py|go|java|kt|cs|rb):' | sem "^[^:]*:[0-9]+:$W(//|#|[*]|/[*])" | grep -aEi "$ASSINA" > "$WORK/f"
cp "$WORK/f" "$H"; mostra high "segredo que assina sessão ou token fixo no código" s
grep -avE "$RUIDO" "$WORK/as2" | grep -avxFf "$WORK/f" > "$H"; mostra warn "segredo ou senha fixa no código" s
nt=$(grep -caE "$RUIDO" "$WORK/as2"); [ "$nt" -gt 0 ] && echo "        (+ $nt em testes, seeds e documentação: confira se nenhum é real)"
sec "$PUB" | sem "$RUIDO" |
  awk -v p="(NEXT_PUBLIC|NUXT_PUBLIC|VITE|REACT_APP|PUBLIC|EXPO_PUBLIC|GATSBY)_[A-Z0-9_]*" '{ l = $0
    while (match(l, p)) { v = substr(l, RSTART, RLENGTH); l = substr(l, RSTART + RLENGTH)
      if (v ~ /(ENABLE|DISABLE|_URL|_PATH|_MIN|_MAX|_LENGTH|_EXPIR|PUBLIC_KEY|PUBLISHABLE|ANON|SITE_?KEY|MAPBOX|SENTRY|POSTHOG|TURNSTILE|RECAPTCHA|SIGN(IN|UP)|LOGIN|CLIENT_TOKEN|TOKEN_(SYMBOL|ADDRESS|NAME))/) continue
      if (v ~ /(SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|SENHA|TOKEN|OPENAI|ANTHROPIC|GEMINI|GROQ|DEEPSEEK|RESEND|SENDGRID|TWILIO)/ && !(v in s)) { s[v]; print; break } } }' > "$H"
mostra high "segredo com prefixo público (vai para o navegador)" s
check high "segredo fixo como reserva da variável de ambiente" "process[.]env[.][A-Z_]*(SECRET|KEY|TOKEN|PASSWORD|SENHA)[A-Z0-9_]*$W([|][|]|[?][?])$W$Q$NQ" "" s
code 'service_role' i | arqs > "$WORK/sr"; : > "$H"; : > "$WORK/sr2"
while IFS= read -r f; do
  if grep -qE "^${W}[\"']use client[\"']" "./$f" || printf '%s' "$f" | grep -qE '(^|/)(components|hooks|public|client|stores?)/|\.(vue|svelte|html?)$'; then echo "$f" >> "$H"; else echo "$f" >> "$WORK/sr2"; fi
done < "$WORK/sr"
mostra high "service_role do Supabase em código do navegador"
cp "$WORK/sr2" "$H"; mostra warn "service_role do Supabase (ignora o RLS): confirme que só roda no servidor"
find . -type d -name node_modules -prune -o -type d \( -path '*/.next/static' -o -name dist -o -name build -o -name out -o -name .output \) -print -prune 2>/dev/null > "$WORK/builds"
while IFS= read -r d; do
  grep -rIlE -e "$KEYS|$PEM" "$d" 2>/dev/null | head -5 > "$H"; mostra high "possível segredo no build ($d)"
done < "$WORK/builds"

section "3. Rotas sem autenticação aparente"
code "$AUTH" i | semi "$NAUTH" | arqs > "$WORK/com_auth"
PUBLICA='/(auth|login|signin|signup|register|cadastro|webhooks?|health|healthz|status|ping|og|rss|feed|callback|csrf|trpc)(/|\.)|nextauth'
grep -E '/app/(.*/)?route\.[mc]?[jt]sx?$|/pages/api/.*\.[mc]?[jt]sx?$' "$WORK/src" | sed 's#^\./##' > "$WORK/rnext"
code "export$W1(async$W1)?(function|const)$W1(GET|POST|PUT|PATCH|DELETE)" | awk -F: '{ s = $0; sub(/\f.*/, "", s); if (match(s, /(function|const)[ \t]+(GET|POST|PUT|PATCH|DELETE)/)) { m = substr(s, RSTART, RLENGTH); sub(/.*[ \t]/, "", m); a[$1] = a[$1] " " m } } END { for (f in a) print f ":" a[f] }' > "$WORK/metodos"
grep -vEi "$PUBLICA" "$WORK/rnext" | fora "$WORK/com_auth" | awk -F: -v M="$WORK/metodos" 'BEGIN { while ((getline x < M) > 0) { i = index(x, ":"); m[substr(x, 1, i - 1)] = substr(x, i + 1) } } { print $1 (($1 in m) ? " →" m[$1] : "") }' > "$H"
[ -s "$WORK/rnext" ] && echo "  $(wc -l < "$WORK/rnext" | tr -d ' ') rota(s) de API do Next.js"
mostra warn "rota de API sem checagem de login no arquivo: confirme se é pública de propósito"
code "[\"']use server[\"']" | arqs | fora "$WORK/com_auth" > "$H"
mostra warn "Server Action sem checagem de login (é um endpoint público, mesmo sem botão na tela)"
code "[.]use\([^;]*$AUTH" i | semi "$NAUTH" > "$WORK/uses"
code "(const|let|var|import)$W1" | grep -aE "(require\(|from)$W${Q}[.@~]" > "$WORK/imps"
{ code "$P(app|server|fastify|[A-Za-z_]*([Rr]outer|[Rr]outes|[Rr]otas))[.](get|post|put|patch|delete|all)\($W$Q/"
  code "[.]route\($W$Q/[^;]*[.](get|post|put|patch|delete|all)\("; } | sort -u > "$WORK/rexp"
[ -s "$WORK/rexp" ] && echo "  $(wc -l < "$WORK/rexp" | tr -d ' ') rota(s) Express/Fastify"
# app.use(auth) protege o arquivo; app.use("/x", auth) só o que começa com /x; app.use("/x", auth, rotas) protege o arquivo importado em "rotas"
awk -v U="$WORK/uses" -v I="$WORK/imps" '
  function base(p) { sub(/\.[a-z]+$/, "", p); sub(/\/index$/, "", p); sub(/.*\//, "", p); return p }
  function texto(m) { sub(/^[^"\047`]*["\047`]/, "", m); return m }
  BEGIN {
    while ((getline l < U) > 0) {
      f = l; sub(/:.*/, "", f); p = ""
      if (match(l, /[.]use\([ \t\f]*["\047`][^"\047`]*/)) p = texto(substr(l, RSTART, RLENGTH))
      n[f]++; pre[f, n[f]] = p
      t = l; sub(/[) \t;\f,]*$/, "", t); if (match(t, /[A-Za-z_$][A-Za-z0-9_$]*$/)) id[substr(t, RSTART, RLENGTH)]
      if (match(l, /require\([ \t]*["\047][^"\047]+/)) prot[base(texto(substr(l, RSTART, RLENGTH)))]
    }
    while ((getline l < I) > 0) {
      nome = l; sub(/^[^:]*:[0-9]+: */, "", nome); sub(/^(export +)?(const|let|var|import) +/, "", nome); sub(/[^A-Za-z0-9_$].*/, "", nome)
      if ((nome in id) && match(l, /(require\(|from)[ \t]*["\047][^"\047]+/)) prot[base(texto(substr(l, RSTART, RLENGTH)))]
    }
  }
  { f = $0; sub(/:.*/, "", f); if (base(f) in prot) next
    p = ""; if (match($0, /\([ \t\f]*["\047`]\/[^"\047`]*/)) p = texto(substr($0, RSTART, RLENGTH))
    for (i = 1; i <= n[f]; i++) if (pre[f, i] == "" || index(p, pre[f, i]) == 1) next
    print }' "$WORK/rexp" | grep -avEi "^[^:]*:[0-9]+:.*$AUTH" | semi "$Q/[^\"'\`]*(login|signin|signup|register|cadastro|webhook|health|status|ping|forgot|reset)" > "$H"
mostra warn "rota Express sem middleware de login aparente: confirme se é pública ou protegida na montagem"
if ! code 'APP_GUARD|useGlobalGuards' | grep -q .; then
  code '@Controller\(' | arqs > "$WORK/nest"; code '@(UseGuards|Auth|Roles|Public)\(' | arqs > "$WORK/nestg"
  fora "$WORK/nestg" < "$WORK/nest" > "$H"; mostra warn "controller do NestJS sem @UseGuards (e sem guard global)"
fi
check warn "tRPC: mutation em publicProcedure" 'publicProcedure[^;]*[.]mutation\('
code "[.](get|post|put|patch|delete|all)\($W${Q}[^\"'\`]*admin" i | grep -avEi "^[^:]*:[0-9]+:.*(role|is_?admin|require_?admin|admin_?only|authoriz|permiss|papel|perfil|can\()" > "$H"
mostra warn "rota de admin sem checagem de papel: login não basta"
grep -E '/(middleware|proxy)\.[jt]s$' "$WORK/src" | head -1 | grep -q . && ok "middleware/proxy do Next presente (confira o matcher; ele não substitui a checagem na rota)"

section "4. Login, sessão e tokens"
check high "JWT lido sem verificar assinatura (decode)" "jwt[.]decode\(" "" s
code "${P}(decodeJwt|jwtDecode|jwt_decode)\(" | grep -aE '^[^:]*(middleware|proxy|route|server|api|action|auth)[^:]*:' > "$H"
mostra warn "JWT decodificado no servidor sem verificar: não use para autorizar" s
check high "segredo do JWT escrito no código" "jwt[.](sign|verify)\($W([{][^}]*[}]|[^,{(]+(\([^)]*\))?)$W,$W$Q|TextEncoder\(\)[.]encode\($W$Q" "" s
check high "segredo de sessão ou cookie escrito no código" "(session|cookieSession)\([^;]*secret:$W$Q|cookieParser\($W$Q" i s
check high "algoritmo 'none' aceito no JWT" "algorithms?$Q?$W:${W}[[]?[^]]*${Q}none$Q" i
code 'jwt[.]sign\(' | sem "expiresIn|[^A-Za-z]exp$W:" > "$H"; mostra warn "jwt.sign sem expiresIn: confira se o token expira" s
code 'jwt[.]verify\(' | sem 'algorithms' > "$H"; mostra warn "jwt.verify sem fixar 'algorithms'" s
check high "senha com hash rápido (use argon2id ou bcrypt)" "createHash\(${Q}(md5|sha1|sha256|sha512)$Q\)[.]update\([^)]*(password|senha|passwd)|${P}(md5|sha1|sha256)\([^)]*(password|senha|passwd)" i
check warn "md5/sha1: fraco para senha e assinatura (ok para checksum ou exigência de especificação)" "(createHash\(${Q}(md5|sha1)$Q\)|${P}md5\([$]|hashlib[.](md5|sha1)\()"
check warn "bcrypt com custo abaixo do mínimo da OWASP (< 10)" "(bcrypt[A-Za-z]*[.]hash(Sync)?\([^,]+,${W}[4-9]$W\)|genSalt(Sync)?\(${W}[4-9]$W\))"
# cookie de preferência (nome literal que não lembra sessão) e opções que vêm de fora da linha ficam de fora
code "(res[.]cookie\(|cookies\(\)\)?[.]set\(|[Cc]ookieStore[.]set\(|res(ponse)?[.]cookies[.]set\(|${P}setCookie\()" | sem "function setCookie|[.]{3}|[A-Za-z]*[oO](ptions|pcoes)$W\)|(cookie|set|setCookie)\(([a-z]+$W,)?$W${Q}[^\"'\`]*$Q" > "$WORK/ck"
{ cat "$WORK/ck"; code "(res[.]cookie|[.]set|setCookie)\(([a-z]+$W,)?$W${Q}[^\"'\`]*(sess|token|auth|jwt|login|refresh|access|user|sid|id)[^\"'\`]*$Q" i | grep -aEi 'cookie' | sem "[.]{3}|[A-Za-z]*[oO](ptions|pcoes)$W\)"; } | sort -u | grep -avEi 'httpOnly.*secure.*sameSite|httpOnly.*sameSite.*secure|secure.*httpOnly.*sameSite|secure.*sameSite.*httpOnly|sameSite.*httpOnly.*secure|sameSite.*secure.*httpOnly' > "$H"
mostra warn "cookie sem httpOnly, secure e sameSite juntos"
check warn "proteção de cookie desligada" "(httpOnly|secure)$Q?$W:${W}false|sameSite$Q?$W:$W${Q}none" i
check warn "token em localStorage (qualquer XSS lê)" "(localStorage|sessionStorage)[.]setItem\([^)]*(token|jwt|session)" i
TK='(token|code|codigo|código|reset|otp|senha|password|secret|session|sessao|cupom|voucher|nonce)'
check warn "token ou código gerado com Math.random/Date.now (previsível)" "${TK}[A-Za-z0-9_]*$Q?${W}[:=][^;]*(Math[.]random\(\)|Date[.]now\(\)[.]toString)|Math[.]random\(\)[^;]*$TK" i
MSG="((usu(a|á)rio|e-?mail|user|account|conta)$NQ{0,20}(n(a|ã)o (encontrad|cadastrad|existe)|not found|does not exist)|senha (errada|incorreta)|wrong password)"
{ code "(login|signin|sign-in|entrar|autenticar)" i | grep -aEi "^[^:]*:[0-9]+:.*$MSG"
  code "$MSG" i | grep -aEi '^([^:]*/)?(auth|login|signin|sign-in|sessions?)([.-][^:/]*)?\.[a-z]+:|^[^:]*/(login|signin|entrar|auth)/[^:]*:'; } | sort -u > "$H"
mostra warn "mensagem de login revela se o usuário existe"

section "5. Acesso a dados e regras de negócio"
# id solto: { id }, { id: id }, { id: pedidoId }, { id: params.id }, { id: Number(x) }; { id: pedido.lojaId } não vem do usuário
ENT="(params|query|body|input|req|request|ctx|args|dto|data|dados|parsed|validated|payload|formData|searchParams|event)"
IDV="(await$W1)?((Number|parseInt|String|BigInt)\([^,{}]*\)|id|[A-Za-z_]*[iI]d|${ENT}[.?][^,{}]*)"
IDSO="[{]${W}id($W,?${W}[}]|$W:$W$IDV$W,?${W}[}])"
{ code "[.](findUnique|findUniqueOrThrow|findFirst|findFirstOrThrow|update|delete)\([{]${W}where:$W$IDSO"
  code "[.]findById(AndUpdate|AndDelete|AndRemove)?\("
  code "[.]find\($W\(?[a-z]+\)?$W=>${W}[a-z]+[.]id$W===?$W(Number\(|parseInt\()?(req|request|params)[.]"
  code "[.]from\([^;]*[.](select|update|delete)\([^;]*[.]eq\($W${Q}id$Q" | semi "user_?id|usuario_?id|owner|dono|auth[.]uid"
  code "(SELECT|UPDATE|DELETE)${W1}[^;]*WHERE$W1([a-z_]+[.])?id$W=$W([$]1|[?]|:id|%s|[$][{][^}]*[}])${W}[\"'\`;]" i
} | semi "(id$Q?$W:|findById[A-Za-z]*\()$W(req[.]|ctx[.]|c[.])?(user|usuario|session|sessao|auth|me|currentUser|token|payload)[A-Za-z_.?!]*(id|sub)" | sem "$CLIENTE" | sort -u |
  awk '{ print ($0 ~ /^([^:]*\/)?(api|routes?|rotas|actions?|controllers?|app)[\/.][^:]*:/ ? 0 : 1) $0 }' | sort -s -k1.1,1.1 | cut -c2- > "$H"
mostra warn "busca, edição ou exclusão só pelo id, sem o dono (revisar IDOR)"
GRAVA="[.](create|createMany|update|updateMany|updateOne|upsert|insert|insertOne|insertMany|values|set|save|findByIdAndUpdate|findOneAndUpdate)"
{ code "$GRAVA\(($W|[^;]*(data:|[(,])$W)(req|request)[.]body${W}[,)}]"; code "$GRAVA\([^;]*[.]{3}(req|request)[.]body"; code "Object[.]assign\([^,]+,$W(req|request)[.]body"
} | sort -u | sem "$CLIENTE" > "$H"; mostra high "corpo da requisição gravado direto no banco (mass assignment)"
cut -d: -f1,2 "$H" > "$WORK/ma"
code "[.]{3}(req|request)[.]body" | sem "$CLIENTE" | awk -F: -v L="$WORK/ma" 'BEGIN { while ((getline x < L) > 0) s[x] } !(($1 ":" $2) in s)' > "$H"
mostra warn "corpo da requisição espalhado em outro objeto: aceite só os campos esperados"
code "(safeParse|parseAsync|[.]parse\(|[.]validate|validateSync|ValidationPipe)" | sem 'JSON[.]parse' | arqs > "$WORK/valida"
code "$GRAVA\([^;]*(data:$W(body|dados|payload|input|data)${W}[,}]|[.]{3}(body|dados|payload|input|data)${W}[,}])" | fora "$WORK/valida" > "$H"
mostra warn "objeto do cliente gravado sem schema no arquivo (mass assignment)"
check warn "preço ou valor vindo do cliente: recalcule no servidor" "([{][^}]*(price|amount|total|valor|pre(c|ç)o|desconto|discount)[^}]*[}]$W=$W(await$W1)?(req|request)[.](body|json)|(price|amount|total|valor|preco)${W}[=:]$W(Number\()?(req|request)[.]body)" i
check warn "resposta devolve o objeto inteiro do usuário (hash, tokens?)" "(res[.](status\([^)]*\)[.])?(json|send)|Response[.]json)\($W(req[.])?(user|users|usuario|usuarios|cliente|clientes)$W\)"
{ code '(@Post|@[A-Za-z_]+[.]route|[.](post|all)|export (async )?function POST)\([^)]*webhook' i | arqs
  grep -Ei '/(api|routes?|rotas|controllers?|pages|functions)[^/]*/(.*/)?[^/]*webhook[^/]*\.([mc]?[jt]s|py|php)$|webhooks?[^/]*/(.*/)?(route|index)\.[jt]s$|/[^/]*webhook[^/]*\.php$' "$WORK/src" | sed 's#^\./##'; } | sort -u > "$WORK/wh"
: > "$H"; while IFS= read -r f; do
  grep -aF "$f:" "$WORK/code" | grep -qaEi '(signature|constructEvent|hmac|timingSafeEqual|svix|hottok|webhook_?(secret|token)|asaas-access-token)' || echo "$f" >> "$H"
done < "$WORK/wh"
mostra warn "webhook sem verificação de assinatura aparente"

section "6. Injeção e entrada"
SQLK="(SELECT${W1}[^\`;]*${W1}FROM$W1|INSERT$W1(INTO)$W1|UPDATE${W1}[^\`[:space:]]+${W1}SET$W1|DELETE$W1(FROM)$W1)"
INP="((req|request)[.](body|query|params|headers)|searchParams|(body|query|params|input|dto)[.)])"
{ code "\`[^\`]*${SQLK}[^\`]*[$][{]" i | sem "(queryRaw|executeRaw|[^A-Za-z]sql|gql|graphql)(<[^\`]*>)?$W\`"
  code "[\"'][^;]*${SQLK}[^;]*[\"']${W}[+]${W}[A-Za-z_(]" i
  code "${SQLK}[^;]*[$]_(GET|POST|REQUEST|COOKIE)" i
  code "f[\"']+[^;]*${SQLK}[^;]*[{]|${SQLK}[^;]*[\"']$W(%${W}[(A-Za-z]|[.]format\()" i | grep -aE '^[^:]*\.py:'
  code "(query|exec|raw|whereRaw|selectRaw)\([^;]*${SQLK}[^;]*[$][A-Za-z_]" i | grep -aE '^[^:]*\.php:'
} | sort -u > "$WORK/sql"
grep -aE "([$][{]|[+]$W)[^}]*$INP|[$]_(GET|POST|REQUEST|COOKIE)" "$WORK/sql" > "$H"; mostra high "SQL com dado da requisição (injeção)"
grep -avE "([$][{]|[+]$W)[^}]*$INP|[$]_(GET|POST|REQUEST|COOKIE)" "$WORK/sql" > "$H"; mostra warn "SQL montado com variável: use parâmetros, a menos que seja constante do código"
code "[$](queryRawUnsafe|executeRawUnsafe)" | sem "Unsafe(<[^(]*>)?\($W([\"'][^\"'+]*[\"']|\`[^\`\$]*\`)${W}[,)]" > "$H"; mostra high "Prisma raw inseguro com valor dinâmico"
check warn "NoSQL: objeto da requisição no filtro (aceita {\"\$ne\": null})" "[.](find|findOne|updateOne|deleteOne|findOneAndUpdate)\($W((req|request)[.](body|query)|[{][^}]*:$W(req|request)[.](body|query)[.])"
EXEC="(${P}(exec|execSync|execAsync|execPromise)|(child_process|childProcess|cp)[.]exec(Sync)?)\("
{ code "${EXEC}[^;]*$INP|${P}spawn(Sync)?\([^;]*${INP}[^;]*shell:${W}true"
  code "${P}eval\(${W}[^\"'\`)]|vm[.]runIn[A-Za-z]*\(${W}[A-Za-z_]"
  code "${P}os[.](system|popen)\([^;]*$INP|subprocess[.][a-z_]+\([^;]*${INP}[^;]*shell$W=${W}True"
} | sort -u > "$H"; mostra high "comando de shell com dado da requisição, ou eval"
cut -d: -f1,2 "$H" > "$WORK/ma"
{ code "${EXEC}[^)]*([$][{]|[+]${W}[A-Za-z_(])|$EXEC${W}[A-Za-z_][A-Za-z0-9_]*${W}[,)]|${P}spawn(Sync)?\([^;]*shell:${W}true"
  code "${P}new${W1}Function\(" | sem "Function\(($W$Q$NQ*$Q$W,?)*\)"
  code "${P}os[.](system|popen)\($W(f[\"']|[a-z]|[\"'][^\"']*[\"']${W}[+%])|subprocess[.][a-z_]+\([^;]*shell$W=${W}True"
} | sort -u | awk -F: -v L="$WORK/ma" 'BEGIN { while ((getline x < L) > 0) s[x] } !(($1 ":" $2) in s)' > "$H"
mostra warn "comando de shell montado com variável: confirme de onde ela vem"
code "${P}(shell_exec|passthru|system|exec|popen|proc_open)\([^;)]*[$]" | grep -aE '^[^:]*\.php:' > "$H"; mostra high "PHP: comando de shell com variável"
code "${P}(include|include_once|require|require_once)${W}[( ][^;]*[$]_(GET|POST|REQUEST|COOKIE)" > "$H"; mostra high "PHP: arquivo incluído a partir da requisição"
code "${P}(echo|print)${W1}[^;]*[$]_(GET|POST|REQUEST|COOKIE)|<[?]=[^;]*[$]_(GET|POST|REQUEST|COOKIE)" | semi 'htmlspecialchars|htmlentities|esc_(html|attr|url)|intval|[(]int[)]' > "$H"; mostra high "PHP: dado da requisição impresso sem escape (XSS)"
code "pickle[.]loads?\(|yaml[.]load\(|${P}unserialize\(${W}[$]|require\($W${Q}node-serialize" | sem 'SafeLoader|CSafeLoader' | grep -aE "^[^:]*\.(py|php):|node-serialize" > "$H"; mostra warn "desserialização insegura"
check warn "caminho de arquivo vindo da requisição (path traversal)" "(sendFile|download|readFile(Sync)?|createReadStream|unlink(Sync)?|writeFile(Sync)?|path[.](join|resolve))\([^;]*(req|request)[.](params|query|body)"
code "(dangerouslySetInnerHTML|[.]innerHTML${W}[+]?=[^=]|[.]outerHTML$W=[^=]|insertAdjacentHTML|document[.]write\(|v-html|[{]!![^}]*!![}]|[|]${W}safe[^A-Za-z]|mark_safe|html_safe|[{]@html)" | sem "DOMPurify|sanitize|u003c|innerHTML$W=$W(\"[^\"]*\"|'[^']*'|\`[^\`\$]*\`)$W;?\$" > "$H"
mostra warn "HTML cru na página (XSS)"
code "$P((req|request)[.](body|query|params|json\(|nextUrl|formData)|searchParams|formData|event[.]body)" | arqs > "$WORK/le_req"
{ code "${P}(fetch|axios([.](get|post|request))?|got|needle|request)\($W((req|request)[.](body|query|params)|(body|params|query|searchParams)[.])"
  code "${P}(fetch|axios([.](get|post|request))?|got|needle)\($W(url|uri|link|target|imageUrl|image_url|webhookUrl|callbackUrl|site)${W}[,)]" | em "$WORK/le_req"
} | sem "$CLIENTE" | sort -u > "$H"; mostra warn "servidor busca URL recebida do usuário (SSRF)"
check warn "redirecionamento para URL recebida do usuário (open redirect)" "(${P}|[.])redirect\([^;]*((req|request)[.](query|body|params)|searchParams)"
code 'multer\(|formidable\(|busboy\(' | semi 'limits|maxFileSize' > "$H"; mostra warn "upload sem limite de tamanho"
check warn "link montado com o header Host (host header injection)" "((req|request)[.]headers[.]host|req[.]get\(${Q}host|headers(\(\)\)?)?[.]get\($Q(x-forwarded-)?host)" i
check warn "regex dinâmica com valor do usuário (ReDoS)" "new RegExp\([^)]*((req|request)[.]|searchParams)"
code "(console[.](log|info|debug|warn|error)|logger[.][a-z]+)\(" | awk '{ s = $0; sub(/^[^:]*:[0-9]+:/, "", s); gsub(/"[^"]*"|\047[^\047]*\047/, "", s); gsub(/[Tt]oken_?(s|[Ii]d|[Cc]ount|[Uu]sage|[Ll]imit|[Tt]ype)/, "", s); t = tolower(s); if (t ~ /(password|senha|passwd|secret|token|authorization|cardnumber|cvv|cpf)/ || s ~ /(req|request)\.(body|headers)[^.A-Za-z]/ || s ~ /process\.env[^.A-Za-z]/) print }' > "$H"
mostra warn "senha, token ou corpo da requisição no log"
check warn "limite de body muito alto (o padrão do express é 100kb)" "limit$Q?$W:$W$Q([1-9][0-9]+${W}mb|[0-9]+${W}gb)" i

section "7. Configuração"
code "(includes|has|indexOf|some)\($W(origin|req[.]headers[.]origin)|allowed_?origins|permitid" i | arqs > "$WORK/corsok"
{ code "origin:${W}true"; code "Allow-Origin$Q?${W}[,:]$W($Q?value$Q?$W:$W)?[A-Za-z_.]*(origin|headers)" i | fora "$WORK/corsok"; } | sort -u > "$WORK/refl"
code "credentials$Q?$W:${W}true|Allow-Credentials$Q?${W}[,:]$W($Q?value$Q?$W:$W)?$Q?true" i | arqs > "$WORK/cred"
em "$WORK/cred" < "$WORK/refl" > "$H"; mostra high "CORS aceita qualquer site com credenciais (outro site lê dados do usuário logado)"
{ fora "$WORK/cred" < "$WORK/refl"; code "(${P}cors\(\)|enableCors\(\)|origin:$W${Q}[*]$Q|Allow-Origin$Q?[[:space:],:]+${Q}[*]|Allow-Origin$Q$W,$W$Q?value$Q?$W:$W${Q}[*])"; } | sort -u > "$H"
mostra warn "CORS liberado para qualquer site: ok só em API pública, sem login por cookie nem rede interna"
check high "variáveis de ambiente devolvidas na resposta" "(json|send|end)\([^)]*process[.]env${W}[})]|JSON[.]stringify\(${W}[{]?${W}process[.]env${W}[},)]"
check warn "stack trace na resposta" "(res[.](status\([^)]*\)[.])?(json|send)|Response[.]json)\([^;]*[.]stack"
check warn "validação do certificado TLS desligada" "rejectUnauthorized$Q?$W:${W}false|NODE_TLS_REJECT_UNAUTHORIZED|verify$W=${W}False|InsecureSkipVerify:${W}true|CURLOPT_SSL_VERIFYPEER$W,$W(false|0)|strictSSL:${W}false"
check warn "catch vazio (pode falhar aberto)" "catch$W(\([^)]*\))?${W}[{]${W}[}]"
check warn "debug ligado" "(DEBUG$W=${W}True|debug$W:${W}true|APP_DEBUG=true|introspection:${W}true|app[.]run\([^)]*debug$W=${W}True)"
TR='(debug|test|teste|seed|dev|phpinfo|playground|sandbox)'
{ code "[.](get|post|put|patch|delete|all|use)\($W$Q/([A-Za-z0-9_-]+/)*${TR}[/\"'\`]"
  grep -E "/(app|pages)/(.*/)?$TR/(.*/)?(route|page|index)\.[jt]sx?$|/pages/(.*/)?$TR\.[jt]sx?$" "$WORK/src" | sed 's#^\./##'; } > "$H"
mostra warn "rota de teste, debug ou seed: tire da produção"
while IFS= read -r p; do
  d=$(dirname "$p"); r="${d#./}"; [ "$d" = "." ] && r=""; pre="${r:+$r: }"
  if pkg_has "$p" express; then
    pkg_has "$p" helmet && ok "${pre}helmet instalado" || warn "${pre}express sem helmet (headers de segurança)"
    code "disable\(${Q}x-powered-by|hidePoweredBy|helmet\(" i | awk -v r="${r:+$r/}" 'r == "" || index($0, r) == 1' | grep -q . || warn "${pre}express: app.disable('x-powered-by') não encontrado"
  fi
  if pkg_has "$p" express || pkg_has "$p" fastify || pkg_has "$p" next || pkg_has "$p" @nestjs/core; then
    if grep -qE '"(express-rate-limit|rate-limiter-flexible|@upstash/ratelimit|@fastify/rate-limit|express-slow-down|@nestjs/throttler|@arcjet/[a-z]+)"' "$p"; then ok "${pre}biblioteca de rate limit presente"; else warn "${pre}nenhuma biblioteca de rate limit (confira nginx/Cloudflare)"; fi
  fi
  if pkg_has "$p" next; then
    nc=""; for f in "$d"/next.config.js "$d"/next.config.mjs "$d"/next.config.ts; do [ -f "$f" ] && nc="$f"; done
    if [ -z "$nc" ]; then warn "${pre}sem next.config: poweredByHeader e headers de segurança no padrão"; else
      grep -qE "poweredByHeader:${W}false" "$nc" || warn "${pre}next.config sem poweredByHeader: false"
      grep -qE "productionBrowserSourceMaps:${W}true" "$nc" && warn "${pre}source maps públicos em produção"
      grep -q 'headers()' "$nc" || warn "${pre}next.config sem headers() (ok se estiverem no servidor web)"
      grep -qE "hostname:${W}[\"'][*]{2}[\"']" "$nc" && warn "${pre}images.remotePatterns aberto para qualquer site (**)"
      grep -qE "dangerouslyAllowSVG:${W}true" "$nc" && warn "${pre}dangerouslyAllowSVG ligado"
      grep -qE "ignore(BuildErrors|DuringBuilds):${W}true" "$nc" && warn "${pre}build ignora erros de tipo ou lint"
    fi
  fi
done < "$WORK/pkgs"
grep -E '/ecosystem\.config\.' "$WORK/tree" | while IFS= read -r f; do grep -q 'production' "$f" || echo "${f#./}"; done > "$H"; mostra warn "pm2 sem NODE_ENV=production"
grep -E '/Dockerfile[^/]*$' "$WORK/tree" > "$WORK/dk"
while IFS= read -r f; do grep -qE "^${W}USER$W1" "$f" || echo "${f#./}"; done < "$WORK/dk" > "$H"; mostra warn "Dockerfile sem USER (roda como root)"
while IFS= read -r f; do grep -nHEi "^$W(ENV|ARG)${W1}[A-Z_]*(SECRET|PASSWORD|TOKEN|PRIVATE_KEY|API_KEY)[A-Z_]*=[^\$[:space:]]" "$f"; done < "$WORK/dk" | sed 's#^\./##' > "$H"; mostra high "Dockerfile com segredo em ENV/ARG" s
if [ -s "$WORK/dk" ]; then grep -E '/\.dockerignore$' "$WORK/tree" | tr '\n' '\0' | xargs -0 grep -lE '\.env' /dev/null 2>/dev/null | grep -q . || warn ".dockerignore não exclui .env"; fi
code "-${W}[\"']?(0[.]0[.]0[.]0:)?([0-9]+|[$][{][^}]*[}]):(5432|3306|6379|27017|1433|9200|5672|15672|11211)(/tcp)?[\"']?$W\$" | grep -aE '^[^:]*compose[^:]*\.ya?ml:' > "$H"
mostra warn "porta de banco publicada: no VPS o Docker passa por cima do ufw; use 127.0.0.1:PORTA:PORTA"
check high "regras do Firebase abertas" "allow${W1}[a-z, ]+:${W}if${W1}true|allow${W1}[a-z, ]+;|[\"'][.](read|write)[\"']$W:${W}[\"']?true"
if tem '/supabase/migrations/[^/]*\.sql$'; then
  grep -E '/supabase/migrations/[^/]*\.sql$' "$WORK/tree" | sort | tr '\n' '\0' | xargs -0 cat | tr 'A-Z' 'a-z' | tr -d '"' | awk '
    function nome(s) { sub(/^public\./, "", s); sub(/[^a-z0-9_.].*/, "", s); return s }
    /^[ \t]*create table/ { s = $0; sub(/^[ \t]*create table[ \t]+(if not exists[ \t]+)?/, "", s); s = nome(s); if (s !~ /\./) t[s] }
    /enable row level security/ { s = $0; sub(/^[ \t]*alter table[ \t]+(if exists[ \t]+)?(only[ \t]+)?/, "", s); r[nome(s)] }
    END { for (x in t) if (!(x in r)) print "tabela " x }' | sort > "$H"
  mostra high "Supabase: tabela criada sem RLS nas migrations"
fi
grep -E '/\.github/workflows/[^/]*\.ya?ml$' "$WORK/tree" > "$WORK/wf"
if [ -s "$WORK/wf" ]; then
  while IFS= read -r f; do grep -qE "^${W}pull_request_target" "$f" && grep -qE 'pull_request[.]head|head_ref' "$f" && echo "${f#./}"; done < "$WORK/wf" > "$H"; mostra high "GitHub Actions: pull_request_target com código do PR (expõe segredos a forks)"
  tr '\n' '\0' < "$WORK/wf" | xargs -0 awk 'FNR == 1 { bloco = -1 } /^[ \t]*$/ { next }
    { match($0, /^[ -]*/); ind = RLENGTH; if (bloco >= 0 && ind <= bloco) bloco = -1; if ($0 ~ /^[ -]*(run|script):/) bloco = ind
      if (bloco >= 0 && $0 ~ /[$][{][{][ ]*(github[.]head_ref|github[.]event[.](issue|pull_request|comment|review|discussion|head_commit)[^}]*[.](title|body|message|email|name|ref|label)|inputs[.])/) print FILENAME ":" FNR ":" $0 }' | sed 's#^\./##' > "$H"
  mostra warn "GitHub Actions: texto de fora dentro de um comando (injeção): passe por env"
  tr '\n' '\0' < "$WORK/wf" | xargs -0 grep -nHE "uses:${W}[^./][^@]*@" | grep -vE '@[0-9a-f]{40}|uses:[[:space:]]*(actions|github)/' | sed 's#^\./##' > "$H"; mostra warn "GitHub Actions: action de terceiro sem SHA fixo"
  while IFS= read -r f; do grep -qE "^${W}permissions:" "$f" || echo "${f#./}"; done < "$WORK/wf" > "$H"; mostra warn "GitHub Actions: workflow sem permissions (token com permissão de sobra)"
fi

# audita LOCK COMANDO...: roda numa cópia só com os manifestos. No projeto, um .npmrc poderia desviar o
# registro (e levar suas variáveis de ambiente) e um .pnpmfile.cjs seria executado.
prepara() {
  local lock="$1" d f; d=$(dirname "$lock"); T="$WORK/dep.$((++DEPN))"; mkdir -p "$T"; cp "$lock" "$T/"
  awk -v d="$d/" 'index($0, d) == 1 { print substr($0, length(d) + 1) }' "$WORK/pkgs" > "$WORK/man"
  while IFS= read -r f; do mkdir -p "$T/$(dirname "$f")"; cp "$d/$f" "$T/$f"; done < "$WORK/man"
}
# resume "pasta" [warn] -> lê "gravidade pacote" em $H e mostra
resume() {
  local c a o
  # cada pacote conta uma vez, pela falha mais grave
  awk 'BEGIN { r["critical"] = 4; r["high"] = 3; r["moderate"] = 2; r["low"] = 1 } r[$1] > m[$2] { m[$2] = r[$1]; g[$2] = $1 } END { for (p in g) print g[p], p }' "$H" | sort > "$WORK/unico"
  cp "$WORK/unico" "$H"
  c=$(grep -c '^critical ' "$H"); a=$(grep -c '^high ' "$H"); o=$(grep -cE '^(moderate|low) ' "$H")
  if [ $((c+a)) -gt 0 ]; then ${2:-bad} "$1: $c pacote(s) com falha crítica e $a com falha alta (hoje)"; else [ "$o" -gt 0 ] && warn "$1: $o pacote(s) com falha média ou baixa"; fi
  [ $((c+a+o)) -eq 0 ] && ok "$1: nenhuma vulnerabilidade conhecida nas dependências"
  { grep '^critical ' "$H"; grep '^high ' "$H"; grep '^moderate ' "$H"; grep '^low ' "$H"; } | head -12 |
    sed -E 's/^critical /crítica: /; s/^high /alta: /; s/^moderate /média: /; s/^low /baixa: /' | limpa | sed 's/^/        /'
  return 0
}
# consulta "nome versão" ($WORK/nv) no serviço que o npm audit usa e escreve "gravidade pacote". Serve para yarn, bun e para
# quando falta o gerenciador: nada do projeto roda. Versão "segura" fixa no script envelhece; a consulta é sempre de hoje.
# O serviço ignora versão com sufixo (multer 1.4.5-lts.1 volta vazio, com mais de 10 falhas): a versão base vai junto.
# Devolve 1 sem curl, 2 sem versão fixa, 3 sem resposta.
consulta() {
  have curl || return 1
  grep -E '^(@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+ [0-9]+[.][0-9]+[.][0-9]+[0-9A-Za-z.+-]*$' "$WORK/nv" | awk '{ print; if (sub(/-.*/, "", $2)) print $1, $2 }' | sort -u |
    awk '{ v[$1] = v[$1] (v[$1] == "" ? "" : ",") "\"" $2 "\"" } END { printf "{"; for (p in v) { printf "%s\"%s\":[%s]", s, p, v[p]; s = "," } print "}" }' > "$WORK/nv.json"
  [ "$(cat "$WORK/nv.json")" = "{}" ] && return 2
  curl -sS -m 40 -X POST -H 'content-type: application/json' --data-binary "@$WORK/nv.json" https://registry.npmjs.org/-/npm/v1/security/advisories/bulk > "$WORK/nv.out" 2>/dev/null </dev/null
  [ "$(head -c 1 "$WORK/nv.out")" = "{" ] || return 3
  awk '{ gsub(/"[^"]+":[[][{]"id":/, "\n&"); print }' "$WORK/nv.out" | awk '/^"/ { split($0, q, "\""); g = "low"
    if (/"severity":"critical"/) g = "critical"; else if (/"severity":"high"/) g = "high"; else if (/"severity":"moderate"/) g = "moderate"; print g, q[2] }'
}
# lote ROTULO [warn]: consulta e mostra
lote() {
  consulta > "$H"
  case $? in
    0) resume "$1" "${2:-bad}" ;;
    1) skip "$1 (sem curl)" ;;
    2) skip "$1 (nenhuma versão fixa encontrada)" ;;
    *) skip "$1 (sem resposta do registro npm)" ;;
  esac
}
# sufixos LOCKFILE: junta em $H o que npm audit e pnpm audit deixam passar, as versões com sufixo (-lts, -beta)
sufixos() {
  pacotes "$1" | grep -E ' [0-9.]+-' > "$WORK/nv" || return 0
  if consulta > "$WORK/suf"; then cat "$WORK/suf" >> "$H"; else skip "$1: versões com sufixo (-lts, -beta), que o npm audit não confere"; fi
}
# "nome versão" de cada pacote do lockfile (no do npm, só os de produção)
pacotes() {
  case "$1" in
    *.json) awk '/^    "[^"]+": [{]/ { split($0, q, "\""); n = q[2]; sub(/^.*node_modules\//, "", n); v = ""; dev = 0; next }
      /^      "name": / { split($0, q, "\""); n = q[4] } /^      "version": / { split($0, q, "\""); v = q[4] } /^      "dev(Optional)?": true/ { dev = 1 }
      /^    [}]/ { if (n != "" && v != "" && !dev) print n, v; n = "" }' "$1" ;;
    *yarn.lock) awk '/^[^ #].*:$/ { n = $0; sub(/^"/, "", n); i = index(substr(n, 2), "@"); n = substr(n, 1, i); next } /^  version:? / { v = $2; gsub(/"/, "", v); if (n != "") print n, v; n = "" }' "$1" ;;
    *bun.lock) awk '/^    "[^"]+": [[]"/ { split($0, q, "\""); n = q[4]; i = index(substr(n, 2), "@"); print substr(n, 1, i), substr(n, i + 2) }' "$1" ;;
    *pnpm-lock.yaml) awk '/^packages:/ { d = 1; next } /^[a-z]/ { d = 0 } d && /^  [^ ].*:$/ { n = $1; gsub(/[\047:]/, "", n); sub(/^\//, "", n); sub(/\(.*/, "", n); i = index(substr(n, 2), "@"); if (i) print substr(n, 1, i), substr(n, i + 2) }' "$1" ;;
  esac
}
# "nome versão" das dependências de produção de um package.json sem lockfile: a instalada ou, na falta dela, a mínima pedida
diretas() {
  local n v i
  awk '/"dependencies"[ \t]*:[ \t]*[{]/ { d = 1; sub(/.*"dependencies"[ \t]*:[ \t]*[{]/, "") }
    d { l = $0; f = index(l, "}"); if (f) { l = substr(l, 1, f - 1); d = 0 }
      n = split(l, q, "\""); for (i = 2; i + 2 <= n; i += 4) { v = q[i + 2]; if (v ~ /[:\/]/) continue
        sub(/^[^0-9]*/, "", v); sub(/[ |].*/, "", v); if (v ~ /^[0-9]+([.][0-9xX*]+)*$/) { gsub(/[xX*]/, "0", v); while (split(v, z, ".") < 3) v = v ".0" }
        print q[i], (v == "" ? "-" : v) } }' "$1" | grep -E '^(@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+ ' | while read -r n v; do
    i=$(sed -nE 's/^ *"version": *"([^"]+)".*/\1/p' "$(dirname "$1")/node_modules/$n/package.json" 2>/dev/null </dev/null | head -1)
    echo "$n ${i:-$v}"
  done
}

if [ "$DO_DEPS" = 1 ]; then
  section "8. Dependências"
  DEPN=0
  grep -E '/(package-lock|npm-shrinkwrap)\.json$' "$WORK/tree" | head -10 > "$WORK/locks"
  while IFS= read -r l; do
    d=$(dirname "$l"); have npm || { skip "npm audit em $d (npm não instalado)"; continue; }
    prepara "$l"; (cd "$T" && npm audit --json --omit=dev --package-lock-only --ignore-scripts) > "$T.json" 2>/dev/null </dev/null
    if grep -q '"auditReportVersion"' "$T.json"; then
      awk '/^    "[^"]+": [{]$/ { split($0, q, "\""); nm = q[2] } /^      "severity": / { split($0, q, "\""); print q[4], nm }' "$T.json" > "$H"; sufixos "$l"; resume "$d"; echo "$d" >> "$WORK/auditado"
    else skip "npm audit em $d (sem rede ou lockfile inválido)"; fi
  done < "$WORK/locks"
  grep -E '/pnpm-lock\.yaml$' "$WORK/tree" | head -10 > "$WORK/locks"
  while IFS= read -r l; do
    d=$(dirname "$l"); T="$WORK/dep.$((++DEPN))"; mkdir -p "$T"; cp "$l" "$T/"; echo '{"name":"audit","private":true}' > "$T/package.json"; echo "$d" >> "$WORK/auditado"
    : > "$T.json"; have pnpm && (cd "$T" && pnpm audit --json --prod) > "$T.json" 2>/dev/null </dev/null
    if grep -q '"advisories"' "$T.json"; then
      awk '/^    "[^"]+": [{]$/ { m = ""; s = "" } /^      "module_name": / { split($0, q, "\""); m = q[4] } /^      "severity": / { split($0, q, "\""); s = q[4] } m != "" && s != "" { print s, m; m = ""; s = "" }' "$T.json" > "$H"; sufixos "$l"; resume "$d"
    else pacotes "$l" > "$WORK/nv"; lote "$d (produção e desenvolvimento)"; fi
  done < "$WORK/locks"
  grep -E '/(yarn\.lock|bun\.lock)$' "$WORK/tree" | head -10 > "$WORK/locks"
  while IFS= read -r l; do
    d=$(dirname "$l"); pacotes "$l" > "$WORK/nv"; lote "$d (produção e desenvolvimento)"; echo "$d" >> "$WORK/auditado"
  done < "$WORK/locks"
  tem '/bun\.lockb$' && skip "bun.lockb é binário: rode 'bun audit' no projeto"
  touch "$WORK/auditado" "$WORK/diretas"
  while IFS= read -r p; do
    d=$(dirname "$p"); u="$d"; achou=""; coberto=""
    while :; do
      for l in package-lock.json npm-shrinkwrap.json pnpm-lock.yaml yarn.lock bun.lock bun.lockb; do [ -f "$u/$l" ] && achou=1; done
      grep -qxF "$u" "$WORK/auditado" && coberto=1
      [ "$u" = "." ] && break; u=$(dirname "$u")
    done
    if [ -z "$achou" ] && pkg_has "$p" dependencies; then warn "$d: sem lockfile (build não reproduzível e sem auditoria completa)"; diretas "$p" >> "$WORK/diretas"; fi
    if pkg_has "$p" next && [ -z "$coberto" ]; then   # sem lockfile, ao menos o Next é consultado
      v=$(sed -nE 's/^ *"version": *"([^"]+)".*/\1/p' "$d/node_modules/next/package.json" 2>/dev/null | head -1)
      [ -z "$v" ] && v=$(grep -oE "\"next\"$W:$W\"[^\"]+\"" "$p" | head -1 | sed -E 's/.*"([^"]+)"$/\1/; s/^[^0-9]*//')
      echo "next $v" > "$WORK/nv"; lote "$d: next $v"
    fi
  done < "$WORK/pkgs"
  if [ -s "$WORK/diretas" ]; then
    grep -v '^next ' "$WORK/diretas" > "$WORK/nv" && lote "sem lockfile: dependências diretas, na versão instalada ou na mínima pedida" warn
    skip "dependências indiretas de projeto sem lockfile (gere o lockfile e rode de novo)"
  fi
  tr '\n' '\0' < "$WORK/pkgs" | xargs -0 grep -nHE "\"(pre|post)?install\"$W:" /dev/null 2>/dev/null | sed 's#^\./##' > "$H"; mostra warn "script que roda sozinho no install: confira o que faz"
  tr '\n' '\0' < "$WORK/pkgs" | xargs -0 grep -nHE "\"$W:$W\"(git[+:]|github:|https?://)[^\"]*\"" /dev/null 2>/dev/null | grep -vE '"(url|homepage|repository|bugs|funding|author|license)"' | sed 's#^\./##' > "$H"; mostra warn "dependência fora do registro npm"
  grep -E '/requirements[^/]*\.txt$' "$WORK/tree" | head -5 > "$WORK/locks"
  while IFS= read -r l; do
    have pip-audit || { skip "$l (instale o pip-audit)"; continue; }
    pip-audit -r "$l" --no-deps --disable-pip --progress-spinner off > "$WORK/pa" 2>"$WORK/pe" </dev/null; rc=$?
    if [ $rc = 0 ]; then ok "$l: nenhuma vulnerabilidade conhecida"; elif [ -s "$WORK/pa" ]; then sed 1,2d "$WORK/pa" > "$H"; mostra high "$l: pacotes Python com falha conhecida"; else skip "$l (precisa de versões fixas com ==)"; fi
  done < "$WORK/locks"
  tem '/(poetry\.lock|uv\.lock|Pipfile\.lock|Gemfile\.lock|pom\.xml|Cargo\.lock)$' && skip "lockfile de outra linguagem: rode 'osv-scanner scan source -r .'"
  if tem '/composer\.lock$'; then
    if have composer; then prepara ./composer.lock 2>/dev/null; cp composer.json "$T/" 2>/dev/null
      (cd "$T" && composer audit --locked --no-plugins --no-scripts --format=summary) > "$WORK/pa" 2>&1 </dev/null; rc=$?
      if [ $rc = 0 ]; then ok "composer: nenhuma vulnerabilidade conhecida"; else head -5 "$WORK/pa" > "$H"; mostra high "composer audit apontou problema"; fi
    else skip "dependências PHP (rode 'composer audit')"; fi
  fi
  if tem '/go\.mod$'; then skip "dependências Go: rode 'govulncheck ./...'"; fi
fi

if [ "$DO_HISTORY" = 1 ] && [ $GIT = 1 ]; then
  section "9. Histórico do Git"
  [ "$(g rev-parse --is-shallow-repository)" = true ] && skip "histórico completo: este clone é raso (rode 'git fetch --unshallow' e repita)"
  GC=$(g rev-parse --git-common-dir)/config
  if have gitleaks && ! grep -qiE '^[[:space:]]*(textconv|command|external|program|fsmonitor|path)[[:space:]]*=' "$GC" 2>/dev/null; then
    { [ -f .gitleaks.toml ] || [ -f .gitleaksignore ]; } && echo "        (o projeto tem .gitleaks.toml ou .gitleaksignore: confira o que ele manda ignorar)"
    if gitleaks git --help >/dev/null 2>&1; then gitleaks git . --redact --no-banner --exit-code 3 --report-format json --report-path "$WORK/gl.json" >/dev/null 2>&1 </dev/null; rc=$?
    else gitleaks detect --source . --redact --no-banner --exit-code 3 --report-format json --report-path "$WORK/gl.json" >/dev/null 2>&1 </dev/null; rc=$?; fi
    case $rc in
      0) ok "gitleaks: nenhum segredo no histórico" ;;
      3) sed -nE 's/^ *"Fingerprint": "(.*)",?$/\1/p' "$WORK/gl.json" | sed -E 's/^([0-9a-f]{8})[0-9a-f]*:(.*):([^:]+):([0-9]+)$/\2:\4: \3 (commit \1)/' | sort -u > "$H"; mostra high "gitleaks: possível segredo no histórico" ;;
      *) skip "gitleaks falhou (código $rc)" ;;
    esac
  else
    HP="(^|[^0-9A-Za-z_])($KEYS)|$PEM"
    # um commit por vez no log; dependência e build versionados por engano só trazem exemplo de documentação
    g log --all -p -U0 --no-ext-diff --no-textconv -G "$KEYS|$PEM" --date=short --format='@@commit %h %ad' -- . ':(exclude,glob)**/node_modules/**' ':(exclude,glob)**/vendor/**' ':(exclude,glob)**/dist/**' |
      awk '/^@@commit /{ c = $2 " " $3; next } /^\+\+\+ /{ f = substr($0, 7); next } /^\+/{ print c "\t" f "\t" $0 }' | grep -aE "$HP" | grep -avE "PRIVATE KEY( BLOCK)?-----[\"'\`/)]" | cut -f1,2 | tr '\t' ' ' | sort -u > "$H"
    if [ -s "$H" ]; then mostra high "commit que adicionou possível segredo (trate como vazado: revogue)"; else ok "nenhuma chave conhecida no histórico (busca simplificada)"; fi
    skip "varredura completa de segredos no histórico (instale o gitleaks)"
  fi
  g log --all --diff-filter=A --name-only --format='' | grep -E '(^|/)\.env($|\.)|\.(pfx|p12|jks|keystore)$|(^|/)id_(rsa|ed25519)$|firebase-adminsdk' | grep -vE '\.(example|sample|template|dist)$' | sort -u > "$H"
  mostra high "arquivo sensível que já foi commitado alguma vez"
fi

if [ -n "$SITE" ]; then
  section "10. Site no ar: $SITE"
  if ! have curl; then skip "site (curl não instalado)"; else
    curl -sSL -m 20 --proto '=http,https' --proto-redir '=http,https' --max-redirs 5 -D "$WORK/hd" -o "$WORK/body" -w '%{url_effective}' "$SITE/" > "$WORK/url" 2>/dev/null
    tr -d '\r' < "$WORK/hd" 2>/dev/null | awk '/^HTTP\//{ b = "" } { b = b $0 "\n" } END { printf "%s", b }' > "$WORK/hdr"
    if [ ! -s "$WORK/hdr" ]; then skip "sem resposta de $SITE"; else
      hdr() { grep -i "^$1:" "$WORK/hdr"; }
      FINAL=$(cat "$WORK/url"); [ "${FINAL%/}" != "$SITE" ] && echo "        (endereço final: $(printf '%s' "$FINAL" | limpa))"
      for h in strict-transport-security content-security-policy x-content-type-options referrer-policy permissions-policy; do
        case "$h$SITE" in strict-*http://*) continue ;; esac
        if hdr "$h" >/dev/null; then ok "$h"; else warn "header ausente: $h"; fi
      done
      if grep -qiE '^(x-frame-options:|content-security-policy:.*frame-ancestors)' "$WORK/hdr"; then ok "proteção contra clickjacking"; else warn "sem X-Frame-Options nem frame-ancestors"; fi
      hdr x-powered-by >/dev/null && warn "expõe $(hdr x-powered-by | head -1 | limpa)"
      hdr server | grep -qE '[0-9]+\.[0-9]+' && warn "versão no header: $(hdr server | head -1 | limpa)"
      while IFS= read -r c; do
        [ -n "$c" ] || continue
        n=$(printf '%s' "$c" | sed -E 's/^[^:]*: *([^=]*)=.*/\1/' | limpa); miss=""
        for k in httponly secure samesite; do printf '%s' "$c" | grep -qi "; *$k" || miss="$miss $k"; done
        [ -n "$miss" ] && warn "cookie $n sem:$miss"
      done <<EOF
$(hdr set-cookie)
EOF
      case "$SITE" in https://*)
        code=$(curl -s -o /dev/null -m 10 -w '%{http_code}' "http://${SITE#https://}/")
        case "$code" in 301|302|307|308) ok "http redireciona ($code)";; *) warn "http não redireciona para https (status $code)";; esac ;;
      esac
      curl -s -m 10 -D - -o /dev/null -H 'Origin: https://evil.example' -- "$FINAL" 2>/dev/null | tr -d '\r' > "$WORK/cors"
      if grep -qiE '^access-control-allow-origin:.*(evil\.example|[*])' "$WORK/cors"; then
        if grep -qi '^access-control-allow-credentials: *true' "$WORK/cors"; then bad "CORS reflete origem estranha COM credenciais"; else warn "CORS aceita origem estranha na página inicial"; fi
      else ok "CORS não reflete origem estranha (na página inicial; teste também a API)"; fi
      [ "$(curl -s -o /dev/null -m 10 -X TRACE -w '%{http_code}' "$SITE/")" = 200 ] && warn "método TRACE habilitado"
      # site que responde 200 para tudo (SPA) daria falso alarme: compara com um caminho que não existe
      st() { curl -s -o /dev/null -m 10 -w '%{http_code} %{content_type}' "$SITE/$1"; }
      BASE404=$(st "appsec-nao-existe-$$"); EXP=0
      for p in .env .env.local .env.production .git/config .git/HEAD .DS_Store package.json composer.json docker-compose.yml backup.zip backup.sql dump.sql db.sqlite .vscode/settings.json phpinfo.php server-status; do
        s=$(st "$p"); case "$s" in 200*) ;; *) continue ;; esac
        [ "$s" = "$BASE404" ] && continue
        case "$p:$s" in phpinfo.php:*|server-status:*) ;; *text/html*) continue ;; esac
        bad "arquivo exposto: /$p"; EXP=1
      done
      [ $EXP = 0 ] && ok "nenhum arquivo sensível exposto na lista testada"
      grep -oE 'src="[^"]+\.js[^"]*"' "$WORK/body" 2>/dev/null | sed -E 's/^src="([^"]+)"$/\1/' | head -8 > "$WORK/js"
      while IFS= read -r s; do
        case "$s" in http://*|https://*) u="$s";; //*) u="https:$s";; /*) u="$SITE$s";; *) u="$SITE/$s";; esac
        curl -gs -m 15 --max-filesize 20000000 -o "$WORK/jsf" -- "$u" 2>/dev/null </dev/null
        grep -qaE -e "$KEYS" "$WORK/jsf" 2>/dev/null && bad "possível segredo em $(printf '%s' "$u" | limpa)"
        m=$(curl -gs -o /dev/null -m 10 -w '%{http_code} %{content_type}' -- "${u%%\?*}.map" </dev/null); case "$m" in 200*text/html*) ;; 200*) warn "source map público: $(printf '%s' "${u%%\?*}.map" | limpa)";; esac
      done < "$WORK/js"
    fi
  fi
fi

section "Resumo"
printf "  %s%d alerta(s) forte(s)%s · %s%d aviso(s)%s\n" "$R" "$HIGH" "$N" "$Y" "$WARN" "$N"
if [ -s "$WORK/skip" ]; then echo "  Não foi verificado:"; sort -u "$WORK/skip" | sed 's/^/    - /'; fi
echo "  São pistas: confirme cada uma no código antes de reportar. Nada foi alterado."
echo "  Ausência de pista não prova que está seguro: siga a revisão manual do checklist."
[ "$STRICT" = 1 ] && [ "$HIGH" -gt 0 ] && exit 1
exit 0
