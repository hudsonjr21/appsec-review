#!/usr/bin/env bash
# appsec-review · scan.sh
# Varredura de segurança SÓ LEITURA: não altera, não instala e não apaga nada.
# Funciona em Linux, macOS (bash 3.2+) e Windows (Git Bash / WSL).
#
# Uso:
#   bash scan.sh [pasta-do-projeto] [--site https://seu-site] [--no-history] [--no-deps]
# Exemplos:
#   bash scan.sh .
#   bash scan.sh ~/projetos/loja --site https://loja.exemplo.com
#
# Os resultados são PISTAS para revisão manual, não achados confirmados.
# Linhas com mais de 600 caracteres (código minificado, imagens base64) são ignoradas.

set -u
DIR="."
SITE=""
DO_HISTORY=1
DO_DEPS=1
while [ $# -gt 0 ]; do
  case "$1" in
    --site) SITE="${2:-}"; shift 2 ;;
    --site=*) SITE="${1#--site=}"; shift ;;
    --no-history) DO_HISTORY=0; shift ;;
    --no-deps) DO_DEPS=0; shift ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) DIR="$1"; shift ;;
  esac
done
cd "$DIR" 2>/dev/null || { echo "Pasta não encontrada: $DIR"; exit 1; }
SITE="${SITE%/}"

have() { command -v "$1" >/dev/null 2>&1; }
if [ -t 1 ]; then R=$'\033[31m'; Y=$'\033[33m'; G=$'\033[32m'; B=$'\033[1m'; N=$'\033[0m'; else R=""; Y=""; G=""; B=""; N=""; fi
WARN=0; HIGH=0
TMP="$(mktemp 2>/dev/null || echo "/tmp/appsec-scan.$$")"
trap 'rm -f "$TMP"' EXIT

# caminhos de teste, QA, migrations e seeds: ignorados nas checagens de código (não nas de segredo)
# ruído: arquivos de teste/migração/scripts (só pelo nome do arquivo) e linhas de comentário
NOISE_PATH='(^|/)(test|tests|__tests__|qa|e2e|fixtures|acceptance|migrations|seeds?|cli|scripts)/|\.(test|spec)\.[a-z]+$'
NOISE_COMMENT='^[[:space:]]*(//|/?\*|#)'
# denoise: lê "arquivo:linha:código" e descarta pelo caminho ou se o código é comentário
denoise() {
  # via ENVIRON: "awk -v" reinterpreta as barras (no gawk, \\* vira * e o filtro casa tudo)
  NP="$NOISE_PATH" NC="$NOISE_COMMENT" awk 'BEGIN { p = ENVIRON["NP"]; c = ENVIRON["NC"] } { i = index($0, ":"); f = substr($0, 1, i - 1); r = substr($0, i + 1); j = index(r, ":"); t = substr(r, j + 1); if (f ~ p || t ~ c) next; print }'
}
EXDIRS="node_modules .next .nuxt .svelte-kit dist build out coverage .git vendor venv .venv __pycache__ .claude .turbo .vercel target"
section() { printf "\n%s== %s ==%s\n" "$B" "$1" "$N"; }
ok()   { printf "  %sok%s  %s\n" "$G" "$N" "$1"; }
warn() { printf "  %s!%s   %s\n" "$Y" "$N" "$1"; WARN=$((WARN+1)); }
bad()  { printf "  %s!!%s  %s\n" "$R" "$N" "$1"; HIGH=$((HIGH+1)); }

# mascara prefixos de chaves conhecidas e strings longas entre aspas
mask() {
  sed -E -e 's/(sk_live_|sk_test_|rk_live_|sk-proj-|sk-ant-|AKIA|ASIA|AIza|ghp_|github_pat_|xox[abpr]-|SG\.|eyJ)[A-Za-z0-9_./+=-]{4,}/\1****/g' | cut -c1-200
}
# nos achados de segredo, mascara toda string entre aspas (todas, para não desalinhar os pares)
mask_all() {
  mask | sed -E -e "s/([\"'])([^\"']{0,4})[^\"']*([\"'])/\1\2****\3/g" -e 's/(:\/\/[^:\/]+:)[^@]+@/\1****@/g'
}

# search PADRAO [i] [md]  -> imprime ocorrências (arquivo:linha:texto)
#  (md = inclui .md/.mdx, usado nas buscas de segredo)
search() {
  local pat="$1" ci="${2:-}" md="${3:-}"
  if have rg && [ -z "${APPSEC_FORCE_GREP:-}" ]; then
    local args="-n --with-filename --hidden --no-heading --no-messages"
    local d; for d in $EXDIRS; do args="$args -g !$d/"; done
    [ "$ci" = "i" ] && args="$args -i"
    [ "$md" = "md" ] || args="$args -g !*.md -g !*.mdx"
    # shellcheck disable=SC2086
    rg $args -g '!.env*' -g '!*.lock' -g '!*-lock.yaml' -g '!*-lock.json' -g '!*.min.js' -g '!*.map' -e "$pat" . 2>/dev/null
  else
    local ex="" d; for d in $EXDIRS; do ex="$ex --exclude-dir=$d"; done
    local f="-rnIE"; [ "$ci" = "i" ] && f="-rnIiE"
    [ "$md" = "md" ] || ex="$ex --exclude=*.md --exclude=*.mdx"
    # shellcheck disable=SC2086
    grep $f $ex --exclude='.env*' --exclude='*.lock' --exclude='*-lock.yaml' --exclude='*-lock.json' --exclude='*.min.js' --exclude='*.map' -e "$pat" . 2>/dev/null
  fi | awk 'length($0) <= 600'   # ignora linhas minificadas/base64 (código gerado)
}

# check NIVEL "rótulo" PADRAO [i] [s]   (s = achado de segredo: mascara tudo)
check() {
  local lvl="$1" label="$2" pat="$3" ci="${4:-}" sec="${5:-}"
  local mk=mask; [ "$sec" = "s" ] && mk=mask_all
  if [ "$sec" = "s" ]; then search "$pat" "$ci" md > "$TMP"
  else search "$pat" "$ci" | denoise > "$TMP"; fi
  : > /dev/null
  local n; n=$(wc -l < "$TMP" | tr -d ' ')
  if [ "$n" -gt 0 ]; then
    if [ "$lvl" = "high" ]; then bad "$label ($n)"; else warn "$label ($n)"; fi
    head -12 "$TMP" | $mk | sed 's/^/        /'
    [ "$n" -gt 12 ] && echo "        ... e mais $((n-12))"
  fi
  return 0
}

has_file() { [ -f "$1" ]; }
pkg_has() { has_file package.json && grep -q "\"$1\"" package.json; }

printf "%sappsec-review scan%s · %s · %s\n" "$B" "$N" "$(pwd)" "$(date '+%Y-%m-%d %H:%M')"
printf "ferramentas: rg=%s gitleaks=%s npm=%s git=%s curl=%s\n" \
  "$(have rg && echo sim || echo não)" "$(have gitleaks && echo sim || echo não)" \
  "$(have npm && echo sim || echo não)" "$(have git && echo sim || echo não)" "$(have curl && echo sim || echo não)"

section "0. Stack detectada"
STACK=""
has_file package.json && STACK="$STACK node"
pkg_has next && STACK="$STACK next.js"
pkg_has express && STACK="$STACK express"
pkg_has fastify && STACK="$STACK fastify"
pkg_has prisma && STACK="$STACK prisma"
pkg_has mongoose && STACK="$STACK mongoose"
pkg_has "@supabase/supabase-js" && STACK="$STACK supabase"
pkg_has firebase && STACK="$STACK firebase"
{ has_file requirements.txt || has_file pyproject.toml; } && STACK="$STACK python"
has_file manage.py && STACK="$STACK django"
has_file composer.json && STACK="$STACK php"
has_file artisan && STACK="$STACK laravel"
has_file go.mod && STACK="$STACK go"
has_file Gemfile && STACK="$STACK ruby"
{ has_file pom.xml || has_file build.gradle; } && STACK="$STACK java"
{ has_file Dockerfile || has_file docker-compose.yml || has_file compose.yaml; } && STACK="$STACK docker"
ls ecosystem.config.* >/dev/null 2>&1 && STACK="$STACK pm2"
echo "  ${STACK:- (não identificada)}"

section "1. Arquivos .env e .gitignore"
if [ -d .git ] && have git; then
  ENVS=$(git ls-files 2>/dev/null | grep -E '(^|/)\.env' | grep -vE '\.(example|sample|template)$' || true)
  if [ -n "$ENVS" ]; then bad ".env versionado no Git:"; echo "$ENVS" | sed 's/^/        /'; else ok "nenhum .env versionado"; fi
else
  warn "sem repositório Git aqui (pulando checagem de arquivos versionados)"
fi
if has_file .gitignore && grep -qE '^[[:space:]]*/?\.env' .gitignore; then ok ".env no .gitignore"; else warn ".env não aparece no .gitignore"; fi
for f in .env.example .env.sample; do
  if has_file "$f" && grep -qE '=[[:space:]]*[^[:space:]#"'"'"']{12,}' "$f"; then warn "$f parece ter valores reais"; fi
done

section "2. Segredos no código"
check high "chaves de API conhecidas" '(sk_live_[0-9A-Za-z]{8,}|rk_live_[0-9A-Za-z]{8,}|sk-proj-[0-9A-Za-z_-]{8,}|sk-ant-[0-9A-Za-z_-]{8,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|ghp_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{20,}|xox[abpr]-[0-9A-Za-z-]{10,}|SG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,})' '' s
check high "chave privada" '-----BEGIN ([A-Z]+ )?PRIVATE KEY-----' '' s
search '(postgres(ql)?|mysql|mongodb(\+srv)?|redis|amqp)://[^:/[:space:]"'"'"']+:[^@/[:space:]"'"'"']+@' '' md | grep -vE '://[^@]*\$\{|://[^:@]*:\$[A-Z_][A-Z0-9_]*@|/(test|tests|e2e)/|\.github/workflows/' > "$TMP.all" 2>/dev/null || true
# host local ou nome de serviço do Docker (db, postgres...) vira aviso: em contêiner de produção também é real
grep -vE '@(localhost|127\.0\.0\.1|postgres|db|database|redis|mysql|mongo):' "$TMP.all" > "$TMP" 2>/dev/null || true
n=$(wc -l < "$TMP" | tr -d ' '); if [ "$n" -gt 0 ]; then bad "string de conexão com senha fixa ($n)"; head -8 "$TMP" | mask_all | sed 's/^/        /'; fi
grep -E '@(localhost|127\.0\.0\.1|postgres|db|database|redis|mysql|mongo):' "$TMP.all" > "$TMP" 2>/dev/null || true
n=$(wc -l < "$TMP" | tr -d ' '); if [ "$n" -gt 0 ]; then warn "senha fixa em conexão com host local ou de contêiner ($n): confira se não é a de produção"; head -5 "$TMP" | mask_all | sed 's/^/        /'; fi
rm -f "$TMP.all"
check warn "segredo fixo no código (atribuição)" '(password|passwd|secret|api_?key|access_?key|private_?key|client_?secret|jwt_?secret|token)["'"'"']?[[:space:]]*[:=][[:space:]]*["'"'"'][^"'"'"'[:space:]]{8,}["'"'"']' i s
check high "segredo com prefixo público (vai para o navegador)" '(NEXT_PUBLIC|VITE|REACT_APP|PUBLIC|EXPO_PUBLIC)_[A-Z0-9_]*(SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|TOKEN)'
check high "service_role do Supabase fora do servidor" 'service_role' i
check warn "fallback inseguro para segredo" 'process\.env\.[A-Z_]*(SECRET|KEY|TOKEN|PASSWORD)[A-Z_]*[[:space:]]*(\|\||\?\?)[[:space:]]*["'"'"']'
for d in .next/static dist build out; do
  if [ -d "$d" ]; then
    if grep -rIlE '(sk_live_|sk-proj-|sk-ant-|AKIA[0-9A-Z]{16}|service_role|PRIVATE KEY)' "$d" >/dev/null 2>&1; then
      bad "possível segredo no build ($d):"; grep -rIlE '(sk_live_|sk-proj-|sk-ant-|AKIA[0-9A-Z]{16}|service_role|PRIVATE KEY)' "$d" 2>/dev/null | head -5 | sed 's/^/        /'
    fi
  fi
done

section "3. Autenticação, sessão e autorização"
check high "jwt.decode (não verifica assinatura)" 'jwt\.decode\('
search 'jwt\.sign\(' | grep -v 'expiresIn' > "$TMP" 2>/dev/null || true
n=$(wc -l < "$TMP" | tr -d ' '); if [ "$n" -gt 0 ]; then warn "jwt.sign sem expiresIn na mesma linha ($n): confira se o token expira"; head -5 "$TMP" | mask_all | sed 's/^/        /'; fi
search '(app|router)\.(get|post|put|patch|delete)\([[:space:]]*["'"'"'`][^"'"'"'`]*admin' i | grep -viE 'role|isAdmin|requireAdmin|adminOnly|authorize|permission|can\(' > "$TMP" 2>/dev/null || true
n=$(wc -l < "$TMP" | tr -d ' '); if [ "$n" -gt 0 ]; then warn "rota de admin sem checagem de papel na mesma linha ($n): confirme no middleware"; head -5 "$TMP" | mask | sed 's/^/        /'; fi
check warn "jwt.verify: confira se fixa 'algorithms'" 'jwt\.verify\('
check high "algoritmo 'none' aceito no JWT" 'algorithms?["'"'"']?[[:space:]]*:[[:space:]]*\[?[^]]*["'"'"']none["'"'"']' i
check warn "md5/sha1: fraco para senha e assinatura (ok para checksum, cache ou exigência de especificação)" '(createHash\(["'"'"'](md5|sha1)["'"'"']\)|[^a-zA-Z_.]md5\(\$|hashlib\.(md5|sha1)\()'
check warn "bcrypt com custo abaixo do mínimo da OWASP (< 10)" 'bcrypt[a-z]*\.hash(Sync)?\([^,]+,[[:space:]]*[4-9][[:space:]]*\)'
check warn "limite de body muito alto (o padrão do express é 100kb)" 'limit["'"'"']?[[:space:]]*:[[:space:]]*["'"'"']([1-9][0-9]+[[:space:]]*mb|[0-9]+[[:space:]]*gb)' i
check warn "resposta pode incluir hash/segredos do usuário" '(res\.json|res\.send|Response\.json|NextResponse\.json)\([[:space:]]*(req\.)?user[[:space:]]*\)'
search_auth_msgs() { search "$1" i | grep -iE '(auth|login|signin|sign-in|session)[^/]*\.[a-z]+:' | denoise; }
search_auth_msgs '(usu[aá]rio|e-?mail|user|account)[^"'"'"'`]{0,15}(n[aã]o (encontrado|cadastrado|existe)|not found|does not exist)|senha (errada|incorreta)|wrong password' > "$TMP" 2>/dev/null || true
n=$(wc -l < "$TMP" | tr -d ' '); if [ "$n" -gt 0 ]; then warn "mensagem em arquivo de login pode revelar se o usuário existe ($n)"; head -5 "$TMP" | mask | sed 's/^/        /'; fi
: check warn "mensagem de login revela se o usuário existe" '(usu[aá]rio|e-?mail|user|account)[^"'"'"'`]{0,15}(n[aã]o (encontrado|cadastrado|existe)|not found|does not exist)|senha (errada|incorreta)|wrong password' i
check warn "token em localStorage" 'localStorage\.setItem\([^)]*(token|jwt|session)' i
check warn "cookies: confira httpOnly/secure/sameSite" '(res\.cookie\(|cookies\(\)\.set\(|setCookie\()'
check warn "Math.random em contexto de token/código" 'Math\.random\(\).*(token|code|codigo|reset|otp|senha|password)' i
check warn "busca por id sem filtro de dono (revisar IDOR)" '(findById\(|findUnique\(\{[[:space:]]*where:[[:space:]]*\{[[:space:]]*id[[:space:]]*[:}])'
check warn "find por id da URL sem dono (revisar IDOR)" '\.find\([[:space:]]*\(?[a-z]+\)?[[:space:]]*=>[[:space:]]*[a-z]+\.id[[:space:]]*===?[[:space:]]*(Number\()?req\.params'
check warn "preço/valor vindo do cliente" '(\{[^}]*(price|amount|total|valor|preco)[^}]*\}[[:space:]]*=[[:space:]]*req\.body|(price|amount|total|valor|preco)[[:space:]]*=[[:space:]]*req\.body)' i
check high "body inteiro gravado no banco (mass assignment)" '(data:[[:space:]]*req\.body|data:[[:space:]]*body[[:space:]]*[,}]|Object\.assign\([^,]+,[[:space:]]*req\.body|\.(create|update|insert)\(req\.body\)|\.\.\.req\.body)'

section "4. Injeção e entrada"
search '(`[^`]*(SELECT|INSERT|UPDATE|DELETE|WHERE)[^`]*\$\{[[:space:]]*(req|request|body|dto|input)\.|(SELECT|INSERT|UPDATE|DELETE)[^;]*["'"'"'][[:space:]]*\+[[:space:]]*(req|request|body|input|params|query|dto)([.)[:space:]]|$))' i | denoise | grep -vE '(queryRaw|sql)`' > "$TMP" 2>/dev/null || true
n=$(wc -l < "$TMP" | tr -d ' '); if [ "$n" -gt 0 ]; then bad "SQL com dado da requisição interpolado ($n)"; head -8 "$TMP" | mask | sed 's/^/        /'; fi
search '`[[:space:]]*(SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{' i | denoise | grep -v 'queryRaw`' | grep -viE '\$\{[[:space:]]*(req|request|body|dto|input)\.' > "$TMP" 2>/dev/null || true
n=$(wc -l < "$TMP" | tr -d ' '); if [ "$n" -gt 0 ]; then warn "SQL montado com interpolação ($n): confira se cada variável é constante do código"; head -8 "$TMP" | mask | sed 's/^/        /'; fi
check high "Prisma raw inseguro" '\$(queryRawUnsafe|executeRawUnsafe)\('
check warn "NoSQL: input direto no filtro" '\.(find|findOne|updateOne|deleteOne)\([[:space:]]*req\.(body|query)'
check high "execução de comando com interpolação / eval" '((execSync|(^|[^a-zA-Z.])exec|(child_process|childProcess|cp)\.exec)\([^)]*(req\.|\$\{|\+[[:space:]]*[a-zA-Z])|spawn\([^)]*shell:[[:space:]]*true|(^|[^a-zA-Z.])eval\(|new Function\(|vm\.runIn)'
check warn "possível path traversal" '(sendFile|readFile|createReadStream|path\.join)\([^)]*req\.(params|query|body)'
check warn "XSS: HTML cru" '(dangerouslySetInnerHTML|\.innerHTML[[:space:]]*=|outerHTML[[:space:]]*=|insertAdjacentHTML|document\.write\(|v-html|\{!![^}]*!!\}|\|[[:space:]]*safe|mark_safe|html_safe)'
check warn "SSRF: fetch de URL vinda do usuário" '(fetch|axios(\.get|\.post)?|got|request)\([[:space:]]*(req\.(body|query|params)|body\.|params\.|searchParams)'
check warn "upload: confira limites e tipo" '(multer\(|formidable\(|busboy|request\.formData\(\))'
check warn "link montado com o header Host (host header injection)" '(req\.headers\.host|req\.get\(["'"'"']host|request\.headers\.get\(["'"'"']host)' i
check warn "regex dinâmica com input (ReDoS)" 'new RegExp\([^)]*req\.'

section "5. Configuração"
check high "CORS aberto ou refletido" '(cors\(\)|origin:[[:space:]]*["'"'"']\*["'"'"']|origin:[[:space:]]*true|Access-Control-Allow-Origin["'"'"']?[[:space:],:]+["'"'"']\*)'
check high "variáveis de ambiente devolvidas na resposta" '(json|send)\([^)]*process\.env[[:space:]]*[})]'
search '(err(or)?\.stack|stack:[[:space:]]*err)' | denoise | grep -vE '[Ll]ogger|console\.|span\.|Sentry' > "$TMP" 2>/dev/null || true
n=$(wc -l < "$TMP" | tr -d ' '); if [ "$n" -gt 0 ]; then warn "stack trace pode ir na resposta ($n)"; head -6 "$TMP" | mask | sed 's/^/        /'; fi
check warn "catch vazio (pode falhar aberto)" 'catch[[:space:]]*(\([^)]*\))?[[:space:]]*\{[[:space:]]*\}'
check warn "debug ligado" '(DEBUG[[:space:]]*=[[:space:]]*True|debug[[:space:]]*:[[:space:]]*true|APP_DEBUG=true|introspection:[[:space:]]*true|app\.run\([^)]*debug[[:space:]]*=[[:space:]]*True)'
check warn "rotas de teste/debug/seed" '["'"'"'`]/(api/)?(debug|test|seed|dev|phpinfo)["'"'"'`/]'
WH=$( { search '(@Post|@[A-Za-z_]+\.route|\.post|(app|router)\.all|export (async )?function POST)\([^)]*webhook' i | cut -d: -f1; search 'webhook' i | cut -d: -f1 | grep -iE 'webhook[^/]*\.(ts|js|mjs|py|php)$|/webhooks?/.*route\.(ts|js)$'; } | grep -vE "$NOISE_PATH" | sort -u)
for f in $WH; do
  case "$f" in *.md|*.txt) continue;; esac
  grep -qiE '(signature|constructEvent|hmac|timingSafeEqual|x-hub-signature|svix)' "$f" 2>/dev/null || warn "webhook sem verificação de assinatura aparente: $f"
done
if pkg_has express; then
  pkg_has helmet && ok "helmet instalado" || warn "express sem helmet (headers de segurança)"
  search 'disable\(["'"'"']x-powered-by|hidePoweredBy|helmet\(' i | grep -q . && ok "x-powered-by tratado" || warn "express: app.disable('x-powered-by') não encontrado"
fi
if pkg_has express || pkg_has fastify || pkg_has next; then
  if grep -qE '"(express-rate-limit|rate-limiter-flexible|@upstash/ratelimit|@fastify/rate-limit|express-slow-down)"' package.json 2>/dev/null; then ok "biblioteca de rate limit presente"; else warn "nenhuma biblioteca de rate limit (confira nginx/Cloudflare)"; fi
fi
for f in next.config.js next.config.mjs next.config.ts; do
  if has_file "$f"; then
    grep -q 'poweredByHeader' "$f" && ok "$f: poweredByHeader configurado" || warn "$f: poweredByHeader: false ausente"
    grep -qE 'productionBrowserSourceMaps:[[:space:]]*true' "$f" && warn "$f: source maps em produção"
    grep -q 'headers()' "$f" && ok "$f: headers() definido" || warn "$f: sem headers() (ok se estiverem no servidor web)"
    grep -qE 'hostname:[[:space:]]*["'"'"']\*\*["'"'"']' "$f" && warn "$f: images.remotePatterns aberto (**)"
  fi
done
if has_file middleware.ts || has_file src/middleware.ts; then ok "middleware.ts presente (confira o matcher e a auth nas rotas)"; fi
for f in ecosystem.config.js ecosystem.config.cjs; do
  has_file "$f" && { grep -q 'production' "$f" && ok "$f: NODE_ENV production" || warn "$f: NODE_ENV=production não encontrado"; }
done
if has_file Dockerfile; then
  grep -qE '^[[:space:]]*USER[[:space:]]' Dockerfile && ok "Dockerfile com USER não-root" || warn "Dockerfile sem USER (roda como root)"
  grep -qiE '^[[:space:]]*(ENV|ARG)[[:space:]].*(SECRET|PASSWORD|TOKEN|KEY)' Dockerfile && bad "Dockerfile com segredo em ENV/ARG"
  has_file .dockerignore && grep -q '\.env' .dockerignore && ok ".dockerignore exclui .env" || warn ".dockerignore não exclui .env"
fi

if [ "$DO_DEPS" = 1 ]; then
  section "6. Dependências"
  if has_file package.json; then
    if has_file package-lock.json || has_file pnpm-lock.yaml || has_file yarn.lock || has_file bun.lockb; then ok "lockfile presente"; else warn "sem lockfile (builds não reproduzíveis)"; fi
    NV=$(grep -oE '"next"[[:space:]]*:[[:space:]]*"[^"]+"' package.json | head -1 | sed -E 's/.*"([^"]+)"$/\1/')
    [ -n "$NV" ] && warn "next $NV: confira os avisos de segurança do Next.js para essa versão (ex.: CVE-2025-29927, bypass de middleware, corrigido em 15.2.3/14.2.25/13.5.9/12.3.5)"
    if grep -qE '"(pre|post)install"' package.json; then warn "package.json tem script pre/postinstall: confira o que faz"; fi
    if has_file package-lock.json && have npm; then
      npm audit --omit=dev --package-lock-only 2>/dev/null | tail -8 | sed 's/^/        /'
    elif has_file pnpm-lock.yaml && have pnpm; then
      pnpm audit --prod 2>/dev/null | tail -8 | sed 's/^/        /'
    else
      echo "        (rode o audit do seu gerenciador de pacotes)"
    fi
  fi
  if { has_file requirements.txt || has_file pyproject.toml; }; then have pip-audit && pip-audit 2>/dev/null | tail -8 | sed 's/^/        /' || echo "        python: instale pip-audit para checar CVEs"; fi
  if has_file composer.json; then have composer && composer audit 2>/dev/null | tail -8 | sed 's/^/        /' || echo "        php: rode composer audit"; fi
  if has_file go.mod; then have govulncheck && govulncheck ./... 2>/dev/null | tail -8 | sed 's/^/        /' || echo "        go: rode govulncheck ./..."; fi
fi

if [ "$DO_HISTORY" = 1 ] && [ -d .git ] && have git; then
  section "7. Histórico do Git"
  if have gitleaks; then
    gitleaks detect --source . --redact --no-banner 2>&1 | tail -6 | sed 's/^/        /'
  else
    echo "        gitleaks não instalado; busca simplificada no histórico:"
    HP='(sk_live_[0-9A-Za-z]{10,}|sk-proj-[0-9A-Za-z_-]{20,}|sk-ant-[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN ([A-Z]+ )?PRIVATE KEY-----|ghp_[0-9A-Za-z]{30,})'
    H=""
    # dependências e build versionados por engano só trazem exemplos de documentação
    set -- . ':(exclude,glob)**/node_modules/**' ':(exclude,glob)**/vendor/**' ':(exclude,glob)**/dist/**'
    for c in $(git log --all -G "$HP" --format='%h' -- "$@" 2>/dev/null | head -30); do
      git show "$c" -- "$@" 2>/dev/null | awk 'length($0) <= 400 || /-----BEGIN/' | grep -E "^[+-].*$HP" | grep -qvE -- '-----BEGIN [A-Z ]*KEY-----/' && H="$H$(git show -s --format='%h %ad' --date=short "$c")
"
    done
    H=$(printf "%s" "$H" | head -10)
    if [ -n "$H" ]; then bad "commits que adicionaram/removeram possíveis segredos:"; echo "$H" | sed 's/^/        /'; else ok "nada encontrado pela busca simplificada"; fi
    E=$(git log --all --diff-filter=A --name-only --format='' 2>/dev/null | grep -E '(^|/)\.env($|\.)' | grep -vE '\.(example|sample|template)$' | sort -u)
    [ -n "$E" ] && { bad ".env que já foi commitado alguma vez:"; echo "$E" | sed 's/^/        /'; }
  fi
fi

if [ -n "$SITE" ]; then
  section "8. Site no ar: $SITE"
  if ! have curl; then warn "curl não instalado"; else
    HDRS=$(curl -sS -I -m 15 "$SITE" 2>/dev/null | tr -d '\r')
    if [ -z "$HDRS" ]; then warn "sem resposta de $SITE"; else
      for h in strict-transport-security content-security-policy x-content-type-options referrer-policy permissions-policy; do
        echo "$HDRS" | grep -qi "^$h:" && ok "$h" || warn "header ausente: $h"
      done
      echo "$HDRS" | grep -qiE '^(x-frame-options:|content-security-policy:.*frame-ancestors)' && ok "proteção contra clickjacking" || warn "sem X-Frame-Options nem frame-ancestors"
      echo "$HDRS" | grep -qi '^x-powered-by:' && warn "expõe $(echo "$HDRS" | grep -i '^x-powered-by:' | head -1)"
      echo "$HDRS" | grep -iE '^server:.*[0-9]+\.[0-9]+' >/dev/null && warn "versão no header: $(echo "$HDRS" | grep -i '^server:' | head -1)"
      echo "$HDRS" | grep -i '^set-cookie:' | while read -r c; do
        n=$(echo "$c" | cut -d= -f1 | cut -c13-)
        miss=""; echo "$c" | grep -qi 'httponly' || miss="$miss HttpOnly"; echo "$c" | grep -qi 'secure' || miss="$miss Secure"; echo "$c" | grep -qi 'samesite' || miss="$miss SameSite"
        [ -n "$miss" ] && printf "  %s!%s   cookie%s sem:%s\n" "$Y" "$N" "$n" "$miss"
      done
    fi
    case "$SITE" in https://*)
      code=$(curl -s -o /dev/null -m 10 -w '%{http_code}' "http://${SITE#https://}")
      case "$code" in 301|302|307|308) ok "http redireciona ($code)";; *) warn "http não redireciona para https (status $code)";; esac ;;
    esac
    CORS=$(curl -s -I -m 10 -H 'Origin: https://evil.example' "$SITE" 2>/dev/null | tr -d '\r' | grep -i '^access-control-allow-origin:')
    if echo "$CORS" | grep -qiE 'evil\.example|\*'; then
      if curl -s -I -m 10 -H 'Origin: https://evil.example' "$SITE" | grep -qi 'access-control-allow-credentials: *true'; then bad "CORS reflete origem estranha COM credenciais"; else warn "CORS aceita origem estranha: $CORS"; fi
    else ok "CORS não reflete origem estranha (na raiz)"; fi
    code=$(curl -s -o /dev/null -m 10 -X TRACE -w '%{http_code}' "$SITE/"); [ "$code" = "200" ] && warn "método TRACE habilitado"
    for p in .env .env.local .env.production .git/config .git/HEAD .DS_Store package.json composer.json docker-compose.yml backup.zip backup.sql dump.sql db.sqlite phpinfo.php server-status .vscode/settings.json; do
      code=$(curl -s -o /dev/null -m 10 -w '%{http_code}' "$SITE/$p")
      [ "$code" = "200" ] && bad "arquivo exposto: /$p (200)"
    done
    ok "teste de arquivos expostos concluído"
    js=$(curl -s -m 15 "$SITE" | grep -oE 'src="[^"]+\.js"' | head -3 | sed -E 's/src="([^"]+)"/\1/')
    for s in $js; do
      case "$s" in http*) u="$s";; //*) u="https:$s";; /*) u="$SITE$s";; *) u="$SITE/$s";; esac
      curl -s -o /dev/null -m 10 -w '%{http_code}' "$u.map" | grep -q '^200$' && warn "source map público: $u.map"
      curl -s -m 15 "$u" | grep -qE '(sk_live_|sk-proj-|sk-ant-|AKIA[0-9A-Z]{16}|service_role)' && bad "possível segredo em $u"
    done
  fi
fi

section "Resumo"
printf "  %s%d alerta(s) forte(s)%s · %s%d aviso(s)%s\n" "$R" "$HIGH" "$N" "$Y" "$WARN" "$N"
echo "  São pistas: confirme cada uma no código antes de reportar. Nada foi alterado."
exit 0
