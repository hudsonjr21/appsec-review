#!/usr/bin/env bash
# Testes do scan.sh. Não usam rede: npm, pnpm e curl são simulados.
#   bash tests/scan.test.sh
# Cada arquivo de exemplo é criado numa pasta temporária. As chaves falsas são montadas por
# concatenação, para não haver nada parecido com chave real gravado no repositório.
set -u
export LC_ALL=C
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCAN="$(find "$ROOT" -name scan.sh -path '*/scripts/*' -not -path '*/node_modules/*' | head -1)"
SH="${TEST_BASH:-bash}"
T="$(mktemp -d "${TMPDIR:-/tmp}/appsec-test.XXXXXX")" || exit 1
trap 'rm -rf "$T"' EXIT
OK=0; FALHA=0
passou() { OK=$((OK+1)); }
falhou() { FALHA=$((FALHA+1)); printf 'FALHOU  %s\n' "$1"; }
scan() { "$SH" "$SCAN" "$@" 2>&1; }

K_STRIPE="sk_""live_51HfakefakefakefakeFAKE"
K_ANT="sk-""ant-api03-FAKEfakeFAKEfakeFAKE1234"
K_GH="gh""p_FAKEfakeFAKEfakeFAKEfakeFAKEfake1234"
K_MP="APP_""USR-1234567890123456-010203-0123456789abcdef0123456789abcdef-123456789"
K_SB="sb_""secret_FAKEfakeFAKEfake123456"
K_AWS="AK""IAFAKEFAKEFAKE1234"
K_SR="ey""JhbGciOiJIUzI1NiJ9.ey""JpYXQiOjEsInJvbGUiOiJzZXJ2aWNlX3JvbGUifQ.FAKEfakeFAKE"
K_PEM="-----BEGIN ""PRIVATE KEY-----"
SEGREDO="Minha""ChaveRealDeProducao2024"
K_HEX="9f8e7d6c5b4a""39281706f5e4d3c2b1a0"

# ------------------------------------------------------------------ montagem do projeto de exemplo
P="$T/proj"; mkdir -p "$P"; : > "$T/espera"; : > "$T/limpos"
grava() {
  mkdir -p "$P/$(dirname "$1")"
  sed -e "s|@STRIPE@|$K_STRIPE|g" -e "s|@ANT@|$K_ANT|g" -e "s|@GH@|$K_GH|g" -e "s|@MP@|$K_MP|g" -e "s|@SB@|$K_SB|g" \
    -e "s|@AWS@|$K_AWS|g" -e "s|@SR@|$K_SR|g" -e "s|@PEM@|$K_PEM|g" -e "s|@SEGREDO@|$SEGREDO|g" > "$P/$1"
}
# acha NIVEL 'trecho do rótulo' arquivo  (conteúdo na entrada padrão; NIVEL é !! ou !)
acha() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$T/espera"; grava "$3"; }
tambem() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$T/espera"; }
# limpo arquivo: não pode aparecer em alerta nenhum
limpo() { printf '%s\n' "$1" >> "$T/limpos"; grava "$1"; }

# ---- segredos
acha '!!' 'chaves de API conhecidas' seg/stripe.ts <<'E'
export const stripe = new Stripe("@STRIPE@");
E
acha '!!' 'chaves de API conhecidas' seg/varias.py <<'E'
A = "@ANT@"
B = "@GH@"
C = "@MP@"
D = "@SB@"
E
acha '!!' 'chaves de API conhecidas' lib/supabase-admin.ts <<'E'
export const admin = createClient(url, "@SR@");
E
acha '!' 'em teste ou documentação' notas/LEIA.md <<'E'
exemplo: @AWS@
E
acha '!!' 'chave privada' seg/conta.json <<'E'
{ "type": "service_account", "private_key": "@PEM@\nMIIfake" }
E
acha '!!' 'string de conexão com senha fixa' seg/db.js <<'E'
const url = "postgres://app:$uperS3nha@db.producao.com/loja";
E
acha '!' 'host local ou de contêiner' seg/db-local.js <<'E'
const url = "postgres://app:abc12345@localhost:5432/loja";
E
acha '!' 'segredo ou senha fixa' seg/senha.js <<'E'
const senhaBanco = "@SEGREDO@";
E
acha '!!' 'assina sessão ou token fixo' seg/assina.ts <<'E'
export const JWT_SECRET = "segredo123";
E
acha '!!' 'assina sessão ou token fixo' seg/sessao.js <<'E'
app.use(session({ cookie: opcoes, sessionSecret: "gatinho-fofo" }));
E
limpo seg/nome-de-chave.ts <<'E'
export const SESSION_KEY = "minha-loja:v2";
E
limpo seg/typeof.ts <<'E'
export const ligado = typeof ENCRYPTION_KEY === "string";
E
acha '!' 'segredo ou senha fixa' seg/comparacao.ts <<'E'
if (ENCRYPTION_KEY === "CAFEBABE2024") avisa();
E
acha '!' 'segredo ou senha fixa' seg/nome-duvidoso.ts <<'E'
export const AUTH_KEY = "app.usuario";
E
acha '!' 'segredo ou senha fixa' seg/porta-dos-fundos.js <<'E'
if (senha === "admin@12345") liberar();
E
acha '!' 'segredo ou senha fixa' infra/docker-compose.yml <<'E'
services:
  db:
    image: postgres:16
    ports:
      - "5432:5432"
    environment:
      POSTGRES_PASSWORD: @SEGREDO@
E
tambem '!' 'porta de banco publicada' infra/docker-compose.yml
acha '!!' 'segredo com prefixo público' seg/publico.ts <<'E'
const key = process.env.NEXT_PUBLIC_OPENAI_API_KEY;
E
acha '!!' 'reserva da variável de ambiente' seg/reserva.js <<'E'
const s = process.env.JWT_SECRET || "@SEGREDO@";
E
acha '!!' 'service_role do Supabase em código do navegador' components/painel.tsx <<'E'
"use client";
const c = createClient(url, process.env.NEXT_PUBLIC_X, { role: "service_role" });
E
acha '!!' 'arquivo sensível dentro da pasta pública' web/public/backup.sql <<'E'
select 1;
E
limpo seg/ok.ts <<'E'
const senha = process.env.DB_PASSWORD;
const url = `postgres://app:${process.env.DB_PASSWORD}@db/loja`;
export const RESET_PASSWORD = "resetPassword";
export const tipos = { UPDATE_PASSWORD: "UPDATE_PASSWORD", tokenName: "refresh_token" };
const visao = porSenha ? "password_signin" : "email_signin";
const off = process.env.NEXT_PUBLIC_DISABLE_EMAIL_PASSWORD_SIGNUP;
const pub = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
E
limpo infra/config.toml <<'E'
auth_token = "env(SUPABASE_AUTH_TOKEN)"
E

# ---- rotas sem login
acha '!' 'rota de API sem checagem de login' src/app/api/usuarios/route.ts <<'E'
export async function GET() {
  const usuarios = await prisma.usuario.findMany();
  return Response.json(usuarios);
}
E
tambem '!' 'devolve o objeto inteiro' src/app/api/usuarios/route.ts
acha '!' 'rota de API sem checagem de login' src/app/api/ia/route.ts <<'E'
export async function POST(req: Request) {
  const r = await fetch("https://api.exemplo.com/v1/chat", {
    headers: { Authorization: `Bearer ${process.env.IA_KEY}` },
  });
  return new Response(r.body);
}
E
acha '!!' 'variáveis de ambiente devolvidas' src/app/api/test/route.ts <<'E'
export async function GET() {
  return Response.json(process.env);
}
E
tambem '!' 'rota de teste, debug ou seed' src/app/api/test/route.ts
acha '!' 'Server Action sem checagem de login' src/app/actions.ts <<'E'
"use server";
export async function apagarPedido(id: string) {
  await prisma.pedido.delete({ where: { id } });
}
E
tambem '!' 'revisar IDOR' src/app/actions.ts
acha '!' 'rota Express sem middleware' srv/server.js <<'E'
const pedidosRouter = require("./routes/pedidos");
const publicoRouter = require("./routes/catalogo");
app.use("/api/pedidos", exigirAuth, pedidosRouter);
app.use("/api/catalogo", publicoRouter);
app.use("/conta", requireAuth);
app.get("/conta/dados", (req, res) => res.json({ ok: 1 }));
app.get("/api/relatorio", (req, res) => res.json(relatorio()));
E
acha '!' 'rota Express sem middleware' srv/routes/catalogo.js <<'E'
router
  .route("/itens")
  .post(criarItem);
E
limpo srv/routes/pedidos.js <<'E'
router.get("/", listar);
router.post("/", criar);
E
acha '!' 'rota de admin sem checagem de papel' srv/admin.js <<'E'
app.get("/api/admin/usuarios", auth, listarUsuarios);
E
acha '!' 'NestJS sem @UseGuards' nest/pedidos.controller.ts <<'E'
@Controller("pedidos")
export class PedidosController {}
E
acha '!' 'publicProcedure' trpc/router.ts <<'E'
export const r = router({
  apagar: publicProcedure
    .input(z.object({ id: z.string() }))
    .mutation(({ input }) => remover(input)),
});
E
limpo src/app/api/conta/route.ts <<'E'
export async function GET() {
  const session = await auth();
  if (!session) return new Response(null, { status: 401 });
  const conta = await prisma.conta.findFirst({ where: { id: session.user.id } });
  return Response.json({ nome: conta.nome });
}
E

# ---- login e tokens
acha '!!' 'sem verificar assinatura' login/decode.js <<'E'
const p = jwt.decode(token);
E
acha '!!' 'segredo do JWT escrito' login/jwt1.js <<'E'
const t = jwt.sign({ id }, "@SEGREDO@", { expiresIn: "1h" });
E
acha '!!' 'segredo do JWT escrito' login/jwt2.ts <<'E'
const chave = new TextEncoder().encode("@SEGREDO@");
E
acha '!' 'jwt.sign sem expiresIn' login/jwt3.js <<'E'
const t = jwt.sign({ id }, process.env.JWT_SECRET);
E
acha '!' "jwt.verify sem fixar 'algorithms'" login/jwt4.js <<'E'
const p = jwt.verify(t, process.env.JWT_SECRET);
E
acha '!!' "algoritmo 'none'" login/jwt5.js <<'E'
const p = jwt.verify(t, k, { algorithms: ["HS256", "none"] });
E
acha '!!' 'segredo de sessão ou cookie' login/sessao.js <<'E'
app.use(session({
  resave: false,
  secret: "@SEGREDO@",
}));
E
acha '!!' 'senha com hash rápido' login/hash.js <<'E'
const h = crypto.createHash("sha256").update(req.body.senha).digest("hex");
E
acha '!' 'bcrypt com custo' login/bcrypt.js <<'E'
const h = await bcrypt.hash(senha, 8);
E
acha '!' 'cookie sem httpOnly' login/cookie1.ts <<'E'
const cookieStore = await cookies();
cookieStore.set("session", token);
E
acha '!' 'cookie sem httpOnly' login/cookie2.js <<'E'
res.cookie("sid", sid, {
  httpOnly: true,
});
E
acha '!' 'proteção de cookie desligada' login/cookie3.ts <<'E'
const opcoes = {
  httpOnly: false,
};
E
acha '!' 'token em localStorage' login/storage.js <<'E'
localStorage.setItem("token", t);
E
acha '!' 'Math.random' login/aleatorio.js <<'E'
const token = Math.random().toString(36).slice(2);
E
acha '!' 'revela se o usuário existe' login/login.js <<'E'
if (!u) return res.status(404).json({ error: "Usuário não encontrado" });
E
limpo login/ok.ts <<'E'
const t = jwt.sign({ sub: id }, process.env.JWT_SECRET, { expiresIn: "15m" });
const p = jwt.verify(t, process.env.JWT_SECRET, { algorithms: ["HS256"] });
res.cookie("sid", sid, { httpOnly: true, secure: true, sameSite: "lax" });
cookieStore.set("tema", tema);
const h = await bcrypt.hash(senha, 12);
const cor = Math.random();
E

# ---- dados
acha '!' 'revisar IDOR' dados/idor1.ts <<'E'
const pedido = await prisma.pedido.findUnique({
  where: { id: params.id },
});
E
acha '!' 'revisar IDOR' dados/idor2.js <<'E'
const r = await db.query("SELECT * FROM pedidos WHERE id = $1", [id]);
E
acha '!' 'revisar IDOR' dados/idor3.ts <<'E'
await supabase
  .from("pedidos")
  .delete()
  .eq("id", id);
E
acha '!!' 'mass assignment' dados/massa1.js <<'E'
await User.create(req.body);
E
acha '!!' 'mass assignment' dados/massa2.js <<'E'
await prisma.user.update({
  where: { id: user.id },
  data: req.body,
});
E
acha '!' 'mass assignment' dados/massa3.ts <<'E'
const body = await req.json();
await prisma.usuario.update({ where: { id: user.id }, data: { ...body } });
E
acha '!' 'preço ou valor vindo do cliente' dados/preco.js <<'E'
const { produtoId, preco } = req.body;
E
acha '!' 'webhook sem verificação' src/app/api/webhook/pagamento/route.ts <<'E'
export async function POST(req: Request) {
  const evento = await req.json();
  await liberar(evento.email);
}
E
limpo src/app/api/webhook/hotmart/route.ts <<'E'
export async function POST(req: Request) {
  if (req.headers.get("x-hotmart-hottok") !== process.env.HOTTOK) return new Response(null, { status: 401 });
}
E
limpo dados/ok.ts <<'E'
const a = await prisma.pedido.findFirst({ where: { id, clienteId: user.id } });
const b = await prisma.loja.findUnique({ where: { id: pedido.lojaId } });
const c = await prisma.usuario.findUnique({ where: { id: session.user.id } });
const d = esquema.parse(await req.json());
await prisma.usuario.update({ where: { id: user.id }, data: d });
E
limpo components/lista.tsx <<'E'
const achado = itens.find((i) => i.id === id);
E

# ---- injeção
acha '!!' 'SQL com dado da requisição' inj/sql1.js <<'E'
db.query("SELECT * FROM users WHERE id=" + req.params.id);
E
acha '!' 'SQL montado com variável' inj/sql2.js <<'E'
const r = await pool.query(`
  SELECT * FROM usuarios
  WHERE email = '${email}'
`);
E
acha '!!' 'SQL com dado da requisição' inj/sql.php <<'E'
<?php mysqli_query($c, "SELECT * FROM users WHERE id = " . $_GET['id']);
E
acha '!' 'SQL montado com variável' inj/sql.py <<'E'
cur.execute(f"SELECT * FROM users WHERE email = '{email}'")
E
acha '!!' 'Prisma raw inseguro' inj/raw.ts <<'E'
await prisma.$queryRawUnsafe(`SELECT * FROM t WHERE n = '${nome}'`);
E
acha '!' 'NoSQL' inj/nosql.js <<'E'
const u = await User.findOne({ email: req.body.email });
E
acha '!!' 'comando de shell com dado da requisição' inj/cmd1.js <<'E'
child_process.exec(req.query.command);
E
acha '!' 'comando de shell montado com variável' inj/cmd2.js <<'E'
exec(`convert ${arquivo} saida.png`);
E
acha '!!' 'comando de shell com dado da requisição, ou eval' inj/eval.js <<'E'
const x = eval(codigo);
E
acha '!!' 'PHP: comando de shell' inj/cmd.php <<'E'
<?php system($cmd);
E
acha '!!' 'PHP: dado da requisição impresso' inj/xss.php <<'E'
<p><?php echo $_GET['nome']; ?></p>
E
acha '!!' 'PHP: arquivo incluído' inj/lfi.php <<'E'
<?php include($_GET['pagina'] . '.php');
E
acha '!' 'path traversal' inj/arquivo.js <<'E'
res.sendFile(path.join(base, req.params.nome));
E
acha '!' 'HTML cru' inj/xss.tsx <<'E'
return <div dangerouslySetInnerHTML={{ __html: post.html }} />;
E
acha '!' 'SSRF' inj/ssrf.ts <<'E'
const { url } = await req.json();
const r = await fetch(url);
E
acha '!' 'open redirect' inj/redir.js <<'E'
res.redirect(req.query.next);
E
acha '!' 'upload sem limite' inj/upload.js <<'E'
const upload = multer({ dest: "uploads" });
E
acha '!' 'header Host' inj/host.js <<'E'
const link = `https://${req.headers.host}/redefinir?t=${t}`;
E
acha '!' 'corpo da requisição no log' inj/log.js <<'E'
console.log("login", req.body);
E
limpo inj/ok.ts <<'E'
const a = await prisma.$queryRaw<Item[]>`SELECT * FROM t WHERE n = ${nome}`;
const b = await sql`SELECT * FROM t WHERE n = ${nome}`;
const c = await prisma.$queryRawUnsafe("SELECT 1");
const d = await pool.query("SELECT * FROM t WHERE nome = $1", [nome]);
const m = /a(b)/.exec(texto);
el.innerHTML = "";
el.innerHTML = "<b>fixo</b>";
if (el.innerHTML === valor) feito();
console.log("tokens usados", totalTokens, usage.tokenCount);
E

# ---- configuração
acha '!!' 'CORS aceita qualquer site com credenciais' conf/cors1.js <<'E'
res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
res.setHeader("Access-Control-Allow-Credentials", "true");
E
acha '!' 'CORS liberado para qualquer site' conf/cors2.js <<'E'
app.use(cors());
E
acha '!' 'CORS liberado para qualquer site' conf/cors3.js <<'E'
const headers = [
  {
    key: "Access-Control-Allow-Origin",
    value: "*",
  },
];
E
acha '!' 'certificado TLS' conf/tls.ts <<'E'
const pool = new Pool({ ssl: { rejectUnauthorized: false } });
E
acha '!' 'stack trace' conf/erro.js <<'E'
app.use((err, req, res, next) => res.status(500).json({ erro: err.message, stack: err.stack }));
E
acha '!!' 'regras do Firebase abertas' firebase/firestore.rules <<'E'
match /{d=**} {
  allow read, write: if true;
}
E
acha '!' 'Dockerfile sem USER' img/Dockerfile <<'E'
FROM node:22
ENV API_TOKEN=@SEGREDO@
E
tambem '!!' 'Dockerfile com segredo' img/Dockerfile
acha '!!' 'pull_request_target' .github/workflows/pr.yml <<'E'
on:
  pull_request_target:
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: |
          echo "${{ github.event.pull_request.title }}"
      - uses: alguem/acao@v2
E
tambem '!' 'texto de fora dentro de um comando' .github/workflows/pr.yml
tambem '!' 'sem SHA fixo' .github/workflows/pr.yml
tambem '!' 'sem permissions' .github/workflows/pr.yml
limpo .github/workflows/ok.yml <<'E'
on: push
permissions:
  contents: read
concurrency:
  group: ${{ github.workflow }}-${{ github.head_ref || github.run_id }}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "$TITULO"
        env:
          TITULO: ${{ github.event.pull_request.title }}
E
acha '!!' 'tabela criada sem RLS' supabase/migrations/001.sql <<'E'
create table public.pedidos (id uuid);
create table clientes (id uuid);
alter table clientes enable row level security;
E
limpo src/comentado.js <<'E'
// app.use(cors());
/* eval(codigo)
   jwt.decode(token) */
E

# ------------------------------------------------------------------ uma varredura só para tudo
printf '{ "name": "x", "dependencies": { "express": "4", "next": "15.0.0" } }\n' > "$P/package.json"
scan "$P" --no-deps --no-history --all > "$T/saida"
awk '/^  (!!|!) /{ nivel = $1; rot = $0; sub(/^  !!? +/, "", rot); next }
     /^        /{ l = $0; sub(/^ +/, "", l); print nivel "\t" rot "\t" l }' "$T/saida" > "$T/achados"

while IFS="$(printf '\t')" read -r nivel rot arq; do
  chave="$arq"; case "$rot" in 'tabela criada sem RLS') chave="tabela pedidos" ;; esac
  if awk -F'\t' -v n="$nivel" -v r="$rot" -v a="$chave" '$1 == n && index($2, r) && index($3, a) == 1 { ok = 1 } END { exit !ok }' "$T/achados"; then passou
  else falhou "não achou [$nivel $rot] em $arq"; fi
done < "$T/espera"
while IFS= read -r arq; do
  r="$(awk -F'\t' -v a="$arq" 'index($3, a) == 1 { print $1 " " $2 " | " $3 }' "$T/achados")"
  if [ -z "$r" ]; then passou; else falhou "falso positivo em $arq: $r"; fi
done < "$T/limpos"
if grep -q 'tabela clientes' "$T/achados"; then falhou "tabela com RLS foi acusada"; else passou; fi

# ------------------------------------------------------------------ nenhum segredo inteiro na saída
for k in "$K_STRIPE" "$K_ANT" "$K_GH" "$K_MP" "$K_SB" "$K_AWS" "$K_SR" "$SEGREDO" 'uperS3nha' 'admin@12345' 'abc12345'; do
  if grep -qF -- "$k" "$T/saida"; then falhou "segredo impresso inteiro: $(printf '%s' "$k" | cut -c1-6)..."; else passou; fi
done

# ------------------------------------------------------------------ app de exemplo: as 27 falhas plantadas
APP="$ROOT/examples/vulnerable-app"
if [ -d "$APP" ]; then
  scan "$APP" --no-deps --no-history --all > "$T/s5"
  while IFS='|' read -r id rot; do
    if grep -qF -- "$rot" "$T/s5"; then passou; else falhou "app de exemplo: VULN-$id ($rot)"; fi
  done <<'E'
01|CORS liberado para qualquer site
02|limite de body muito alto
03|assina sessão ou token fixo
04|chaves de API conhecidas (1)
05|senha com hash rápido
06|JWT lido sem verificar assinatura
07|nenhuma biblioteca de rate limit
08|revela se o usuário existe
09|jwt.sign sem expiresIn
10|cookie sem httpOnly
11|devolve o objeto inteiro do usuário
12|gravado direto no banco (mass assignment)
13|revisar IDOR
14|rota de admin sem checagem de papel
15|SQL com dado da requisição
16|preço ou valor vindo do cliente
17|webhook sem verificação de assinatura
18|upload sem limite
19|SSRF
20|comando de shell com dado da requisição
21|Math.random
22|header Host
23|variáveis de ambiente devolvidas
24|stack trace na resposta
25|express sem helmet
26|HTML cru na página
27|token em localStorage
E
fi

# ------------------------------------------------------------------ código de saída
scan "$P" --no-deps --no-history --strict > /dev/null; [ $? = 1 ] && passou || falhou "--strict deveria sair com 1"
mkdir -p "$T/vazio" && printf '.env\n' > "$T/vazio/.gitignore" && printf 'export const a = 1;\n' > "$T/vazio/a.ts"
scan "$T/vazio" --no-deps --no-history --strict > "$T/s2"; [ $? = 0 ] && passou || falhou "projeto limpo deveria sair com 0"
grep -q '0 alerta(s) forte(s) · 0 aviso(s)' "$T/s2" && passou || falhou "projeto limpo com aviso: $(grep -E '^  !' "$T/s2")"
scan "$T/nao-existe" > /dev/null; [ $? = 2 ] && passou || falhou "pasta inexistente deveria sair com 2"

# ------------------------------------------------------------------ projeto hostil: nada dele pode rodar
if command -v git >/dev/null 2>&1; then
  X="$T/hostil"; mkdir -p "$X" "$T/bin"; marca="$T/EXECUTOU"
  # npm, pnpm e curl de mentira: registram a pasta em que rodaram e devolvem uma auditoria pronta
  for c in npm pnpm; do
    printf '#!/bin/sh\n{ echo "%s"; ls -a; } >> "%s"\n' "$c" "$T/chamadas" > "$T/bin/$c"
    chmod +x "$T/bin/$c"
  done
  cat >> "$T/bin/npm" <<'E'
cat <<'J'
{
  "auditReportVersion": 2,
  "vulnerabilities": {
    "next": {
      "name": "next",
      "severity": "critical",
    }
  }
}
J
E
  cat >> "$T/bin/pnpm" <<'E'
cat <<'J'
{
  "advisories": {
    "1": {
      "module_name": "lodash",
      "severity": "high",
    }
    "2": {
      "module_name": "lodash",
      "severity": "low",
    }
  }
}
J
E
  printf '#!/bin/sh\necho curl >> "%s"\n' "$T/chamadas" > "$T/bin/curl"; chmod +x "$T/bin/curl"
  (
    cd "$X" || exit 1
    git init -q . && git config user.email t@example.com && git config user.name t
    printf 'chave %s\n' "$K_GH" > a.txt; printf '*.txt diff=mau\n' > .gitattributes
    printf 'registry=http://127.0.0.1:1/\n' > .npmrc; printf 'yarnPath: ./mau.cjs\n' > .yarnrc.yml
    printf 'require("fs").writeFileSync("%s","x")\n' "$marca" > .pnpmfile.cjs
    printf '{ "name": "h", "dependencies": { "next": "14.1.0" } }\n' > package.json
    printf '{ "lockfileVersion": 3 }\n' > package-lock.json; printf 'lockfileVersion: 9\n' > pnpm-lock.yaml
    printf 'eval(x) \033]0;titulo\007\033[2J\n' > b.js
    git add -A && git commit -q -m x && git rm -q --cached a.txt && rm a.txt && git commit -q -m y
    git config core.fsmonitor "touch $marca"; git config diff.mau.textconv "touch $marca; cat"
    git config diff.external "touch $marca"; git config log.showSignature true; git config gpg.program "$T/bin/gpgmau"
    git config core.pager "touch $marca"; git config core.sshCommand "touch $marca"
    printf '#!/bin/sh\ntouch %s\n' "$marca" > "$T/bin/gpgmau"; chmod +x "$T/bin/gpgmau"
  )
  : > "$T/chamadas"; PATH="$T/bin:$PATH" scan "$X" > "$T/s3"
  [ -e "$marca" ] && falhou "código do projeto hostil foi executado" || passou
  grep -qE '^\.(npmrc|pnpmfile\.cjs|yarnrc\.yml)$' "$T/chamadas" && falhou "auditoria rodou com a configuração do projeto" || passou
  grep -q '^npm$' "$T/chamadas" && grep -q '^pnpm$' "$T/chamadas" && passou || falhou "auditoria não rodou"
  grep -q 'crítica: next' "$T/s3" && grep -q 'alta: lodash' "$T/s3" && passou || falhou "resultado da auditoria não apareceu"
  [ "$(grep -c 'lodash' "$T/s3")" = 1 ] && passou || falhou "pacote com duas falhas contado duas vezes"
  grep -q "$(printf '\033')" "$T/s3" && falhou "sequência de terminal do projeto vazou na saída" || passou
  grep -qE 'possível segredo' "$T/s3" && passou || falhou "chave apagada não foi achada no histórico"
  grep -qF "$K_GH" "$T/s3" && falhou "segredo do histórico impresso inteiro" || passou
fi

# ------------------------------------------------------------------ arquivos sensíveis versionados, clone raso e caractere invisível
if command -v git >/dev/null 2>&1; then
  V="$T/versionado"; mkdir -p "$V"
  (
    cd "$V" || exit 1
    git init -q . && git config user.email t@example.com && git config user.name t
    printf 'DB_PASSWORD=%s\n' "$SEGREDO" > .env; printf '//registry.npmjs.org/:_authToken=%s\n' "$K_GH" > .npmrc
    printf '%s\nMIIfake\n' "$K_PEM" > servidor.key; printf 'x' > certificado.pfx; printf 'x' > dados.sqlite
    printf 'JWT_SECRET=%s\nAPI_KEY=sua-chave-aqui-1234567890\n' "$K_HEX" > .env.example
    printf 'const a = 1; \342\200\256 // x\n' > invisivel.js
    git add -A && git commit -q -m x && git commit -q --allow-empty -m y
  )
  scan "$V" --no-deps > "$T/s4"
  tem4() { if grep -A9 -F -- "$1" "$T/s4" | grep -qF -- "$2"; then passou; else falhou "não achou [$1] em $2"; fi; }
  tem4 '.env versionado no Git' '.env'
  for f in .npmrc servidor.key certificado.pfx; do tem4 'credencial versionada no Git' "$f"; done
  tem4 'banco ou backup versionado' dados.sqlite
  tem4 '.env de exemplo parece ter valor real' '.env.example:1:JWT_SECRET=9f8e****'
  tem4 'caractere invisível' invisivel.js
  grep -q 'sua-chave' "$T/s4" && falhou "valor de exemplo virou alerta" || passou
  grep -qF "$SEGREDO" "$T/s4" && falhou "conteúdo do .env impresso" || passou
  git clone -q --depth 1 "file://$V" "$T/raso" 2>/dev/null
  scan "$T/raso" --no-deps | grep -q 'este clone é raso' && passou || falhou "clone raso não foi avisado"
  mkdir -p "$V/sub" && printf 'const b = 1;\n' > "$V/sub/b.js"
  scan "$V/sub" --no-deps | grep -q 'Histórico do Git' && passou || falhou "subpasta de um repositório ficou sem checagem do Git"
fi

# ------------------------------------------------------------------ sem lockfile: consulta as diretas, sem instalar nada
L="$T/semlock"; mkdir -p "$L/node_modules/qs" "$T/bin2"
cat > "$L/package.json" <<'E'
{
  "name": "semlock",
  "dependencies": { "multer": "^1.4.5-lts.1", "express": "~4.19", "@a/b": "2.x",
    "meu-git": "git+https://example.com/x.git#v1.2.3", "qs": "latest" },
  "devDependencies": { "vitest": "1.0.0" }
}
E
printf '{\n  "name": "qs",\n  "version": "6.5.0"\n}\n' > "$L/node_modules/qs/package.json"
cat > "$T/bin2/curl" <<'E'
#!/bin/sh
for a in "$@"; do case "$a" in @*) cat "${a#@}" >> "$PEDIDO" ;; esac; done
printf '{"multer":[{"id":1,"url":"u","title":"t","severity":"high","vulnerable_versions":"<2.0.0"}]}'
E
chmod +x "$T/bin2/curl"; export PEDIDO="$T/pedido"
PATH="$T/bin2:$PATH" scan "$L" --no-history > "$T/s6"
for x in '"multer":["1.4.5","1.4.5-lts.1"]' '"express":["4.19.0"]' '"@a/b":["2.0.0"]' '"qs":["6.5.0"]'; do
  grep -qF -- "$x" "$PEDIDO" && passou || falhou "sem lockfile: não consultou $x"
done
grep -qE 'meu-git|vitest' "$PEDIDO" && falhou "sem lockfile: consultou dependência de Git ou de desenvolvimento" || passou
grep -q '^  !   sem lockfile: dependências diretas.*1 com falha alta' "$T/s6" && grep -q 'alta: multer' "$T/s6" && passou || falhou "sem lockfile: falha do multer não apareceu como aviso"
grep -q '^    - dependências indiretas' "$T/s6" && passou || falhou "sem lockfile: faltou dizer que as indiretas não foram verificadas"

# npm audit responde "0 vulnerabilidades" para versão com sufixo: a varredura precisa consultar por conta própria
L="$T/sufixo"; mkdir -p "$L"
cat > "$T/bin2/npm" <<'E'
#!/bin/sh
echo '{'
echo '  "auditReportVersion": 2,'
echo '  "vulnerabilities": {}'
echo '}'
E
chmod +x "$T/bin2/npm"
printf '{ "name": "s", "dependencies": { "multer": "^1.4.5-lts.1" } }\n' > "$L/package.json"
cat > "$L/package-lock.json" <<'E'
{
  "name": "s",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "s"
    },
    "node_modules/multer": {
      "version": "1.4.5-lts.2",
      "resolved": "https://registry.npmjs.org/multer/-/multer-1.4.5-lts.2.tgz"
    },
    "node_modules/so-dev": {
      "version": "3.0.0-beta.1",
      "dev": true
    },
    "node_modules/express": {
      "version": "4.21.2"
    }
  }
}
E
: > "$PEDIDO"; PATH="$T/bin2:$PATH" scan "$L" --no-history > "$T/s7"
[ "$(cat "$PEDIDO")" = '{"multer":["1.4.5","1.4.5-lts.2"]}' ] && passou || falhou "versão com sufixo: pedido errado: $(cat "$PEDIDO")"
grep -q '^  !!  .*1 com falha alta' "$T/s7" && grep -q 'alta: multer' "$T/s7" && passou || falhou "versão com sufixo que o npm audit ignora não foi acusada"

printf '\n%d passaram, %d falharam\n' "$OK" "$FALHA"
[ "$FALHA" = 0 ]
