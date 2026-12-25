// ⚠️ APP INTENCIONALMENTE VULNERÁVEL — só para testar a skill appsec-review.
// Rode apenas em localhost. NUNCA publique este código.
// Cada vulnerabilidade está marcada com [VULN-xx] e a lista completa está em README.md.

const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const multer = require("multer");
const { exec } = require("child_process");
const path = require("path");

const app = express();
app.use(cors());                                     // [VULN-01] CORS aberto
app.use(express.json({ limit: "50mb" }));            // [VULN-02] limite de body alto demais (o padrão é 100kb)
app.use(express.static(path.join(__dirname, "public")));

const JWT_SECRET = "secret123";                      // [VULN-03] segredo fixo e fraco no código
const AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE";       // [VULN-04] chave no código (exemplo oficial da AWS, não é real)

// "banco" em memória
const users = [
  { id: 1, email: "ana@exemplo.com", password: md5("ana123"), role: "user", credits: 10 },
  { id: 2, email: "bia@exemplo.com", password: md5("bia123"), role: "user", credits: 10 },
  { id: 3, email: "admin@exemplo.com", password: md5("admin123"), role: "admin", credits: 0 },
];
const orders = [
  { id: 101, userId: 1, item: "Curso A", total: 97 },
  { id: 102, userId: 2, item: "Curso B", total: 197 },
];
const products = { 1: { name: "Curso A", price: 97 }, 2: { name: "Curso B", price: 197 } };

function md5(s) { return crypto.createHash("md5").update(s).digest("hex"); } // [VULN-05] hash fraco, sem salt
function fakeQuery(sql) { console.log("SQL:", sql); return []; }

function auth(req, res, next) {
  const token = (req.headers.authorization || "").replace("Bearer ", "");
  const payload = jwt.decode(token);                 // [VULN-06] decode não verifica assinatura
  if (!payload) return res.status(401).json({ error: "Unauthorized" });
  req.user = users.find((u) => u.id === payload.sub);
  next();
}

// login sem rate limit, mensagens que revelam se o e-mail existe
app.post("/api/login", (req, res) => {               // [VULN-07] sem rate limit
  const u = users.find((x) => x.email === req.body.email);
  if (!u) return res.status(404).json({ error: "E-mail não cadastrado" }); // [VULN-08] enumeração de usuários
  if (u.password !== md5(req.body.password)) return res.status(401).json({ error: "Senha errada" });
  const token = jwt.sign({ sub: u.id, role: u.role }, JWT_SECRET);           // [VULN-09] token sem expiração
  res.cookie("session", token);                                              // [VULN-10] cookie sem HttpOnly/Secure/SameSite
  res.json({ token });
});

app.get("/api/me", auth, (req, res) => res.json(req.user)); // [VULN-11] devolve o hash da senha

app.patch("/api/me", auth, (req, res) => {
  Object.assign(req.user, req.body);                 // [VULN-12] mass assignment (role, credits)
  res.json(req.user);
});

app.get("/api/orders/:id", auth, (req, res) => {
  const o = orders.find((x) => x.id === Number(req.params.id)); // [VULN-13] IDOR: não filtra pelo dono
  if (!o) return res.status(404).end();
  res.json(o);
});

app.get("/api/admin/users", auth, (req, res) => res.json(users)); // [VULN-14] admin sem checar papel

app.get("/api/search", (req, res) => {
  fakeQuery(`SELECT * FROM products WHERE name LIKE '%${req.query.q}%'`); // [VULN-15] SQL injection
  res.json([]);
});

app.post("/api/checkout", auth, (req, res) => {
  const { productId, price } = req.body;             // [VULN-16] preço vindo do cliente
  res.json({ ok: true, charged: price, product: products[productId] });
});

app.post("/api/webhook/payment", (req, res) => {     // [VULN-17] webhook sem verificar assinatura
  if (req.body.status === "paid") { /* libera o produto */ }
  res.json({ received: true });
});

const upload = multer({ dest: path.join(__dirname, "public", "uploads") }); // [VULN-18] sem limite, dentro de public/
app.post("/api/upload", upload.single("file"), (req, res) => res.json({ url: "/uploads/" + req.file.filename }));

app.post("/api/preview", async (req, res) => {
  const r = await fetch(req.body.url);               // [VULN-19] SSRF
  res.send(await r.text());
});

app.get("/api/convert", (req, res) => {
  exec(`convert ${req.query.file} out.png`, () => res.end("ok")); // [VULN-20] command injection
});

app.get("/api/forgot", (req, res) => {
  const token = Math.random().toString(36).slice(2); // [VULN-21] token de reset previsível e sem expiração
  res.json({ link: `http://${req.headers.host}/reset?t=${token}` }); // [VULN-22] usa o header Host
});

app.get("/api/debug", (req, res) => res.json({ env: process.env })); // [VULN-23] rota de debug expõe variáveis

app.use((err, req, res, next) => res.status(500).json({ error: err.message, stack: err.stack })); // [VULN-24] stack trace

app.listen(3000, () => console.log("App vulnerável em http://localhost:3000 (não publique!)")); // [VULN-25] 0.0.0.0, sem helmet, X-Powered-By
