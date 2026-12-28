# Headers de segurança e CSP

## Valores recomendados

| Header | Valor | Para quê |
|---|---|---|
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` (adicione `preload` só quando tiver certeza) | força HTTPS |
| `Content-Security-Policy` | ver abaixo | bloqueia XSS e injeção de recursos |
| `X-Content-Type-Options` | `nosniff` | impede o navegador de "adivinhar" tipo |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | não vaza URL completa |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=()` | desliga APIs não usadas |
| `X-Frame-Options` | `DENY` (ou CSP `frame-ancestors 'none'`) | clickjacking |
| `Cross-Origin-Opener-Policy` | `same-origin` | isola a janela |
| `Cross-Origin-Resource-Policy` | `same-origin` (APIs privadas) | evita uso dos recursos por outros sites |
| Remover | `X-Powered-By`, versão no `Server` | menos informação ao atacante |

`X-XSS-Protection` está obsoleto: não precisa (ou use `0`).

## CSP em 4 passos (sem quebrar o site)
1. **Inventário:** liste domínios de scripts, estilos, fontes, imagens, iframes e `fetch` (analytics, pixel, Stripe, fontes do Google, CDN).
2. **Report-Only:** publique `Content-Security-Policy-Report-Only` por alguns dias e veja as violações no console (ou em um endpoint `report-to`).
3. **Ajuste:** acrescente só o necessário. Evite `'unsafe-inline'` em `script-src`; use nonce ou hash.
4. **Ative:** troque para `Content-Security-Policy`.

Ponto de partida:
```
default-src 'self';
script-src 'self' 'nonce-{NONCE}';
style-src 'self' 'unsafe-inline';
img-src 'self' data: https:;
font-src 'self' data:;
connect-src 'self';
frame-ancestors 'none';
base-uri 'self';
form-action 'self';
object-src 'none';
upgrade-insecure-requests
```
Pixel do Meta/Google, Stripe, YouTube etc. exigem seus domínios em `script-src`, `connect-src`, `img-src` e `frame-src` conforme a documentação de cada um.

## Como aplicar

**Express**
```js
import helmet from "helmet";
app.use(helmet({ contentSecurityPolicy: { directives: { "script-src": ["'self'"], "frame-ancestors": ["'none'"] } } }));
app.disable("x-powered-by");
```

**Next.js (`next.config.js`)**
```js
const security = [
  { key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
  { key: "X-Frame-Options", value: "DENY" },
];
module.exports = {
  poweredByHeader: false,
  productionBrowserSourceMaps: false,
  async headers() { return [{ source: "/(.*)", headers: security }]; },
};
```
CSP com nonce no Next: gere o nonce no `middleware.ts` (`proxy.ts` no Next 16) e passe via header `x-nonce` (siga o guia oficial "Content Security Policy" da documentação do Next.js para a sua versão).

**nginx / Apache / Caddy:** ver `infra.md`. Defina cada header em **um** lugar só (app ou servidor web), para não duplicar valores conflitantes.

## Verificar
```bash
curl -sI https://site | grep -iE "strict-transport|content-security|x-content-type|referrer-policy|permissions-policy|x-frame|x-powered-by|^server:"
```
Ou securityheaders.com e o Observatory da Mozilla.
