# Servidor, borda e hospedagem

Revisão só leitura. Entregue o trecho pronto e o comando para testar; quem aplica é o responsável pelo servidor.

## VPS Linux (Ubuntu/Debian)
| Checar | Como | Esperado |
|---|---|---|
| SSH por senha | `sudo sshd -T \| grep -E "passwordauthentication\|permitrootlogin"` | `no` / `no` (ou `prohibit-password`) |
| Firewall | `sudo ufw status verbose` | default deny incoming; só SSH, 80, 443 |
| Portas abertas | `sudo ss -tlnp` | banco/Redis/app só em `127.0.0.1` |
| Portas do Docker | `docker ps --format '{{.Names}} {{.Ports}}'` | nada em `0.0.0.0` além de 80/443: o Docker **ignora o ufw** |
| Força bruta SSH | `sudo systemctl status fail2ban` | ativo |
| Atualizações | `apt list --upgradable`; `unattended-upgrades` | instalado e ativo |
| Usuário do app | `ps -o user= -p <pid>` | não é `root` |
| Permissão do `.env` | `ls -l .env` | `-rw-------` do usuário do app |

Com proxy da Cloudflare: aceite 80/443 só das faixas de IP da Cloudflare (lista em cloudflare.com/ips) ou use Cloudflare Tunnel (sem porta aberta).

## Gerenciador de processo (pm2 / systemd)
- `NODE_ENV=production` no ambiente do processo (`ecosystem.config.js` → `env_production`).
- App escuta em `127.0.0.1:PORTA`, não em `0.0.0.0`.
- Segredos no `.env` do servidor, não no `ecosystem.config.js` versionado.
- Logs com rotação (`pm2 install pm2-logrotate`).
- Depois de trocar variáveis: `pm2 restart <app> --update-env`.
- systemd: `User=app`, `NoNewPrivileges=true`, `ProtectSystem=strict`, `PrivateTmp=true`.

## nginx
```nginx
# bloco http
server_tokens off;
limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
limit_req_zone $binary_remote_addr zone=auth:10m rate=5r/m;

server {
  listen 80;
  server_name exemplo.com;
  return 301 https://$host$request_uri;
}

server {
  listen 443 ssl;
  http2 on;                 # nginx ≥ 1.25.1; antes disso: listen 443 ssl http2;
  server_name exemplo.com;
  ssl_protocols TLSv1.2 TLSv1.3;
  client_max_body_size 5m;
  autoindex off;

  add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
  add_header X-Content-Type-Options "nosniff" always;
  add_header Referrer-Policy "strict-origin-when-cross-origin" always;
  add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
  add_header X-Frame-Options "DENY" always;
  # add_header Content-Security-Policy-Report-Only "default-src 'self'; frame-ancestors 'none'" always;

  location ~ /\.(?!well-known) { deny all; }
  location ~* \.(env|ini|sql|sqlite|bak|old|log|zip|tar|gz|map|yml|yaml)$ { deny all; }

  location /api/auth/ { limit_req zone=auth burst=5 nodelay; proxy_pass http://127.0.0.1:3000; include proxy_params; }
  location /api/      { limit_req zone=api burst=20 nodelay; proxy_pass http://127.0.0.1:3000; include proxy_params; }
  location /          { proxy_pass http://127.0.0.1:3000; include proxy_params; }
}
```
`proxy_params` deve conter `Host`, `X-Real-IP`, `X-Forwarded-For` e `X-Forwarded-Proto`. Atenção: `add_header` dentro de um `location` anula os do `server`.

Atrás da Cloudflare, o IP real vem em `CF-Connecting-IP`:
```nginx
real_ip_header CF-Connecting-IP;
set_real_ip_from 173.245.48.0/20;   # repita para cada faixa de cloudflare.com/ips
```
Sem isso, o rate limit trata todos os visitantes como um só IP. Teste sempre com `sudo nginx -t` antes de `sudo systemctl reload nginx`.

## Apache (resumo)
`ServerTokens Prod`, `ServerSignature Off`, `Options -Indexes`, `Header always set ...` (mod_headers), `<FilesMatch "\.(env|sql|bak|log)$"> Require all denied </FilesMatch>`, `RedirectMatch 404 /\.git`.

## Caddy (resumo)
HTTPS automático; `header { Strict-Transport-Security "max-age=31536000" X-Content-Type-Options nosniff -Server }`; `@blocked path /.env* /.git* *.sql *.bak` + `respond @blocked 404`.

## Cloudflare
- SSL/TLS: **Full (strict)**. Nunca "Flexible" (o trecho Cloudflare → servidor fica sem criptografia).
- Edge Certificates: Always Use HTTPS, HSTS, TLS mínimo 1.2.
- Security: WAF Managed Rules (as gratuitas no plano Free), Bot Fight Mode, Rate Limiting Rule em `/login` e `/api/auth/*`.
- DNS: proxy (nuvem laranja) ligado nos registros do app; confira se registros antigos (`mail.`, `ftp.`, `direct.`) ou o histórico de DNS não expõem o IP real.
- Cloudflare Tunnel: dispensa porta aberta; ainda assim o app precisa de auth, headers e rate limit próprios. Cloudflare Access para proteger painéis e staging.

## Docker
Imagem com versão fixa, usuário não-root (`USER node`), sem segredos no `Dockerfile` nem em `ARG`, `.dockerignore` com `.env` e `.git`, portas publicadas só em `127.0.0.1:` quando atrás de proxy, `trivy image`.

## Plataformas gerenciadas (Vercel, Netlify, Render, Railway, Fly)
Variáveis secretas só no painel (nunca com prefixo público), proteção de preview deployments, domínios de preview não indexados, logs sem dados sensíveis, headers via config da plataforma (`vercel.json`, `_headers`, `netlify.toml`).
