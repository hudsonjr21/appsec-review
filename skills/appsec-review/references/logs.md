# Logs, monitoramento e alertas (item 8)

## O que registrar
- Login com sucesso e com falha (usuário, IP, user-agent, horário).
- Bloqueio por rate limit (429), negações (401/403) em volume.
- Troca de senha, e-mail, MFA; criação de usuário admin; mudança de papel.
- Ações de admin (quem, o quê, em qual recurso).
- Webhooks de pagamento (ID do evento, status, resultado da verificação de assinatura).
- Erros 5xx com ID de correlação.

## O que NUNCA registrar
Senhas, tokens, cookies de sessão, códigos de MFA, número de cartão, chaves de API, documentos pessoais completos. Mascare e-mail/telefone quando não precisar deles inteiros.

## Como
- Logger estruturado (pino, winston) em JSON, com `requestId`.
  ```js
  const logger = pino({ redact: ["req.headers.authorization", "req.headers.cookie", "*.password", "*.token"] });
  ```
- Rotação: `pm2 install pm2-logrotate`, `logrotate` no Linux, ou o serviço da hospedagem.
- Erros: Sentry, GlitchTip (self-hosted), Better Stack, Axiom.
- Disponibilidade: UptimeRobot, Better Stack, Uptime Kuma.
- Borda: Cloudflare Security Events / WAF analytics.

## Alertas mínimos
- Muitas falhas de login para um usuário ou IP (ex.: > 20 em 10 min).
- Pico de 401/403/429 ou de 5xx.
- Novo admin criado; mudança em configurações de pagamento.
- Webhook com assinatura inválida.
- Gasto anormal em APIs pagas (configure alerta de orçamento no provedor).
Canal: e-mail, Telegram, Discord ou Slack.

## Verificar
Faça 5 logins errados e confira se aparecem no log e, se configurado, no alerta. Procure no log por `password`, `token`, `Bearer` — não pode haver nada.
