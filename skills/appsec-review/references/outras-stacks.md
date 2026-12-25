# Notas para outras stacks

Os princípios do checklist valem para qualquer linguagem. Abaixo, o equivalente de cada ponto crítico.

## Python (Django, Flask, FastAPI)
- **Debug:** `DEBUG = False` (Django), `app.run(debug=False)` (Flask). Nunca suba com debugger do Werkzeug ativo (permite executar código).
- **Segredos:** `SECRET_KEY` do ambiente; `python-dotenv` só em dev.
- **SQL:** ORM ou `cursor.execute("... WHERE id = %s", (id,))`; nunca f-string em SQL; cuidado com `.raw()` e `extra()`.
- **XSS:** auto-escape dos templates; evitar `|safe`, `mark_safe`, `Markup()` com input.
- **CSRF:** Django tem por padrão (não use `@csrf_exempt` sem motivo); Flask: `Flask-WTF`.
- **Senhas:** `django.contrib.auth` (PBKDF2/argon2), `passlib`/`argon2-cffi`.
- **Headers/HTTPS:** `SECURE_SSL_REDIRECT`, `SESSION_COOKIE_SECURE`, `CSRF_COOKIE_SECURE`, `SECURE_HSTS_SECONDS`; `python manage.py check --deploy`.
- **Rate limit:** `django-ratelimit`, `slowapi` (FastAPI), `Flask-Limiter`.
- **Validação:** Pydantic (FastAPI), forms/serializers (Django/DRF); em DRF, `fields` explícitos (não `__all__`).
- **Ferramentas:** `pip-audit`, `bandit -r .`, `semgrep --config p/python`.
- **Perigos:** `pickle.loads`, `yaml.load` (use `safe_load`), `subprocess(..., shell=True)`, `eval`.

## PHP (Laravel e PHP puro)
- **Debug:** `APP_DEBUG=false`, `display_errors=Off`.
- **SQL:** PDO com `prepare`/`execute` ou Eloquent; nunca concatenação; cuidado com `DB::raw`/`whereRaw`.
- **XSS:** `{{ }}` no Blade (escapa); evitar `{!! !!}`; `htmlspecialchars($v, ENT_QUOTES, 'UTF-8')` em PHP puro.
- **CSRF:** `@csrf` no Laravel; token próprio em PHP puro.
- **Senhas:** `password_hash()`/`password_verify()` (bcrypt/argon2).
- **Mass assignment:** `$fillable` explícito, nunca `$guarded = []`.
- **Upload:** validar com `mimes`/`max`, guardar fora de `public/`, nunca executar `.php` na pasta de upload.
- **Arquivos expostos:** `.env` fora da raiz web (o `public/` do Laravel é a raiz).
- **Ferramentas:** `composer audit`, `phpstan`, `semgrep --config p/php`.
- **Perigos:** `unserialize`, `eval`, `include $_GET[...]`, `extract($_POST)`.

## Go
- `database/sql` com `?`/`$1`; `html/template` (não `text/template`) para HTML; `govulncheck ./...`; `gosec ./...`; timeouts no `http.Server` (`ReadHeaderTimeout`).

## Java / Kotlin (Spring)
- Spring Security com `authorizeHttpRequests` negando por padrão; `@PreAuthorize` nos métodos; JPA com parâmetros; Actuator fechado em produção (`management.endpoints.web.exposure.include=health`); OWASP Dependency-Check; `spotbugs` + `find-sec-bugs`.

## Ruby on Rails
- `config.force_ssl = true`; strong parameters (`params.require(...).permit(...)`); evitar `html_safe`/`raw`; `brakeman`; `bundle audit`.

## Mobile e SPA
- Nada de segredo no app ou no bundle: tudo que vai para o dispositivo é público.
- Toda regra de negócio e autorização no backend.
- Armazenamento seguro de tokens (Keychain/Keystore; no web, cookie httpOnly em vez de `localStorage`).

## BaaS (Supabase, Firebase)
- Supabase: RLS em **todas** as tabelas; `anon key` é pública por design, `service_role` nunca no cliente; políticas por `auth.uid()`; storage com políticas.
- Firebase: regras do Firestore/Storage por `request.auth.uid`; App Check; nunca `allow read, write: if true` em produção.
