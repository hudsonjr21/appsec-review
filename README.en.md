# appsec-review

**A security review of your project, done by your AI coding agent, before every deploy.**

A skill for Claude Code (plus an `AGENTS.md` for Codex, Antigravity, Cursor and Gemini CLI) that reviews web apps and APIs against the **OWASP Top 10 (2021 and 2025)**, the **OWASP API Security Top 10 (2019 and 2023)**, the **OWASP LLM Top 10 (2025)** and a **27-item pre-launch checklist** built for people shipping AI-assisted ("vibe-coded") apps. The agent maps the project, runs a read-only scan, reviews the code item by item, proves what it found and delivers a severity-ranked report with a fix for each issue. **Nothing changes without your approval.**

[Versão em português](README.md)

---

## What it does

1. **Maps** the project: stack, routes, middleware, auth, database, uploads, payments, environment variables, server and CI.
2. **Scans** with `scripts/scan.sh` (read-only): secrets, dangerous patterns, configuration, dependencies, Git history and, if you pass a URL, the live site's headers, cookies, CORS and exposed files.
3. **Reviews** the 27 items plus OWASP extras by hand, starting with authorization, injection and secrets.
4. **Proves** serious findings (`scripts/authz-test.sh` builds an authorization matrix to catch IDOR/BOLA and open admin routes).
5. **Reports** in `SECURITY-REPORT.md`: Critical, High, Medium and Low, each with `file:line`, evidence, impact, how to reproduce and the fix.
6. **Fixes** only what you approve ("fix C1 and A2") and **verifies** each fix.

Fixed rules: never prints secrets (only `sk_l****`), never commits or deploys, never installs tools without asking, never runs destructive tests against production.

**Safe to point at third-party code.** The scan executes nothing from the project: the dependency audit runs on a copy holding only the manifests (without the project's `.npmrc` or `.pnpmfile.cjs`), Git runs without the commands the project's `.git/config` could trigger, and text written to give orders to the agent is reported as a finding, not followed.

## Coverage

| Area | Items |
|---|---|
| Authentication & session | server-side auth, JWT, password hashing, cookies, CSRF, password reset |
| Access control | admin routes, IDOR/BOLA, mass assignment, data exposure, prices & payments |
| Input & injection | server-side validation, SQL/NoSQL/command injection, XSS, SSRF, uploads |
| Secrets & configuration | keys in code and bundles, `.env`, Git history, rotation, exposed files, debug mode, HTTPS, database |
| Browser & edge | CORS, security headers and CSP, rate limiting |
| Dependencies | audit, unused packages, supply chain, CI, Docker |
| Monitoring | logging, alerting, fail-open errors, API inventory |
| AI features | prompt injection, over-privileged model tools, unhandled output, unbounded cost |
| Server | VPS, pm2/systemd, nginx, Apache, Caddy, Cloudflare, PaaS |

Code examples in **Node.js, Next.js and Express**, with notes for **Python (Django, Flask, FastAPI), PHP (Laravel), Go, Java (Spring), Ruby on Rails, Supabase and Firebase**.

## Install

The scan needs only what the system already has (`bash`, `grep`, `awk`, `sed`). Optional: `gitleaks`, for a complete search of the Git history.

### Claude Code, as a plugin (recommended)
```
/plugin install appsec-review --marketplace hudsonjr21/appsec-review
```

### Claude Code, copying the folder, all projects
```bash
git clone https://github.com/hudsonjr21/appsec-review && cd appsec-review
bash install.sh                                              # macOS / Linux
powershell -ExecutionPolicy Bypass -File .\install.ps1      # Windows
```
This copies `skills/appsec-review` to `~/.claude/skills/appsec-review`. To update: `git pull` and run again with `--force` (`-Force` on Windows). Or copy the folder by hand.

### Claude Code in the cloud and Claude.ai
Your computer's `~/.claude/skills` folder is not available in the cloud. Upload the skill to your account instead:
```bash
git archive --format=zip -o appsec-review.zip HEAD:skills appsec-review
```
Then, at <https://claude.ai/plugins> → **Add** → **Upload plugin**, choose the ZIP. It then loads by itself in cloud sessions.

### Claude Code, one project
```bash
bash install.sh --project /path/to/project
.\install.ps1 -Project C:\path\to\project
```

### Codex, Antigravity, Cursor, Gemini CLI
```bash
bash install.sh --agents /path/to/project
.\install.ps1 -Agents C:\path\to\project
```
Copies `AGENTS.md` to the project root (as `AGENTS.appsec.md` if one already exists) and the references and scripts to `.appsec-review/`.

### ChatGPT and other chats
Paste `AGENTS.md` as your first message, then the files you want reviewed. Run `scan.sh` yourself and paste the output.

## Usage

| You ask | What happens |
|---|---|
| "do a security review before I deploy" or `/appsec-review` | full review and `SECURITY-REPORT.md` |
| "quick security review" | scan + critical and high items |
| "review the API security" | auth, authorization, API Top 10, tests |
| "review the server" | VPS, web server, CDN, headers |
| "scan the site https://my-site.com" | live headers, cookies, CORS, exposed files |
| "deploy checklist" | final checklist, item by item |
| "review this PR" | changed files only, following the data flow |
| "fix C1 and A2" | applies only those fixes and proves each one |

### Scan without an agent
```bash
bash ~/.claude/skills/appsec-review/scripts/scan.sh . --site https://my-site.com
```
On Windows use **Git Bash** or WSL. Works on macOS (bash 3.2) and Linux. Flags: `--all` (list every match), `--strict` (exit 1 on strong alerts, for CI), `--no-history`, `--no-deps`. It ends by listing what it could **not** check. It uses the network only to look up vulnerabilities by package name and version, and for `--site`.

### Authorization test
```bash
BASE=https://staging.my-site.com TOKEN_A="Bearer ..." TOKEN_B="Bearer ..." \
  bash ~/.claude/skills/appsec-review/scripts/authz-test.sh /api/orders/123 admin:/api/admin/users
```
GET only by default; `--write` also tests PUT and DELETE (staging only). Exits 1 on a failure and 3 when the test proved nothing (an expired token, for example).

## Try it on the vulnerable app
`examples/vulnerable-app` is an Express app with **27 planted vulnerabilities** and a table of what each tool should find.
```bash
cd examples/vulnerable-app && npm install && npm start
# in another terminal, same folder:
bash ../../skills/appsec-review/scripts/scan.sh . --site http://localhost:3000
```
⚠️ Never deploy it.

## Limitations
- **Not a replacement for a professional penetration test**, a compliance audit (GDPR/LGPD, PCI-DSS, ISO 27001) or a business-logic review by people who know the system.
- The scan is pattern-based: it produces **false positives** and misses things. That is why the agent confirms every lead in the code before reporting it.
- Review quality depends on the model and on how much context the agent can read. Review large projects in parts.
- Only run dynamic tests (`--site`, `authz-test.sh`) against systems you own or have written permission to test.
- Reference files are written in Portuguese; the agent answers in the user's language.

## Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md).

## License
[MIT](LICENSE). Based on the open [OWASP Top 10](https://owasp.org/Top10/) and [OWASP API Security Project](https://owasp.org/API-Security/) publications. Not affiliated with the OWASP Foundation.
