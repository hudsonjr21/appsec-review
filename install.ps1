# Instala a skill appsec-review no Windows (só copia arquivos; não instala dependências).
# Uso (PowerShell):
#   .\install.ps1                         # para todos os projetos: %USERPROFILE%\.claude\skills\appsec-review
#   .\install.ps1 -Project C:\dev\meu-app # só para um projeto
#   .\install.ps1 -Agents C:\dev\meu-app  # copia o AGENTS.md (Codex, Antigravity, Cursor, Gemini CLI)
#   .\install.ps1 -Force                  # substitui uma instalação existente
# Se o PowerShell bloquear o script: powershell -ExecutionPolicy Bypass -File .\install.ps1
param(
  [string]$Project = "",
  [string]$Agents = "",
  [switch]$Force
)
$ErrorActionPreference = "Stop"
$Src = Split-Path -Parent $MyInvocation.MyCommand.Path
$Skill = Join-Path $Src "skills\appsec-review"

if ($Agents -ne "") {
  if (-not (Test-Path $Agents)) { Write-Error "Pasta não encontrada: $Agents" }
  $target = Join-Path $Agents "AGENTS.md"
  if (Test-Path $target) {
    Copy-Item (Join-Path $Src "AGENTS.md") (Join-Path $Agents "AGENTS.appsec.md")
    Write-Host "Já existe um AGENTS.md. Copiei como AGENTS.appsec.md: cole o conteúdo dele no seu AGENTS.md."
  } else {
    Copy-Item (Join-Path $Src "AGENTS.md") $target
    Write-Host "AGENTS.md copiado para $Agents"
  }
  $ref = Join-Path $Agents ".appsec-review"
  New-Item -ItemType Directory -Force -Path $ref | Out-Null
  Copy-Item -Recurse -Force (Join-Path $Skill "*") $ref
  Write-Host "Referências e scripts em $ref (adicione ao .gitignore se não quiser versionar)."
  exit 0
}

if ($Project -ne "") { $Base = Join-Path $Project ".claude\skills" } else { $Base = Join-Path $HOME ".claude\skills" }
$Dest = Join-Path $Base "appsec-review"
if ((Test-Path $Dest) -and -not $Force) {
  Write-Host "Já existe $Dest. Rode de novo com -Force para substituir."
  exit 1
}
New-Item -ItemType Directory -Force -Path $Base | Out-Null
if ((Test-Path $Dest) -and $Force) { Remove-Item -Recurse -Force $Dest }
Copy-Item -Recurse $Skill $Base
Write-Host "Instalado em $Dest"
Write-Host 'Abra o Claude Code num projeto e peça: "faz uma revisão de segurança antes de subir" (ou /appsec-review).'
Write-Host "Para o scan.sh no Windows, use o Git Bash: bash ~/.claude/skills/appsec-review/scripts/scan.sh ."
