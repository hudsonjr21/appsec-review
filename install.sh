#!/usr/bin/env bash
# Instala a skill appsec-review (só copia arquivos; não instala dependências).
# Uso:
#   bash install.sh                     # para todos os projetos: ~/.claude/skills/appsec-review
#   bash install.sh --project ~/meu-app # só para um projeto: ~/meu-app/.claude/skills/appsec-review
#   bash install.sh --agents ~/meu-app  # copia o AGENTS.md (Codex, Antigravity, Cursor, Gemini CLI)
#   bash install.sh --force             # substitui uma instalação existente
set -eu
SRC="$(cd "$(dirname "$0")" && pwd)"
DEST_BASE="$HOME/.claude/skills"
AGENTS_DIR=""
FORCE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --project) DEST_BASE="${2:?informe a pasta do projeto}/.claude/skills"; shift 2 ;;
    --agents)  AGENTS_DIR="${2:?informe a pasta do projeto}"; shift 2 ;;
    --force)   FORCE=1; shift ;;
    -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
    *) echo "opção desconhecida: $1"; exit 1 ;;
  esac
done

if [ -n "$AGENTS_DIR" ]; then
  [ -d "$AGENTS_DIR" ] || { echo "pasta não encontrada: $AGENTS_DIR"; exit 1; }
  if [ -f "$AGENTS_DIR/AGENTS.md" ]; then
    cp "$SRC/AGENTS.md" "$AGENTS_DIR/AGENTS.appsec.md"
    echo "Já existe um AGENTS.md. Copiei como AGENTS.appsec.md: cole o conteúdo dele no seu AGENTS.md."
  else
    cp "$SRC/AGENTS.md" "$AGENTS_DIR/AGENTS.md"
    echo "AGENTS.md copiado para $AGENTS_DIR"
  fi
  mkdir -p "$AGENTS_DIR/.appsec-review"
  cp -R "$SRC/skills/appsec-review/." "$AGENTS_DIR/.appsec-review/"
  echo "Referências e scripts em $AGENTS_DIR/.appsec-review (adicione ao .gitignore se não quiser versionar)."
  exit 0
fi

DEST="$DEST_BASE/appsec-review"
if [ -e "$DEST" ] && [ "$FORCE" != 1 ]; then
  echo "Já existe $DEST. Rode de novo com --force para substituir."
  exit 1
fi
mkdir -p "$DEST_BASE"
[ "$FORCE" = 1 ] && [ -d "$DEST" ] && rm -r -- "$DEST_BASE/appsec-review"
cp -R "$SRC/skills/appsec-review" "$DEST_BASE/"
chmod +x "$DEST/scripts/"*.sh 2>/dev/null || true
echo "Instalado em $DEST"
echo "Abra o Claude Code num projeto e peça: \"faz uma revisão de segurança antes de subir\" (ou /appsec-review)."
