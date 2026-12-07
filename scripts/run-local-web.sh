#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${NEXTRACE_LOCAL_WEB_PORT:-1420}"

if ! command -v npm >/dev/null 2>&1; then
  echo "NEXTRACE Local Web Mode requires Node.js/npm to build the frontend." >&2
  exit 1
fi

if [ "${NEXTRACE_SKIP_BUILD:-0}" != "1" ]; then
  (cd "$ROOT_DIR/apps/desktop" && npm run build)
fi

PYTHON_BIN="$ROOT_DIR/engine/.venv/bin/python"
if [ ! -x "$PYTHON_BIN" ]; then
  PYTHON_BIN="python3"
fi

export PYTHONPATH="$ROOT_DIR/engine${PYTHONPATH:+:$PYTHONPATH}"
exec "$PYTHON_BIN" -m nextrace.cli --web --web-root "$ROOT_DIR/apps/desktop/dist" --port "$PORT"
