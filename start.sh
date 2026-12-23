#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -f "$ROOT/.env" ]]; then
  set -a
  source "$ROOT/.env"
  set +a
fi

DATA_DIR="${AIPENTEST_DATA_DIR:-$ROOT/data}"
if [[ -z "${AIPENTEST_TOOLCHAIN_DIR:-}" && -d "$DATA_DIR/toolchain" ]]; then
  export AIPENTEST_TOOLCHAIN_DIR="$DATA_DIR/toolchain"
fi

if [[ ! -x "$ROOT/backend/.venv/bin/uvicorn" || ! -f "$ROOT/frontend/dist/index.html" ]]; then
  "$ROOT/scripts/setup.sh"
fi

cd "$ROOT/backend"
exec .venv/bin/uvicorn app.main:app \
  --host "${AIPENTEST_HOST:-127.0.0.1}" \
  --port "${AIPENTEST_PORT:-8000}"
