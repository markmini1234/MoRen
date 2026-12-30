#!/usr/bin/env bash
# 知识包下载与安装包装脚本（调用 scripts/install_knowledge_packs.py）
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="$ROOT/backend/.venv/bin/python"
if [[ ! -x "$PYTHON" ]]; then
  PYTHON="python3"
fi

exec "$PYTHON" "$ROOT/scripts/install_knowledge_packs.py" "$@"
