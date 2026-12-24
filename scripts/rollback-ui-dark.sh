#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARCHIVE="$ROOT/frontend/ui-backups/ui-dark-20261223-220312.tar.gz"
CHECKSUM="$ROOT/frontend/ui-backups/ui-dark-20261223-220312.sha256"

if [[ ! -f "$ARCHIVE" ]]; then
  echo "找不到深色 UI 备份：$ARCHIVE" >&2
  exit 1
fi

cd "$ROOT"
shasum -a 256 -c "$CHECKSUM"
tar -xzf "$ARCHIVE" -C "$ROOT/frontend"

echo "已恢复浅色瑞士主题之前的深色 UI。"
echo "重新构建：cd \"$ROOT/frontend\" && npm run build"
