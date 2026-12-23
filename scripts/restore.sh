#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <backup-filename>" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT/backend"
BACKUP_FILENAME="$1" exec .venv/bin/python -c \
  'import json, os; from app.backup import restore_backup; print(json.dumps(restore_backup(os.environ["BACKUP_FILENAME"]), ensure_ascii=False, indent=2))'
