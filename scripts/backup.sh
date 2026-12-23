#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT/backend"
exec .venv/bin/python -c \
  'import json; from app.backup import create_backup; print(json.dumps(create_backup("cli"), ensure_ascii=False, indent=2))'
