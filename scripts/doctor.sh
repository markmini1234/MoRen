#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

printf 'AIPentest doctor\n'
printf 'Node: %s\n' "$(node --version 2>/dev/null || echo missing)"
printf 'uv: %s\n' "$(uv --version 2>/dev/null || echo missing)"
printf 'Python: %s\n' "$(backend/.venv/bin/python --version 2>/dev/null || echo missing)"

if [[ -x "$ROOT/backend/.venv/bin/python" ]]; then
  (
    cd "$ROOT/backend"
    .venv/bin/python - <<'PY'
from app.config import config
from app.migrations import schema_version

if config.db_path.exists():
    print(f"Database: {config.db_path} (schema v{schema_version(config.db_path)})")
    print(f"Data permissions: {oct(config.data_dir.stat().st_mode & 0o777)}")
else:
    print("Database: not initialized (will be created on first start)")
PY
  )
fi

if [[ -x "$ROOT/backend/.venv/bin/python" ]]; then
  (
    cd "$ROOT/backend"
    .venv/bin/python - <<'PY'
from app.agent.tooling import TOOL_DESCRIPTORS

for tool_id in (
    "semgrep",
    "nuclei",
    "nmap",
    "codeql",
    "zap",
    "strix",
    "shannon",
    "pentagi",
):
    runtime = TOOL_DESCRIPTORS[tool_id].runtime_status()
    print(f"Tool {tool_id}: {runtime.status} - {runtime.detail}")
PY
  )
else
  printf 'Security toolchain: backend virtual environment is not initialized\n'
fi

if [[ -n "${PENTAGI_API_URL:-}" && -n "${PENTAGI_API_TOKEN:-}" ]]; then
  printf 'PentAGI REST: configured\n'
else
  printf 'PentAGI REST: not configured\n'
fi
