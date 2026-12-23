#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "[1/3] Installing Python runtime and test dependencies"
cd "$ROOT/backend"
uv sync

echo "[2/3] Installing frontend dependencies"
cd "$ROOT/frontend"
npm ci

echo "[3/3] Building the local web interface"
npm run build

echo "Optional pinned security toolchain: ./scripts/install-toolchain.sh --all"
echo "Setup complete. Run ./start.sh"
