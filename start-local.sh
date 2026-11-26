#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v node >/dev/null 2>&1; then
  echo "[ERROR] Node.js 18+ is required."
  echo "[TIP] Run 'bash scripts/setup-all.sh --start' to auto-install Node.js & dependencies for your OS (Ubuntu/Debian/Kali/Arch/Fedora/Alpine/openSUSE/macOS/WSL/Termux)."
  exit 1
fi

NODE_MAJOR="$(node -p "parseInt(process.versions.node.split('.')[0], 10)" 2>/dev/null || echo 0)"
if [ "$NODE_MAJOR" -lt 18 ]; then
  echo "[ERROR] Node.js 18+ required (detected $(node -v))."
  echo "[TIP] Run 'bash scripts/setup-all.sh --start' to upgrade Node.js & start cleanly."
  exit 1
fi

exec node scripts/start-local.mjs "$@"
