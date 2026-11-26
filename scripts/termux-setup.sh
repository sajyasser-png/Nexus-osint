#!/usr/bin/env bash
set -euo pipefail

# NEXUS OSINT — Termux (Android) Essential Node.js & Localhost Installer
# Installs the essential modern runtime packages needed in Termux:
#   - pkg: nodejs-lts (includes node & npm), git, curl, openssl-tool
#   - global Node CLIs: tsx, typescript, vite, pm2, pnpm
#   - project node_modules + .env (0600)

cd "$(dirname "$0")/.."

IS_TERMUX=false
if [ -n "${TERMUX_VERSION:-}" ] || [ -d "/data/data/com.termux/files/usr" ]; then
  IS_TERMUX=true
fi

if [ "$IS_TERMUX" = false ]; then
  echo "[NEXUS Termux] Termux environment not detected; switching to Ubuntu/Linux setup..."
  exec bash scripts/install-nodes-ubuntu.sh "$@"
fi

INSTALL_ONLY=false
for arg in "$@"; do
  if [ "$arg" = "--install-only" ]; then
    INSTALL_ONLY=true
  fi
done

echo "[NEXUS Termux] Preparing essential Node.js environment for Termux..."

# Ensure tmp directory exists inside Termux $PREFIX
if [ -n "${PREFIX:-}" ] && [ -d "$PREFIX" ]; then
  mkdir -p "$PREFIX/tmp"
  export TMPDIR="${TMPDIR:-$PREFIX/tmp}"
fi

# Install essential Termux system & Node packages via pkg (never use sudo or Linux NVM binaries on Android)
if command -v pkg >/dev/null 2>&1; then
  yes | pkg update || true
  pkg install -y nodejs-lts git curl openssl-tool
else
  apt-get update -y || true
  apt-get install -y nodejs git curl openssl || true
fi

echo "[NEXUS Termux] Node.js: $(node -v) | npm: $(npm -v)"

# Install essential modern Node CLI runners globally for any Termux terminal session
echo "[NEXUS Termux] Installing essential global Node CLI tools (tsx, typescript, vite, pm2, pnpm)..."
npm install -g tsx typescript vite pm2 pnpm --no-audit --no-fund

# Create .env securely if missing
if [ ! -f ".env" ] && [ -f ".env.example" ]; then
  cp .env.example .env
  chmod 600 .env 2>/dev/null || true
  echo "[NEXUS Termux] Created .env from .env.example."
fi

# Sync project dependencies
if [ -f "package.json" ]; then
  echo "[NEXUS Termux] Installing project dependencies (npm install)..."
  npm install --no-audit --no-fund
fi

chmod +x start-local.sh scripts/termux-setup.sh scripts/install-nodes-ubuntu.sh 2>/dev/null || true

if [ "$INSTALL_ONLY" = true ]; then
  echo "[NEXUS Termux] Essential Node setup complete. Run anytime with: npm run local"
  exit 0
fi

echo ""
echo "[NEXUS Termux] Starting NEXUS OSINT locally on http://localhost:3000 ..."
echo "[NEXUS Termux] Open http://localhost:3000 in Chrome/browser on your Android device."
echo ""

exec node scripts/start-local.mjs
