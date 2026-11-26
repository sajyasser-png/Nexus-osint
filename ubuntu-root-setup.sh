#!/usr/bin/env bash
set -euo pipefail

# NEXUS OSINT — Ubuntu Root One-Command Installer & Launcher
# Installs modern Node.js runtimes (Node 22 LTS, Node 24 via NVM, tsx, tsc, vite, pm2, pnpm),
# secures .env (0600), installs node_modules cleanly as root, and starts localhost:3000.

cd "$(dirname "$0")"

if [ "$(id -u)" -ne 0 ]; then
  echo "[NEXUS Ubuntu] Please run as root (e.g. sudo bash ubuntu-root-setup.sh or inside root@ubuntu)."
  exit 1
fi

INSTALL_ONLY=false
for arg in "$@"; do
  if [ "$arg" = "--install-only" ]; then
    INSTALL_ONLY=true
  fi
done

echo "[NEXUS Ubuntu] Running under Ubuntu root (UID=0) in $(pwd)"

chmod +x start-local.sh ubuntu-root-setup.sh scripts/install-nodes-ubuntu.sh 2>/dev/null || true

# Download & install all modern Node.js runtimes, global CLI runners, and project node_modules
bash scripts/install-nodes-ubuntu.sh

# Load NVM if present in current shell
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
if [ -s "$NVM_DIR/nvm.sh" ]; then
  # shellcheck disable=SC1091
  . "$NVM_DIR/nvm.sh"
fi

# Create .env securely with 0600 permissions for root
if [ ! -f ".env" ] && [ -f ".env.example" ]; then
  cp .env.example .env
  chmod 600 .env
  echo "[NEXUS Ubuntu] Created .env (chmod 600) from .env.example."
elif [ -f ".env" ]; then
  chmod 600 .env
fi

if [ "$INSTALL_ONLY" = true ]; then
  echo "[NEXUS Ubuntu] Setup complete. Start anytime with: npm run local"
  exit 0
fi

echo ""
echo "[NEXUS Ubuntu] Starting NEXUS OSINT on http://localhost:3000 ..."
echo "[NEXUS Ubuntu] Tip for remote Ubuntu VPS: tunnel safely from your PC to keep localhost permission guard active:"
echo "  ssh -N -L 3000:127.0.0.1:3000 root@<YOUR_UBUNTU_IP>"
echo ""

exec node scripts/start-local.mjs --no-open
