#!/usr/bin/env bash
set -euo pipefail

# NEXUS OSINT — Modern Node.js Suite Installer for Ubuntu / Debian Terminals
# Downloads & configures:
#   - System build toolchain (curl, git, ca-certificates, gnupg, python3, build-essential)
#   - Node.js 22 LTS globally via NodeSource (works in every terminal/cron/systemd)
#   - NVM + Node.js 22 LTS & Node.js 24 (Current) for multi-version terminal switching
#   - Global modern Node CLI runners: npm@latest, tsx, typescript, vite, pm2, pnpm, nodemon
#   - Project node_modules

cd "$(dirname "$0")/.."

if [ -n "${TERMUX_VERSION:-}" ] || [ -d "/data/data/com.termux/files/usr" ]; then
  echo "[NEXUS Nodes] Termux detected — running essential Termux Node setup..."
  exec bash scripts/termux-setup.sh --install-only
fi

IS_ROOT=false
if [ "$(id -u)" -eq 0 ]; then
  IS_ROOT=true
fi

SUDO_CMD=""
if [ "$IS_ROOT" = false ] && command -v sudo >/dev/null 2>&1; then
  SUDO_CMD="sudo"
fi

echo "[NEXUS Nodes] Installing system dependencies & modern Node.js runtimes..."

if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  $SUDO_CMD apt-get update -y
  $SUDO_CMD apt-get install -y ca-certificates curl wget gnupg git python3 build-essential

  # Install system-wide Node.js 22 LTS if missing or older than v22
  CURRENT_MAJOR=0
  if command -v node >/dev/null 2>&1; then
    CURRENT_MAJOR="$(node -p "parseInt(process.versions.node.split('.')[0], 10)" 2>/dev/null || echo 0)"
  fi
  if [ "$CURRENT_MAJOR" -lt 22 ]; then
    echo "[NEXUS Nodes] Installing system-wide Node.js 22 LTS (NodeSource)..."
    curl -fsSL https://deb.nodesource.com/setup_22.x | $SUDO_CMD -E bash -
    $SUDO_CMD apt-get install -y nodejs
  fi
fi

# Install NVM + multiple modern Node versions (Node 22 LTS + Node 24 Current) for any terminal
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
if [ ! -s "$NVM_DIR/nvm.sh" ]; then
  echo "[NEXUS Nodes] Installing NVM (Node Version Manager) into $NVM_DIR..."
  curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh | bash
fi

if [ -s "$NVM_DIR/nvm.sh" ]; then
  # shellcheck disable=SC1091
  . "$NVM_DIR/nvm.sh"
  echo "[NEXUS Nodes] Installing Node.js 22 LTS & Node.js 24 (Current) via NVM..."
  nvm install 22
  nvm install 24 || true
  nvm alias default 22
  nvm use 22

  # Ensure NVM exports exist in ~/.bashrc and ~/.profile for new root terminals
  for RC_FILE in "$HOME/.bashrc" "$HOME/.profile"; do
    touch "$RC_FILE"
    if ! grep -q 'NVM_DIR' "$RC_FILE" 2>/dev/null; then
      {
        echo ''
        echo 'export NVM_DIR="$HOME/.nvm"'
        echo '[ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh"'
      } >> "$RC_FILE"
    fi
  done
fi

echo "[NEXUS Nodes] Installing global modern Node CLI tools (tsx, typescript, vite, pm2, pnpm, nodemon)..."
if [ "$IS_ROOT" = true ]; then
  npm_config_unsafe_perm=true npm install -g npm@latest tsx typescript vite pm2 pnpm nodemon --no-audit --no-fund
else
  npm install -g tsx typescript vite pm2 pnpm nodemon --no-audit --no-fund || true
fi

if [ -f "package.json" ]; then
  echo "[NEXUS Nodes] Syncing project node_modules..."
  if [ "$IS_ROOT" = true ]; then
    npm_config_unsafe_perm=true npm install --no-audit --no-fund
  else
    npm install --no-audit --no-fund
  fi
fi

echo ""
echo "[NEXUS Nodes] Ready! Installed versions:"
echo "  node : $(node -v 2>/dev/null || echo 'open a new shell')"
echo "  npm  : $(npm -v 2>/dev/null || echo '-')"
echo "  tsx  : $(tsx --version 2>/dev/null || npx tsx --version 2>/dev/null || echo '-')"
echo "  tsc  : $(tsc -v 2>/dev/null || npx tsc -v 2>/dev/null || echo '-')"
echo "  pm2  : $(pm2 -v 2>/dev/null || echo '-')"
echo "  pnpm : $(pnpm -v 2>/dev/null || echo '-')"
