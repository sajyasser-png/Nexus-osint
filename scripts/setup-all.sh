#!/usr/bin/env bash
set -euo pipefail

# NEXUS OSINT — Universal Cross-Environment Setup & Node.js Runtime Installer
# Supports: Ubuntu, Debian, Kali, Parrot, Arch/BlackArch/Manjaro, Fedora/RHEL/Rocky,
#           Alpine Linux, openSUSE, macOS (Homebrew), WSL2, Docker/proot, & Android Termux.

cd "$(dirname "$0")/.."

START_AFTER=false
for arg in "$@"; do
  if [ "$arg" = "--start" ]; then
    START_AFTER=true
  fi
done

# 1. Android Termux
if [ -n "${TERMUX_VERSION:-}" ] || [ -d "/data/data/com.termux/files/usr" ]; then
  if [ "$START_AFTER" = true ]; then
    exec bash scripts/termux-setup.sh
  else
    exec bash scripts/termux-setup.sh --install-only
  fi
fi

IS_ROOT=false
[ "$(id -u)" -eq 0 ] && IS_ROOT=true
SUDO_CMD=""
if [ "$IS_ROOT" = false ] && command -v sudo >/dev/null 2>&1; then
  SUDO_CMD="sudo"
fi

OS_NAME="$(uname -s)"
echo "[NEXUS Setup] Detecting environment: OS=$OS_NAME | Root=$IS_ROOT | WSL=${WSL_DISTRO_NAME:-no}"

install_global_and_project_nodes() {
  echo "[NEXUS Setup] Installing global modern Node CLI tools (tsx, typescript, vite, pm2, pnpm, nodemon)..."
  if [ "$IS_ROOT" = true ]; then
    npm_config_unsafe_perm=true npm install -g tsx typescript vite pm2 pnpm nodemon --no-audit --no-fund || true
  else
    npm install -g tsx typescript vite pm2 pnpm nodemon --no-audit --no-fund || true
  fi

  if [ ! -f ".env" ] && [ -f ".env.example" ]; then
    cp .env.example .env
    chmod 600 .env 2>/dev/null || true
    echo "[NEXUS Setup] Created .env from .env.example."
  fi

  if [ -f "package.json" ]; then
    echo "[NEXUS Setup] Installing project dependencies (npm install)..."
    if [ "$IS_ROOT" = true ]; then
      npm_config_unsafe_perm=true npm install --no-audit --no-fund
    else
      npm install --no-audit --no-fund
    fi
  fi
}

# 2. macOS (Homebrew + NVM optional)
if [ "$OS_NAME" = "Darwin" ]; then
  if ! command -v node >/dev/null 2>&1 || [ "$(node -p "parseInt(process.versions.node.split('.')[0], 10)" 2>/dev/null || echo 0)" -lt 18 ]; then
    if command -v brew >/dev/null 2>&1; then
      echo "[NEXUS Setup] Installing Node.js 22 LTS & git via Homebrew..."
      brew install node@22 git curl || brew install node git curl
      brew link --overwrite --force node@22 2>/dev/null || true
    else
      echo "[ERROR] Homebrew not found. Install Homebrew (https://brew.sh) or Node.js 22+ (https://nodejs.org)."
      exit 1
    fi
  fi
  install_global_and_project_nodes
  if [ "$START_AFTER" = true ]; then exec node scripts/start-local.mjs; fi
  exit 0
fi

# 3. Debian / Ubuntu / Kali / Parrot / Mint / Pop!_OS / WSL Ubuntu
if command -v apt-get >/dev/null 2>&1; then
  if [ "$START_AFTER" = true ] && [ "$IS_ROOT" = true ]; then
    exec bash ubuntu-root-setup.sh
  else
    exec bash scripts/install-nodes-ubuntu.sh
  fi
fi

# 4. Arch Linux / BlackArch / Manjaro / EndeavourOS
if command -v pacman >/dev/null 2>&1; then
  echo "[NEXUS Setup] Arch-based Linux detected (pacman)..."
  $SUDO_CMD pacman -Sy --noconfirm --needed nodejs npm git curl openssl base-devel python
  install_global_and_project_nodes
  if [ "$START_AFTER" = true ]; then exec node scripts/start-local.mjs; fi
  exit 0
fi

# 5. Fedora / RHEL / Rocky / AlmaLinux / CentOS
if command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  PKG_MGR="dnf"
  command -v dnf >/dev/null 2>&1 || PKG_MGR="yum"
  echo "[NEXUS Setup] RHEL/Fedora-based Linux detected ($PKG_MGR)..."
  $SUDO_CMD $PKG_MGR install -y curl git openssl gcc-c++ make python3
  NEED_NODE=true
  if command -v node >/dev/null 2>&1; then
    NODE_MAJOR="$(node -p "parseInt(process.versions.node.split('.')[0], 10)" 2>/dev/null || echo 0)"
    [ "$NODE_MAJOR" -ge 20 ] && NEED_NODE=false
  fi
  if [ "$NEED_NODE" = true ]; then
    curl -fsSL https://rpm.nodesource.com/setup_22.x | $SUDO_CMD -E bash - || true
    $SUDO_CMD $PKG_MGR install -y nodejs
  fi
  install_global_and_project_nodes
  if [ "$START_AFTER" = true ]; then exec node scripts/start-local.mjs; fi
  exit 0
fi

# 6. Alpine Linux / Docker / iSH
if command -v apk >/dev/null 2>&1; then
  echo "[NEXUS Setup] Alpine Linux detected (apk)..."
  $SUDO_CMD apk add --no-cache bash nodejs npm git curl openssl python3 build-base
  install_global_and_project_nodes
  if [ "$START_AFTER" = true ]; then exec node scripts/start-local.mjs; fi
  exit 0
fi

# 7. openSUSE / SLES
if command -v zypper >/dev/null 2>&1; then
  echo "[NEXUS Setup] openSUSE detected (zypper)..."
  $SUDO_CMD zypper --non-interactive install nodejs22 npm22 git curl openssl || \
    $SUDO_CMD zypper --non-interactive install nodejs npm git curl openssl
  install_global_and_project_nodes
  if [ "$START_AFTER" = true ]; then exec node scripts/start-local.mjs; fi
  exit 0
fi

# Fallback when Node.js is already installed manually
if command -v node >/dev/null 2>&1; then
  install_global_and_project_nodes
  if [ "$START_AFTER" = true ]; then exec node scripts/start-local.mjs; fi
  exit 0
fi

echo "[ERROR] Unsupported package manager and Node.js is not installed. Please install Node.js 20+ manually."
exit 1
