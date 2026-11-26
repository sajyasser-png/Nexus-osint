# NEXUS OSINT — Windows PowerShell Auto-Setup & Localhost Launcher
# Automatically checks/installs Node.js 22 LTS (via winget/scoop/choco), installs global Node CLIs,
# sets up .env + node_modules, and launches http://localhost:3000.

param(
  [switch]$InstallOnly
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $RootDir

Write-Host "[NEXUS Windows] Checking Node.js environment..." -ForegroundColor Cyan

$needNode = $true
if (Get-Command node -ErrorAction SilentlyContinue) {
  $nodeVer = (node -v).TrimStart('v')
  $major = [int]($nodeVer.Split('.')[0])
  if ($major -ge 18) {
    $needNode = $false
    Write-Host "[NEXUS Windows] Detected Node.js v$nodeVer" -ForegroundColor Green
  } else {
    Write-Host "[NEXUS Windows] Node.js v$nodeVer is older than v18; upgrading..." -ForegroundColor Yellow
  }
}

if ($needNode) {
  if (Get-Command winget -ErrorAction SilentlyContinue) {
    Write-Host "[NEXUS Windows] Installing Node.js LTS via winget..." -ForegroundColor Cyan
    winget install --id OpenJS.NodeJS.LTS -e --accept-source-agreements --accept-package-agreements
  } elseif (Get-Command choco -ErrorAction SilentlyContinue) {
    Write-Host "[NEXUS Windows] Installing Node.js LTS via Chocolatey..." -ForegroundColor Cyan
    choco install nodejs-lts -y
  } elseif (Get-Command scoop -ErrorAction SilentlyContinue) {
    Write-Host "[NEXUS Windows] Installing Node.js LTS via Scoop..." -ForegroundColor Cyan
    scoop install nodejs-lts
  } else {
    Write-Host "[ERROR] Node.js 18+ not found and no winget/choco/scoop available. Download from https://nodejs.org" -ForegroundColor Red
    exit 1
  }
  # Refresh PATH for current PowerShell session
  $env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")
}

Write-Host "[NEXUS Windows] Installing global modern Node CLI tools (tsx, typescript, vite, pm2, pnpm)..." -ForegroundColor Cyan
npm install -g tsx typescript vite pm2 pnpm --no-audit --no-fund

if (-not (Test-Path ".env") -and (Test-Path ".env.example")) {
  Copy-Item ".env.example" ".env"
  Write-Host "[NEXUS Windows] Created .env from .env.example." -ForegroundColor Green
}

if (Test-Path "package.json") {
  Write-Host "[NEXUS Windows] Installing project node_modules..." -ForegroundColor Cyan
  npm install --no-audit --no-fund
}

if ($InstallOnly) {
  Write-Host "[NEXUS Windows] Setup complete. Start anytime with: npm run local" -ForegroundColor Green
  exit 0
}

Write-Host "[NEXUS Windows] Launching NEXUS OSINT locally on http://localhost:3000 ..." -ForegroundColor Green
node scripts/start-local.mjs
