@echo off
setlocal
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  where powershell >nul 2>nul
  if not errorlevel 1 (
    echo [NEXUS Local] Node.js not found — running PowerShell auto-setup...
    powershell -ExecutionPolicy Bypass -File scripts\setup-windows.ps1
    exit /b %errorlevel%
  )
  echo [ERROR] Node.js 18+ is required. Download from https://nodejs.org
  pause
  exit /b 1
)
node scripts\start-local.mjs %*
if errorlevel 1 pause
