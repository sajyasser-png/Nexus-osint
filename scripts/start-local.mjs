#!/usr/bin/env node
import fs from 'fs';
import path from 'path';
import { spawn, spawnSync } from 'child_process';
import { fileURLToPath } from 'url';
import http from 'http';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const nodeMajor = parseInt(process.versions.node.split('.')[0], 10);
if (Number.isNaN(nodeMajor) || nodeMajor < 18) {
  console.error(`[NEXUS Local] Node.js 18+ required (detected ${process.versions.node}).`);
  process.exit(1);
}

const isRoot = typeof process.getuid === 'function' && process.getuid() === 0;
const isWsl = Boolean(process.env.WSL_DISTRO_NAME || process.env.WSL_INTEROP);
const isDocker = fs.existsSync('/.dockerenv');
const isTermux =
  process.platform === 'android' ||
  Boolean(process.env.TERMUX_VERSION) ||
  String(process.env.PREFIX || '').includes('com.termux');

if (isTermux && process.env.PREFIX && !process.env.TMPDIR) {
  const termuxTmp = path.join(process.env.PREFIX, 'tmp');
  if (fs.existsSync(termuxTmp)) {
    process.env.TMPDIR = termuxTmp;
  }
}

const envPath = path.join(ROOT_DIR, '.env');
const envExamplePath = path.join(ROOT_DIR, '.env.example');

if (!fs.existsSync(envPath) && fs.existsSync(envExamplePath)) {
  fs.copyFileSync(envExamplePath, envPath);
  if (process.platform !== 'win32') {
    try {
      fs.chmodSync(envPath, 0o600);
    } catch {
      // ignore chmod errors on restricted filesystems
    }
  }
  console.log('[NEXUS Local] Created .env from .env.example automatically.');
}

if (fs.existsSync(envPath)) {
  const rawEnv = fs.readFileSync(envPath, 'utf8');
  if (rawEnv.includes('MY_GEMINI_API_KEY')) {
    console.log(
      '[NEXUS Local] Note: GEMINI_API_KEY in .env is still placeholder. You can set it in .env OR paste your key directly inside Models Settings in the UI.'
    );
  }
}

const nodeModulesDir = path.join(ROOT_DIR, 'node_modules');
const localTsxBin = path.join(
  ROOT_DIR,
  'node_modules',
  '.bin',
  process.platform === 'win32' ? 'tsx.cmd' : 'tsx'
);

if (!fs.existsSync(nodeModulesDir) || !fs.existsSync(localTsxBin)) {
  console.log('[NEXUS Local] Installing dependencies (npm install)...');
  const npmCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  const res = spawnSync(npmCmd, ['install', '--no-audit', '--no-fund'], {
    cwd: ROOT_DIR,
    stdio: 'inherit',
    env: {
      ...process.env,
      ...(isRoot ? { npm_config_unsafe_perm: 'true' } : {}),
    },
  });
  if (res.status !== 0) {
    console.error('[NEXUS Local] npm install failed.');
    process.exit(res.status || 1);
  }
}

const port = process.env.PORT || '3000';
const listenHost = process.env.HOST || (isDocker ? '0.0.0.0' : '127.0.0.1');
const localUrl = `http://localhost:${port}`;
const hasLinuxGui =
  process.platform !== 'linux' ||
  isWsl ||
  Boolean(process.env.DISPLAY || process.env.WAYLAND_DISPLAY);

// Never spawn desktop xdg-open as root or on headless Linux/Docker/SSH terminals
const shouldOpenBrowser =
  !process.argv.includes('--no-open') &&
  !process.env.CI &&
  !isDocker &&
  (!isRoot || isWsl) &&
  hasLinuxGui &&
  Boolean(process.stdout.isTTY);

console.log(`[NEXUS Local] Starting NEXUS OSINT locally on ${localUrl} (bind: ${listenHost})...`);
console.log('[NEXUS Local] Per-task device permission gate: ACTIVE for localhost.');
if (isRoot) {
  console.log('[NEXUS Local] Running as root (UID 0). Headless mode enabled (open browser manually or via SSH tunnel):');
  console.log(`  Local browser : ${localUrl}`);
  console.log(`  SSH tunnel    : ssh -N -L ${port}:127.0.0.1:${port} root@<SERVER_IP>`);
}

const useDirectTsx = fs.existsSync(localTsxBin);
const runnerCmd = useDirectTsx ? localTsxBin : process.platform === 'win32' ? 'npx.cmd' : 'npx';
const runnerArgs = useDirectTsx ? ['server.ts'] : ['tsx', 'server.ts'];

const child = spawn(runnerCmd, runnerArgs, {
  cwd: ROOT_DIR,
  stdio: 'inherit',
  env: {
    ...process.env,
    PORT: port,
    HOST: listenHost,
  },
});

if (shouldOpenBrowser) {
  let opened = false;
  const pollTimer = setInterval(() => {
    if (opened) {
      clearInterval(pollTimer);
      return;
    }
    const req = http.get(localUrl, (res) => {
      res.resume();
      if (!opened && res.statusCode && res.statusCode < 500) {
        opened = true;
        clearInterval(pollTimer);
        if (process.platform === 'win32') {
          spawn('cmd', ['/c', 'start', '', localUrl], { detached: true, stdio: 'ignore' }).unref();
        } else if (process.platform === 'darwin') {
          spawn('open', [localUrl], { detached: true, stdio: 'ignore' }).unref();
        } else if (isWsl) {
          const opener = spawn('cmd.exe', ['/c', 'start', '', localUrl], { detached: true, stdio: 'ignore' });
          opener.on('error', () => {});
          opener.unref();
        } else if (isTermux) {
          const opener = spawn('termux-open-url', [localUrl], { detached: true, stdio: 'ignore' });
          opener.on('error', () => {});
          opener.unref();
        } else {
          const opener = spawn('xdg-open', [localUrl], { detached: true, stdio: 'ignore' });
          opener.on('error', () => {});
          opener.unref();
        }
      }
    });
    req.on('error', () => {});
    req.setTimeout(800, () => req.destroy());
  }, 800);
  pollTimer.unref();
}

const forwardSignal = (sig) => {
  if (!child.killed) {
    child.kill(sig);
  }
};

process.on('SIGINT', () => forwardSignal('SIGINT'));
process.on('SIGTERM', () => forwardSignal('SIGTERM'));

child.on('exit', (code) => {
  process.exit(code ?? 0);
});
