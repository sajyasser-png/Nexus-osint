import os from 'os';
import path from 'path';
import fs from 'fs/promises';
import { existsSync, readFileSync, realpathSync } from 'fs';
import crypto from 'crypto';
import { execFile } from 'child_process';
import { promisify } from 'util';
import type { Request } from 'express';
import { FunctionDeclaration, Type } from '@google/genai';

const execFileAsync = promisify(execFile);

export type LocalActionType =
  | 'device_info'
  | 'fs_read'
  | 'fs_write'
  | 'fs_edit'
  | 'fs_mkdir'
  | 'fs_delete'
  | 'command_exec';

export type LocalRiskLevel = 'LOW' | 'MEDIUM' | 'HIGH';

export interface LocalPermissionRequestPayload {
  permissionId: string;
  toolName: string;
  actionType: LocalActionType;
  riskLevel: LocalRiskLevel;
  isModification: boolean;
  titleAr: string;
  titleEn: string;
  targetPath?: string;
  commandPreview?: string;
  cwd?: string;
  diffPreview?: string;
  reason?: string;
  outsideDefaultWorkspace?: boolean;
  createdAt: string;
  expiresAt: number;
}

export interface LocalAuditEntry {
  id: string;
  timestamp: string;
  toolName: string;
  actionType: LocalActionType;
  riskLevel: LocalRiskLevel;
  isModification: boolean;
  target: string;
  decision: 'approved' | 'denied' | 'timeout' | 'cancelled' | 'blocked';
  executed: boolean;
  summary: string;
}

export interface LocalExecutionBridge {
  isLocalhost: boolean;
  sendEvent: (event: string, payload: Record<string, any>) => void;
  isClosed: () => boolean;
}

interface PendingPermissionEntry {
  request: LocalPermissionRequestPayload;
  resolve: (result: { approved: boolean; decision: 'approved' | 'denied' | 'timeout' | 'cancelled'; reason?: string }) => void;
  timer: ReturnType<typeof setTimeout>;
  closedWatcher: ReturnType<typeof setInterval>;
}

const MAX_AUDIT_ENTRIES = 100;
const PERMISSION_TIMEOUT_MS = 120_000;
const MAX_READ_BYTES = 160_000;
const MAX_PREVIEW_CHARS = 3500;

const DEFAULT_WORKSPACE_ROOT = path.resolve(
  process.env.NEXUS_LOCAL_AGENT_WORKSPACE?.trim() || process.cwd()
);

const authorizedRoots = new Set<string>([DEFAULT_WORKSPACE_ROOT]);
const pendingPermissions = new Map<string, PendingPermissionEntry>();
const auditLog: LocalAuditEntry[] = [];

function pushAudit(entry: LocalAuditEntry): void {
  auditLog.unshift(entry);
  if (auditLog.length > MAX_AUDIT_ENTRIES) {
    auditLog.length = MAX_AUDIT_ENTRIES;
  }
}

export function getLocalAuditLog(): LocalAuditEntry[] {
  return [...auditLog];
}

export function clearLocalAuditLog(): void {
  auditLog.length = 0;
}

export function getAuthorizedRoots(): string[] {
  return Array.from(authorizedRoots);
}

export function getDefaultWorkspaceRoot(): string {
  return DEFAULT_WORKSPACE_ROOT;
}

export function getPendingPermissionCount(): number {
  return pendingPermissions.size;
}

export function isRootProcess(): boolean {
  return typeof process.getuid === 'function' && process.getuid() === 0;
}

export function getOsUser(): string {
  try {
    return os.userInfo().username || (isRootProcess() ? 'root' : 'user');
  } catch {
    return isRootProcess() ? 'root' : 'user';
  }
}

let cachedDistroLabel: string | undefined;
export function getOsDistroLabel(): string {
  if (cachedDistroLabel !== undefined) return cachedDistroLabel;
  if (process.platform === 'android' || process.env.TERMUX_VERSION) {
    cachedDistroLabel = `Termux Android (${process.env.TERMUX_VERSION || os.release()})`;
    return cachedDistroLabel;
  }
  if (process.platform === 'darwin') {
    cachedDistroLabel = `macOS ${os.release()} (${os.arch()})`;
    return cachedDistroLabel;
  }
  if (process.platform === 'win32') {
    cachedDistroLabel = `Windows ${os.release()} (${os.arch()})`;
    return cachedDistroLabel;
  }
  if (process.platform === 'linux') {
    try {
      let baseName = '';
      if (existsSync('/etc/os-release')) {
        const raw = readFileSync('/etc/os-release', 'utf8');
        const match = raw.match(/^PRETTY_NAME="?(.*?)"?$/m);
        if (match?.[1]) {
          baseName = match[1].trim();
        }
      }
      const isWsl = Boolean(process.env.WSL_DISTRO_NAME || process.env.WSL_INTEROP);
      const isDocker = existsSync('/.dockerenv');
      const suffix = isWsl
        ? ` · WSL (${process.env.WSL_DISTRO_NAME || 'Linux'})`
        : isDocker
        ? ' · Docker'
        : '';
      if (baseName) {
        cachedDistroLabel = `${baseName}${suffix}`;
        return cachedDistroLabel;
      }
    } catch {
      // ignore
    }
  }
  cachedDistroLabel = `${os.platform()} ${os.release()}`;
  return cachedDistroLabel;
}

/**
 * Strictly determines whether an HTTP request comes directly from localhost loopback
 * without passing through an external cloud reverse proxy.
 */
export function inspectLocalhostRequest(req: Request): {
  isLocalhost: boolean;
  reason: string;
  clientIp: string;
  hostHeader: string;
} {
  const hostHeader = String(req.headers.host || '').toLowerCase();
  const clientIp = String(req.socket?.remoteAddress || req.ip || '').trim();

  if (process.env.NEXUS_ENABLE_LOCAL_DEVICE_TOOLS === 'false') {
    return {
      isLocalhost: false,
      reason: 'تم تعطيل أدوات الجهاز المحلي عبر متغير NEXUS_ENABLE_LOCAL_DEVICE_TOOLS.',
      clientIp,
      hostHeader,
    };
  }

  const runningInCloudRun = Boolean(process.env.K_SERVICE || process.env.CLOUD_RUN_JOB);
  if (runningInCloudRun && process.env.NEXUS_LOCAL_AGENT_FORCE_ENABLE !== 'true') {
    return {
      isLocalhost: false,
      reason: 'المنصة تعمل حالياً داخل بيئة سحابية بعيدة — صلاحيات الجهاز معطّلة تلقائياً للأمان.',
      clientIp,
      hostHeader,
    };
  }

  // Reject any externally proxied request
  if (
    req.headers['x-forwarded-for'] ||
    req.headers['x-forwarded-host'] ||
    req.headers['forwarded']
  ) {
    return {
      isLocalhost: false,
      reason: 'الطلب يمر عبر وسيط شبكي خارجي؛ أدوات الجهاز متاحة فقط عند الاتصال المباشر بـ localhost.',
      clientIp,
      hostHeader,
    };
  }

  const hostWithoutPort = hostHeader.replace(/:\d+$/, '');
  const isLoopbackHost =
    hostWithoutPort === 'localhost' ||
    hostWithoutPort === '127.0.0.1' ||
    hostWithoutPort === '[::1]' ||
    hostWithoutPort === '::1';

  const isLoopbackIp =
    clientIp === '127.0.0.1' ||
    clientIp === '::1' ||
    clientIp === '::ffff:127.0.0.1';

  if (!isLoopbackHost || !isLoopbackIp) {
    return {
      isLocalhost: false,
      reason: 'العنوان المتصل ليس localhost محلياً (127.0.0.1 / ::1).',
      clientIp,
      hostHeader,
    };
  }

  return {
    isLocalhost: true,
    reason: 'اتصال localhost محلي مباشر وموثّق — كل مهمة على الجهاز تتطلب موافقة صريحة.',
    clientIp,
    hostHeader,
  };
}

function isSensitiveSecretPath(resolvedPath: string): boolean {
  const norm = resolvedPath.replace(/\\/g, '/').toLowerCase();
  const base = path.basename(norm);
  if (
    base === '.env' ||
    base.startsWith('.env.') ||
    base === 'id_rsa' ||
    base === 'id_ed25519' ||
    base === 'id_ecdsa' ||
    base.endsWith('.pem') ||
    base.endsWith('.key') ||
    base.endsWith('.p12') ||
    base.endsWith('.pfx')
  ) {
    return true;
  }
  if (norm.includes('/.ssh/') || norm.includes('/.aws/') || norm.includes('/.gnupg/')) {
    return true;
  }
  return false;
}

function isDangerousSystemRoot(resolvedPath: string): boolean {
  const norm = resolvedPath.replace(/\\/g, '/').toLowerCase();
  if (norm === '/' || /^[a-z]:\/?$/.test(norm)) return true;
  const blockedExact = [
    '/etc',
    '/bin',
    '/sbin',
    '/usr',
    '/boot',
    '/dev',
    '/proc',
    '/sys',
    '/system',
    '/library',
    'c:/windows',
    'c:/program files',
    'c:/program files (x86)',
  ];
  return blockedExact.some((b) => norm === b || norm.startsWith(b + '/'));
}

export async function addAuthorizedLocalRoot(rawDir: string): Promise<string> {
  const expanded = rawDir.trim().startsWith('~')
    ? path.join(os.homedir(), rawDir.trim().slice(1))
    : rawDir.trim();
  const resolved = path.resolve(expanded);

  if (isDangerousSystemRoot(resolved)) {
    throw new Error('لا يُسمح بإضافة مجلدات النظام الجذرية كمسار مصرح به.');
  }

  const stat = await fs.stat(resolved);
  if (!stat.isDirectory()) {
    throw new Error('المسار المحدد ليس مجلداً صالحاً على الجهاز.');
  }

  authorizedRoots.add(resolved);
  return resolved;
}

export function removeAuthorizedLocalRoot(rawDir: string): boolean {
  const resolved = path.resolve(rawDir.trim());
  if (resolved === DEFAULT_WORKSPACE_ROOT) {
    throw new Error('لا يمكن إزالة مجلد العمل الأساسي للمنصة.');
  }
  return authorizedRoots.delete(resolved);
}

/**
 * Resolves a local path strictly inside one of the authorized local roots using trailing path.sep checks.
 */
function resolveAuthorizedPath(inputPath: string): {
  resolved: string;
  matchedRoot: string;
  outsideDefaultWorkspace: boolean;
} {
  const raw = String(inputPath || '').trim();
  if (!raw) {
    throw new Error('يرجى تحديد مسار ملف أو مجلد صالح.');
  }
  if (raw.includes('\0')) {
    throw new Error('مسار غير صالح.');
  }

  const expanded = raw.startsWith('~')
    ? path.join(os.homedir(), raw.slice(1))
    : raw;

  const candidate = path.isAbsolute(expanded)
    ? path.resolve(expanded)
    : path.resolve(DEFAULT_WORKSPACE_ROOT, expanded);

  if (isSensitiveSecretPath(candidate)) {
    throw new Error('الوصول أو التعديل على ملفات الأسرار والمفاتيح الخاصة (.env / SSH / PEM) محظور.');
  }
  if (isDangerousSystemRoot(candidate)) {
    throw new Error('التعديل داخل مجلدات نظام التشغيل الجذرية محظور.');
  }

  let matchedRoot: string | null = null;
  for (const root of authorizedRoots) {
    const cleanRoot = root.endsWith(path.sep) ? root : root + path.sep;
    if (candidate === root || candidate.startsWith(cleanRoot)) {
      matchedRoot = root;
      break;
    }
  }

  if (!matchedRoot) {
    throw new Error(
      `المسار "${candidate}" خارج المجلدات المحلية المصرح بها حالياً. يمكنك إضافة المجلد من نافذة "التشغيل المحلي والأذونات" أو استخدام مسار داخل "${DEFAULT_WORKSPACE_ROOT}".`
    );
  }

  // Prevent symlink escapes pointing outside authorizedRoots or to secret/system files
  let probe = candidate;
  while (probe && !existsSync(probe)) {
    const parent = path.dirname(probe);
    if (parent === probe) break;
    probe = parent;
  }
  if (probe && existsSync(probe)) {
    const realTarget = realpathSync(probe);
    const realMatched = Array.from(authorizedRoots).some((root) => {
      const rr = existsSync(root) ? realpathSync(root) : path.resolve(root);
      const cleanRr = rr.endsWith(path.sep) ? rr : rr + path.sep;
      return realTarget === rr || realTarget.startsWith(cleanRr);
    });
    if (!realMatched || isSensitiveSecretPath(realTarget) || isDangerousSystemRoot(realTarget)) {
      throw new Error('المسار يشير عبر رابط رمزي إلى موقع محظور أو خارج المجلدات المصرح بها.');
    }
  }

  const defaultPrefix = DEFAULT_WORKSPACE_ROOT.endsWith(path.sep)
    ? DEFAULT_WORKSPACE_ROOT
    : DEFAULT_WORKSPACE_ROOT + path.sep;
  const outsideDefaultWorkspace =
    candidate !== DEFAULT_WORKSPACE_ROOT && !candidate.startsWith(defaultPrefix);

  return {
    resolved: candidate,
    matchedRoot,
    outsideDefaultWorkspace,
  };
}

/**
 * Suspends tool execution until the user explicitly approves or denies the task on localhost.
 */
async function requestPermissionFromUser(
  bridge: LocalExecutionBridge | undefined,
  spec: Omit<LocalPermissionRequestPayload, 'permissionId' | 'createdAt' | 'expiresAt'>
): Promise<boolean> {
  if (!bridge || !bridge.isLocalhost) {
    pushAudit({
      id: `aud_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      timestamp: new Date().toISOString(),
      toolName: spec.toolName,
      actionType: spec.actionType,
      riskLevel: spec.riskLevel,
      isModification: spec.isModification,
      target: spec.targetPath || spec.commandPreview || 'localhost',
      decision: 'blocked',
      executed: false,
      summary: 'محاولة تنفيذ محلي من خارج localhost',
    });
    throw new Error('هذه الأداة متاحة فقط عند تشغيل المنصة محلياً على localhost.');
  }

  if (bridge.isClosed()) {
    throw new Error('تم إغلاق الجلسة قبل الحصول على تصريح المستخدم.');
  }

  const permissionId = `perm_${crypto.randomBytes(6).toString('hex')}`;
  const createdAt = new Date().toISOString();
  const expiresAt = Date.now() + PERMISSION_TIMEOUT_MS;

  const request: LocalPermissionRequestPayload = {
    ...spec,
    permissionId,
    createdAt,
    expiresAt,
  };

  const decision = await new Promise<{
    approved: boolean;
    decision: 'approved' | 'denied' | 'timeout' | 'cancelled';
    reason?: string;
  }>((resolve) => {
    const finish = (res: {
      approved: boolean;
      decision: 'approved' | 'denied' | 'timeout' | 'cancelled';
      reason?: string;
    }) => {
      const entry = pendingPermissions.get(permissionId);
      if (entry) {
        clearTimeout(entry.timer);
        clearInterval(entry.closedWatcher);
        pendingPermissions.delete(permissionId);
      }
      resolve(res);
    };

    const timer = setTimeout(() => {
      finish({
        approved: false,
        decision: 'timeout',
        reason: 'انتهت مهلة انتظار تصريح المستخدم (120 ثانية).',
      });
    }, PERMISSION_TIMEOUT_MS);

    const closedWatcher = setInterval(() => {
      if (bridge.isClosed()) {
        finish({
          approved: false,
          decision: 'cancelled',
          reason: 'أوقف المستخدم الجلسة قبل منح الإذن.',
        });
      }
    }, 400);

    pendingPermissions.set(permissionId, {
      request,
      resolve: finish,
      timer,
      closedWatcher,
    });

    bridge.sendEvent('permission_request', request);
  });

  if (!bridge.isClosed()) {
    bridge.sendEvent('permission_resolved', {
      permissionId,
      toolName: spec.toolName,
      decision: decision.decision,
      approved: decision.approved,
      reason: decision.reason,
      resolvedAt: new Date().toISOString(),
    });
  }

  if (!decision.approved) {
    pushAudit({
      id: `aud_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      timestamp: new Date().toISOString(),
      toolName: spec.toolName,
      actionType: spec.actionType,
      riskLevel: spec.riskLevel,
      isModification: spec.isModification,
      target: spec.targetPath || spec.commandPreview || 'localhost',
      decision: decision.decision,
      executed: false,
      summary: decision.reason || 'رفض المستخدم الإذن لهذه المهمة.',
    });
  }

  return decision.approved;
}

export function resolveLocalPermissionRequest(
  permissionId: string,
  decision: 'approve' | 'deny',
  reason?: string
): { found: boolean; request?: LocalPermissionRequestPayload } {
  const entry = pendingPermissions.get(permissionId);
  if (!entry) {
    return { found: false };
  }
  const reqCopy = entry.request;
  if (decision === 'approve') {
    entry.resolve({ approved: true, decision: 'approved', reason });
  } else {
    entry.resolve({
      approved: false,
      decision: 'denied',
      reason: reason || 'رفض المستخدم تنفيذ هذه المهمة على الجهاز.',
    });
  }
  return { found: true, request: reqCopy };
}

function buildLineDiffPreview(beforeText: string | null, afterText: string): string {
  if (beforeText === null) {
    const lines = afterText.split('\n').slice(0, 60);
    return lines.map((l) => `+ ${l}`).join('\n').slice(0, MAX_PREVIEW_CHARS);
  }
  const oldLines = beforeText.split('\n');
  const newLines = afterText.split('\n');
  const out: string[] = [];
  const max = Math.max(oldLines.length, newLines.length);
  for (let i = 0; i < max && out.join('\n').length < MAX_PREVIEW_CHARS; i++) {
    const o = oldLines[i];
    const n = newLines[i];
    if (o === n) {
      if (out.length > 0 && out[out.length - 1] !== '  ...') {
        out.push(`  ${n ?? ''}`);
      }
    } else {
      if (o !== undefined) out.push(`- ${o}`);
      if (n !== undefined) out.push(`+ ${n}`);
    }
  }
  if (out.length === 0) {
    return '(لا يوجد تغيير نصي في المحتوى)';
  }
  return out.join('\n').slice(0, MAX_PREVIEW_CHARS);
}

const FORBIDDEN_COMMAND_PATTERNS = [
  /rm\s+(-[a-z]*[rf][a-z]*\s+)+(\/|\/\*|~\/\*?|\$HOME)(\s|$)/i,
  /\bmkfs(\.[a-z0-9]+)?\b/i,
  /\bwipefs\b/i,
  /\b(fdisk|parted|gdisk)\b/i,
  /\bformat\s+[a-z]:/i,
  /\b(shutdown|reboot|poweroff|halt|init\s+[06])\b/i,
  /\bsystemctl\s+(poweroff|reboot|halt)\b/i,
  /\bdd\s+if=/i,
  /\b(chmod|chown)\s+(-R|--recursive)\b.*\s+\/($|\s)/i,
  /:\(\)\s*\{/,
];

const WINDOWS_SHELL_BUILTINS = new Set(['dir', 'ver', 'echo', 'type', 'where']);

function parseCommandInput(commandRaw: string, argsRaw: any): { executable: string; args: string[]; preview: string } {
  let executable = String(commandRaw || '').trim();
  let args: string[] = Array.isArray(argsRaw) ? argsRaw.map((a) => String(a)) : [];

  if (args.length === 0 && executable.includes(' ')) {
    // Tokenize basic quoted arguments if AI passed full string in command
    const tokens = executable.match(/"[^"]*"|'[^']*'|\S+/g) || [];
    executable = (tokens[0] || '').replace(/^["']|["']$/g, '');
    args = tokens.slice(1).map((t) => t.replace(/^["']|["']$/g, ''));
  }

  if (!executable || !/^[a-zA-Z0-9._\\/:+-]+$/.test(executable)) {
    throw new Error('اسم الأمر المحلي غير صالح.');
  }

  const preview = [executable, ...args].join(' ').trim();
  if (FORBIDDEN_COMMAND_PATTERNS.some((re) => re.test(preview))) {
    throw new Error('تم حظر هذا النمط من الأوامر الخطرة تلقائياً لحماية النظام.');
  }

  return { executable, args: args.slice(0, 24), preview };
}

export function buildLocalDeviceToolDeclarations(): FunctionDeclaration[] {
  return [
    {
      name: 'local_device_info',
      description:
        'LOCALHOST ONLY (Requires explicit per-task user permission): Inspect local device hardware, OS, hostname, CPU/RAM, Node runtime, authorized workspace paths, and local network interfaces.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          reason: { type: Type.STRING, description: 'Clear reason why device info is needed.' },
        },
        required: ['reason'],
      },
    },
    {
      name: 'local_fs_list_read',
      description:
        'LOCALHOST ONLY (Requires explicit per-task user permission): List a local directory or read a local file inside authorized device directories.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          targetPath: {
            type: Type.STRING,
            description: 'File or directory path inside the local workspace or authorized folders (use "." for project root).',
          },
          action: {
            type: Type.STRING,
            description: 'Either "list" or "read".',
          },
          reason: { type: Type.STRING, description: 'Clear explanation for the permission prompt.' },
        },
        required: ['targetPath', 'action', 'reason'],
      },
    },
    {
      name: 'local_fs_write_edit',
      description:
        'LOCALHOST ONLY (MODIFIES DEVICE — Always asks explicit user permission with full preview first): Create, overwrite, append, or search-and-replace edit a file on the local device.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          targetPath: { type: Type.STRING, description: 'Target file path inside authorized workspace.' },
          mode: {
            type: Type.STRING,
            description: 'One of: "create_or_overwrite", "append", "replace_text".',
          },
          content: { type: Type.STRING, description: 'New content to write or append (for create_or_overwrite / append).' },
          searchText: { type: Type.STRING, description: 'Exact text to replace (for replace_text mode).' },
          replaceText: { type: Type.STRING, description: 'Replacement text (for replace_text mode).' },
          reason: { type: Type.STRING, description: 'Clear reason shown to the user before requesting approval.' },
        },
        required: ['targetPath', 'mode', 'reason'],
      },
    },
    {
      name: 'local_fs_manage',
      description:
        'LOCALHOST ONLY (HIGH-RISK DEVICE MODIFICATION — Always asks explicit user permission first): Create directory (mkdir), rename/move, or delete a file in the authorized local workspace.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          action: { type: Type.STRING, description: 'One of: "mkdir", "rename", "delete".' },
          targetPath: { type: Type.STRING, description: 'Target file or directory path.' },
          destinationPath: { type: Type.STRING, description: 'Required only for "rename".' },
          reason: { type: Type.STRING, description: 'Clear reason shown to the user before requesting approval.' },
        },
        required: ['action', 'targetPath', 'reason'],
      },
    },
    {
      name: 'local_command_exec',
      description:
        'LOCALHOST ONLY (HIGH-RISK — Always asks explicit per-task user permission first): Run a local CLI command on the user machine inside an authorized working directory.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          command: { type: Type.STRING, description: 'Executable name (e.g. git, npm, node, ls, dir, ipconfig, ifconfig, netstat).' },
          args: {
            type: Type.ARRAY,
            items: { type: Type.STRING },
            description: 'Array of command arguments.',
          },
          cwd: { type: Type.STRING, description: 'Optional working directory inside authorized local roots.' },
          reason: { type: Type.STRING, description: 'Clear reason shown to the user before requesting approval.' },
        },
        required: ['command', 'reason'],
      },
    },
  ];
}

export function isLocalDeviceToolName(name: string): boolean {
  return (
    name === 'local_device_info' ||
    name === 'local_fs_list_read' ||
    name === 'local_fs_write_edit' ||
    name === 'local_fs_manage' ||
    name === 'local_command_exec'
  );
}

export async function executeLocalDeviceTool(
  name: string,
  args: Record<string, any>,
  bridge?: LocalExecutionBridge
): Promise<{ ok: boolean; summary: string; data: Record<string, any>; durationMs: number }> {
  const startedAt = Date.now();
  const reason = String(args.reason || '').trim() || 'مهمة على الجهاز المحلي بطلب المحلل';

  try {
    switch (name) {
      case 'local_device_info': {
        const approved = await requestPermissionFromUser(bridge, {
          toolName: name,
          actionType: 'device_info',
          riskLevel: 'LOW',
          isModification: false,
          titleAr: 'طلب إذن لقراءة مواصفات الجهاز والشبكة المحلية',
          titleEn: 'Permission to read local device & network info',
          targetPath: DEFAULT_WORKSPACE_ROOT,
          reason,
        });

        if (!approved) {
          return {
            ok: false,
            summary: 'تم رفض الإذن من قِبل المستخدم (local_device_info)',
            data: { deniedByUser: true, error: 'رفض المستخدم منح صلاحية قراءة معلومات الجهاز.' },
            durationMs: Date.now() - startedAt,
          };
        }

        const ifaces = os.networkInterfaces();
        const addresses: Array<{ iface: string; family: string; address: string; internal: boolean }> = [];
        for (const [ifaceName, list] of Object.entries(ifaces)) {
          for (const item of list || []) {
            addresses.push({
              iface: ifaceName,
              family: item.family,
              address: item.address,
              internal: item.internal,
            });
          }
        }

        const payload = {
          hostname: os.hostname(),
          platform: os.platform(),
          osDistro: getOsDistroLabel(),
          osUser: getOsUser(),
          isRoot: isRootProcess(),
          release: os.release(),
          arch: os.arch(),
          cpus: os.cpus().length,
          cpuModel: os.cpus()[0]?.model,
          totalMemoryMB: Math.round(os.totalmem() / (1024 * 1024)),
          freeMemoryMB: Math.round(os.freemem() / (1024 * 1024)),
          uptimeSeconds: Math.round(os.uptime()),
          nodeVersion: process.version,
          defaultWorkspace: DEFAULT_WORKSPACE_ROOT,
          authorizedRoots: getAuthorizedRoots(),
          networkInterfaces: addresses.slice(0, 20),
        };

        pushAudit({
          id: `aud_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
          timestamp: new Date().toISOString(),
          toolName: name,
          actionType: 'device_info',
          riskLevel: 'LOW',
          isModification: false,
          target: os.hostname(),
          decision: 'approved',
          executed: true,
          summary: `تمت قراءة مواصفات ${os.hostname()} (${os.platform()} ${os.arch()})`,
        });

        return {
          ok: true,
          summary: `Local Device ${os.hostname()} (${os.platform()}/${os.arch()})`,
          data: payload,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'local_fs_list_read': {
        const action = String(args.action || 'list').toLowerCase() === 'read' ? 'read' : 'list';
        const { resolved, outsideDefaultWorkspace } = resolveAuthorizedPath(String(args.targetPath || '.'));

        const approved = await requestPermissionFromUser(bridge, {
          toolName: name,
          actionType: 'fs_read',
          riskLevel: 'LOW',
          isModification: false,
          titleAr: action === 'list' ? 'طلب إذن لاستعراض محتويات مجلد محلي' : 'طلب إذن لقراءة ملف محلي',
          titleEn: action === 'list' ? 'Permission to list local directory' : 'Permission to read local file',
          targetPath: resolved,
          outsideDefaultWorkspace,
          reason,
        });

        if (!approved) {
          return {
            ok: false,
            summary: `تم رفض الإذن لقراءة ${path.basename(resolved)}`,
            data: { deniedByUser: true, error: 'رفض المستخدم منح الصلاحية لقراءة المسار المحلي.' },
            durationMs: Date.now() - startedAt,
          };
        }

        const stat = await fs.stat(resolved);
        if (stat.isDirectory() || action === 'list') {
          const entries = await fs.readdir(resolved, { withFileTypes: true });
          const items = entries.slice(0, 120).map((e) => ({
            name: e.name,
            type: e.isDirectory() ? 'dir' : e.isSymbolicLink() ? 'symlink' : 'file',
          }));
          pushAudit({
            id: `aud_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
            timestamp: new Date().toISOString(),
            toolName: name,
            actionType: 'fs_read',
            riskLevel: 'LOW',
            isModification: false,
            target: resolved,
            decision: 'approved',
            executed: true,
            summary: `استعراض مجلد (${items.length} عنصر)`,
          });
          return {
            ok: true,
            summary: `Dir ${resolved} (${items.length} items)`,
            data: { path: resolved, totalShown: items.length, totalEntries: entries.length, items },
            durationMs: Date.now() - startedAt,
          };
        }

        const buf = await fs.readFile(resolved);
        const sliced = buf.subarray(0, MAX_READ_BYTES);
        const text = sliced.toString('utf8');
        pushAudit({
          id: `aud_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
          timestamp: new Date().toISOString(),
          toolName: name,
          actionType: 'fs_read',
          riskLevel: 'LOW',
          isModification: false,
          target: resolved,
          decision: 'approved',
          executed: true,
          summary: `قراءة ملف (${buf.length} بايت)`,
        });
        return {
          ok: true,
          summary: `Read ${path.basename(resolved)} (${buf.length} B)`,
          data: {
            path: resolved,
            sizeBytes: buf.length,
            truncated: buf.length > MAX_READ_BYTES,
            content: text,
          },
          durationMs: Date.now() - startedAt,
        };
      }

      case 'local_fs_write_edit': {
        const mode = String(args.mode || 'create_or_overwrite');
        const { resolved, outsideDefaultWorkspace } = resolveAuthorizedPath(String(args.targetPath || ''));

        const fileExists = existsSync(resolved);
        let beforeText: string | null = null;
        if (fileExists) {
          const stat = await fs.stat(resolved);
          if (stat.isDirectory()) {
            throw new Error('المسار المحدد هو مجلد وليس ملفاً.');
          }
          if (stat.size <= MAX_READ_BYTES) {
            beforeText = await fs.readFile(resolved, 'utf8');
          }
        }

        let finalContent = '';
        let actionType: LocalActionType = fileExists ? 'fs_edit' : 'fs_write';

        if (mode === 'replace_text') {
          if (beforeText === null) {
            throw new Error('تعذر التعديل بالاستبدال لأن الملف غير موجود أو كبير جداً.');
          }
          const searchText = String(args.searchText ?? '');
          const replaceText = String(args.replaceText ?? '');
          if (!searchText || !beforeText.includes(searchText)) {
            throw new Error('النص المستهدف للاستبدال غير موجود في الملف.');
          }
          finalContent = beforeText.replace(searchText, replaceText);
          actionType = 'fs_edit';
        } else if (mode === 'append') {
          const addition = String(args.content ?? '');
          finalContent = (beforeText || '') + addition;
          actionType = fileExists ? 'fs_edit' : 'fs_write';
        } else {
          finalContent = String(args.content ?? '');
          actionType = fileExists ? 'fs_edit' : 'fs_write';
        }

        const diffPreview = buildLineDiffPreview(beforeText, finalContent);

        const approved = await requestPermissionFromUser(bridge, {
          toolName: name,
          actionType,
          riskLevel: 'MEDIUM',
          isModification: true,
          titleAr: fileExists
            ? 'تصريح بتعديل ملف فعلياً على جهازك'
            : 'تصريح بإنشاء وكتابة ملف جديد على جهازك',
          titleEn: fileExists
            ? 'Authorization to modify local file on device'
            : 'Authorization to create new file on device',
          targetPath: resolved,
          outsideDefaultWorkspace,
          diffPreview,
          reason,
        });

        if (!approved) {
          return {
            ok: false,
            summary: `تم رفض التصريح بتعديل ${path.basename(resolved)} — لم يتغير الملف`,
            data: {
              deniedByUser: true,
              path: resolved,
              error: 'رفض المستخدم التصريح بتعديل أو إنشاء الملف على الجهاز.',
            },
            durationMs: Date.now() - startedAt,
          };
        }

        await fs.mkdir(path.dirname(resolved), { recursive: true });
        await fs.writeFile(resolved, finalContent, 'utf8');

        pushAudit({
          id: `aud_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
          timestamp: new Date().toISOString(),
          toolName: name,
          actionType,
          riskLevel: 'MEDIUM',
          isModification: true,
          target: resolved,
          decision: 'approved',
          executed: true,
          summary: `${fileExists ? 'تم تعديل الملف' : 'تم إنشاء الملف'} (${Buffer.byteLength(finalContent, 'utf8')} بايت)`,
        });

        return {
          ok: true,
          summary: `${fileExists ? 'Edited' : 'Created'} ${resolved}`,
          data: {
            path: resolved,
            existedBefore: fileExists,
            bytesWritten: Buffer.byteLength(finalContent, 'utf8'),
          },
          durationMs: Date.now() - startedAt,
        };
      }

      case 'local_fs_manage': {
        const action = String(args.action || '').toLowerCase();
        const { resolved, outsideDefaultWorkspace } = resolveAuthorizedPath(String(args.targetPath || ''));

        let destResolved: string | undefined;
        let actionType: LocalActionType = 'fs_mkdir';
        let titleAr = 'تصريح بإنشاء مجلد على جهازك';
        let titleEn = 'Authorization to create directory';

        if (action === 'delete') {
          actionType = 'fs_delete';
          titleAr = 'تصريح عالي الخطورة: حذف ملف فعلياً من جهازك';
          titleEn = 'High-Risk Authorization: Delete file from device';
        } else if (action === 'rename') {
          actionType = 'fs_edit';
          destResolved = resolveAuthorizedPath(String(args.destinationPath || '')).resolved;
          titleAr = 'تصريح بنقل/إعادة تسمية مسار على جهازك';
          titleEn = 'Authorization to rename/move path on device';
        } else if (action !== 'mkdir') {
          throw new Error('الإجراء غير مدعوم؛ المتاح: mkdir, rename, delete');
        }

        const approved = await requestPermissionFromUser(bridge, {
          toolName: name,
          actionType,
          riskLevel: action === 'delete' ? 'HIGH' : 'MEDIUM',
          isModification: true,
          titleAr,
          titleEn,
          targetPath: destResolved ? `${resolved} -> ${destResolved}` : resolved,
          outsideDefaultWorkspace,
          reason,
        });

        if (!approved) {
          return {
            ok: false,
            summary: `تم رفض التصريح (${action}) على ${path.basename(resolved)}`,
            data: { deniedByUser: true, error: 'رفض المستخدم التصريح بتنفيذ هذا التعديل على الجهاز.' },
            durationMs: Date.now() - startedAt,
          };
        }

        if (action === 'mkdir') {
          await fs.mkdir(resolved, { recursive: true });
        } else if (action === 'rename' && destResolved) {
          await fs.mkdir(path.dirname(destResolved), { recursive: true });
          await fs.rename(resolved, destResolved);
        } else if (action === 'delete') {
          const st = await fs.stat(resolved);
          if (st.isDirectory()) {
            throw new Error('حذف المجلدات الكاملة غير مسموح عبر هذه الأداة حمايةً للبيانات (فقط الملفات الفردية).');
          }
          await fs.unlink(resolved);
        }

        pushAudit({
          id: `aud_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
          timestamp: new Date().toISOString(),
          toolName: name,
          actionType,
          riskLevel: action === 'delete' ? 'HIGH' : 'MEDIUM',
          isModification: true,
          target: destResolved ? `${resolved} -> ${destResolved}` : resolved,
          decision: 'approved',
          executed: true,
          summary: `تم تنفيذ ${action} بنجاح`,
        });

        return {
          ok: true,
          summary: `${action} succeeded on ${resolved}`,
          data: { action, targetPath: resolved, destinationPath: destResolved },
          durationMs: Date.now() - startedAt,
        };
      }

      case 'local_command_exec': {
        const { executable, args: cmdArgs, preview } = parseCommandInput(
          String(args.command || ''),
          args.args
        );
        const cwdResolved = args.cwd
          ? resolveAuthorizedPath(String(args.cwd)).resolved
          : DEFAULT_WORKSPACE_ROOT;

        const approved = await requestPermissionFromUser(bridge, {
          toolName: name,
          actionType: 'command_exec',
          riskLevel: 'HIGH',
          isModification: true,
          titleAr: 'تصريح عالي الخطورة: تنفيذ أمر فعلي على نظام جهازك',
          titleEn: 'High-Risk Authorization: Execute local OS command',
          commandPreview: preview,
          cwd: cwdResolved,
          reason,
        });

        if (!approved) {
          return {
            ok: false,
            summary: `تم رفض تنفيذ الأمر: ${preview}`,
            data: { deniedByUser: true, command: preview, error: 'رفض المستخدم تصريح تنفيذ الأمر على الجهاز.' },
            durationMs: Date.now() - startedAt,
          };
        }

        let execTarget = executable;
        let execArgs = cmdArgs;
        if (process.platform === 'win32' && WINDOWS_SHELL_BUILTINS.has(executable.toLowerCase())) {
          execTarget = 'cmd.exe';
          execArgs = ['/d', '/s', '/c', executable, ...cmdArgs];
        }

        const termuxBin =
          process.platform === 'android' || process.env.TERMUX_VERSION
            ? `${process.env.PREFIX || '/data/data/com.termux/files/usr'}/bin`
            : '';
        const mergedPath =
          process.platform === 'linux'
            ? `${process.env.PATH || ''}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`
            : process.platform === 'darwin'
            ? `${process.env.PATH || ''}:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin`
            : termuxBin
            ? `${process.env.PATH || ''}:${termuxBin}`
            : process.env.PATH;

        const { stdout, stderr } = await execFileAsync(execTarget, execArgs, {
          cwd: cwdResolved,
          shell: false,
          timeout: 25_000,
          maxBuffer: 512 * 1024,
          env: {
            ...process.env,
            PATH: mergedPath,
          },
        });

        pushAudit({
          id: `aud_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
          timestamp: new Date().toISOString(),
          toolName: name,
          actionType: 'command_exec',
          riskLevel: 'HIGH',
          isModification: true,
          target: preview,
          decision: 'approved',
          executed: true,
          summary: `تم التنفيذ داخل ${cwdResolved}`,
        });

        return {
          ok: true,
          summary: `$ ${preview}`,
          data: {
            command: preview,
            cwd: cwdResolved,
            stdout: String(stdout || '').slice(0, 6500),
            stderr: String(stderr || '').slice(0, 2000),
          },
          durationMs: Date.now() - startedAt,
        };
      }

      default:
        return {
          ok: false,
          summary: `أداة محلية غير معروفة: ${name}`,
          data: { error: `Unknown local tool: ${name}` },
          durationMs: Date.now() - startedAt,
        };
    }
  } catch (err: any) {
    return {
      ok: false,
      summary: err?.message || 'فشل تنفيذ المهمة المحلية',
      data: { error: err?.message || 'Local tool failure' },
      durationMs: Date.now() - startedAt,
    };
  }
}
