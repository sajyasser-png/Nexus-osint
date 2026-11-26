import { AsyncLocalStorage } from 'async_hooks';
import crypto from 'crypto';
import type { NextFunction, Request, Response } from 'express';

const COOKIE_NAME = 'nexus_key_sid';
const SESSION_HEADER_NAME = 'x-nexus-key-session';
const MAX_SESSIONS = 250;
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours idle TTL

interface CustomKeySessionEntry {
  apiKey: string;
  maskedKey: string;
  createdAt: number;
  lastUsedAt: number;
}

const requestKeyStorage = new AsyncLocalStorage<string | undefined>();
const sessionKeyVault = new Map<string, CustomKeySessionEntry>();
const evictionListeners = new Set<(fingerprint: string) => void>();

export function registerKeyEvictionListener(listener: (fingerprint: string) => void): void {
  evictionListeners.add(listener);
}

export function getKeyCacheFingerprint(apiKey: string): string {
  if (!apiKey) return 'empty';
  return crypto.createHash('sha256').update(apiKey).digest('hex').slice(0, 16);
}

export function maskApiKey(apiKey: string): string {
  const clean = apiKey.trim();
  if (clean.length <= 8) return '••••••••';
  return `${clean.slice(0, 4)}••••${clean.slice(-4)}`;
}

export function validateApiKeyFormat(raw: unknown): { ok: true; value: string } | { ok: false; errorAr: string; errorEn: string } {
  if (typeof raw !== 'string') {
    return {
      ok: false,
      errorAr: 'صيغة المفتاح غير صالحة.',
      errorEn: 'Invalid API key format.',
    };
  }
  const value = raw.trim();
  if (value.length < 16 || value.length > 256) {
    return {
      ok: false,
      errorAr: 'طول المفتاح غير صحيح؛ يجب أن يكون مفتاح Gemini API كاملاً.',
      errorEn: 'API key length is invalid; please enter a complete Gemini API key.',
    };
  }
  if (!/^[\x21-\x7E]+$/.test(value)) {
    return {
      ok: false,
      errorAr: 'المفتاح يحتوي على مسافات أو محارف غير صالحة.',
      errorEn: 'API key contains whitespace or unsupported characters.',
    };
  }
  return { ok: true, value };
}

function pruneExpiredSessions(): void {
  const now = Date.now();
  for (const [sid, entry] of sessionKeyVault.entries()) {
    if (now - entry.lastUsedAt > SESSION_TTL_MS) {
      sessionKeyVault.delete(sid);
      notifyEviction(entry.apiKey);
    }
  }
  if (sessionKeyVault.size > MAX_SESSIONS) {
    const sorted = Array.from(sessionKeyVault.entries()).sort((a, b) => a[1].lastUsedAt - b[1].lastUsedAt);
    const excess = sessionKeyVault.size - MAX_SESSIONS;
    for (let i = 0; i < excess; i++) {
      const [sid, entry] = sorted[i];
      sessionKeyVault.delete(sid);
      notifyEviction(entry.apiKey);
    }
  }
}

function notifyEviction(apiKey: string): void {
  const fp = getKeyCacheFingerprint(apiKey);
  // Only evict cached SDK client if no other active session shares the same key
  for (const entry of sessionKeyVault.values()) {
    if (getKeyCacheFingerprint(entry.apiKey) === fp) return;
  }
  for (const listener of evictionListeners) {
    try {
      listener(fp);
    } catch {
      // ignore listener errors
    }
  }
}

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  const parts = cookieHeader.split(';');
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      try {
        out[key] = decodeURIComponent(val);
      } catch {
        out[key] = val;
      }
    }
  }
  return out;
}

export function extractSessionIdFromRequest(req: Request): string | null {
  const headerVal = req.headers[SESSION_HEADER_NAME];
  if (typeof headerVal === 'string' && /^[a-f0-9]{32,128}$/i.test(headerVal.trim())) {
    return headerVal.trim();
  }
  const cookies = parseCookies(req.headers.cookie);
  const cookieVal = cookies[COOKIE_NAME];
  if (typeof cookieVal === 'string' && /^[a-f0-9]{32,128}$/i.test(cookieVal.trim())) {
    return cookieVal.trim();
  }
  return null;
}

function isSecureRequest(req: Request): boolean {
  if (req.secure) return true;
  const forwardedProto = String(req.headers['x-forwarded-proto'] || '').toLowerCase();
  if (forwardedProto.includes('https')) return true;
  const host = String(req.headers.host || '').toLowerCase();
  return !host.startsWith('localhost') && !host.startsWith('127.0.0.1');
}

export function setSessionCookie(req: Request, res: Response, sessionId: string): void {
  const secure = isSecureRequest(req);
  const maxAgeSec = Math.floor(SESSION_TTL_MS / 1000);
  const attrs = [
    `${COOKIE_NAME}=${encodeURIComponent(sessionId)}`,
    'Path=/api',
    'HttpOnly',
    `Max-Age=${maxAgeSec}`,
  ];
  if (secure) {
    attrs.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    attrs.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', attrs.join('; '));
}

export function clearSessionCookie(req: Request, res: Response): void {
  const secure = isSecureRequest(req);
  const attrs = [
    `${COOKIE_NAME}=`,
    'Path=/api',
    'HttpOnly',
    'Max-Age=0',
  ];
  if (secure) {
    attrs.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    attrs.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', attrs.join('; '));
}

export function geminiKeyContextMiddleware(req: Request, _res: Response, next: NextFunction): void {
  pruneExpiredSessions();
  const sid = extractSessionIdFromRequest(req);
  let customKey: string | undefined;

  if (sid) {
    const entry = sessionKeyVault.get(sid);
    if (entry) {
      entry.lastUsedAt = Date.now();
      customKey = entry.apiKey;
    }
  }

  requestKeyStorage.run(customKey, () => {
    next();
  });
}

export function getActiveGeminiApiKey(): string {
  const sessionKey = requestKeyStorage.getStore();
  if (sessionKey && sessionKey.trim().length > 0) {
    return sessionKey;
  }
  return process.env.GEMINI_API_KEY || '';
}

export function setSessionCustomKey(
  existingSid: string | null,
  apiKey: string
): { sessionId: string; maskedKey: string } {
  pruneExpiredSessions();
  const now = Date.now();

  if (existingSid) {
    const previous = sessionKeyVault.get(existingSid);
    if (previous) {
      sessionKeyVault.delete(existingSid);
      if (previous.apiKey !== apiKey) {
        notifyEviction(previous.apiKey);
      }
    }
  }

  const sessionId = crypto.randomBytes(32).toString('hex');
  const maskedKey = maskApiKey(apiKey);
  sessionKeyVault.set(sessionId, {
    apiKey,
    maskedKey,
    createdAt: now,
    lastUsedAt: now,
  });

  return { sessionId, maskedKey };
}

export function clearSessionCustomKey(sessionId: string | null): boolean {
  if (!sessionId) return false;
  const existing = sessionKeyVault.get(sessionId);
  if (!existing) return false;
  sessionKeyVault.delete(sessionId);
  notifyEviction(existing.apiKey);
  return true;
}

export function getSessionKeyStatus(req: Request): {
  keySource: 'custom' | 'environment' | 'none';
  hasCustomKey: boolean;
  maskedCustomKey: string | null;
  envKeyAvailable: boolean;
  configured: boolean;
} {
  pruneExpiredSessions();
  const envKeyAvailable = Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY.trim().length > 0);
  const sid = extractSessionIdFromRequest(req);
  const entry = sid ? sessionKeyVault.get(sid) : undefined;

  if (entry) {
    entry.lastUsedAt = Date.now();
    return {
      keySource: 'custom',
      hasCustomKey: true,
      maskedCustomKey: entry.maskedKey,
      envKeyAvailable,
      configured: true,
    };
  }

  return {
    keySource: envKeyAvailable ? 'environment' : 'none',
    hasCustomKey: false,
    maskedCustomKey: null,
    envKeyAvailable,
    configured: envKeyAvailable,
  };
}
