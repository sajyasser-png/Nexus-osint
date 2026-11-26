import crypto from 'crypto';
import type { Request, Response } from 'express';
import {
  parseAndValidateClientData,
  parseAttestationObject,
  parseAuthenticatorData,
  resolveWebAuthnRpAndOrigin,
  verifyRpIdHash,
  verifyWebAuthnSignature,
} from './webauthn';

const LOCK_COOKIE_NAME = 'nexus_lock_sid';
const LOCK_SESSION_HEADER = 'x-nexus-lock-session';
const MAX_LOCK_SESSIONS = 500;
const LOCK_SESSION_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const MAX_FAILED_ATTEMPTS = 5;
const COOLDOWN_MS = 30 * 1000; // 30s lockout after 5 consecutive wrong guesses
const WEBAUTHN_CHALLENGE_TTL_MS = 2 * 60 * 1000; // 2 minutes
const MAX_BIOMETRICS_PER_SESSION = 8;

export interface BiometricCredentialRecord {
  credentialId: string; // base64url
  label: string;
  alg: number;
  publicKeyJwk: crypto.JsonWebKey;
  signCount: number;
  createdAt: number;
  lastUsedAt?: number;
}

export interface BiometricCredentialSummary {
  id: string;
  label: string;
  createdAt: number;
  lastUsedAt?: number;
}

interface PendingWebAuthnChallenge {
  challenge: string;
  type: 'register' | 'authenticate';
  rpId: string;
  expectedOrigin: string;
  label?: string;
  expiresAt: number;
}

interface LockSessionEntry {
  salt?: string;
  hash?: string;
  userHandle: string;
  biometrics: BiometricCredentialRecord[];
  pendingChallenge?: PendingWebAuthnChallenge;
  isLocked: boolean;
  createdAt: number;
  updatedAt: number;
  lastUsedAt: number;
  failedAttempts: number;
  lockedUntil: number;
}

const lockSessionVault = new Map<string, LockSessionEntry>();

function pruneLockSessions(): void {
  const now = Date.now();
  for (const [sid, entry] of lockSessionVault.entries()) {
    if (now - entry.lastUsedAt > LOCK_SESSION_TTL_MS) {
      lockSessionVault.delete(sid);
    }
  }
  if (lockSessionVault.size > MAX_LOCK_SESSIONS) {
    const sorted = Array.from(lockSessionVault.entries()).sort(
      (a, b) => a[1].lastUsedAt - b[1].lastUsedAt
    );
    const excess = lockSessionVault.size - MAX_LOCK_SESSIONS;
    for (let i = 0; i < excess; i++) {
      lockSessionVault.delete(sorted[i][0]);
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

function isSecureRequest(req: Request): boolean {
  if (req.secure) return true;
  const forwardedProto = String(req.headers['x-forwarded-proto'] || '').toLowerCase();
  if (forwardedProto.includes('https')) return true;
  const host = String(req.headers.host || '').toLowerCase();
  return !host.startsWith('localhost') && !host.startsWith('127.0.0.1');
}

export function assertSecurityRequestOrigin(req: Request): boolean {
  if (req.headers['x-requested-with'] !== 'nexus-osint') {
    return false;
  }
  const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
  if (!originHeader) {
    return true;
  }
  try {
    const originHost = new URL(originHeader).host.toLowerCase();
    const forwardedHost = String(req.headers['x-forwarded-host'] || '')
      .split(',')[0]
      .trim()
      .toLowerCase();
    const hostHeader = String(req.headers.host || '').trim().toLowerCase();
    return originHost === forwardedHost || originHost === hostHeader;
  } catch {
    return false;
  }
}

export function extractLockSessionId(req: Request): string | null {
  const headerVal = req.headers[LOCK_SESSION_HEADER];
  if (typeof headerVal === 'string' && /^[a-f0-9]{32,128}$/i.test(headerVal.trim())) {
    return headerVal.trim();
  }
  const cookies = parseCookies(req.headers.cookie);
  const cookieVal = cookies[LOCK_COOKIE_NAME];
  if (typeof cookieVal === 'string' && /^[a-f0-9]{32,128}$/i.test(cookieVal.trim())) {
    return cookieVal.trim();
  }
  return null;
}

export function setLockSessionCookie(req: Request, res: Response, sessionId: string): void {
  const secure = isSecureRequest(req);
  const maxAgeSec = Math.floor(LOCK_SESSION_TTL_MS / 1000);
  const attrs = [
    `${LOCK_COOKIE_NAME}=${encodeURIComponent(sessionId)}`,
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

export function clearLockSessionCookie(req: Request, res: Response): void {
  const secure = isSecureRequest(req);
  const attrs = [
    `${LOCK_COOKIE_NAME}=`,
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

function hashPasswordScrypt(password: string): { salt: string; hash: string } {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash: derived };
}

function verifyPasswordScrypt(password: string, salt: string, storedHex: string): boolean {
  try {
    const derivedBuf = crypto.scryptSync(password, salt, 64);
    const storedBuf = Buffer.from(storedHex, 'hex');
    if (derivedBuf.length !== storedBuf.length) return false;
    return crypto.timingSafeEqual(derivedBuf, storedBuf);
  } catch {
    return false;
  }
}

function formatCredentialSummaries(entry: LockSessionEntry): BiometricCredentialSummary[] {
  return entry.biometrics.map((b) => ({
    id: b.credentialId,
    label: b.label,
    createdAt: b.createdAt,
    lastUsedAt: b.lastUsedAt,
  }));
}

export function validateLockPasswordFormat(
  raw: unknown
): { ok: true; value: string } | { ok: false; errorAr: string; errorEn: string } {
  if (typeof raw !== 'string') {
    return {
      ok: false,
      errorAr: 'صيغة كلمة المرور غير صالحة.',
      errorEn: 'Invalid password format.',
    };
  }
  if (raw.trim().length === 0) {
    return {
      ok: false,
      errorAr: 'لا يمكن ترك كلمة المرور فارغة.',
      errorEn: 'Password cannot be empty.',
    };
  }
  if (raw.length < 4 || raw.length > 128) {
    return {
      ok: false,
      errorAr: 'يجب أن تتراوح كلمة المرور بين 4 و 128 محرفاً.',
      errorEn: 'Password must be between 4 and 128 characters.',
    };
  }
  return { ok: true, value: raw };
}

export function getLockSessionStatus(req: Request): {
  hasPassword: boolean;
  hasBiometric: boolean;
  biometricCount: number;
  credentials: BiometricCredentialSummary[];
  isLocked: boolean;
  failedAttempts: number;
  retryAfterMs: number;
} {
  pruneLockSessions();
  const sid = extractLockSessionId(req);
  const entry = sid ? lockSessionVault.get(sid) : undefined;
  if (!entry) {
    return {
      hasPassword: false,
      hasBiometric: false,
      biometricCount: 0,
      credentials: [],
      isLocked: false,
      failedAttempts: 0,
      retryAfterMs: 0,
    };
  }
  const now = Date.now();
  entry.lastUsedAt = now;
  const retryAfterMs = entry.lockedUntil > now ? entry.lockedUntil - now : 0;
  if (retryAfterMs === 0 && entry.lockedUntil > 0) {
    entry.lockedUntil = 0;
    entry.failedAttempts = 0;
  }
  return {
    hasPassword: Boolean(entry.hash && entry.salt),
    hasBiometric: entry.biometrics.length > 0,
    biometricCount: entry.biometrics.length,
    credentials: formatCredentialSummaries(entry),
    isLocked: entry.isLocked,
    failedAttempts: entry.failedAttempts,
    retryAfterMs,
  };
}

export function markSessionLocked(req: Request): void {
  pruneLockSessions();
  const sid = extractLockSessionId(req);
  const entry = sid ? lockSessionVault.get(sid) : undefined;
  if (entry) {
    entry.isLocked = true;
    entry.lastUsedAt = Date.now();
  }
}

function checkEntryCooldown(entry: LockSessionEntry): number {
  const now = Date.now();
  if (entry.lockedUntil > now) {
    return entry.lockedUntil - now;
  }
  if (entry.lockedUntil > 0) {
    entry.lockedUntil = 0;
    entry.failedAttempts = 0;
  }
  return 0;
}

function recordFailedAttempt(entry: LockSessionEntry): {
  failedAttempts: number;
  remainingAttempts: number;
  retryAfterMs: number;
} {
  entry.failedAttempts += 1;
  if (entry.failedAttempts >= MAX_FAILED_ATTEMPTS) {
    entry.lockedUntil = Date.now() + COOLDOWN_MS;
    return {
      failedAttempts: entry.failedAttempts,
      remainingAttempts: 0,
      retryAfterMs: COOLDOWN_MS,
    };
  }
  return {
    failedAttempts: entry.failedAttempts,
    remainingAttempts: Math.max(0, MAX_FAILED_ATTEMPTS - entry.failedAttempts),
    retryAfterMs: 0,
  };
}

export function setOrUpdateLockPassword(params: {
  existingSid: string | null;
  newPassword: string;
  currentPassword?: string;
}):
  | { ok: true; sessionId: string; hasPassword: true }
  | { ok: false; status: number; errorAr: string; errorEn: string; retryAfterMs?: number; failedAttempts?: number } {
  pruneLockSessions();
  const existingEntry = params.existingSid ? lockSessionVault.get(params.existingSid) : undefined;

  if (existingEntry && existingEntry.hash && existingEntry.salt) {
    const cooldown = checkEntryCooldown(existingEntry);
    if (cooldown > 0) {
      return {
        ok: false,
        status: 429,
        retryAfterMs: cooldown,
        failedAttempts: existingEntry.failedAttempts,
        errorAr: `تم تجاوز عدد المحاولات الخاطئة. يرجى الانتظار ${Math.ceil(cooldown / 1000)} ثانية.`,
        errorEn: `Too many failed attempts. Please wait ${Math.ceil(cooldown / 1000)}s.`,
      };
    }

    if (typeof params.currentPassword !== 'string' || !params.currentPassword) {
      return {
        ok: false,
        status: 401,
        errorAr: 'يرجى إدخال كلمة المرور الحالية لتعديل كلمة مرور القفل.',
        errorEn: 'Current password is required to update the lock password.',
      };
    }

    const matches = verifyPasswordScrypt(params.currentPassword, existingEntry.salt, existingEntry.hash);
    if (!matches) {
      const failInfo = recordFailedAttempt(existingEntry);
      if (failInfo.retryAfterMs > 0) {
        return {
          ok: false,
          status: 429,
          retryAfterMs: failInfo.retryAfterMs,
          failedAttempts: failInfo.failedAttempts,
          errorAr: `كلمة المرور الحالية غير صحيحة. تم تفعيل مهلة انتظار ${Math.ceil(failInfo.retryAfterMs / 1000)} ثانية.`,
          errorEn: `Incorrect current password. Cooldown active for ${Math.ceil(failInfo.retryAfterMs / 1000)}s.`,
        };
      }
      return {
        ok: false,
        status: 401,
        failedAttempts: failInfo.failedAttempts,
        errorAr: `كلمة المرور الحالية غير صحيحة (متبقٍ ${failInfo.remainingAttempts} محاولات).`,
        errorEn: `Incorrect current password (${failInfo.remainingAttempts} attempts remaining).`,
      };
    }
  } else if (existingEntry && existingEntry.isLocked) {
    return {
      ok: false,
      status: 423,
      errorAr: 'الشاشة مقفلة حالياً. يرجى فك القفل أولاً.',
      errorEn: 'Session is currently locked. Unlock first.',
    };
  }

  const now = Date.now();
  const newSid = crypto.randomBytes(32).toString('hex');
  const { salt, hash } = hashPasswordScrypt(params.newPassword);
  const preservedBiometrics = existingEntry?.biometrics || [];
  const preservedUserHandle = existingEntry?.userHandle || crypto.randomBytes(32).toString('base64url');

  if (params.existingSid) {
    lockSessionVault.delete(params.existingSid);
  }

  lockSessionVault.set(newSid, {
    salt,
    hash,
    userHandle: preservedUserHandle,
    biometrics: preservedBiometrics,
    isLocked: false,
    createdAt: existingEntry?.createdAt || now,
    updatedAt: now,
    lastUsedAt: now,
    failedAttempts: 0,
    lockedUntil: 0,
  });

  return { ok: true, sessionId: newSid, hasPassword: true };
}

export function clearLockPassword(params: {
  existingSid: string | null;
  currentPassword?: string;
}):
  | { ok: true; hasPassword: false; sessionKept: boolean }
  | { ok: false; status: number; errorAr: string; errorEn: string; retryAfterMs?: number; failedAttempts?: number } {
  pruneLockSessions();
  if (!params.existingSid) {
    return { ok: true, hasPassword: false, sessionKept: false };
  }
  const existingEntry = lockSessionVault.get(params.existingSid);
  if (!existingEntry || !existingEntry.hash || !existingEntry.salt) {
    return { ok: true, hasPassword: false, sessionKept: Boolean(existingEntry?.biometrics.length) };
  }

  const cooldown = checkEntryCooldown(existingEntry);
  if (cooldown > 0) {
    return {
      ok: false,
      status: 429,
      retryAfterMs: cooldown,
      failedAttempts: existingEntry.failedAttempts,
      errorAr: `تم تجاوز عدد المحاولات الخاطئة. يرجى الانتظار ${Math.ceil(cooldown / 1000)} ثانية.`,
      errorEn: `Too many failed attempts. Please wait ${Math.ceil(cooldown / 1000)}s.`,
    };
  }

  if (typeof params.currentPassword !== 'string' || !params.currentPassword) {
    return {
      ok: false,
      status: 401,
      errorAr: 'يرجى إدخال كلمة المرور الحالية لإلغاء حماية القفل.',
      errorEn: 'Current password is required to remove the lock password.',
    };
  }

  const matches = verifyPasswordScrypt(params.currentPassword, existingEntry.salt, existingEntry.hash);
  if (!matches) {
    const failInfo = recordFailedAttempt(existingEntry);
    if (failInfo.retryAfterMs > 0) {
      return {
        ok: false,
        status: 429,
        retryAfterMs: failInfo.retryAfterMs,
        failedAttempts: failInfo.failedAttempts,
        errorAr: `كلمة المرور غير صحيحة. تم تفعيل مهلة انتظار ${Math.ceil(failInfo.retryAfterMs / 1000)} ثانية.`,
        errorEn: `Incorrect password. Cooldown active for ${Math.ceil(failInfo.retryAfterMs / 1000)}s.`,
      };
    }
    return {
      ok: false,
      status: 401,
      failedAttempts: failInfo.failedAttempts,
      errorAr: `كلمة المرور غير صحيحة (متبقٍ ${failInfo.remainingAttempts} محاولات).`,
      errorEn: `Incorrect password (${failInfo.remainingAttempts} attempts remaining).`,
    };
  }

  delete existingEntry.salt;
  delete existingEntry.hash;
  existingEntry.updatedAt = Date.now();
  existingEntry.failedAttempts = 0;
  existingEntry.lockedUntil = 0;

  if (existingEntry.biometrics.length === 0) {
    lockSessionVault.delete(params.existingSid);
    return { ok: true, hasPassword: false, sessionKept: false };
  }

  return { ok: true, hasPassword: false, sessionKept: true };
}

export function verifyLockUnlock(
  req: Request,
  password: unknown
):
  | { ok: true; unlocked: true; noPasswordConfigured?: boolean }
  | {
      ok: false;
      status: number;
      errorAr: string;
      errorEn: string;
      retryAfterMs?: number;
      failedAttempts?: number;
      remainingAttempts?: number;
    } {
  pruneLockSessions();
  const sid = extractLockSessionId(req);
  const entry = sid ? lockSessionVault.get(sid) : undefined;

  if (!entry || !entry.hash || !entry.salt) {
    if (entry && entry.biometrics.length > 0) {
      return {
        ok: false,
        status: 400,
        errorAr: 'لم يتم تعيين كلمة مرور احتياطية؛ يرجى استخدام الفتح بالبصمة أو التعرف على الوجه.',
        errorEn: 'No password configured; use biometric unlock.',
      };
    }
    return { ok: true, unlocked: true, noPasswordConfigured: true };
  }

  const cooldown = checkEntryCooldown(entry);
  if (cooldown > 0) {
    return {
      ok: false,
      status: 429,
      retryAfterMs: cooldown,
      failedAttempts: entry.failedAttempts,
      remainingAttempts: 0,
      errorAr: `تم تعليق المحاولات مؤقتاً. انتظر ${Math.ceil(cooldown / 1000)} ثانية قبل المحاولة مجدداً.`,
      errorEn: `Too many failed attempts. Try again in ${Math.ceil(cooldown / 1000)}s.`,
    };
  }

  if (typeof password !== 'string' || password.length === 0 || password.length > 128) {
    const failInfo = recordFailedAttempt(entry);
    return {
      ok: false,
      status: failInfo.retryAfterMs > 0 ? 429 : 401,
      retryAfterMs: failInfo.retryAfterMs,
      failedAttempts: failInfo.failedAttempts,
      remainingAttempts: failInfo.remainingAttempts,
      errorAr:
        failInfo.retryAfterMs > 0
          ? `كلمة المرور غير صحيحة. يرجى الانتظار ${Math.ceil(failInfo.retryAfterMs / 1000)} ثانية.`
          : `كلمة المرور غير صحيحة (متبقٍ ${failInfo.remainingAttempts} محاولات).`,
      errorEn:
        failInfo.retryAfterMs > 0
          ? `Incorrect password. Please wait ${Math.ceil(failInfo.retryAfterMs / 1000)}s.`
          : `Incorrect password (${failInfo.remainingAttempts} attempts remaining).`,
    };
  }

  const matches = verifyPasswordScrypt(password, entry.salt, entry.hash);
  if (!matches) {
    const failInfo = recordFailedAttempt(entry);
    return {
      ok: false,
      status: failInfo.retryAfterMs > 0 ? 429 : 401,
      retryAfterMs: failInfo.retryAfterMs,
      failedAttempts: failInfo.failedAttempts,
      remainingAttempts: failInfo.remainingAttempts,
      errorAr:
        failInfo.retryAfterMs > 0
          ? `تم تجاوز 5 محاولات خاطئة. يرجى الانتظار ${Math.ceil(failInfo.retryAfterMs / 1000)} ثانية.`
          : `كلمة المرور غير صحيحة (متبقٍ ${failInfo.remainingAttempts} محاولات).`,
      errorEn:
        failInfo.retryAfterMs > 0
          ? `5 failed attempts reached. Please wait ${Math.ceil(failInfo.retryAfterMs / 1000)}s.`
          : `Incorrect password (${failInfo.remainingAttempts} attempts remaining).`,
    };
  }

  entry.failedAttempts = 0;
  entry.lockedUntil = 0;
  entry.isLocked = false;
  entry.lastUsedAt = Date.now();
  return { ok: true, unlocked: true };
}

export function beginBiometricRegistration(
  req: Request,
  rawLabel?: unknown
):
  | {
      ok: true;
      sessionId: string;
      isNewSession: boolean;
      options: {
        challenge: string;
        rp: { name: string; id: string };
        user: { id: string; name: string; displayName: string };
        pubKeyCredParams: Array<{ type: 'public-key'; alg: number }>;
        excludeCredentials: Array<{ id: string; type: 'public-key' }>;
        authenticatorSelection: {
          authenticatorAttachment: 'platform';
          userVerification: 'required';
          residentKey: 'preferred';
        };
        timeout: number;
        attestation: 'none';
      };
    }
  | { ok: false; status: number; errorAr: string; errorEn: string } {
  pruneLockSessions();
  const existingSid = extractLockSessionId(req);
  let entry = existingSid ? lockSessionVault.get(existingSid) : undefined;
  let sid = existingSid || '';
  let isNewSession = false;

  if (entry && entry.isLocked) {
    return {
      ok: false,
      status: 423,
      errorAr: 'الشاشة مقفلة حالياً. يرجى فك القفل قبل تسجيل بصمة جديدة.',
      errorEn: 'Session is locked. Unlock before enrolling a new biometric authenticator.',
    };
  }

  if (entry && entry.biometrics.length >= MAX_BIOMETRICS_PER_SESSION) {
    return {
      ok: false,
      status: 400,
      errorAr: `الحد الأقصى هو ${MAX_BIOMETRICS_PER_SESSION} أجهزة حيوية مسجلة لكل جلسة.`,
      errorEn: `Maximum of ${MAX_BIOMETRICS_PER_SESSION} biometric credentials per session reached.`,
    };
  }

  const now = Date.now();
  if (!entry) {
    sid = crypto.randomBytes(32).toString('hex');
    isNewSession = true;
    entry = {
      userHandle: crypto.randomBytes(32).toString('base64url'),
      biometrics: [],
      isLocked: false,
      createdAt: now,
      updatedAt: now,
      lastUsedAt: now,
      failedAttempts: 0,
      lockedUntil: 0,
    };
    lockSessionVault.set(sid, entry);
  }

  const labelStr =
    typeof rawLabel === 'string' && rawLabel.trim()
      ? rawLabel.trim().slice(0, 64)
      : 'Device Biometric';

  const { rpId, expectedOrigin } = resolveWebAuthnRpAndOrigin(req);
  const challenge = crypto.randomBytes(32).toString('base64url');
  entry.pendingChallenge = {
    challenge,
    type: 'register',
    rpId,
    expectedOrigin,
    label: labelStr,
    expiresAt: now + WEBAUTHN_CHALLENGE_TTL_MS,
  };
  entry.lastUsedAt = now;

  return {
    ok: true,
    sessionId: sid,
    isNewSession,
    options: {
      challenge,
      rp: { name: 'NEXUS OSINT', id: rpId },
      user: {
        id: entry.userHandle,
        name: 'nexus-analyst',
        displayName: 'NEXUS OSINT Analyst',
      },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -8 },
        { type: 'public-key', alg: -257 },
      ],
      excludeCredentials: entry.biometrics.map((b) => ({
        id: b.credentialId,
        type: 'public-key',
      })),
      authenticatorSelection: {
        authenticatorAttachment: 'platform',
        userVerification: 'required',
        residentKey: 'preferred',
      },
      timeout: 60000,
      attestation: 'none',
    },
  };
}

export function finishBiometricRegistration(
  req: Request,
  body: any
):
  | {
      ok: true;
      hasBiometric: true;
      biometricCount: number;
      credentials: BiometricCredentialSummary[];
    }
  | { ok: false; status: number; errorAr: string; errorEn: string } {
  pruneLockSessions();
  const sid = extractLockSessionId(req);
  const entry = sid ? lockSessionVault.get(sid) : undefined;
  if (!entry) {
    return {
      ok: false,
      status: 400,
      errorAr: 'انتهت جلسة تسجيل البصمة. أعد المحاولة.',
      errorEn: 'Biometric registration session expired. Please try again.',
    };
  }

  if (entry.isLocked) {
    return {
      ok: false,
      status: 423,
      errorAr: 'الشاشة مقفلة حالياً.',
      errorEn: 'Session is locked.',
    };
  }

  const pending = entry.pendingChallenge;
  entry.pendingChallenge = undefined;

  if (!pending || pending.type !== 'register' || Date.now() > pending.expiresAt) {
    return {
      ok: false,
      status: 400,
      errorAr: 'انتهت صلاحية تحدي التوثيق. يرجى إعادة المحاولة.',
      errorEn: 'Registration challenge expired or invalid.',
    };
  }

  const clientDataJSON = body?.clientDataJSON;
  const attestationObject = body?.attestationObject;
  const credentialIdRaw = body?.id;

  if (
    typeof clientDataJSON !== 'string' ||
    typeof attestationObject !== 'string' ||
    typeof credentialIdRaw !== 'string'
  ) {
    return {
      ok: false,
      status: 400,
      errorAr: 'بيانات استجابة WebAuthn غير مكتملة.',
      errorEn: 'Incomplete WebAuthn attestation payload.',
    };
  }

  try {
    parseAndValidateClientData({
      clientDataB64Url: clientDataJSON,
      expectedType: 'webauthn.create',
      expectedChallenge: pending.challenge,
      expectedOrigin: pending.expectedOrigin,
    });

    const parsedAtt = parseAttestationObject(attestationObject);

    if (!verifyRpIdHash(parsedAtt.rpIdHash, pending.rpId)) {
      throw new Error('RP ID hash mismatch');
    }
    if ((parsedAtt.flags & 0x01) === 0) {
      throw new Error('User Presence flag not set');
    }
    if ((parsedAtt.flags & 0x04) === 0) {
      throw new Error('User Verification (biometric) flag not set');
    }

    if (parsedAtt.credentialIdB64Url !== credentialIdRaw) {
      throw new Error('Credential ID mismatch');
    }

    if (entry.biometrics.some((b) => b.credentialId === parsedAtt.credentialIdB64Url)) {
      return {
        ok: false,
        status: 409,
        errorAr: 'هذا الجهاز أو البصمة مسجل بالفعل في هذه الجلسة.',
        errorEn: 'This biometric credential is already enrolled.',
      };
    }

    const customLabel =
      typeof body?.label === 'string' && body.label.trim()
        ? body.label.trim().slice(0, 64)
        : pending.label || 'Device Biometric';

    const now = Date.now();
    entry.biometrics.push({
      credentialId: parsedAtt.credentialIdB64Url,
      label: customLabel,
      alg: parsedAtt.alg,
      publicKeyJwk: parsedAtt.publicKeyJwk,
      signCount: parsedAtt.signCount,
      createdAt: now,
    });
    entry.updatedAt = now;
    entry.lastUsedAt = now;

    return {
      ok: true,
      hasBiometric: true,
      biometricCount: entry.biometrics.length,
      credentials: formatCredentialSummaries(entry),
    };
  } catch (err: any) {
    return {
      ok: false,
      status: 400,
      errorAr: `فشل التحقق من بيانات البصمة: ${err?.message || 'بيانات غير صالحة'}`,
      errorEn: `Biometric verification failed: ${err?.message || 'Invalid attestation'}`,
    };
  }
}

export function removeBiometricCredential(
  req: Request,
  credentialId: string
):
  | {
      ok: true;
      hasBiometric: boolean;
      biometricCount: number;
      credentials: BiometricCredentialSummary[];
      sessionDeleted: boolean;
    }
  | { ok: false; status: number; errorAr: string; errorEn: string } {
  pruneLockSessions();
  const sid = extractLockSessionId(req);
  const entry = sid ? lockSessionVault.get(sid) : undefined;
  if (!entry || !sid) {
    return {
      ok: true,
      hasBiometric: false,
      biometricCount: 0,
      credentials: [],
      sessionDeleted: true,
    };
  }

  if (entry.isLocked) {
    return {
      ok: false,
      status: 423,
      errorAr: 'لا يمكن إزالة البصمة أثناء قفل الشاشة.',
      errorEn: 'Cannot remove biometric credentials while screen is locked.',
    };
  }

  const next = entry.biometrics.filter((b) => b.credentialId !== credentialId);
  entry.biometrics = next;
  entry.updatedAt = Date.now();
  entry.lastUsedAt = Date.now();

  if (next.length === 0 && !entry.hash) {
    lockSessionVault.delete(sid);
    return {
      ok: true,
      hasBiometric: false,
      biometricCount: 0,
      credentials: [],
      sessionDeleted: true,
    };
  }

  return {
    ok: true,
    hasBiometric: next.length > 0,
    biometricCount: next.length,
    credentials: formatCredentialSummaries(entry),
    sessionDeleted: false,
  };
}

export function beginBiometricAuthentication(req: Request):
  | {
      ok: true;
      options: {
        challenge: string;
        rpId: string;
        allowCredentials: Array<{ id: string; type: 'public-key' }>;
        userVerification: 'required';
        timeout: number;
      };
    }
  | {
      ok: false;
      status: number;
      errorAr: string;
      errorEn: string;
      retryAfterMs?: number;
      failedAttempts?: number;
    } {
  pruneLockSessions();
  const sid = extractLockSessionId(req);
  const entry = sid ? lockSessionVault.get(sid) : undefined;

  if (!entry || entry.biometrics.length === 0) {
    return {
      ok: false,
      status: 400,
      errorAr: 'لا توجد بصمة مسجلة لهذه الجلسة.',
      errorEn: 'No biometric credential is enrolled for this session.',
    };
  }

  const cooldown = checkEntryCooldown(entry);
  if (cooldown > 0) {
    return {
      ok: false,
      status: 429,
      retryAfterMs: cooldown,
      failedAttempts: entry.failedAttempts,
      errorAr: `تم تعليق المحاولات مؤقتاً. انتظر ${Math.ceil(cooldown / 1000)} ثانية.`,
      errorEn: `Too many failed attempts. Wait ${Math.ceil(cooldown / 1000)}s.`,
    };
  }

  const now = Date.now();
  const { rpId, expectedOrigin } = resolveWebAuthnRpAndOrigin(req);
  const challenge = crypto.randomBytes(32).toString('base64url');
  entry.pendingChallenge = {
    challenge,
    type: 'authenticate',
    rpId,
    expectedOrigin,
    expiresAt: now + WEBAUTHN_CHALLENGE_TTL_MS,
  };
  entry.lastUsedAt = now;

  return {
    ok: true,
    options: {
      challenge,
      rpId,
      allowCredentials: entry.biometrics.map((b) => ({
        id: b.credentialId,
        type: 'public-key',
      })),
      userVerification: 'required',
      timeout: 60000,
    },
  };
}

export function finishBiometricAuthentication(
  req: Request,
  body: any
):
  | { ok: true; unlocked: true }
  | {
      ok: false;
      status: number;
      errorAr: string;
      errorEn: string;
      retryAfterMs?: number;
      failedAttempts?: number;
      remainingAttempts?: number;
    } {
  pruneLockSessions();
  const sid = extractLockSessionId(req);
  const entry = sid ? lockSessionVault.get(sid) : undefined;

  if (!entry || entry.biometrics.length === 0) {
    return {
      ok: false,
      status: 400,
      errorAr: 'لا توجد بصمة مسجلة لهذه الجلسة.',
      errorEn: 'No biometric credential enrolled for this session.',
    };
  }

  const cooldown = checkEntryCooldown(entry);
  if (cooldown > 0) {
    return {
      ok: false,
      status: 429,
      retryAfterMs: cooldown,
      failedAttempts: entry.failedAttempts,
      remainingAttempts: 0,
      errorAr: `تم تعليق المحاولات مؤقتاً. انتظر ${Math.ceil(cooldown / 1000)} ثانية.`,
      errorEn: `Too many failed attempts. Try again in ${Math.ceil(cooldown / 1000)}s.`,
    };
  }

  const pending = entry.pendingChallenge;
  entry.pendingChallenge = undefined;

  if (!pending || pending.type !== 'authenticate' || Date.now() > pending.expiresAt) {
    return {
      ok: false,
      status: 400,
      errorAr: 'انتهت صلاحية تحدي التحقق الحيوي. أعد المحاولة.',
      errorEn: 'Biometric authentication challenge expired. Please try again.',
    };
  }

  const credentialId = body?.credentialId;
  const clientDataJSON = body?.clientDataJSON;
  const authenticatorData = body?.authenticatorData;
  const signature = body?.signature;

  if (
    typeof credentialId !== 'string' ||
    typeof clientDataJSON !== 'string' ||
    typeof authenticatorData !== 'string' ||
    typeof signature !== 'string'
  ) {
    const failInfo = recordFailedAttempt(entry);
    return {
      ok: false,
      status: failInfo.retryAfterMs > 0 ? 429 : 400,
      retryAfterMs: failInfo.retryAfterMs,
      failedAttempts: failInfo.failedAttempts,
      remainingAttempts: failInfo.remainingAttempts,
      errorAr: 'بيانات التحقق الحيوي غير مكتملة.',
      errorEn: 'Incomplete biometric assertion response.',
    };
  }

  const cred = entry.biometrics.find((b) => b.credentialId === credentialId);
  if (!cred) {
    const failInfo = recordFailedAttempt(entry);
    return {
      ok: false,
      status: failInfo.retryAfterMs > 0 ? 429 : 401,
      retryAfterMs: failInfo.retryAfterMs,
      failedAttempts: failInfo.failedAttempts,
      remainingAttempts: failInfo.remainingAttempts,
      errorAr: 'المفتاح الحيوي غير مطابق لهذه الجلسة.',
      errorEn: 'Biometric credential does not match this session.',
    };
  }

  try {
    const { clientDataBuf } = parseAndValidateClientData({
      clientDataB64Url: clientDataJSON,
      expectedType: 'webauthn.get',
      expectedChallenge: pending.challenge,
      expectedOrigin: pending.expectedOrigin,
    });

    const authDataBuf = Buffer.from(authenticatorData, 'base64url');
    const parsedAuth = parseAuthenticatorData(authDataBuf);

    if (!verifyRpIdHash(parsedAuth.rpIdHash, pending.rpId)) {
      throw new Error('RP ID hash mismatch');
    }
    if (!parsedAuth.userPresent || !parsedAuth.userVerified) {
      throw new Error('Biometric user verification required');
    }

    if (cred.signCount > 0 && parsedAuth.signCount > 0 && parsedAuth.signCount <= cred.signCount) {
      throw new Error('Cloned authenticator counter detected');
    }

    const sigBuf = Buffer.from(signature, 'base64url');
    const validSig = verifyWebAuthnSignature({
      alg: cred.alg,
      publicKeyJwk: cred.publicKeyJwk,
      authenticatorDataBuf: authDataBuf,
      clientDataBuf,
      signatureBuf: sigBuf,
    });

    if (!validSig) {
      throw new Error('Cryptographic signature verification failed');
    }

    if (parsedAuth.signCount > cred.signCount) {
      cred.signCount = parsedAuth.signCount;
    }
    const now = Date.now();
    cred.lastUsedAt = now;
    entry.failedAttempts = 0;
    entry.lockedUntil = 0;
    entry.isLocked = false;
    entry.lastUsedAt = now;

    return { ok: true, unlocked: true };
  } catch (err: any) {
    const failInfo = recordFailedAttempt(entry);
    return {
      ok: false,
      status: failInfo.retryAfterMs > 0 ? 429 : 401,
      retryAfterMs: failInfo.retryAfterMs,
      failedAttempts: failInfo.failedAttempts,
      remainingAttempts: failInfo.remainingAttempts,
      errorAr:
        failInfo.retryAfterMs > 0
          ? `فشل التحقق الحيوي عدة مرات. يرجى الانتظار ${Math.ceil(failInfo.retryAfterMs / 1000)} ثانية.`
          : `فشل التحقق الحيوي (${err?.message || 'توقيع غير صالح'}).`,
      errorEn:
        failInfo.retryAfterMs > 0
          ? `Too many failed biometric attempts. Wait ${Math.ceil(failInfo.retryAfterMs / 1000)}s.`
          : `Biometric verification failed (${err?.message || 'Invalid assertion'}).`,
    };
  }
}
