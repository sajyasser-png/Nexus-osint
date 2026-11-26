import React, { useEffect, useRef, useState } from 'react';
import {
  Lock,
  Unlock,
  ShieldCheck,
  Eye,
  EyeOff,
  AlertTriangle,
  Clock,
  RefreshCw,
  Fingerprint,
} from 'lucide-react';
import { genai } from '../services/geminiService';
import { audioEngine } from '../services/audioEngine';
import {
  BiometricSupportStatus,
  detectBiometricSupport,
  verifyBiometricPasskeyUnlock,
} from '../services/biometricAuth';

interface AutoLockOverlayProps {
  isLocked: boolean;
  lockReason: 'idle' | 'manual';
  lockedAt: string;
  requirePassword: boolean;
  biometricEnabled?: boolean;
  timeoutMinutes: number;
  lang: 'ar' | 'en';
  onUnlock: () => void;
}

export const AutoLockOverlay: React.FC<AutoLockOverlayProps> = ({
  isLocked,
  lockReason,
  lockedAt,
  requirePassword,
  biometricEnabled = false,
  timeoutMinutes,
  lang,
  onUnlock,
}) => {
  const isAr = lang === 'ar';
  const [statusLoading, setStatusLoading] = useState<boolean>(true);
  const [serverHasPassword, setServerHasPassword] = useState<boolean>(false);
  const [serverHasBiometric, setServerHasBiometric] = useState<boolean>(false);
  const [biometricSupport, setBiometricSupport] = useState<BiometricSupportStatus | null>(null);
  const [biometricBusy, setBiometricBusy] = useState<boolean>(false);
  const [passwordInput, setPasswordInput] = useState<string>('');
  const [showPassword, setShowPassword] = useState<boolean>(false);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [cooldownSec, setCooldownSec] = useState<number>(0);

  const inputRef = useRef<HTMLInputElement | null>(null);
  const buttonRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (!isLocked) return;

    let cancelled = false;
    setPasswordInput('');
    setShowPassword(false);
    setErrorMsg(null);
    setBiometricBusy(false);
    setStatusLoading(true);

    Promise.all([genai.getLockStatus(), detectBiometricSupport()])
      .then(([status, support]) => {
        if (cancelled) return;
        setServerHasPassword(status.hasPassword);
        setServerHasBiometric(status.hasBiometric);
        setBiometricSupport(support);
        if (status.retryAfterMs > 0) {
          setCooldownSec(Math.ceil(status.retryAfterMs / 1000));
        } else {
          setCooldownSec(0);
        }
      })
      .finally(() => {
        if (!cancelled) {
          setStatusLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [isLocked]);

  useEffect(() => {
    if (!isLocked || statusLoading) return;
    const timer = setTimeout(() => {
      if (biometricEnabled && serverHasBiometric && biometricSupport?.platformAvailable) {
        buttonRef.current?.focus();
      } else if (requirePassword && serverHasPassword) {
        inputRef.current?.focus();
      } else {
        buttonRef.current?.focus();
      }
    }, 40);
    return () => clearTimeout(timer);
  }, [
    isLocked,
    statusLoading,
    requirePassword,
    serverHasPassword,
    biometricEnabled,
    serverHasBiometric,
    biometricSupport,
  ]);

  useEffect(() => {
    if (!isLocked || cooldownSec <= 0) return;
    const interval = setInterval(() => {
      setCooldownSec((prev) => {
        if (prev <= 1) {
          setErrorMsg(null);
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => clearInterval(interval);
  }, [isLocked, cooldownSec]);

  if (!isLocked) return null;

  const formattedLockTime = (() => {
    try {
      const dt = new Date(lockedAt);
      return dt.toLocaleTimeString(isAr ? 'ar-SA' : 'en-US', {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      });
    } catch {
      return '';
    }
  })();

  const needsPasswordForm = requirePassword && serverHasPassword;
  const canUseBiometricUnlock =
    biometricEnabled && serverHasBiometric && Boolean(biometricSupport?.platformAvailable);
  const biometricConfiguredButUnavailable =
    biometricEnabled && serverHasBiometric && Boolean(biometricSupport && !biometricSupport.platformAvailable);
  const requiresAnyChallenge = needsPasswordForm || (biometricEnabled && serverHasBiometric);

  const handleBiometricUnlock = async () => {
    if (biometricBusy || submitting || cooldownSec > 0) return;
    setBiometricBusy(true);
    setErrorMsg(null);

    try {
      const res = await verifyBiometricPasskeyUnlock();
      if (res.unlocked) {
        audioEngine.playTacticalCue('start');
        onUnlock();
      }
    } catch (err: any) {
      audioEngine.playTacticalCue('alert');
      if (err?.retryAfterMs > 0) {
        setCooldownSec(Math.ceil(err.retryAfterMs / 1000));
      }
      setErrorMsg(
        isAr
          ? err?.message || 'تعذر التحقق بالبصمة أو التعرف على الوجه.'
          : err?.errorEn || err?.message || 'Biometric unlock failed.'
      );
    } finally {
      setBiometricBusy(false);
    }
  };

  const handlePasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting || biometricBusy || cooldownSec > 0) return;

    if (!passwordInput) {
      setErrorMsg(
        isAr ? 'يرجى إدخال كلمة مرور فك القفل.' : 'Please enter your unlock password.'
      );
      inputRef.current?.focus();
      return;
    }

    setSubmitting(true);
    setErrorMsg(null);

    try {
      const res = await genai.unlockScreen(passwordInput);
      if (res.unlocked) {
        audioEngine.playTacticalCue('start');
        setPasswordInput('');
        onUnlock();
      }
    } catch (err: any) {
      audioEngine.playTacticalCue('alert');
      if (err?.retryAfterMs > 0) {
        setCooldownSec(Math.ceil(err.retryAfterMs / 1000));
      }
      setErrorMsg(
        isAr
          ? err?.message || 'كلمة المرور غير صحيحة.'
          : err?.errorEn || err?.message || 'Incorrect password.'
      );
      setPasswordInput('');
      setTimeout(() => inputRef.current?.focus(), 30);
    } finally {
      setSubmitting(false);
    }
  };

  const handleQuickUnlock = () => {
    audioEngine.playTacticalCue('start');
    onUnlock();
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="nexus-lock-title"
      dir={isAr ? 'rtl' : 'ltr'}
      className="fixed inset-0 z-[120] bg-slate-950 text-slate-100 flex items-center justify-center p-4 sm:p-6 select-none"
    >
      {/* Subtle privacy pattern backdrop */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 opacity-35"
        style={{
          backgroundImage: 'radial-gradient(var(--ui-grid-dot) 1px, transparent 1px)',
          backgroundSize: '24px 24px',
        }}
      />

      <div className="relative w-full max-w-md bg-slate-900 border border-slate-800 rounded-2xl p-6 sm:p-7 shadow-2xl space-y-5">
        {/* Shield & Brand Header */}
        <div className="flex flex-col items-center text-center space-y-3">
          <div className="w-14 h-14 rounded-2xl bg-accent-500/12 border border-accent-500/35 flex items-center justify-center text-accent-400">
            <Lock className="w-7 h-7" />
          </div>

          <div className="space-y-1">
            <div className="text-[11px] font-['Chakra_Petch',sans-serif] tracking-widest uppercase text-accent-400 font-semibold">
              NEXUS OSINT · PRIVACY SHIELD
            </div>
            <h1 id="nexus-lock-title" className="text-lg font-bold text-slate-100">
              {isAr ? 'تم قفل الجلسة لحماية الخصوصية' : 'Session Locked for Privacy'}
            </h1>
            <p className="text-xs text-slate-400 leading-relaxed">
              {lockReason === 'idle'
                ? isAr
                  ? `أُغلقت الشاشة تلقائياً بعد ${timeoutMinutes} دقيقة من الخمول لحماية بيانات التحقيق.`
                  : `Screen auto-locked after ${timeoutMinutes}m of inactivity to protect workspace data.`
                : isAr
                ? 'تم قفل مساحة العمل يدوياً لحماية البيانات الحساسة في البيئة المحيطة.'
                : 'Workspace manually locked to shield sensitive OSINT data from nearby viewers.'}
            </p>
          </div>

          {formattedLockTime && (
            <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-950/80 border border-slate-800 text-[11px] font-mono text-slate-400">
              <Clock className="w-3 h-3 text-accent-400" />
              <span>
                {isAr ? 'وقت القفل:' : 'Locked at:'} {formattedLockTime}
              </span>
            </div>
          )}
        </div>

        {/* Status / Unlock Body */}
        {statusLoading ? (
          <div className="py-5 flex items-center justify-center gap-2 text-xs text-slate-400">
            <RefreshCw className="w-4 h-4 animate-spin text-accent-400" />
            <span>{isAr ? 'جاري التحقق من حالة الأمان...' : 'Checking security lock state...'}</span>
          </div>
        ) : requiresAnyChallenge ? (
          <div className="space-y-4">
            {/* Biometric Unlock Action */}
            {canUseBiometricUnlock && (
              <button
                ref={buttonRef}
                type="button"
                disabled={biometricBusy || submitting || cooldownSec > 0}
                onClick={handleBiometricUnlock}
                className="w-full h-12 rounded-xl bg-accent-500/15 hover:bg-accent-500/25 disabled:opacity-50 disabled:cursor-not-allowed border border-accent-500/45 text-accent-300 font-semibold text-sm inline-flex items-center justify-center gap-2.5 transition-colors cursor-pointer"
              >
                {biometricBusy ? (
                  <RefreshCw className="w-5 h-5 animate-spin text-accent-400" />
                ) : (
                  <Fingerprint className="w-5 h-5 text-accent-400" />
                )}
                <span>
                  {biometricBusy
                    ? isAr
                      ? 'بانتظار التحقق بالبصمة / Face ID...'
                      : 'Waiting for Biometric Verification...'
                    : isAr
                    ? 'فتح القفل بالبصمة أو Face ID'
                    : 'Unlock with Fingerprint / Face ID'}
                </span>
              </button>
            )}

            {biometricConfiguredButUnavailable && (
              <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-300 text-[11px] flex items-start gap-2 leading-relaxed">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
                <span>
                  {isAr
                    ? biometricSupport?.reasonAr || 'التحقق الحيوي غير متاح في هذه النافذة.'
                    : biometricSupport?.reasonEn || 'Biometric authenticator unavailable in this context.'}
                </span>
              </div>
            )}

            {canUseBiometricUnlock && needsPasswordForm && (
              <div className="flex items-center gap-3 text-[11px] text-slate-500">
                <div className="h-px flex-1 bg-slate-800" />
                <span>{isAr ? 'أو باستخدام كلمة المرور' : 'or with password'}</span>
                <div className="h-px flex-1 bg-slate-800" />
              </div>
            )}

            {/* Shared Error Alert for Biometric & Password */}
            {errorMsg && (
              <div
                role="alert"
                className="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs flex items-start gap-2"
              >
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" />
                <div className="space-y-0.5">
                  <div>{errorMsg}</div>
                  {cooldownSec > 0 && (
                    <div className="font-mono text-[11px] opacity-90">
                      {isAr
                        ? `الوقت المتبقي: ${cooldownSec} ثانية`
                        : `Retry in: ${cooldownSec}s`}
                    </div>
                  )}
                </div>
              </div>
            )}

            {needsPasswordForm && (
              <form onSubmit={handlePasswordSubmit} className="space-y-3.5">
                <div className="space-y-1.5">
                  <label
                    htmlFor="nexus-unlock-password"
                    className="block text-xs font-medium text-slate-300"
                  >
                    {isAr ? 'كلمة مرور استئناف الجلسة' : 'Session Unlock Password'}
                  </label>
                  <div className="relative">
                    <input
                      id="nexus-unlock-password"
                      ref={inputRef}
                      type={showPassword ? 'text' : 'password'}
                      value={passwordInput}
                      onChange={(e) => {
                        setPasswordInput(e.target.value);
                        if (errorMsg && cooldownSec <= 0) setErrorMsg(null);
                      }}
                      disabled={submitting || biometricBusy || cooldownSec > 0}
                      autoComplete="current-password"
                      placeholder={isAr ? 'أدخل كلمة المرور...' : 'Enter password...'}
                      className="w-full h-11 px-3.5 pe-10 rounded-xl bg-slate-950 border border-slate-800 focus:border-accent-500 focus:outline-none text-sm text-slate-100 placeholder:text-slate-500 disabled:opacity-60"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      className="absolute inset-y-0 end-0 px-3 flex items-center text-slate-400 hover:text-slate-200 cursor-pointer"
                      title={
                        showPassword
                          ? isAr
                            ? 'إخفاء كلمة المرور'
                            : 'Hide password'
                          : isAr
                          ? 'إظهار كلمة المرور'
                          : 'Show password'
                      }
                    >
                      {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                <button
                  type="submit"
                  disabled={submitting || biometricBusy || cooldownSec > 0}
                  className="w-full h-11 rounded-xl bg-accent-500 hover:bg-accent-400 disabled:opacity-50 disabled:cursor-not-allowed text-[var(--ui-accent-fg)] font-semibold text-sm inline-flex items-center justify-center gap-2 transition-colors cursor-pointer"
                >
                  {submitting ? (
                    <RefreshCw className="w-4 h-4 animate-spin" />
                  ) : (
                    <Unlock className="w-4 h-4" />
                  )}
                  <span>
                    {cooldownSec > 0
                      ? isAr
                        ? `محظور مؤقتاً (${cooldownSec}ث)`
                        : `Locked (${cooldownSec}s)`
                      : submitting
                      ? isAr
                        ? 'جاري التحقق...'
                        : 'Verifying...'
                      : isAr
                      ? 'فك القفل واستئناف الجلسة'
                      : 'Unlock Session'}
                  </span>
                </button>
              </form>
            )}
          </div>
        ) : (
          <div className="space-y-3.5">
            {(requirePassword && !serverHasPassword) || (biometricEnabled && !serverHasBiometric) ? (
              <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-300 text-[11px] flex items-start gap-2 leading-relaxed">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
                <span>
                  {isAr
                    ? 'لم تُسجَّل كلمة مرور أو بصمة نشطة لهذه الجلسة (أو أُعيد تشغيل الخادم). يمكنك الاستئناف الآن ثم ضبط الحماية من الإعدادات المتقدمة.'
                    : 'No active password or biometric passkey is stored on this server session. Resume now and configure security in Advanced Settings.'}
                </span>
              </div>
            ) : null}

            <button
              ref={buttonRef}
              type="button"
              onClick={handleQuickUnlock}
              className="w-full h-11 rounded-xl bg-accent-500 hover:bg-accent-400 text-[var(--ui-accent-fg)] font-semibold text-sm inline-flex items-center justify-center gap-2 transition-colors cursor-pointer"
            >
              <Unlock className="w-4 h-4" />
              <span>{isAr ? 'استئناف الجلسة الآن' : 'Resume Session'}</span>
            </button>
          </div>
        )}

        <div className="pt-3 border-t border-slate-800/80 flex items-center justify-center gap-1.5 text-[11px] text-slate-500">
          <ShieldCheck className="w-3.5 h-3.5 text-accent-400" />
          <span>
            {isAr
              ? 'جميع بيانات التحقيق مخفية ومحمية أثناء القفل'
              : 'All intelligence workspaces hidden while locked'}
          </span>
        </div>
      </div>
    </div>
  );
};
