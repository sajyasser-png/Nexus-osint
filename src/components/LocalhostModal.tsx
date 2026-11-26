import React, { useState } from 'react';
import {
  X,
  Laptop,
  ShieldCheck,
  ShieldAlert,
  FolderPlus,
  Trash2,
  RefreshCw,
  Terminal,
  Copy,
  Check,
  Lock,
  Unlock,
  FileWarning,
  CheckCircle2,
  XCircle,
} from 'lucide-react';
import type { LocalRuntimeStatus } from '../types/osint';
import { genai } from '../services/geminiService';

interface LocalhostModalProps {
  isOpen: boolean;
  onClose: () => void;
  localStatus: LocalRuntimeStatus | null;
  onRefreshStatus: () => Promise<void> | void;
  lang: 'ar' | 'en';
}

const ENV_TEMPLATE = `PORT=3000
HOST=127.0.0.1
APP_URL="http://localhost:3000"
GEMINI_API_KEY="YOUR_GEMINI_API_KEY"
NEXUS_ENABLE_LOCAL_DEVICE_TOOLS="auto"
NEXUS_LOCAL_AGENT_WORKSPACE=""
`;

export const LocalhostModal: React.FC<LocalhostModalProps> = ({
  isOpen,
  onClose,
  localStatus,
  onRefreshStatus,
  lang,
}) => {
  const isAr = lang === 'ar';
  const [newRootPath, setNewRootPath] = useState('');
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  if (!isOpen) return null;

  const isLocal = Boolean(localStatus?.isLocalhost);

  const handleCopy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(id);
      setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      // Ignore clipboard failure
    }
  };

  const handleAddRoot = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newRootPath.trim();
    if (!trimmed || !isLocal) return;
    setActionError(null);
    setBusyAction('add-root');
    try {
      await genai.addLocalRoot(trimmed);
      setNewRootPath('');
      await onRefreshStatus();
    } catch (err: any) {
      setActionError(err?.message || (isAr ? 'تعذر إضافة المجلد.' : 'Failed to add folder.'));
    } finally {
      setBusyAction(null);
    }
  };

  const handleRemoveRoot = async (rootPath: string) => {
    if (!isLocal) return;
    setActionError(null);
    setBusyAction(`rm:${rootPath}`);
    try {
      await genai.removeLocalRoot(rootPath);
      await onRefreshStatus();
    } catch (err: any) {
      setActionError(err?.message || (isAr ? 'تعذر إزالة المجلد.' : 'Failed to remove folder.'));
    } finally {
      setBusyAction(null);
    }
  };

  const handleClearAudit = async () => {
    if (!isLocal) return;
    setActionError(null);
    setBusyAction('clear-audit');
    try {
      await genai.clearLocalAuditLog();
      await onRefreshStatus();
    } catch (err: any) {
      setActionError(err?.message || (isAr ? 'تعذر مسح السجل.' : 'Failed to clear log.'));
    } finally {
      setBusyAction(null);
    }
  };

  const handleRefresh = async () => {
    setBusyAction('refresh');
    try {
      await onRefreshStatus();
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-xs flex items-center justify-center p-3 sm:p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-3xl max-h-[88dvh] bg-slate-900 border border-slate-800 rounded-xl shadow-2xl flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between gap-2 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <div
              className={`w-8 h-8 rounded-lg border flex items-center justify-center shrink-0 ${
                isLocal
                  ? 'bg-emerald-500/15 border-emerald-500/35 text-emerald-400'
                  : 'bg-slate-800/80 border-slate-700 text-amber-400'
              }`}
            >
              <Laptop className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-slate-100 truncate">
                {isAr ? 'التشغيل المحلي (Localhost) وصلاحيات الجهاز' : 'Localhost Runtime & Per-Task Device Permissions'}
              </h2>
              <p className="text-[11px] text-slate-400 truncate">
                {isAr
                  ? 'كل مهمة أو تعديل فعلي على جهازك يتطلب موافقتك الصريحة قبل التنفيذ'
                  : 'Every local task or device modification requires explicit per-task approval'}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={handleRefresh}
              disabled={busyAction === 'refresh'}
              className="h-7 px-2.5 rounded-lg border border-slate-800 bg-slate-950 hover:bg-slate-800 text-xs text-slate-300 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0 disabled:opacity-50"
            >
              <RefreshCw className={`w-3 h-3 ${busyAction === 'refresh' ? 'animate-spin' : ''}`} />
              <span>{isAr ? 'تحديث' : 'Refresh'}</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              className="w-7 h-7 rounded-lg flex items-center justify-center text-slate-400 hover:text-slate-100 hover:bg-slate-800 cursor-pointer shrink-0"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 overflow-y-auto p-4 space-y-4 text-xs">
          {/* Runtime Environment Status Card */}
          <div
            className={`rounded-xl border p-3.5 space-y-2.5 ${
              isLocal
                ? 'border-emerald-500/35 bg-emerald-500/10'
                : 'border-amber-500/35 bg-amber-500/10'
            }`}
          >
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <div className="flex items-center gap-2 font-semibold text-slate-100">
                {isLocal ? (
                  <Unlock className="w-4 h-4 text-emerald-400 shrink-0" />
                ) : (
                  <Lock className="w-4 h-4 text-amber-400 shrink-0" />
                )}
                <span>
                  {isLocal
                    ? isAr
                      ? 'وضع Localhost نشط — حارس الأذونات يحمي جهازك'
                      : 'Localhost Active — Per-Task Permission Guard Enabled'
                    : isAr
                    ? 'وضع التشغيل السحابي البعيد — أدوات الجهاز محجوبة تلقائياً'
                    : 'Remote Cloud Mode — Local Device Tools Blocked'}
                </span>
              </div>
              <span
                className={`text-[11px] font-mono tabular-nums ${
                  isLocal ? 'text-emerald-300' : 'text-amber-300'
                }`}
                dir="ltr"
              >
                {localStatus ? `PORT :${localStatus.port}` : 'CHECKING...'}
              </span>
            </div>

            {localStatus?.reason && (
              <p className="text-[11px] text-slate-300 leading-relaxed">{localStatus.reason}</p>
            )}

            {localStatus && (
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1 font-mono text-[11px] tabular-nums">
                <div className="bg-slate-950/70 border border-slate-800/80 rounded-lg px-2.5 py-1.5">
                  <div className="text-[10px] text-slate-500">{isAr ? 'النظام والمستخدم' : 'OS / User'}</div>
                  <div className="text-slate-200 truncate" dir="ltr">
                    {localStatus.osDistro || `${localStatus.platform} (${localStatus.arch})`}
                  </div>
                  {isLocal && (
                    <div
                      className={`text-[10px] truncate ${
                        localStatus.isRoot ? 'text-amber-300' : 'text-slate-400'
                      }`}
                      dir="ltr"
                    >
                      {localStatus.osUser || 'user'}
                      {localStatus.isRoot ? ' (UID 0 · ROOT)' : ''}
                    </div>
                  )}
                </div>
                <div className="bg-slate-950/70 border border-slate-800/80 rounded-lg px-2.5 py-1.5">
                  <div className="text-[10px] text-slate-500">Node.js</div>
                  <div className="text-slate-200 truncate" dir="ltr">
                    {localStatus.nodeVersion}
                  </div>
                </div>
                <div className="bg-slate-950/70 border border-slate-800/80 rounded-lg px-2.5 py-1.5">
                  <div className="text-[10px] text-slate-500">{isAr ? 'المضيف' : 'Host'}</div>
                  <div className="text-slate-200 truncate" dir="ltr">
                    {localStatus.hostHeader || 'localhost'}
                  </div>
                </div>
                <div className="bg-slate-950/70 border border-slate-800/80 rounded-lg px-2.5 py-1.5">
                  <div className="text-[10px] text-slate-500">{isAr ? 'مفتاح .env' : '.env Key'}</div>
                  <div className={localStatus.envConfigured ? 'text-emerald-400' : 'text-amber-400'}>
                    {localStatus.envConfigured
                      ? isAr
                        ? 'مُهيّأ'
                        : 'Configured'
                      : isAr
                      ? 'يحتاج GEMINI_API_KEY'
                      : 'Needs Key'}
                  </div>
                </div>
              </div>
            )}
          </div>

          {actionError && (
            <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-rose-300 flex items-center gap-2">
              <FileWarning className="w-4 h-4 shrink-0" />
              <span>{actionError}</span>
            </div>
          )}

          {/* Authorized Roots Management (Localhost Only) */}
          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3.5 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-slate-200">
                <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>
                  {isAr ? 'المجلدات المصرح للوكيل بالوصول إليها (بعد موافقتك لكل عملية)' : 'Authorized Local Directories'}
                </span>
              </div>
              {localStatus && (
                <span className="text-[11px] font-mono text-slate-500 tabular-nums">
                  {localStatus.authorizedRoots.length}
                </span>
              )}
            </div>

            {isLocal && localStatus ? (
              <>
                <div className="space-y-1.5">
                  {localStatus.authorizedRoots.map((rootPath) => {
                    const isDefault = rootPath === localStatus.defaultWorkspace;
                    return (
                      <div
                        key={rootPath}
                        className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-900/70 px-2.5 py-1.5"
                      >
                        <div className="min-w-0 flex items-center gap-2">
                          <span className="font-mono text-[11px] text-slate-200 truncate" dir="ltr">
                            {rootPath}
                          </span>
                          {isDefault && (
                            <span className="text-[10px] font-mono text-emerald-400 shrink-0">
                              {isAr ? '(الافتراضي)' : '(Default)'}
                            </span>
                          )}
                        </div>
                        {!isDefault && (
                          <button
                            type="button"
                            onClick={() => handleRemoveRoot(rootPath)}
                            disabled={busyAction === `rm:${rootPath}`}
                            className="h-6 px-2 rounded text-[11px] text-rose-400 hover:bg-rose-500/10 inline-flex items-center gap-1 cursor-pointer shrink-0"
                            title={isAr ? 'إزالة المجلد' : 'Remove directory'}
                          >
                            <Trash2 className="w-3 h-3" />
                            <span>{isAr ? 'إزالة' : 'Remove'}</span>
                          </button>
                        )}
                      </div>
                    );
                  })}
                </div>

                <form onSubmit={handleAddRoot} className="flex items-center gap-2 pt-1">
                  <input
                    type="text"
                    value={newRootPath}
                    onChange={(e) => setNewRootPath(e.target.value)}
                    dir="ltr"
                    placeholder={
                      isAr
                        ? 'أدخل مسار مجلد إضافي مثل D:\\Cases أو ~/Projects'
                        : 'Add an extra allowed directory path e.g. ~/Projects'
                    }
                    className="flex-1 min-w-0 h-8 px-2.5 rounded-lg bg-slate-900 border border-slate-800 focus:border-emerald-500/50 focus:outline-none font-mono text-[11px] text-slate-200 placeholder:text-slate-500"
                  />
                  <button
                    type="submit"
                    disabled={!newRootPath.trim() || busyAction === 'add-root'}
                    className="h-8 px-3 rounded-lg bg-accent-500 hover:bg-accent-400 text-[var(--ui-accent-fg)] font-medium inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-40 shrink-0 whitespace-nowrap"
                  >
                    <FolderPlus className="w-3.5 h-3.5" />
                    <span>{isAr ? 'تصريح مجلد' : 'Allow Folder'}</span>
                  </button>
                </form>
              </>
            ) : (
              <div className="text-[11px] text-slate-400 leading-relaxed">
                {isAr
                  ? 'قائمة المجلدات وتنفيذ المهام على الجهاز تتفعل تلقائياً بمجرد تشغيل المشروع محلياً وفتحه على http://localhost:3000.'
                  : 'Authorized local folders and device tasks activate automatically once you run this project locally at http://localhost:3000.'}
              </div>
            )}
          </div>

          {/* Local Setup & Launch Commands Kit */}
          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3.5 space-y-3">
            <div className="flex items-center gap-2 font-semibold text-slate-200">
              <Terminal className="w-4 h-4 text-cyan-400 shrink-0" />
              <span>{isAr ? 'دليل التشغيل المحلي الكامل على جهازك' : 'Complete Localhost Launch Kit'}</span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {[
                { id: 'all', label: 'تثبيت وتشغيل تلقائي (Ubuntu/Kali/Arch/Fedora/Alpine/macOS/WSL)', cmd: 'bash scripts/setup-all.sh --start' },
                { id: 'winps', label: 'Windows PowerShell (تثبيت تلقائي + تشغيل)', cmd: 'powershell -ExecutionPolicy Bypass -File scripts\\setup-windows.ps1' },
                { id: 'ubuntu', label: 'Ubuntu / Debian Root (مع NVM + Node 22/24)', cmd: 'bash ubuntu-root-setup.sh' },
                { id: 'termux', label: 'Termux Android (pkg nodejs-lts + الأدوات)', cmd: 'bash scripts/termux-setup.sh' },
                { id: 'docker', label: 'Docker / Podman / OrbStack', cmd: 'docker compose up --build' },
                { id: 'npm', label: 'تشغيل مباشر لأي بيئة (Node جاهز)', cmd: 'npm run local' },
              ].map((item) => (
                <div
                  key={item.id}
                  className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5 flex flex-col justify-between gap-1.5"
                >
                  <div className="text-[10px] text-slate-400">{item.label}</div>
                  <div className="flex items-center justify-between gap-2">
                    <code className="font-mono text-[11px] text-emerald-300 truncate" dir="ltr">
                      {item.cmd}
                    </code>
                    <button
                      type="button"
                      onClick={() => handleCopy(item.id, item.cmd)}
                      className="text-slate-400 hover:text-slate-100 cursor-pointer shrink-0"
                      title={isAr ? 'نسخ' : 'Copy'}
                    >
                      {copiedKey === item.id ? (
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  </div>
                </div>
              ))}
            </div>

            <div className="rounded-lg border border-slate-800/90 bg-slate-900/50 px-2.5 py-2 space-y-1 text-[11px] text-slate-400">
              <div className="text-slate-300 font-medium">
                {isAr
                  ? 'عند التشغيل على سيرفر أوبونتو (Ubuntu Root / VPS) عبر SSH مع إبقاء بوابة الأذونات فعّالة:'
                  : 'For remote Ubuntu Root VPS via SSH (keeps localhost permission gate active):'}
              </div>
              <div className="flex items-center justify-between gap-2">
                <code className="font-mono text-[11px] text-cyan-300 truncate" dir="ltr">
                  ssh -N -L 3000:127.0.0.1:3000 root@YOUR_UBUNTU_IP
                </code>
                <button
                  type="button"
                  onClick={() => handleCopy('ssh', 'ssh -N -L 3000:127.0.0.1:3000 root@YOUR_UBUNTU_IP')}
                  className="text-slate-400 hover:text-slate-100 cursor-pointer shrink-0"
                  title={isAr ? 'نسخ' : 'Copy'}
                >
                  {copiedKey === 'ssh' ? (
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" />
                  )}
                </button>
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] text-slate-400">
                  {isAr ? 'نموذج ملف البيئة المحلي (.env):' : 'Local Environment Template (.env):'}
                </span>
                <button
                  type="button"
                  onClick={() => handleCopy('env', ENV_TEMPLATE)}
                  className="h-6 px-2 rounded border border-slate-800 bg-slate-900 hover:bg-slate-800 text-[11px] text-slate-300 inline-flex items-center gap-1 cursor-pointer"
                >
                  {copiedKey === 'env' ? (
                    <Check className="w-3 h-3 text-emerald-400" />
                  ) : (
                    <Copy className="w-3 h-3" />
                  )}
                  <span>{copiedKey === 'env' ? (isAr ? 'تم النسخ' : 'Copied') : isAr ? 'نسخ .env' : 'Copy .env'}</span>
                </button>
              </div>
              <pre
                className="p-2.5 rounded-lg bg-slate-900 border border-slate-800 font-mono text-[11px] text-slate-300 overflow-x-auto leading-relaxed"
                dir="ltr"
              >
                {ENV_TEMPLATE}
              </pre>
            </div>
          </div>

          {/* Per-Task Permission Audit Log */}
          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3.5 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-slate-200">
                <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0" />
                <span>{isAr ? 'سجل تدقيق الأذونات والمهام على الجهاز' : 'Per-Task Device Audit Log'}</span>
              </div>
              {isLocal && localStatus && localStatus.auditLog.length > 0 && (
                <button
                  type="button"
                  onClick={handleClearAudit}
                  disabled={busyAction === 'clear-audit'}
                  className="h-6 px-2 rounded border border-slate-800 hover:border-rose-500/40 text-[11px] text-slate-400 hover:text-rose-300 cursor-pointer"
                >
                  {isAr ? 'مسح السجل' : 'Clear Log'}
                </button>
              )}
            </div>

            {!isLocal || !localStatus || localStatus.auditLog.length === 0 ? (
              <div className="text-[11px] text-slate-500 py-2">
                {isLocal
                  ? isAr
                    ? 'لم تُسجّل أي عمليات على الجهاز في هذه الجلسة بعد.'
                    : 'No local device actions recorded in this session yet.'
                  : isAr
                  ? 'السجل يعرض عند الاتصال عبر localhost.'
                  : 'Audit log is populated when connected on localhost.'}
              </div>
            ) : (
              <div className="space-y-1.5 max-h-56 overflow-y-auto">
                {localStatus.auditLog.map((entry) => {
                  const approved = entry.decision === 'approved';
                  return (
                    <div
                      key={entry.id}
                      className="rounded-lg border border-slate-800/90 bg-slate-900/60 px-2.5 py-2 flex items-start justify-between gap-2 text-[11px]"
                    >
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          {approved ? (
                            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                          ) : (
                            <XCircle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                          )}
                          <span className="font-mono font-semibold text-slate-200">{entry.actionType}</span>
                          <span
                            className={`font-mono text-[10px] ${
                              approved ? 'text-emerald-400' : 'text-rose-400'
                            }`}
                          >
                            [{entry.decision.toUpperCase()}]
                          </span>
                          <span className="text-slate-400">{entry.summary}</span>
                        </div>
                        <div className="font-mono text-[10px] text-slate-500 truncate" dir="ltr">
                          {entry.target}
                        </div>
                      </div>
                      <span className="text-[10px] font-mono text-slate-500 tabular-nums shrink-0">
                        {new Date(entry.timestamp).toLocaleTimeString([], {
                          hour: '2-digit',
                          minute: '2-digit',
                          second: '2-digit',
                        })}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
