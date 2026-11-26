import React, { useState, useEffect, useRef } from 'react';
import {
  Cpu,
  Check,
  Search,
  RefreshCw,
  X,
  Zap,
  KeyRound,
  Eye,
  EyeOff,
  Trash2,
  ShieldCheck,
  AlertCircle,
  Loader2,
} from 'lucide-react';
import { GeminiModelInfo, ModelsSyncMeta } from '../types/osint';
import { genai, GeminiKeyStatus } from '../services/geminiService';

interface EngineSelectorModalProps {
  isOpen: boolean;
  onClose: () => void;
  models: GeminiModelInfo[];
  selectedModel: string;
  onSelectModel: (modelId: string) => void;
  onRefreshModels: () => Promise<ModelsSyncMeta | null | void>;
  isLoading: boolean;
  syncMeta?: ModelsSyncMeta | null;
  lang: 'ar' | 'en';
  keyStatus: GeminiKeyStatus;
  customKeyDraft: string;
  onCustomKeyDraftChange: (value: string) => void;
  onKeyStatusChange: (status: GeminiKeyStatus) => void;
}

export const EngineSelectorModal: React.FC<EngineSelectorModalProps> = ({
  isOpen,
  onClose,
  models,
  selectedModel,
  onSelectModel,
  onRefreshModels,
  isLoading,
  syncMeta,
  lang,
  keyStatus,
  customKeyDraft,
  onCustomKeyDraftChange,
  onKeyStatusChange,
}) => {
  const isAr = lang === 'ar';
  const [searchQuery, setSearchQuery] = useState('');
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [refreshNotice, setRefreshNotice] = useState<{
    type: 'success' | 'warning';
    text: string;
  } | null>(null);
  const [showKey, setShowKey] = useState(false);
  const [keyBusy, setKeyBusy] = useState<'activating' | 'clearing' | null>(null);
  const [keyFeedback, setKeyFeedback] = useState<{
    type: 'success' | 'reverted' | 'error' | 'warning';
    text: string;
  } | null>(null);

  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const requestSeqRef = useRef(0);
  const lastActivatedKeyRef = useRef<string>('');

  // Keep modal synced with server key status whenever opened
  useEffect(() => {
    if (!isOpen) return;
    let active = true;
    genai.getKeyStatus().then((st) => {
      if (active) {
        onKeyStatusChange(st);
      }
    });
    return () => {
      active = false;
    };
  }, [isOpen]);

  useEffect(() => {
    return () => {
      if (debounceRef.current) {
        clearTimeout(debounceRef.current);
      }
    };
  }, []);

  if (!isOpen) return null;

  const cancelPendingDebounce = () => {
    if (debounceRef.current) {
      clearTimeout(debounceRef.current);
      debounceRef.current = null;
    }
  };

  const executeActivateKey = async (rawKey: string) => {
    const trimmed = rawKey.trim();
    if (!trimmed || trimmed.length < 16) return;
    if (trimmed === lastActivatedKeyRef.current && keyStatus.hasCustomKey) return;

    const seq = ++requestSeqRef.current;
    setKeyBusy('activating');
    setKeyFeedback(null);

    try {
      const nextStatus = await genai.activateCustomApiKey(trimmed);
      if (seq !== requestSeqRef.current) return;
      lastActivatedKeyRef.current = trimmed;
      onKeyStatusChange(nextStatus);
      setKeyFeedback({
        type: nextStatus.warning ? 'warning' : 'success',
        text:
          nextStatus.warning ||
          (isAr
            ? 'تم التحقق وتفعيل المفتاح المخصص فوراً على كافة النماذج.'
            : 'Custom API key verified and activated immediately across all models.'),
      });
    } catch (err: any) {
      if (seq !== requestSeqRef.current) return;
      setKeyFeedback({
        type: 'error',
        text:
          err?.message ||
          (isAr
            ? 'المفتاح غير صالح — لا يزال المفتاح المدمج نشطاً.'
            : 'Invalid API key — built-in key remains active.'),
      });
    } finally {
      if (seq === requestSeqRef.current) {
        setKeyBusy(null);
      }
    }
  };

  const executeClearKey = async (showRevertNotice = true) => {
    cancelPendingDebounce();
    const seq = ++requestSeqRef.current;
    lastActivatedKeyRef.current = '';
    onCustomKeyDraftChange('');
    setShowKey(false);

    if (!keyStatus.hasCustomKey) {
      setKeyFeedback(null);
      return;
    }

    setKeyBusy('clearing');
    setKeyFeedback(null);
    try {
      const nextStatus = await genai.clearCustomApiKey();
      if (seq !== requestSeqRef.current) return;
      onKeyStatusChange(nextStatus);
      if (showRevertNotice) {
        setKeyFeedback({
          type: 'reverted',
          text: isAr
            ? 'تم إلغاء المفتاح المخصص والعودة فوراً للمفتاح المدمج في البيئة.'
            : 'Custom key removed — immediately reverted to built-in environment key.',
        });
      }
    } finally {
      if (seq === requestSeqRef.current) {
        setKeyBusy(null);
      }
    }
  };

  const handleKeyInputChange = (nextVal: string) => {
    onCustomKeyDraftChange(nextVal);
    cancelPendingDebounce();

    const trimmed = nextVal.trim();

    // Instant cancel & revert as soon as the user clears/deletes the field
    if (trimmed.length === 0) {
      if (keyStatus.hasCustomKey || lastActivatedKeyRef.current) {
        void executeClearKey(true);
      } else {
        setKeyFeedback(null);
      }
      return;
    }

    // Immediate activation once a full-length key is entered/pasted (short debounce for typing)
    if (trimmed.length >= 16) {
      const delayMs = trimmed.length >= 30 && trimmed.startsWith('AIza') ? 180 : 480;
      debounceRef.current = setTimeout(() => {
        void executeActivateKey(trimmed);
      }, delayMs);
    } else {
      setKeyFeedback(null);
    }
  };

  const handleKeyPaste = (e: React.ClipboardEvent<HTMLInputElement>) => {
    const pasted = e.clipboardData.getData('text')?.trim();
    if (pasted && pasted.length >= 16) {
      e.preventDefault();
      cancelPendingDebounce();
      onCustomKeyDraftChange(pasted);
      void executeActivateKey(pasted);
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      cancelPendingDebounce();
      const trimmed = customKeyDraft.trim();
      if (!trimmed) {
        void executeClearKey(true);
      } else if (trimmed.length >= 16) {
        void executeActivateKey(trimmed);
      } else {
        setKeyFeedback({
          type: 'error',
          text: isAr
            ? 'المفتاح قصير جداً؛ يرجى إدخال مفتاح Gemini API كاملاً.'
            : 'Key is too short; please enter a complete Gemini API key.',
        });
      }
    }
  };

  const handleRefresh = async () => {
    setIsRefreshing(true);
    setRefreshNotice(null);
    try {
      const result = await onRefreshModels();
      if (result && typeof result === 'object') {
        if (result.refreshError) {
          setRefreshNotice({
            type: 'warning',
            text: result.refreshError,
          });
        } else {
          const added = result.newlyAddedIds?.length || 0;
          setRefreshNotice({
            type: 'success',
            text: isAr
              ? added > 0
                ? `تم تحديث وحفظ ${result.total} نموذجاً (+${added} جديد)`
                : `تم تحديث وحفظ القائمة (${result.total} نموذجاً)`
              : added > 0
              ? `Updated & saved ${result.total} models (+${added} new)`
              : `Updated & saved (${result.total} models)`,
          });
        }
      }
    } finally {
      setIsRefreshing(false);
    }
  };

  const formattedSyncTime = (() => {
    if (!syncMeta?.lastUpdatedAt) return null;
    try {
      return new Intl.DateTimeFormat(isAr ? 'ar-SA' : 'en-US', {
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      }).format(new Date(syncMeta.lastUpdatedAt));
    } catch {
      return syncMeta.lastUpdatedAt;
    }
  })();

  const filteredModels = models.filter((m) => {
    const q = searchQuery.toLowerCase().trim();
    if (!q) return true;
    return (
      m.id.toLowerCase().includes(q) ||
      m.displayName.toLowerCase().includes(q) ||
      m.description.toLowerCase().includes(q) ||
      (m.tier && m.tier.toLowerCase().includes(q))
    );
  });

  const isCustomActive = keyStatus.hasCustomKey;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-4 bg-slate-950/80 backdrop-blur-sm"
      dir={isAr ? 'rtl' : 'ltr'}
      onClick={onClose}
    >
      <div
        className="bg-slate-900 border border-slate-800 rounded-xl w-full max-w-2xl max-h-[88vh] flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Compact Header */}
        <div className="shrink-0 px-4 py-3 border-b border-slate-800 bg-slate-950/60 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded-lg bg-emerald-500/10 border border-emerald-500/25 flex items-center justify-center text-emerald-400 shrink-0">
              <Cpu className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-slate-100 truncate">
                {isAr ? 'إعدادات النماذج ومحرك المنصة' : 'Models & Engine Settings'}
              </h2>
              <div className="text-[11px] font-mono text-slate-400 truncate flex items-center gap-2">
                <span>
                  {isAr ? 'النشط:' : 'Active:'}{' '}
                  <span className="text-emerald-400">{selectedModel}</span>
                </span>
                <span className="text-slate-700">·</span>
                <span className={isCustomActive ? 'text-emerald-400' : 'text-cyan-400'}>
                  {isCustomActive
                    ? isAr
                      ? 'مفتاح مخصص'
                      : 'Custom Key'
                    : isAr
                    ? 'المفتاح المدمج'
                    : 'Built-in Key'}
                </span>
              </div>
            </div>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={handleRefresh}
              disabled={isRefreshing || isLoading}
              className="h-7 px-2.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-800 text-[11px] inline-flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50"
              title={isAr ? 'تحديث من API' : 'Refresh from API'}
            >
              <RefreshCw className={`w-3 h-3 ${isRefreshing || isLoading ? 'animate-spin text-emerald-400' : ''}`} />
              <span className="hidden sm:inline">{isAr ? 'تحديث' : 'Refresh'}</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              className="h-7 w-7 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 flex items-center justify-center transition-colors cursor-pointer"
              title={isAr ? 'إغلاق' : 'Close'}
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Instant API Key Override Strip */}
        <div className="shrink-0 px-4 py-3 border-b border-slate-800/90 bg-slate-950/45 space-y-2">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div className="flex items-center gap-2 min-w-0">
              <KeyRound className={`w-3.5 h-3.5 shrink-0 ${isCustomActive ? 'text-emerald-400' : 'text-slate-400'}`} />
              <span className="text-xs font-medium text-slate-200">
                {isAr ? 'مفتاح Gemini API (تفعيل فوري)' : 'Gemini API Key (Instant Override)'}
              </span>
            </div>

            <div className="flex items-center gap-2 text-[11px] font-mono">
              <span className={`inline-flex items-center gap-1.5 ${isCustomActive ? 'text-emerald-400' : 'text-cyan-400'}`}>
                <span className={`w-1.5 h-1.5 rounded-full ${isCustomActive ? 'bg-emerald-400' : 'bg-cyan-400'}`} />
                {isCustomActive
                  ? `${isAr ? 'مخصص نشط' : 'Custom Active'}${keyStatus.maskedCustomKey ? ` (${keyStatus.maskedCustomKey})` : ''}`
                  : isAr
                  ? 'المفتاح المدمج في البيئة'
                  : 'Built-in Environment Key'}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-1.5">
            <div className="relative flex-1 min-w-0">
              <input
                type={showKey ? 'text' : 'password'}
                value={customKeyDraft}
                onChange={(e) => handleKeyInputChange(e.target.value)}
                onPaste={handleKeyPaste}
                onKeyDown={handleKeyDown}
                autoComplete="off"
                spellCheck={false}
                dir="ltr"
                placeholder={
                  isCustomActive && !customKeyDraft
                    ? `${keyStatus.maskedCustomKey || 'AIza••••'} — ${
                        isAr ? 'أدخل مفتاحاً جديداً أو اضغط حذف للعودة للمدمج' : 'Enter a new key or click delete to revert'
                      }`
                    : isAr
                    ? 'AIzaSy... الصق مفتاحك للتفعيل الفوري — احذفه للعودة للمدمج'
                    : 'AIzaSy... Paste key to activate immediately — clear to revert'
                }
                className={`w-full h-8 bg-slate-950 border rounded-lg ps-3 pe-16 text-xs text-slate-100 placeholder-slate-500 focus:outline-none font-mono transition-colors ${
                  isCustomActive
                    ? 'border-emerald-500/45 focus:border-emerald-400'
                    : 'border-slate-800 focus:border-cyan-500/50'
                }`}
              />

              <div className="absolute end-1.5 top-1/2 -translate-y-1/2 flex items-center gap-0.5">
                {keyBusy && (
                  <Loader2 className="w-3.5 h-3.5 text-emerald-400 animate-spin me-1" />
                )}
                {customKeyDraft && (
                  <button
                    type="button"
                    onClick={() => setShowKey((prev) => !prev)}
                    className="h-6 w-6 rounded text-slate-500 hover:text-slate-200 hover:bg-slate-800/80 flex items-center justify-center transition-colors cursor-pointer"
                    title={showKey ? (isAr ? 'إخفاء المفتاح' : 'Hide key') : (isAr ? 'إظهار المفتاح' : 'Show key')}
                  >
                    {showKey ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                  </button>
                )}
              </div>
            </div>

            {(isCustomActive || customKeyDraft.length > 0) && (
              <button
                type="button"
                onClick={() => void executeClearKey(true)}
                disabled={keyBusy === 'clearing'}
                className="h-8 px-2.5 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 text-rose-300 border border-rose-500/30 text-[11px] font-medium inline-flex items-center gap-1.5 transition-colors cursor-pointer shrink-0 whitespace-nowrap disabled:opacity-50"
                title={isAr ? 'حذف المفتاح والعودة للمفتاح المدمج' : 'Delete key and revert to built-in key'}
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">{isAr ? 'حذف وإلغاء' : 'Remove'}</span>
              </button>
            )}
          </div>

          {keyFeedback ? (
            <div
              className={`flex items-center gap-1.5 text-[11px] ${
                keyFeedback.type === 'success'
                  ? 'text-emerald-400'
                  : keyFeedback.type === 'error'
                  ? 'text-rose-400'
                  : keyFeedback.type === 'warning'
                  ? 'text-amber-400'
                  : 'text-cyan-400'
              }`}
            >
              {keyFeedback.type === 'error' ? (
                <AlertCircle className="w-3.5 h-3.5 shrink-0" />
              ) : (
                <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
              )}
              <span>{keyFeedback.text}</span>
            </div>
          ) : (
            <p className="text-[11px] text-slate-500">
              {isAr
                ? 'يُفعَّل المفتاح فور إدخاله في ذاكرة الخادم للجلسة الحالية فقط دون تخزينه محلياً، ويُلغى فور حذفه للعودة تلقائياً للمفتاح المدمج.'
                : 'Activates immediately in server session memory without local storage; clearing it instantly reverts to the built-in environment key.'}
            </p>
          )}
        </div>

        {/* Search & Count Strip */}
        <div className="shrink-0 px-4 py-2.5 border-b border-slate-800/80 bg-slate-900 space-y-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute start-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder={isAr ? 'ابحث في كافة نماذج API...' : 'Search all API models...'}
              className="w-full h-8 bg-slate-950 border border-slate-800 rounded-lg ps-9 pe-14 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-emerald-500/50 font-mono"
            />
            {searchQuery && (
              <button
                type="button"
                onClick={() => setSearchQuery('')}
                className="absolute end-2.5 top-1/2 -translate-y-1/2 text-[11px] text-slate-500 hover:text-slate-300 cursor-pointer"
              >
                {isAr ? 'مسح' : 'Clear'}
              </button>
            )}
          </div>
          <div className="flex items-center justify-between gap-2 flex-wrap text-[11px] text-slate-500 font-mono tabular-nums">
            <div className="flex items-center gap-2 min-w-0">
              <span>
                {isAr ? 'إجمالي النماذج:' : 'Total:'} <strong className="text-slate-300">{models.length}</strong>
              </span>
              <span className="text-slate-700">·</span>
              <span>
                {isAr ? 'المعروض:' : 'Showing:'} <strong className="text-emerald-400">{filteredModels.length}</strong>
              </span>
            </div>
            <div className="flex items-center gap-2 min-w-0 truncate">
              {refreshNotice ? (
                <span className={refreshNotice.type === 'warning' ? 'text-amber-400' : 'text-emerald-400'}>
                  {refreshNotice.text}
                </span>
              ) : formattedSyncTime ? (
                <span className="text-slate-400 truncate">
                  {isAr ? `آخر تحديث: ${formattedSyncTime}` : `Synced: ${formattedSyncTime}`}
                  {' · '}
                  {isAr ? 'تحديث وحفظ تلقائي كل 24 ساعة' : 'Auto-saved every 24h'}
                </span>
              ) : null}
            </div>
          </div>
        </div>

        {/* Scrollable Models List */}
        <div className="flex-1 min-h-0 overflow-y-auto p-3 space-y-1.5">
          {searchQuery.trim().length > 2 &&
            !models.some((m) => m.id.toLowerCase() === searchQuery.trim().toLowerCase()) && (
              <div
                onClick={() => onSelectModel(searchQuery.trim())}
                className="px-3 py-2.5 rounded-lg border border-cyan-500/35 bg-cyan-500/10 hover:bg-cyan-500/15 transition-colors cursor-pointer flex items-center justify-between gap-3"
              >
                <div className="min-w-0 flex-1">
                  <div className="text-xs font-medium text-cyan-300 font-mono truncate" dir="ltr">
                    {searchQuery.trim()}
                  </div>
                  <p className="text-[11px] text-slate-400 mt-0.5">
                    {isAr
                      ? 'تشغيل واستخدام معرّف هذا النموذج مباشرة (مثل gemini-robotics-er-1.5-preview)'
                      : 'Activate and run this custom model ID directly'}
                  </p>
                </div>
                <span className="h-7 px-2.5 rounded-lg bg-accent-500 text-[var(--ui-accent-fg)] text-[11px] font-semibold inline-flex items-center shrink-0">
                  {isAr ? 'تفعيل مخصص' : 'Use Custom ID'}
                </span>
              </div>
            )}

          {isLoading && models.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-12 text-slate-400 gap-2">
              <RefreshCw className="w-5 h-5 animate-spin text-emerald-400" />
              <p className="text-xs font-mono">
                {isAr ? 'جاري جلب النماذج من API...' : 'Fetching models from API...'}
              </p>
            </div>
          ) : filteredModels.length === 0 ? (
            <div className="text-center py-8 text-slate-500 text-xs">
              {isAr
                ? 'لا توجد نماذج مطابقة في القائمة؛ يمكنك تفعيل المعرّف المكتوب أعلاه مباشرة أو تحديث القائمة بمفتاحك المخصص.'
                : 'No listed models matched; you can activate the custom model ID above directly or refresh with your custom key.'}
            </div>
          ) : (
            filteredModels.map((model) => {
              const isSelected = model.id === selectedModel;
              return (
                <div
                  key={model.id}
                  onClick={() => onSelectModel(model.id)}
                  className={`px-3 py-2.5 rounded-lg border transition-colors cursor-pointer flex items-center justify-between gap-3 ${
                    isSelected
                      ? 'bg-accent-500/10 border-accent-500/45'
                      : 'bg-slate-950/60 border-slate-800/80 hover:border-slate-700 hover:bg-slate-950'
                  }`}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="font-semibold text-xs text-slate-100 font-mono truncate">
                        {model.displayName}
                      </span>
                      <span className="text-[10px] font-mono text-slate-500">{model.id}</span>
                      {model.speed && (
                        <span className="text-[10px] font-mono text-cyan-400 inline-flex items-center gap-0.5">
                          <Zap className="w-2.5 h-2.5" />
                          {model.speed}
                        </span>
                      )}
                    </div>
                    {model.description && (
                      <p className="text-[11px] text-slate-400 line-clamp-1 mt-0.5">{model.description}</p>
                    )}
                  </div>

                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelectModel(model.id);
                    }}
                    className={`h-7 px-2.5 rounded-lg text-[11px] font-medium inline-flex items-center gap-1 shrink-0 transition-colors cursor-pointer whitespace-nowrap ${
                      isSelected
                        ? 'bg-accent-500 text-[var(--ui-accent-fg)] font-semibold'
                        : 'bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-800'
                    }`}
                  >
                    {isSelected && <Check className="w-3 h-3" />}
                    <span>{isSelected ? (isAr ? 'معتمد' : 'Active') : (isAr ? 'اختيار' : 'Select')}</span>
                  </button>
                </div>
              );
            })
          )}
        </div>

        {/* Compact Footer */}
        <div className="shrink-0 px-4 py-2.5 border-t border-slate-800 bg-slate-950/70 flex items-center justify-between gap-2 text-[11px] text-slate-500">
          <span className="truncate">
            {isAr ? 'يتم تطبيق النموذج والمفتاح النشط تلقائياً على كافة وحدات المنصة.' : 'Active model and key apply automatically across all modules.'}
          </span>
          <button
            type="button"
            onClick={onClose}
            className="h-7 px-3 bg-slate-800 hover:bg-slate-700 text-slate-200 font-medium rounded-lg transition-colors cursor-pointer text-xs shrink-0"
          >
            {isAr ? 'إغلاق' : 'Close'}
          </button>
        </div>
      </div>
    </div>
  );
};
