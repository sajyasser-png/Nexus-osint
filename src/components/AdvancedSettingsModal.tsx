import React, { useState } from 'react';
import {
  Sliders,
  X,
  Shield,
  Globe,
  Cpu,
  Volume2,
  Layout,
  Download,
  Trash2,
  Check,
  Bell,
  Palette,
  Sun,
  Moon,
  Monitor,
  Lock,
  KeyRound,
  Eye,
  EyeOff,
  Clock,
  AlertTriangle,
  RefreshCw,
  Fingerprint,
  MessageSquare,
  History,
} from 'lucide-react';
import { ConfirmDialogModal } from './ConfirmDialogModal';
import {
  PlatformSettings,
  WindowVisibilityState,
  AudioModelInfo,
  InvestigationCase,
  ColorThemeId,
  ThemeMode,
  BiometricCredentialSummary,
} from '../types/osint';
import { audioEngine } from '../services/audioEngine';
import { genai } from '../services/geminiService';
import {
  BiometricSupportStatus,
  detectBiometricSupport,
  enrollBiometricPasskey,
  verifyBiometricPasskeyUnlock,
} from '../services/biometricAuth';

interface AdvancedSettingsModalProps {
  isOpen: boolean;
  onClose: () => void;
  settings: PlatformSettings;
  onUpdateSettings: (settings: Partial<PlatformSettings>) => void;
  visibility: WindowVisibilityState;
  onChangeVisibility: (updater: (prev: WindowVisibilityState) => WindowVisibilityState) => void;
  audioModels: AudioModelInfo[];
  selectedModel: string;
  onOpenModelSelector: () => void;
  onOpenAudioModal: () => void;
  cases: InvestigationCase[];
  totalScans: number;
  chatCount?: number;
  logCount?: number;
  onClearHistory: () => void;
  onClearAllChats?: () => void;
  onClearLogs?: () => void;
  resolvedThemeMode?: 'dark' | 'light';
  onLockNow?: () => void;
  lang: 'ar' | 'en';
}

const COLOR_THEME_OPTIONS: Array<{
  id: ColorThemeId;
  nameAr: string;
  nameEn: string;
  descAr: string;
  descEn: string;
  darkSwatches: [string, string, string];
  lightSwatches: [string, string, string];
}> = [
  {
    id: 'emerald',
    nameAr: 'Emerald Ops (الافتراضي)',
    nameEn: 'Emerald Ops (Default)',
    descAr: 'أردواز تكتيكي متوازن مع لمسات زمردية واضحة',
    descEn: 'Balanced slate canvas with crisp emerald controls',
    darkSwatches: ['#020617', '#0f172a', '#10b981'],
    lightSwatches: ['#f8fafc', '#ffffff', '#047857'],
  },
  {
    id: 'midnight',
    nameAr: 'Midnight Blue',
    nameEn: 'Midnight Blue',
    descAr: 'أزرق ليلي عميق مع تدرجات كحلية وإبراز ياقوتي',
    descEn: 'Deep midnight navy surfaces with cobalt sapphire accents',
    darkSwatches: ['#040917', '#0a152e', '#3b82f6'],
    lightSwatches: ['#f3f6fc', '#ffffff', '#2563eb'],
  },
  {
    id: 'crimson',
    nameAr: 'Crimson Alert',
    nameEn: 'Crimson Alert',
    descAr: 'أوبسيديان داكن مع تمييز قرمزي عالي التباين',
    descEn: 'High-alert dark obsidian & clean rose-crimson palette',
    darkSwatches: ['#110509', '#1d0a10', '#e11d48'],
    lightSwatches: ['#fdf7f8', '#ffffff', '#e11d48'],
  },
  {
    id: 'amber',
    nameAr: 'Amber Sentinel',
    nameEn: 'Amber Sentinel',
    descAr: 'فحمي دافئ مع إبراز كهرماني واضح للقراءة الطويلة',
    descEn: 'Warm charcoal neutral surfaces with amber gold accents',
    darkSwatches: ['#0c0a08', '#181410', '#f59e0b'],
    lightSwatches: ['#faf9f6', '#ffffff', '#b45309'],
  },
  {
    id: 'violet',
    nameAr: 'Cyber Violet',
    nameEn: 'Cyber Violet',
    descAr: 'داكن بنفسجي هادئ مع تباين مريح للمحللين',
    descEn: 'Ultraviolet obsidian workspace with crisp indigo-violet accents',
    darkSwatches: ['#080614', '#120e28', '#7c3aed'],
    lightSwatches: ['#f8f7fc', '#ffffff', '#6d28d9'],
  },
];

export const AdvancedSettingsModal: React.FC<AdvancedSettingsModalProps> = ({
  isOpen,
  onClose,
  settings,
  onUpdateSettings,
  visibility,
  onChangeVisibility,
  selectedModel,
  onOpenModelSelector,
  onOpenAudioModal,
  cases,
  totalScans,
  chatCount = 0,
  logCount = 0,
  onClearHistory,
  onClearAllChats,
  onClearLogs,
  resolvedThemeMode = 'dark',
  onLockNow,
  lang,
}) => {
  const isAr = lang === 'ar';
  const [activeTab, setActiveTab] = useState<'osint' | 'appearance' | 'security' | 'audio' | 'layout' | 'data'>('appearance');
  const [exportNotice, setExportNotice] = useState<string | null>(null);
  const [confirmClearKind, setConfirmClearKind] = useState<'chats' | 'logs' | 'all' | null>(null);

  // Security & Auto-Lock password + biometric state
  const [hasServerPassword, setHasServerPassword] = useState<boolean>(false);
  const [lockStatusLoading, setLockStatusLoading] = useState<boolean>(false);
  const [currentPasswordDraft, setCurrentPasswordDraft] = useState<string>('');
  const [newPasswordDraft, setNewPasswordDraft] = useState<string>('');
  const [confirmPasswordDraft, setConfirmPasswordDraft] = useState<string>('');
  const [showPassFields, setShowPassFields] = useState<boolean>(false);
  const [passwordBusy, setPasswordBusy] = useState<boolean>(false);
  const [passwordNotice, setPasswordNotice] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const [biometricSupport, setBiometricSupport] = useState<BiometricSupportStatus | null>(null);
  const [biometricCredentials, setBiometricCredentials] = useState<BiometricCredentialSummary[]>([]);
  const [biometricLabelDraft, setBiometricLabelDraft] = useState<string>('');
  const [biometricBusy, setBiometricBusy] = useState<boolean>(false);
  const [biometricNotice, setBiometricNotice] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  React.useEffect(() => {
    if (!isOpen) return;
    let cancelled = false;
    setLockStatusLoading(true);
    setPasswordNotice(null);
    setBiometricNotice(null);

    Promise.all([genai.getLockStatus(), detectBiometricSupport()])
      .then(([status, support]) => {
        if (cancelled) return;
        setHasServerPassword(status.hasPassword);
        setBiometricCredentials(status.credentials || []);
        setBiometricSupport(support);
        setBiometricLabelDraft((prev) => prev || support.suggestedLabel);
      })
      .finally(() => {
        if (!cancelled) setLockStatusLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [isOpen]);

  if (!isOpen) return null;

  const activeThemeMode: ThemeMode = settings.themeMode || 'auto';
  const activeColorTheme: ColorThemeId = settings.colorTheme || 'emerald';

  const handleExportJSON = () => {
    audioEngine.playTacticalCue('click');
    const bundle = {
      platform: 'NEXUS OSINT Intelligence Grid',
      exportDate: new Date().toISOString(),
      activeEngineModel: selectedModel,
      totalScans,
      cases,
      settings,
    };
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `nexus-osint-export-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    setExportNotice(isAr ? 'تم تصدير البيانات بصيغة JSON بنجاح' : 'Intelligence bundle exported successfully');
    setTimeout(() => setExportNotice(null), 3000);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm"
      dir={isAr ? 'rtl' : 'ltr'}
      onClick={onClose}
    >
      <div
        className="bg-slate-900 border border-slate-800 rounded-xl max-w-2xl w-full max-h-[86vh] flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Compact Header */}
        <div className="shrink-0 flex items-center justify-between px-4 py-3 border-b border-slate-800 bg-slate-950/60">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded-lg bg-accent-500/15 border border-accent-500/30 flex items-center justify-center text-accent-400 shrink-0">
              <Sliders className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-slate-100 truncate">
                {isAr ? 'إعدادات المنصة المتطورة' : 'Advanced Settings'}
              </h2>
              <p className="text-[11px] text-slate-400 truncate">
                {isAr ? 'ضبط السمات والمظهر، المحرك، الصوت، الواجهة، والبيانات' : 'Configure themes, engine, audio, layout, and data'}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="h-7 w-7 text-slate-400 hover:text-slate-100 hover:bg-slate-800 rounded-lg flex items-center justify-center transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Navigation Tabs */}
        <div className="shrink-0 flex border-b border-slate-800 bg-slate-950/40 px-4 gap-1 text-xs overflow-x-auto">
          {[
            { id: 'appearance', labelAr: 'المظهر والسمات', labelEn: 'Themes & Mode', icon: Palette },
            { id: 'security', labelAr: 'الأمان والقفل', labelEn: 'Privacy & Lock', icon: Lock },
            { id: 'osint', labelAr: 'المحرك والذكاء', labelEn: 'Engine & AI', icon: Cpu },
            { id: 'audio', labelAr: 'الصوت والنطق', labelEn: 'Audio', icon: Volume2 },
            { id: 'layout', labelAr: 'الواجهة والنوافذ', labelEn: 'Layout', icon: Layout },
            { id: 'data', labelAr: 'البيانات والتصدير', labelEn: 'Data', icon: Shield },
          ].map((tab) => {
            const Icon = tab.icon;
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => {
                  audioEngine.playTacticalCue('click');
                  setActiveTab(tab.id as any);
                }}
                className={`flex items-center gap-1.5 h-9 px-3 border-b-2 font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                  isActive
                    ? 'border-accent-500 text-accent-400'
                    : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span>{isAr ? tab.labelAr : tab.labelEn}</span>
              </button>
            );
          })}
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 min-h-0 overflow-y-auto p-4 space-y-3.5 text-xs">
          {activeTab === 'appearance' && (
            <>
              {/* Light / Dark / Auto Mode Selector */}
              <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="font-semibold text-slate-200">
                      {isAr ? 'وضع الإضاءة (فاتح / داكن / تلقائي)' : 'Appearance Mode'}
                    </div>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      {activeThemeMode === 'auto'
                        ? isAr
                          ? `يتبع إعداد الجهاز تلقائياً · الوضع الحالي: ${resolvedThemeMode === 'dark' ? 'داكن' : 'فاتح'}`
                          : `Synced with device · Currently: ${resolvedThemeMode === 'dark' ? 'Dark' : 'Light'}`
                        : isAr
                        ? 'وضع ثابت بغض النظر عن إعدادات النظام'
                        : 'Fixed appearance mode'}
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-3 gap-2">
                  {(
                    [
                      { id: 'auto', labelAr: 'تلقائي (النظام)', labelEn: 'Auto (System)', icon: Monitor },
                      { id: 'dark', labelAr: 'الوضع الداكن', labelEn: 'Dark Mode', icon: Moon },
                      { id: 'light', labelAr: 'الوضع الفاتح', labelEn: 'Light Mode', icon: Sun },
                    ] as const
                  ).map((modeOpt) => {
                    const ModeIcon = modeOpt.icon;
                    const isSelected = activeThemeMode === modeOpt.id;
                    return (
                      <button
                        key={modeOpt.id}
                        type="button"
                        onClick={() => {
                          audioEngine.playTacticalCue('click');
                          onUpdateSettings({ themeMode: modeOpt.id });
                        }}
                        className={`h-10 px-2.5 rounded-lg border text-xs inline-flex items-center justify-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer ${
                          isSelected
                            ? 'bg-accent-500 text-[var(--ui-accent-fg)] border-accent-500 font-semibold'
                            : 'bg-slate-900/70 border-slate-800 text-slate-300 hover:border-accent-500/40 hover:text-slate-100'
                        }`}
                      >
                        <ModeIcon className="w-3.5 h-3.5 shrink-0" />
                        <span className="truncate">{isAr ? modeOpt.labelAr : modeOpt.labelEn}</span>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Color Palette Themes */}
              <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 space-y-2.5">
                <div>
                  <div className="font-semibold text-slate-200">
                    {isAr ? 'سمة الألوان والمظهر البصري' : 'Color Palette Theme'}
                  </div>
                  <div className="text-[11px] text-slate-400 mt-0.5">
                    {isAr
                      ? 'تغيير لوحة الألوان والأزرار والأسطح لتناسب تفضيلك في الوضعين الداكن والفاتح'
                      : 'Customize surface tint and primary accent colors across Dark and Light modes'}
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  {COLOR_THEME_OPTIONS.map((themeOpt) => {
                    const isSelected = activeColorTheme === themeOpt.id;
                    const swatches =
                      resolvedThemeMode === 'light' ? themeOpt.lightSwatches : themeOpt.darkSwatches;
                    return (
                      <button
                        key={themeOpt.id}
                        type="button"
                        onClick={() => {
                          audioEngine.playTacticalCue('click');
                          onUpdateSettings({ colorTheme: themeOpt.id });
                        }}
                        className={`p-3 rounded-lg border text-start transition-colors cursor-pointer flex items-start justify-between gap-3 ${
                          isSelected
                            ? 'bg-accent-500/12 border-accent-500 text-slate-100'
                            : 'bg-slate-900/60 border-slate-800 text-slate-300 hover:border-slate-700'
                        }`}
                      >
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="flex items-center gap-2 font-semibold text-xs text-slate-100">
                            <span className="truncate">{isAr ? themeOpt.nameAr : themeOpt.nameEn}</span>
                            {isSelected && <Check className="w-3.5 h-3.5 text-accent-400 shrink-0" />}
                          </div>
                          <p className="text-[11px] text-slate-400 leading-snug">
                            {isAr ? themeOpt.descAr : themeOpt.descEn}
                          </p>
                        </div>

                        <div className="flex items-center gap-1 shrink-0 pt-0.5" aria-hidden="true">
                          <span
                            className="w-4 h-7 rounded-sm border border-slate-700/70"
                            style={{ backgroundColor: swatches[0] }}
                          />
                          <span
                            className="w-4 h-7 rounded-sm border border-slate-700/70"
                            style={{ backgroundColor: swatches[1] }}
                          />
                          <span
                            className="w-4 h-7 rounded-sm"
                            style={{ backgroundColor: swatches[2] }}
                          />
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Interface Density & Surface Accent */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 space-y-2">
                  <div className="font-medium text-slate-200">
                    {isAr ? 'كثافة العرض والنصوص' : 'Interface Density'}
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    {(
                      [
                        { id: 'standard', ar: 'قياسي', en: 'Standard' },
                        { id: 'compact', ar: 'مضغوط', en: 'Compact' },
                      ] as const
                    ).map((d) => {
                      const active = settings.themeDensity === d.id;
                      return (
                        <button
                          key={d.id}
                          type="button"
                          onClick={() => onUpdateSettings({ themeDensity: d.id })}
                          className={`h-8 rounded-lg border text-xs transition-colors cursor-pointer ${
                            active
                              ? 'bg-accent-500/15 border-accent-500/60 text-accent-400 font-semibold'
                              : 'bg-slate-900/60 border-slate-800 text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          {isAr ? d.ar : d.en}
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 flex items-center justify-between gap-3">
                  <div>
                    <div className="font-medium text-slate-200">
                      {isAr ? 'إبراز الحواف اللوني' : 'Accent Edge Highlight'}
                    </div>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      {isAr ? 'تحديد علوي خفيف بلون السمة المختارة' : 'Subtle top accent edge on main workspace'}
                    </div>
                  </div>
                  <label className="relative inline-flex items-center cursor-pointer shrink-0">
                    <input
                      type="checkbox"
                      checked={Boolean(settings.cyberGlow)}
                      onChange={(e) => onUpdateSettings({ cyberGlow: e.target.checked })}
                      className="sr-only peer"
                    />
                    <div className="w-9 h-5 bg-slate-800 rounded-full peer peer-checked:after:translate-x-4 after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-accent-500" />
                  </label>
                </div>
              </div>
            </>
          )}

          {activeTab === 'security' && (
            <>
              {/* Quick Lock Now Card */}
              <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="font-semibold text-slate-200 flex items-center gap-1.5">
                    <Lock className="w-3.5 h-3.5 text-accent-400 shrink-0" />
                    <span>{isAr ? 'درع خصوصية الشاشة (Auto-Lock)' : 'Privacy Screen Auto-Lock'}</span>
                  </div>
                  <div className="text-[11px] text-slate-400 mt-0.5">
                    {isAr
                      ? 'إخفاء مساحة العمل فوراً أو تلقائياً عند الخمول لحماية التحقيقات في الأماكن العامة (Alt+L)'
                      : 'Shield workspace immediately or after inactivity in public environments (Alt+L)'}
                  </div>
                </div>
                {onLockNow && (
                  <button
                    type="button"
                    onClick={() => {
                      audioEngine.playTacticalCue('click');
                      onClose();
                      onLockNow();
                    }}
                    className="h-8 px-3 bg-accent-500 hover:bg-accent-400 text-[var(--ui-accent-fg)] font-semibold rounded-lg transition-colors cursor-pointer inline-flex items-center gap-1.5 shrink-0 text-xs"
                  >
                    <Lock className="w-3.5 h-3.5" />
                    <span>{isAr ? 'قفل الشاشة الآن' : 'Lock Now'}</span>
                  </button>
                )}
              </div>

              {/* Enable Auto-Lock Toggle */}
              <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 flex items-center justify-between gap-3">
                <div>
                  <div className="font-medium text-slate-200 flex items-center gap-1.5">
                    <Clock className="w-3.5 h-3.5 text-accent-400" />
                    <span>{isAr ? 'تفعيل القفل التلقائي بعد الخمول' : 'Enable Auto-Lock on Inactivity'}</span>
                  </div>
                  <div className="text-[11px] text-slate-400 mt-0.5">
                    {isAr
                      ? 'قفل الشاشة تلقائياً عند عدم وجود نشاط أو بعد الرجوع لتبويب متروك'
                      : 'Locks automatically after no mouse/keyboard activity or returning to a stale tab'}
                  </div>
                </div>
                <label className="relative inline-flex items-center cursor-pointer shrink-0">
                  <input
                    type="checkbox"
                    checked={Boolean(settings.autoLockEnabled)}
                    onChange={(e) => {
                      audioEngine.playTacticalCue('click');
                      onUpdateSettings({ autoLockEnabled: e.target.checked });
                    }}
                    className="sr-only peer"
                  />
                  <div className="w-9 h-5 bg-slate-800 rounded-full peer peer-checked:after:translate-x-4 after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-accent-500" />
                </label>
              </div>

              {/* Idle Timeout Duration */}
              <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="font-medium text-slate-200">
                    {isAr ? 'مهلة الخمول قبل القفل التلقائي' : 'Inactivity Timeout'}
                  </div>
                  <span className="text-[11px] font-mono text-accent-400">
                    {settings.autoLockTimeoutMinutes || 5} {isAr ? 'دقيقة' : 'min'}
                  </span>
                </div>
                <div className="grid grid-cols-5 gap-2">
                  {[1, 3, 5, 15, 30].map((mins) => {
                    const isSelected = (settings.autoLockTimeoutMinutes || 5) === mins;
                    return (
                      <button
                        key={mins}
                        type="button"
                        onClick={() => {
                          audioEngine.playTacticalCue('click');
                          onUpdateSettings({ autoLockTimeoutMinutes: mins });
                        }}
                        className={`h-8 rounded-lg border text-xs font-mono transition-colors cursor-pointer ${
                          isSelected
                            ? 'bg-accent-500/15 border-accent-500 text-accent-400 font-semibold'
                            : 'bg-slate-900/60 border-slate-800 text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {mins} {isAr ? 'د' : 'm'}
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Require Password Option */}
              <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 space-y-3">
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <div className="font-medium text-slate-200 flex items-center gap-1.5">
                      <KeyRound className="w-3.5 h-3.5 text-accent-400" />
                      <span>{isAr ? 'طلب كلمة مرور للعودة للجلسة' : 'Require Password to Unlock'}</span>
                    </div>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      {isAr
                        ? 'عند التفعيل، يتطلب فك قفل الشاشة التحقق من كلمة المرور على الخادم'
                        : 'When enabled, unlocking requires server-verified password entry'}
                    </div>
                  </div>
                  <label className="relative inline-flex items-center cursor-pointer shrink-0">
                    <input
                      type="checkbox"
                      checked={Boolean(settings.autoLockRequirePassword)}
                      onChange={(e) => {
                        audioEngine.playTacticalCue('click');
                        onUpdateSettings({ autoLockRequirePassword: e.target.checked });
                      }}
                      className="sr-only peer"
                    />
                    <div className="w-9 h-5 bg-slate-800 rounded-full peer peer-checked:after:translate-x-4 after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-accent-500" />
                  </label>
                </div>

                {settings.autoLockRequirePassword && !hasServerPassword && !lockStatusLoading && (
                  <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-300 text-[11px] flex items-center gap-2">
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0 text-amber-400" />
                    <span>
                      {isAr
                        ? 'تم تفعيل خيار كلمة المرور — عيّن كلمة مرور أدناه لتأمين شاشة القفل.'
                        : 'Password protection enabled — set a lock password below to enforce it.'}
                    </span>
                  </div>
                )}
              </div>

              {/* Server-Hashed Lock Password Form */}
              <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="font-semibold text-slate-200">
                      {hasServerPassword
                        ? isAr
                          ? 'تحديث أو إزالة كلمة مرور القفل'
                          : 'Update or Remove Lock Password'
                        : isAr
                        ? 'تعيين كلمة مرور لقفل الشاشة'
                        : 'Set Lock Screen Password'}
                    </div>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      {isAr
                        ? 'تُحفظ كلمة المرور بتشفير Scrypt على الخادم ولا تُخزن كنص صريح في المتصفح.'
                        : 'Hashed via Scrypt on the server; never stored in plaintext in browser storage.'}
                    </div>
                  </div>

                  <span
                    className={`px-2 py-0.5 rounded-md text-[10px] font-mono border ${
                      lockStatusLoading
                        ? 'bg-slate-900 border-slate-700 text-slate-400'
                        : hasServerPassword
                        ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
                        : 'bg-slate-900 border-slate-800 text-slate-400'
                    }`}
                  >
                    {lockStatusLoading
                      ? isAr
                        ? 'جاري الفحص...'
                        : 'Checking...'
                      : hasServerPassword
                      ? isAr
                        ? 'مُعيّنة ومؤمّنة'
                        : 'Active'
                      : isAr
                      ? 'غير مُعيّنة'
                      : 'Not Set'}
                  </span>
                </div>

                {passwordNotice && (
                  <div
                    className={`p-2.5 rounded-lg border text-xs flex items-center gap-2 ${
                      passwordNotice.type === 'ok'
                        ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                        : 'bg-rose-500/10 border-rose-500/30 text-rose-300'
                    }`}
                  >
                    {passwordNotice.type === 'ok' ? (
                      <Check className="w-3.5 h-3.5 shrink-0 text-emerald-400" />
                    ) : (
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0 text-rose-400" />
                    )}
                    <span>{passwordNotice.text}</span>
                  </div>
                )}

                <div className="space-y-2.5">
                  {hasServerPassword && (
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">
                        {isAr ? 'كلمة المرور الحالية' : 'Current Password'}
                      </label>
                      <input
                        type={showPassFields ? 'text' : 'password'}
                        value={currentPasswordDraft}
                        onChange={(e) => setCurrentPasswordDraft(e.target.value)}
                        placeholder={isAr ? 'مطلوبة للتغيير أو الإزالة' : 'Required to change or remove'}
                        className="w-full h-9 px-3 rounded-lg bg-slate-900 border border-slate-800 focus:border-accent-500 focus:outline-none text-xs text-slate-100 placeholder:text-slate-500"
                      />
                    </div>
                  )}

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">
                        {hasServerPassword
                          ? isAr
                            ? 'كلمة المرور الجديدة (4+ محارف)'
                            : 'New Password (4+ chars)'
                          : isAr
                          ? 'كلمة المرور (4+ محارف)'
                          : 'Password (4+ chars)'}
                      </label>
                      <input
                        type={showPassFields ? 'text' : 'password'}
                        value={newPasswordDraft}
                        onChange={(e) => setNewPasswordDraft(e.target.value)}
                        placeholder="••••••"
                        className="w-full h-9 px-3 rounded-lg bg-slate-900 border border-slate-800 focus:border-accent-500 focus:outline-none text-xs text-slate-100 placeholder:text-slate-500"
                      />
                    </div>

                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">
                        {isAr ? 'تأكيد كلمة المرور' : 'Confirm Password'}
                      </label>
                      <input
                        type={showPassFields ? 'text' : 'password'}
                        value={confirmPasswordDraft}
                        onChange={(e) => setConfirmPasswordDraft(e.target.value)}
                        placeholder="••••••"
                        className="w-full h-9 px-3 rounded-lg bg-slate-900 border border-slate-800 focus:border-accent-500 focus:outline-none text-xs text-slate-100 placeholder:text-slate-500"
                      />
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                    <button
                      type="button"
                      onClick={() => setShowPassFields((v) => !v)}
                      className="h-8 px-2.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 text-[11px] inline-flex items-center gap-1.5 cursor-pointer"
                    >
                      {showPassFields ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                      <span>
                        {showPassFields
                          ? isAr
                            ? 'إخفاء الحقول'
                            : 'Hide'
                          : isAr
                          ? 'إظهار الحقول'
                          : 'Show'}
                      </span>
                    </button>

                    <div className="flex items-center gap-2">
                      {hasServerPassword && (
                        <button
                          type="button"
                          disabled={passwordBusy}
                          onClick={async () => {
                            setPasswordNotice(null);
                            if (!currentPasswordDraft) {
                              setPasswordNotice({
                                type: 'err',
                                text: isAr
                                  ? 'أدخل كلمة المرور الحالية لإزالة القفل بكلمة مرور.'
                                  : 'Enter current password to remove lock password.',
                              });
                              return;
                            }
                            setPasswordBusy(true);
                            try {
                              await genai.clearLockPassword(currentPasswordDraft);
                              setHasServerPassword(false);
                              setCurrentPasswordDraft('');
                              setNewPasswordDraft('');
                              setConfirmPasswordDraft('');
                              onUpdateSettings({ autoLockRequirePassword: false });
                              setPasswordNotice({
                                type: 'ok',
                                text: isAr ? 'تمت إزالة كلمة مرور القفل بنجاح.' : 'Lock password removed.',
                              });
                            } catch (err: any) {
                              setPasswordNotice({
                                type: 'err',
                                text: isAr
                                  ? err?.message || 'تعذر إزالة كلمة المرور.'
                                  : err?.errorEn || err?.message || 'Could not remove password.',
                              });
                            } finally {
                              setPasswordBusy(false);
                            }
                          }}
                          className="h-8 px-3 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 text-rose-300 border border-rose-500/30 text-xs font-medium cursor-pointer disabled:opacity-50"
                        >
                          {isAr ? 'إزالة كلمة المرور' : 'Remove'}
                        </button>
                      )}

                      <button
                        type="button"
                        disabled={passwordBusy}
                        onClick={async () => {
                          setPasswordNotice(null);
                          if (newPasswordDraft.length < 4 || newPasswordDraft.length > 128) {
                            setPasswordNotice({
                              type: 'err',
                              text: isAr
                                ? 'كلمة المرور يجب أن تكون 4 محارف على الأقل.'
                                : 'Password must be at least 4 characters.',
                            });
                            return;
                          }
                          if (newPasswordDraft !== confirmPasswordDraft) {
                            setPasswordNotice({
                              type: 'err',
                              text: isAr ? 'كلمتا المرور غير متطابقتين.' : 'Passwords do not match.',
                            });
                            return;
                          }
                          if (hasServerPassword && !currentPasswordDraft) {
                            setPasswordNotice({
                              type: 'err',
                              text: isAr
                                ? 'يرجى إدخال كلمة المرور الحالية أولاً.'
                                : 'Please enter your current password first.',
                            });
                            return;
                          }
                          setPasswordBusy(true);
                          try {
                            await genai.setLockPassword(
                              newPasswordDraft,
                              hasServerPassword ? currentPasswordDraft : undefined
                            );
                            setHasServerPassword(true);
                            setCurrentPasswordDraft('');
                            setNewPasswordDraft('');
                            setConfirmPasswordDraft('');
                            if (!settings.autoLockRequirePassword) {
                              onUpdateSettings({ autoLockRequirePassword: true });
                            }
                            audioEngine.playTacticalCue('start');
                            setPasswordNotice({
                              type: 'ok',
                              text: isAr
                                ? 'تم حفظ كلمة مرور قفل الشاشة وتفعيل الحماية.'
                                : 'Lock password saved and protection enabled.',
                            });
                          } catch (err: any) {
                            setPasswordNotice({
                              type: 'err',
                              text: isAr
                                ? err?.message || 'تعذر حفظ كلمة المرور.'
                                : err?.errorEn || err?.message || 'Failed to save password.',
                            });
                          } finally {
                            setPasswordBusy(false);
                          }
                        }}
                        className="h-8 px-3 rounded-lg bg-accent-500 hover:bg-accent-400 text-[var(--ui-accent-fg)] font-semibold text-xs inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                      >
                        {passwordBusy && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
                        <span>{isAr ? 'حفظ كلمة المرور' : 'Save Password'}</span>
                      </button>
                    </div>
                  </div>
                </div>
              </div>

              {/* Biometric Unlock (Web Authentication API / Fingerprint & Face ID) */}
              <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="font-semibold text-slate-200 flex items-center gap-1.5">
                      <Fingerprint className="w-4 h-4 text-accent-400 shrink-0" />
                      <span>
                        {isAr
                          ? 'فتح القفل الحيوي (البصمة / Face ID)'
                          : 'Biometric Unlock (Fingerprint / Face ID)'}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      {isAr
                        ? 'استخدام واجهة Web Authentication API للتحقق بالبصمة أو التعرف على الوجه عند العودة للجلسة'
                        : 'Use the Web Authentication API to unlock via Touch ID, Face ID, or Windows Hello'}
                    </div>
                  </div>

                  <div className="flex items-center gap-2.5 shrink-0">
                    <span
                      className={`px-2 py-0.5 rounded-md text-[10px] font-mono border ${
                        biometricSupport === null
                          ? 'bg-slate-900 border-slate-800 text-slate-400'
                          : biometricSupport.platformAvailable
                          ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
                          : 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                      }`}
                    >
                      {biometricSupport === null
                        ? isAr
                          ? 'جاري الفحص...'
                          : 'Checking...'
                        : biometricSupport.platformAvailable
                        ? isAr
                          ? 'مستشعر الجهاز جاهز'
                          : 'Device Ready'
                        : isAr
                        ? 'غير متاح حالياً'
                        : 'Unavailable'}
                    </span>

                    <label className="relative inline-flex items-center cursor-pointer shrink-0">
                      <input
                        type="checkbox"
                        checked={Boolean(settings.autoLockBiometricEnabled)}
                        onChange={(e) => {
                          audioEngine.playTacticalCue('click');
                          onUpdateSettings({ autoLockBiometricEnabled: e.target.checked });
                        }}
                        className="sr-only peer"
                      />
                      <div className="w-9 h-5 bg-slate-800 rounded-full peer peer-checked:after:translate-x-4 after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-accent-500" />
                    </label>
                  </div>
                </div>

                {biometricSupport && !biometricSupport.platformAvailable && (
                  <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-300 text-[11px] flex items-start gap-2 leading-relaxed">
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5 text-amber-400" />
                    <span>
                      {isAr ? biometricSupport.reasonAr : biometricSupport.reasonEn}
                    </span>
                  </div>
                )}

                {biometricNotice && (
                  <div
                    className={`p-2.5 rounded-lg border text-xs flex items-center gap-2 ${
                      biometricNotice.type === 'ok'
                        ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                        : 'bg-rose-500/10 border-rose-500/30 text-rose-300'
                    }`}
                  >
                    {biometricNotice.type === 'ok' ? (
                      <Check className="w-3.5 h-3.5 shrink-0 text-emerald-400" />
                    ) : (
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0 text-rose-400" />
                    )}
                    <span>{biometricNotice.text}</span>
                  </div>
                )}

                {/* Enroll new biometric passkey */}
                <div className="flex flex-col sm:flex-row gap-2 items-stretch sm:items-center">
                  <input
                    type="text"
                    value={biometricLabelDraft}
                    onChange={(e) => setBiometricLabelDraft(e.target.value)}
                    maxLength={64}
                    placeholder={
                      isAr
                        ? 'اسم الجهاز (مثل: بصمة اللابتوب أو Face ID)'
                        : 'Device label (e.g. Mac Touch ID)'
                    }
                    className="flex-1 h-9 px-3 rounded-lg bg-slate-900 border border-slate-800 focus:border-accent-500 focus:outline-none text-xs text-slate-100 placeholder:text-slate-500"
                  />

                  <button
                    type="button"
                    disabled={biometricBusy || !biometricSupport?.supported}
                    onClick={async () => {
                      if (biometricBusy) return;
                      setBiometricNotice(null);
                      setBiometricBusy(true);
                      try {
                        const res = await enrollBiometricPasskey(biometricLabelDraft);
                        setBiometricCredentials(res.credentials);
                        onUpdateSettings({ autoLockBiometricEnabled: true });
                        audioEngine.playTacticalCue('start');
                        setBiometricNotice({
                          type: 'ok',
                          text: isAr
                            ? 'تم تسجيل البصمة / Face ID بنجاح وتفعيل فتح القفل الحيوي.'
                            : 'Biometric authenticator enrolled and Biometric Unlock enabled.',
                        });
                      } catch (err: any) {
                        audioEngine.playTacticalCue('alert');
                        setBiometricNotice({
                          type: 'err',
                          text: isAr
                            ? err?.message || 'تعذر تسجيل البصمة.'
                            : err?.errorEn || err?.message || 'Biometric enrollment failed.',
                        });
                      } finally {
                        setBiometricBusy(false);
                      }
                    }}
                    className="h-9 px-3.5 rounded-lg bg-accent-500 hover:bg-accent-400 disabled:opacity-50 disabled:cursor-not-allowed text-[var(--ui-accent-fg)] font-semibold text-xs inline-flex items-center justify-center gap-1.5 cursor-pointer shrink-0"
                  >
                    {biometricBusy ? (
                      <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Fingerprint className="w-3.5 h-3.5" />
                    )}
                    <span>
                      {isAr ? 'تسجيل بصمة / Face ID' : 'Enroll Biometric'}
                    </span>
                  </button>
                </div>

                {/* Enrolled credentials list */}
                {biometricCredentials.length > 0 && (
                  <div className="space-y-2 pt-1">
                    <div className="flex items-center justify-between text-[11px] text-slate-400">
                      <span>
                        {isAr
                          ? `الأجهزة الحيوية المسجلة (${biometricCredentials.length})`
                          : `Enrolled Biometric Devices (${biometricCredentials.length})`}
                      </span>
                      <button
                        type="button"
                        disabled={biometricBusy}
                        onClick={async () => {
                          if (biometricBusy) return;
                          setBiometricNotice(null);
                          setBiometricBusy(true);
                          try {
                            await verifyBiometricPasskeyUnlock();
                            const refreshed = await genai.getLockStatus();
                            setBiometricCredentials(refreshed.credentials);
                            audioEngine.playTacticalCue('start');
                            setBiometricNotice({
                              type: 'ok',
                              text: isAr
                                ? 'تم التحقق بالبصمة بنجاح — المفتاح الحيوي يعمل بشكل سليم.'
                                : 'Biometric verification succeeded — ready for unlock.',
                            });
                          } catch (err: any) {
                            audioEngine.playTacticalCue('alert');
                            setBiometricNotice({
                              type: 'err',
                              text: isAr
                                ? err?.message || 'فشل اختبار التحقق الحيوي.'
                                : err?.errorEn || err?.message || 'Biometric test failed.',
                            });
                          } finally {
                            setBiometricBusy(false);
                          }
                        }}
                        className="text-[11px] text-accent-400 hover:underline font-medium cursor-pointer disabled:opacity-50"
                      >
                        {isAr ? 'اختبار التحقق الآن' : 'Test Biometric Unlock'}
                      </button>
                    </div>

                    <div className="space-y-1.5">
                      {biometricCredentials.map((cred) => {
                        const createdStr = new Date(cred.createdAt).toLocaleDateString(
                          isAr ? 'ar-SA' : 'en-US'
                        );
                        return (
                          <div
                            key={cred.id}
                            className="px-3 py-2 rounded-lg bg-slate-900/80 border border-slate-800 flex items-center justify-between gap-2"
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              <Fingerprint className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                              <div className="min-w-0">
                                <div className="text-xs font-medium text-slate-200 truncate">
                                  {cred.label}
                                </div>
                                <div className="text-[10px] font-mono text-slate-500 truncate">
                                  {isAr ? `أُضيف: ${createdStr}` : `Added: ${createdStr}`}
                                  {cred.lastUsedAt
                                    ? isAr
                                      ? ` · آخر استخدام: ${new Date(cred.lastUsedAt).toLocaleTimeString('ar-SA')}`
                                      : ` · Last used: ${new Date(cred.lastUsedAt).toLocaleTimeString('en-US')}`
                                    : ''}
                                </div>
                              </div>
                            </div>

                            <button
                              type="button"
                              disabled={biometricBusy}
                              onClick={async () => {
                                setBiometricBusy(true);
                                setBiometricNotice(null);
                                try {
                                  const res = await genai.removeBiometricCredential(cred.id);
                                  setBiometricCredentials(res.credentials);
                                  if (!res.hasBiometric && settings.autoLockBiometricEnabled) {
                                    onUpdateSettings({ autoLockBiometricEnabled: false });
                                  }
                                  setBiometricNotice({
                                    type: 'ok',
                                    text: isAr
                                      ? 'تمت إزالة المفتاح الحيوي.'
                                      : 'Biometric credential removed.',
                                  });
                                } catch (err: any) {
                                  setBiometricNotice({
                                    type: 'err',
                                    text: isAr
                                      ? err?.message || 'تعذر إزالة المفتاح الحيوي.'
                                      : err?.errorEn || err?.message || 'Could not remove credential.',
                                  });
                                } finally {
                                  setBiometricBusy(false);
                                }
                              }}
                              title={isAr ? 'إزالة هذا المفتاح' : 'Revoke credential'}
                              className="h-7 w-7 rounded-md bg-slate-950 hover:bg-rose-500/15 border border-slate-800 hover:border-rose-500/35 text-slate-400 hover:text-rose-400 flex items-center justify-center cursor-pointer shrink-0"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            </>
          )}

          {activeTab === 'osint' && (
            <>
              <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-slate-500 text-[11px]">{isAr ? 'النموذج النشط' : 'Active Model'}</div>
                  <div className="font-semibold text-xs text-accent-400 font-mono truncate mt-0.5">{selectedModel}</div>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    onOpenModelSelector();
                  }}
                  className="h-7 px-2.5 bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-800 rounded-lg font-medium transition-colors cursor-pointer text-[11px] shrink-0"
                >
                  {isAr ? 'تغيير النموذج' : 'Change'}
                </button>
              </div>

              <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 flex items-center justify-between gap-3">
                <div>
                  <div className="font-medium text-slate-200 flex items-center gap-1.5">
                    <Globe className="w-3.5 h-3.5 text-cyan-400" />
                    <span>{isAr ? 'ربط بحث Google الحي' : 'Google Search Grounding'}</span>
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5">
                    {isAr ? 'التحقق الحي عبر الإنترنت للروابط والأخبار' : 'Live web search verification'}
                  </div>
                </div>
                <label className="relative inline-flex items-center cursor-pointer shrink-0">
                  <input
                    type="checkbox"
                    checked={settings.googleGroundingEnabled}
                    onChange={(e) => onUpdateSettings({ googleGroundingEnabled: e.target.checked })}
                    className="sr-only peer"
                  />
                  <div className="w-9 h-5 bg-slate-800 rounded-full peer peer-checked:after:translate-x-4 after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-cyan-500" />
                </label>
              </div>

              <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 space-y-2">
                <div className="font-medium text-slate-200">{isAr ? 'عمق الفحص الجنائي' : 'Inspection Depth'}</div>
                <div className="grid grid-cols-3 gap-2">
                  {[
                    { id: 'fast', labelAr: 'سريع', labelEn: 'Fast' },
                    { id: 'balanced', labelAr: 'متوازن', labelEn: 'Balanced' },
                    { id: 'deep', labelAr: 'عميق', labelEn: 'Deep' },
                  ].map((tier) => {
                    const isSelected = settings.searchDepth === tier.id;
                    return (
                      <button
                        key={tier.id}
                        type="button"
                        onClick={() => onUpdateSettings({ searchDepth: tier.id as any })}
                        className={`h-8 rounded-lg border text-xs transition-colors cursor-pointer ${
                          isSelected
                            ? 'bg-accent-500/15 border-accent-500/50 text-accent-300 font-semibold'
                            : 'bg-slate-900/60 border-slate-800 text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {isAr ? tier.labelAr : tier.labelEn}
                      </button>
                    );
                  })}
                </div>
              </div>
            </>
          )}

          {activeTab === 'audio' && (
            <>
              <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-slate-500 text-[11px]">{isAr ? 'نموذج الصوت والنبرة' : 'Audio Model & Voice'}</div>
                  <div className="font-semibold text-xs text-amber-400 font-mono truncate mt-0.5">
                    {settings.audioModelId} · {settings.voiceProfileId}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    onOpenAudioModal();
                  }}
                  className="h-7 px-2.5 bg-amber-500/10 hover:bg-amber-500/20 text-amber-300 border border-amber-500/30 rounded-lg font-medium transition-colors cursor-pointer text-[11px] shrink-0"
                >
                  {isAr ? 'تخصيص الصوت' : 'Configure'}
                </button>
              </div>

              <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 flex items-center justify-between gap-3">
                <div>
                  <div className="font-medium text-slate-200 flex items-center gap-1.5">
                    <Bell className="w-3.5 h-3.5 text-accent-400" />
                    <span>{isAr ? 'المؤثرات الصوتية التكتيكية' : 'Tactical Audio Cues'}</span>
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5">
                    {isAr ? 'تنبيهات صوتية خفيفة عند النسخ واكتمال الفحص' : 'Subtle sound feedback for actions'}
                  </div>
                </div>
                <label className="relative inline-flex items-center cursor-pointer shrink-0">
                  <input
                    type="checkbox"
                    checked={settings.soundEffectsEnabled}
                    onChange={(e) => {
                      onUpdateSettings({ soundEffectsEnabled: e.target.checked });
                      audioEngine.updateSettings({ soundEffectsEnabled: e.target.checked });
                    }}
                    className="sr-only peer"
                  />
                  <div className="w-9 h-5 bg-slate-800 rounded-full peer peer-checked:after:translate-x-4 after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-accent-500" />
                </label>
              </div>

              <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 flex items-center justify-between gap-3">
                <div>
                  <div className="font-medium text-slate-200">{isAr ? 'القراءة التلقائية للتقارير' : 'Auto-Read Reports'}</div>
                  <div className="text-[11px] text-slate-500 mt-0.5">
                    {isAr ? 'نطق ملخص التقرير فور انتهاء التحليل' : 'Speak report summary automatically'}
                  </div>
                </div>
                <label className="relative inline-flex items-center cursor-pointer shrink-0">
                  <input
                    type="checkbox"
                    checked={settings.autoReadOnComplete}
                    onChange={(e) => onUpdateSettings({ autoReadOnComplete: e.target.checked })}
                    className="sr-only peer"
                  />
                  <div className="w-9 h-5 bg-slate-800 rounded-full peer peer-checked:after:translate-x-4 after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-accent-500" />
                </label>
              </div>
            </>
          )}

          {activeTab === 'layout' && (
            <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 space-y-2.5">
              <div className="font-medium text-slate-200">{isAr ? 'عناصر الواجهة الرئيسية' : 'Workspace Visibility'}</div>
              {[
                {
                  key: 'showHeroHUD',
                  labelAr: 'شريط ملخص الجلسة العلوي',
                  labelEn: 'Session Summary Strip',
                  checked: visibility.showHeroHUD,
                },
                {
                  key: 'showLiveClock',
                  labelAr: 'ساعة التوقيت الحي في الشريط العلوي',
                  labelEn: 'Live Clock in Top Bar',
                  checked: visibility.showLiveClock,
                },
              ].map((item) => (
                <label
                  key={item.key}
                  className="flex items-center justify-between gap-3 p-2.5 rounded-lg bg-slate-900/60 border border-slate-800 cursor-pointer"
                >
                  <span className="text-slate-300">{isAr ? item.labelAr : item.labelEn}</span>
                  <input
                    type="checkbox"
                    checked={item.checked}
                    onChange={(e) => {
                      const val = e.target.checked;
                      onChangeVisibility((prev) => ({ ...prev, [item.key]: val }));
                    }}
                    className="accent-accent-500 w-4 h-4 cursor-pointer"
                  />
                </label>
              ))}
            </div>
          )}

          {activeTab === 'data' && (
            <>
              {exportNotice && (
                <div className="p-2.5 bg-emerald-500/10 border border-emerald-500/30 rounded-lg text-emerald-300 flex items-center gap-2">
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  <span>{exportNotice}</span>
                </div>
              )}

              <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 flex items-center justify-between gap-3">
                <div>
                  <div className="font-medium text-slate-200 flex items-center gap-1.5">
                    <Download className="w-3.5 h-3.5 text-accent-400" />
                    <span>{isAr ? 'تصدير قاعدة البيانات (JSON)' : 'Export Data (JSON)'}</span>
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5 tabular-nums">
                    {isAr
                      ? `${cases.length} قضايا · ${totalScans} عمليات فحص`
                      : `${cases.length} cases · ${totalScans} scans`}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleExportJSON}
                  className="h-8 px-3 bg-accent-500/15 hover:bg-accent-500/25 text-accent-300 border border-accent-500/30 rounded-lg font-medium transition-colors cursor-pointer inline-flex items-center gap-1.5 shrink-0"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>{isAr ? 'تصدير' : 'Export'}</span>
                </button>
              </div>

              {onClearAllChats && (
                <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 flex items-center justify-between gap-3">
                  <div>
                    <div className="font-medium text-slate-200 flex items-center gap-1.5">
                      <MessageSquare className="w-3.5 h-3.5 text-amber-400" />
                      <span>{isAr ? 'مسح سجل المحادثات' : 'Clear Chat Conversations'}</span>
                    </div>
                    <div className="text-[11px] text-slate-500 mt-0.5 tabular-nums">
                      {isAr
                        ? `المحادثات المحفوظة حالياً: ${chatCount}`
                        : `Saved AI analyst conversations: ${chatCount}`}
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={chatCount === 0}
                    onClick={() => setConfirmClearKind('chats')}
                    className="h-8 px-3 bg-rose-500/10 hover:bg-rose-500/20 disabled:opacity-40 text-rose-300 border border-rose-500/30 rounded-lg font-medium transition-colors cursor-pointer disabled:cursor-not-allowed text-xs shrink-0 inline-flex items-center gap-1.5"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    <span>{isAr ? 'مسح المحادثات' : 'Clear Chats'}</span>
                  </button>
                </div>
              )}

              {onClearLogs && (
                <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 flex items-center justify-between gap-3">
                  <div>
                    <div className="font-medium text-slate-200 flex items-center gap-1.5">
                      <History className="w-3.5 h-3.5 text-amber-400" />
                      <span>{isAr ? 'مسح سجل التحقيقات' : 'Clear Investigation Log'}</span>
                    </div>
                    <div className="text-[11px] text-slate-500 mt-0.5 tabular-nums">
                      {isAr
                        ? `العمليات المسجلة حالياً: ${logCount}`
                        : `Recorded investigation operations: ${logCount}`}
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={logCount === 0}
                    onClick={() => setConfirmClearKind('logs')}
                    className="h-8 px-3 bg-rose-500/10 hover:bg-rose-500/20 disabled:opacity-40 text-rose-300 border border-rose-500/30 rounded-lg font-medium transition-colors cursor-pointer disabled:cursor-not-allowed text-xs shrink-0 inline-flex items-center gap-1.5"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    <span>{isAr ? 'مسح السجل' : 'Clear Log'}</span>
                  </button>
                </div>
              )}

              <div className="bg-slate-950/60 border border-rose-500/25 rounded-lg p-3.5 flex items-center justify-between gap-3">
                <div>
                  <div className="font-medium text-rose-300 flex items-center gap-1.5">
                    <Trash2 className="w-3.5 h-3.5 text-rose-400" />
                    <span>{isAr ? 'مسح جميع السجلات وتصفير الجلسة' : 'Clear All History & Reset'}</span>
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5">
                    {isAr
                      ? 'حذف القضايا، السجلات، المحادثات، وشبكة العلاقات من المتصفح والخادم'
                      : 'Clears saved cases, logs, chats, entity graph, and server snapshot'}
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => setConfirmClearKind('all')}
                  className="h-8 px-3 bg-rose-500/10 hover:bg-rose-500/20 text-rose-300 border border-rose-500/30 rounded-lg font-medium transition-colors cursor-pointer text-xs shrink-0 inline-flex items-center gap-1.5"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>{isAr ? 'مسح الكل' : 'Reset All'}</span>
                </button>
              </div>
            </>
          )}
        </div>

        {/* Compact Footer */}
        <div className="shrink-0 px-4 py-2.5 border-t border-slate-800 bg-slate-950/70 flex items-center justify-between text-xs">
          <span className="text-[11px] text-slate-500 font-mono">
            NEXUS OSINT · {activeColorTheme.toUpperCase()} ({resolvedThemeMode.toUpperCase()})
          </span>
          <button
            type="button"
            onClick={onClose}
            className="h-8 px-3.5 bg-accent-500 hover:bg-accent-400 text-[var(--ui-accent-fg)] font-semibold rounded-lg transition-colors cursor-pointer text-xs"
          >
            {isAr ? 'إغلاق' : 'Done'}
          </button>
        </div>
      </div>

      <ConfirmDialogModal
        isOpen={confirmClearKind !== null}
        title={
          confirmClearKind === 'chats'
            ? isAr
              ? 'تأكيد مسح جميع المحادثات'
              : 'Confirm Clear All Chats'
            : confirmClearKind === 'logs'
            ? isAr
              ? 'تأكيد مسح سجل التحقيقات'
              : 'Confirm Clear Investigation Logs'
            : isAr
            ? 'تأكيد مسح كافة السجلات والبيانات'
            : 'Confirm Full Workspace Reset'
        }
        message={
          confirmClearKind === 'chats'
            ? isAr
              ? `هل أنت متأكد من حذف سجل المحادثات بالكامل (${chatCount} محادثة) من المتصفح والخادم؟`
              : `Are you sure you want to permanently delete all ${chatCount} saved AI conversations?`
            : confirmClearKind === 'logs'
            ? isAr
              ? `هل أنت متأكد من حذف سجل التحقيقات بالكامل (${logCount} سجل)؟`
              : `Are you sure you want to permanently delete all ${logCount} investigation log entries?`
            : isAr
            ? 'هل أنت متأكد من تصفير الجلسة وحذف كافة السجلات والمحادثات والقضايا وشبكة العلاقات؟ لا يمكن التراجع عن هذا الإجراء.'
            : 'Are you sure you want to erase all cases, investigation logs, chat history, and entity graph? This cannot be undone.'
        }
        detailItems={
          confirmClearKind === 'all'
            ? [
                isAr ? `${cases.length} قضايا محفوظة` : `${cases.length} saved cases`,
                isAr ? `${logCount} سجل عمليات تحقيق` : `${logCount} investigation log entries`,
                isAr ? `${chatCount} محادثة في السجل` : `${chatCount} saved chat sessions`,
              ]
            : undefined
        }
        confirmLabel={isAr ? 'نعم، تأكيد المسح' : 'Yes, Confirm Clear'}
        cancelLabel={isAr ? 'إلغاء' : 'Cancel'}
        tone="danger"
        lang={lang}
        onConfirm={() => {
          if (confirmClearKind === 'chats') {
            onClearAllChats?.();
            setExportNotice(isAr ? 'تم مسح سجل المحادثات بنجاح' : 'Chat history cleared');
          } else if (confirmClearKind === 'logs') {
            onClearLogs?.();
            setExportNotice(isAr ? 'تم مسح سجل التحقيقات بنجاح' : 'Investigation logs cleared');
          } else if (confirmClearKind === 'all') {
            onClearHistory();
            setExportNotice(isAr ? 'تم مسح جميع السجلات والبيانات بنجاح' : 'All history cleared');
          }
          setConfirmClearKind(null);
          setTimeout(() => setExportNotice(null), 3000);
        }}
        onCancel={() => setConfirmClearKind(null)}
      />
    </div>
  );
};
