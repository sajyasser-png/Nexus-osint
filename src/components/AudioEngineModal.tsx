import React, { useState } from 'react';
import {
  Radio,
  Check,
  X,
  RefreshCw,
  Play,
  Square,
  Gauge,
  Sliders,
  Sparkles,
  User,
  Search,
  AlertTriangle,
} from 'lucide-react';
import { AudioModelInfo, ModelsSyncMeta, PlatformSettings } from '../types/osint';
import { audioEngine, AudioPlaybackState } from '../services/audioEngine';

interface AudioEngineModalProps {
  isOpen: boolean;
  onClose: () => void;
  models: AudioModelInfo[];
  selectedModelId: string;
  selectedVoiceId: string;
  onSelectModel: (modelId: string) => void;
  onSelectVoice: (voiceId: string) => void;
  onRefreshModels: () => Promise<ModelsSyncMeta | null | void>;
  isLoading: boolean;
  syncMeta?: ModelsSyncMeta | null;
  settings: PlatformSettings;
  onUpdateSettings: (settings: Partial<PlatformSettings>) => void;
  lang: 'ar' | 'en';
}

export const AudioEngineModal: React.FC<AudioEngineModalProps> = ({
  isOpen,
  onClose,
  models,
  selectedModelId,
  selectedVoiceId,
  onSelectModel,
  onSelectVoice,
  onRefreshModels,
  isLoading,
  syncMeta,
  settings,
  onUpdateSettings,
  lang,
}) => {
  const isAr = lang === 'ar';
  const [testText, setTestText] = useState<string>(
    isAr
      ? 'محرك الصوت في منصة NEXUS OSINT جاهز لقراءة التقارير والتحليلات.'
      : 'NEXUS OSINT Audio Engine is ready to read intelligence reports.'
  );
  const [testState, setTestState] = useState<AudioPlaybackState>('idle');
  const [testError, setTestError] = useState<string | null>(null);
  const [lastSynthModel, setLastSynthModel] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [filterCategory, setFilterCategory] = useState<'all' | 'audio_optimized' | 'flash' | 'pro'>('all');
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [refreshNotice, setRefreshNotice] = useState<{
    type: 'success' | 'warning';
    text: string;
  } | null>(null);

  if (!isOpen) return null;

  const handleRefresh = async () => {
    setIsRefreshing(true);
    setRefreshNotice(null);
    try {
      const result = await onRefreshModels();
      if (result && typeof result === 'object') {
        if (result.refreshError) {
          setRefreshNotice({ type: 'warning', text: result.refreshError });
        } else {
          setRefreshNotice({
            type: 'success',
            text: isAr
              ? `تم تحديث وحفظ ${result.total} نموذجاً صوتياً`
              : `Updated & saved ${result.total} audio models`,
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

  const currentModel = models.find((m) => m.id === selectedModelId) || models[0];
  const availableVoices = currentModel?.supportedVoices || [];

  const filteredModels = models.filter((m) => {
    const q = searchQuery.toLowerCase();
    const matchesSearch =
      !q ||
      m.id.toLowerCase().includes(q) ||
      m.displayName.toLowerCase().includes(q) ||
      m.description.toLowerCase().includes(q);

    if (!matchesSearch) return false;
    if (filterCategory === 'all') return true;
    if (filterCategory === 'audio_optimized') {
      return Boolean(m.isAudioTuned || m.id.includes('-tts') || m.id.includes('audio'));
    }
    if (filterCategory === 'flash') return m.id.includes('flash') || m.id.includes('lite');
    if (filterCategory === 'pro') return m.id.includes('pro');
    return true;
  });

  const isPlayingOrLoadingTest = testState === 'loading' || testState === 'playing';

  const handleTestVoice = () => {
    if (isPlayingOrLoadingTest) {
      audioEngine.stop();
      setTestState('idle');
    } else {
      setTestError(null);
      setLastSynthModel(null);
      audioEngine.updateSettings({
        audioModelId: selectedModelId,
        voiceProfileId: selectedVoiceId,
        speechRate: settings.speechRate,
        speechPitch: settings.speechPitch,
      });
      setTestState('loading');
      const unsub = audioEngine.subscribe((state, _text, _title, meta) => {
        setTestState(state);
        if (meta?.usedModel) setLastSynthModel(meta.usedModel);
        if (meta?.errorMessage) setTestError(meta.errorMessage);
        if (state === 'idle') {
          unsub();
        }
      });
      void audioEngine.speak(testText, isAr ? 'اختبار قارئ Gemini TTS' : 'Gemini TTS Voice Test');
    }
  };

  const handleClose = () => {
    audioEngine.stop();
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm"
      dir={isAr ? 'rtl' : 'ltr'}
      onClick={handleClose}
    >
      <div
        className="bg-slate-900 border border-slate-800 rounded-xl max-w-3xl w-full max-h-[88vh] flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Compact Header */}
        <div className="shrink-0 flex items-center justify-between px-4 py-3 border-b border-slate-800 bg-slate-950/60">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded-lg bg-amber-500/10 border border-amber-500/25 flex items-center justify-center text-amber-400 shrink-0">
              <Radio className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-slate-100 truncate">
                {isAr ? 'محرك نطق Gemini TTS العصبي' : 'Gemini TTS Neural Engine'}
              </h2>
              <p className="text-[11px] text-slate-400 truncate">
                {isAr
                  ? 'قارئ Gemini حصري بتراجع تلقائي من الأحدث للأقدم (3.8 -> 2.5)'
                  : 'Pure Gemini TTS with automatic newest-to-oldest fallback (3.8 -> 2.5)'}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={handleRefresh}
              disabled={isLoading || isRefreshing}
              className="h-7 px-2.5 text-slate-300 hover:text-emerald-400 hover:bg-slate-800 rounded-lg border border-slate-800 inline-flex items-center gap-1.5 text-[11px] transition-colors disabled:opacity-50 cursor-pointer"
              title={isAr ? 'تحديث النماذج' : 'Refresh Models'}
            >
              <RefreshCw className={`w-3 h-3 ${isLoading || isRefreshing ? 'animate-spin text-emerald-400' : ''}`} />
              <span className="hidden sm:inline">{isAr ? 'تحديث' : 'Refresh'}</span>
            </button>
            <button
              type="button"
              onClick={handleClose}
              className="h-7 w-7 text-slate-400 hover:text-slate-100 hover:bg-slate-800 rounded-lg flex items-center justify-center transition-colors cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 min-h-0 overflow-y-auto p-4 space-y-5 text-xs">
          {/* Section 1: All API Models */}
          <div className="space-y-2.5">
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <h3 className="font-semibold text-slate-200 flex items-center gap-1.5">
                <Sliders className="w-3.5 h-3.5 text-emerald-400" />
                <span>{isAr ? 'كافة النماذج المتاحة عبر API بدون استثناء' : 'All API Models (Complete List)'}</span>
              </h3>
              <div className="flex items-center gap-2 text-[11px] font-mono text-slate-400 tabular-nums">
                {refreshNotice ? (
                  <span className={refreshNotice.type === 'warning' ? 'text-amber-400' : 'text-emerald-400'}>
                    {refreshNotice.text}
                  </span>
                ) : formattedSyncTime ? (
                  <span>
                    {isAr ? `آخر تحديث: ${formattedSyncTime}` : `Synced: ${formattedSyncTime}`}
                    {' · '}
                    {isAr ? 'حفظ يومي 24س' : 'Saved 24h'}
                  </span>
                ) : null}
                {(refreshNotice || formattedSyncTime) && <span className="text-slate-700">·</span>}
                <span>
                  {filteredModels.length} / {models.length}
                </span>
              </div>
            </div>

            <div className="flex flex-col sm:flex-row gap-2">
              <div className="relative flex-1">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute start-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder={isAr ? 'ابحث في كافة النماذج...' : 'Search all models...'}
                  className="w-full h-8 bg-slate-950 border border-slate-800 rounded-lg ps-8 pe-3 text-xs text-slate-200 focus:outline-none focus:border-emerald-500/50 font-mono"
                />
              </div>

              <div className="flex items-center gap-1 overflow-x-auto">
                {[
                  { id: 'all', labelAr: `الكل (${models.length})`, labelEn: `All (${models.length})` },
                  { id: 'audio_optimized', labelAr: 'موصى للصوت', labelEn: 'Audio Tuned' },
                  { id: 'flash', labelAr: 'Flash', labelEn: 'Flash' },
                  { id: 'pro', labelAr: 'Pro', labelEn: 'Pro' },
                ].map((cat) => (
                  <button
                    key={cat.id}
                    type="button"
                    onClick={() => setFilterCategory(cat.id as any)}
                    className={`h-8 px-2.5 rounded-lg border text-[11px] font-medium whitespace-nowrap transition-colors cursor-pointer ${
                      filterCategory === cat.id
                        ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {isAr ? cat.labelAr : cat.labelEn}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 max-h-[240px] overflow-y-auto pe-1">
              {filteredModels.length === 0 ? (
                <div className="col-span-2 text-center py-6 text-slate-500 bg-slate-950/40 rounded-lg border border-slate-800">
                  {isAr ? 'لا توجد نماذج مطابقة لبحثك' : 'No models matched your search'}
                </div>
              ) : (
                filteredModels.map((model) => {
                  const isSelected = model.id === selectedModelId;
                  return (
                    <button
                      key={model.id}
                      type="button"
                      onClick={() => onSelectModel(model.id)}
                      className={`p-2.5 rounded-lg border text-start transition-colors cursor-pointer relative ${
                        isSelected
                          ? 'bg-amber-500/10 border-amber-500/50'
                          : 'bg-slate-950/60 border-slate-800/80 hover:border-slate-700'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <span className="font-semibold text-slate-100 text-xs truncate">{model.displayName}</span>
                        {isSelected ? (
                          <Check className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                        ) : (
                          <span className="font-mono text-[10px] text-slate-500 shrink-0">
                            {model.latency || 'Realtime'}
                          </span>
                        )}
                      </div>
                      <p className="text-[11px] text-slate-400 line-clamp-1">{model.description}</p>
                      <div className="flex items-center justify-between text-[10px] font-mono text-slate-500 mt-1.5">
                        <span className="truncate">{model.id}</span>
                        <span>{model.sampleRateHz ? `${model.sampleRateHz / 1000}kHz` : 'HD'}</span>
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </div>

          {/* Section 2: Voice Profiles */}
          <div className="space-y-2">
            <h3 className="font-semibold text-slate-200 flex items-center gap-1.5">
              <User className="w-3.5 h-3.5 text-cyan-400" />
              <span>{isAr ? 'شخصيات الصوت' : 'Voice Personas'}</span>
            </h3>
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
              {availableVoices.map((voice) => {
                const isSelected = voice.id === selectedVoiceId;
                return (
                  <button
                    key={voice.id}
                    type="button"
                    onClick={() => onSelectVoice(voice.id)}
                    className={`p-2.5 rounded-lg border text-start transition-colors cursor-pointer ${
                      isSelected
                        ? 'bg-cyan-500/10 border-cyan-500/50 text-cyan-200'
                        : 'bg-slate-950/50 border-slate-800 hover:border-slate-700 text-slate-300'
                    }`}
                  >
                    <div className="flex items-center justify-between mb-0.5">
                      <span className="font-semibold text-xs">{voice.name}</span>
                      {isSelected ? (
                        <Check className="w-3.5 h-3.5 text-cyan-400" />
                      ) : (
                        <span className="text-[10px] text-slate-500 uppercase font-mono">{voice.gender}</span>
                      )}
                    </div>
                    <p className="text-[10px] text-slate-400 line-clamp-1">
                      {isAr ? voice.toneAr : voice.description}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Section 3: Rate, Pitch & Auto-Read */}
          <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 space-y-3">
            <div className="font-semibold text-slate-300 flex items-center gap-1.5">
              <Gauge className="w-3.5 h-3.5 text-emerald-400" />
              <span>{isAr ? 'السرعة والنبرة' : 'Rate & Pitch'}</span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <div className="flex justify-between items-center mb-1 text-[11px]">
                  <span className="text-slate-400">{isAr ? 'السرعة' : 'Rate'}</span>
                  <span className="font-mono text-emerald-400 tabular-nums">{settings.speechRate}x</span>
                </div>
                <input
                  type="range"
                  min="0.5"
                  max="2.0"
                  step="0.1"
                  value={settings.speechRate}
                  onChange={(e) => onUpdateSettings({ speechRate: parseFloat(e.target.value) })}
                  className="w-full accent-emerald-500 cursor-pointer"
                />
              </div>

              <div>
                <div className="flex justify-between items-center mb-1 text-[11px]">
                  <span className="text-slate-400">{isAr ? 'الطبقة' : 'Pitch'}</span>
                  <span className="font-mono text-cyan-400 tabular-nums">{settings.speechPitch}x</span>
                </div>
                <input
                  type="range"
                  min="0.7"
                  max="1.4"
                  step="0.05"
                  value={settings.speechPitch}
                  onChange={(e) => onUpdateSettings({ speechPitch: parseFloat(e.target.value) })}
                  className="w-full accent-cyan-500 cursor-pointer"
                />
              </div>
            </div>

            <div className="pt-2.5 border-t border-slate-800/80 flex items-center justify-between gap-2">
              <div>
                <div className="font-medium text-slate-200">{isAr ? 'القراءة التلقائية للتقارير' : 'Auto-Read Reports'}</div>
                <div className="text-[11px] text-slate-500">
                  {isAr ? 'نطق الملخص فور انتهاء الفحص' : 'Speak summary upon scan completion'}
                </div>
              </div>
              <label className="relative inline-flex items-center cursor-pointer shrink-0">
                <input
                  type="checkbox"
                  checked={settings.autoReadOnComplete}
                  onChange={(e) => onUpdateSettings({ autoReadOnComplete: e.target.checked })}
                  className="sr-only peer"
                />
                <div className="w-9 h-5 bg-slate-800 rounded-full peer peer-checked:after:translate-x-4 after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-emerald-500" />
              </label>
            </div>
          </div>

          {/* Section 4: Quick Test */}
          <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5 space-y-2">
            <div className="font-semibold text-slate-300 flex items-center gap-1.5">
              <Sparkles className="w-3.5 h-3.5 text-amber-400" />
              <span>{isAr ? 'تجربة النطق' : 'Voice Preview'}</span>
            </div>
            <div className="flex gap-2">
              <input
                type="text"
                value={testText}
                onChange={(e) => setTestText(e.target.value)}
                className="flex-1 h-8 bg-slate-900 border border-slate-800 rounded-lg px-2.5 text-xs text-slate-200 focus:outline-none focus:border-emerald-500/50"
              />
              <button
                type="button"
                onClick={handleTestVoice}
                className={`h-8 px-3 rounded-lg font-semibold text-xs inline-flex items-center gap-1.5 transition-colors cursor-pointer shrink-0 ${
                  isPlayingOrLoadingTest
                    ? 'bg-rose-500 hover:bg-rose-400 text-white'
                    : 'bg-amber-500 hover:bg-amber-400 text-white dark:text-slate-950'
                }`}
              >
                {testState === 'loading' ? (
                  <>
                    <RefreshCw className="w-3 h-3 animate-spin" />
                    <span>{isAr ? 'جاري التوليد...' : 'Generating...'}</span>
                  </>
                ) : isPlayingOrLoadingTest ? (
                  <>
                    <Square className="w-3 h-3 fill-current" />
                    <span>{isAr ? 'إيقاف' : 'Stop'}</span>
                  </>
                ) : (
                  <>
                    <Play className="w-3 h-3 fill-current" />
                    <span>{isAr ? 'تشغيل' : 'Test'}</span>
                  </>
                )}
              </button>
            </div>
            {lastSynthModel && (
              <div className="text-[11px] font-mono text-emerald-400">
                {isAr ? 'النموذج الفعلي المستخدم:' : 'Synthesized via:'} {lastSynthModel}
              </div>
            )}
            {testError && (
              <div className="flex items-start gap-1.5 text-[11px] text-rose-300 bg-rose-500/10 border border-rose-500/25 rounded-md px-2.5 py-1.5">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5 text-rose-400" />
                <span>{testError}</span>
              </div>
            )}
          </div>
        </div>

        {/* Compact Footer */}
        <div className="shrink-0 px-4 py-2.5 border-t border-slate-800 bg-slate-950/70 flex items-center justify-between gap-2 text-[11px]">
          <div className="text-slate-400 font-mono truncate">
            <span className="text-emerald-400">{selectedModelId}</span>
            <span className="mx-1.5 text-slate-600">·</span>
            <span className="text-cyan-400">{selectedVoiceId}</span>
          </div>
          <button
            type="button"
            onClick={handleClose}
            className="h-8 px-3.5 bg-accent-500 hover:bg-accent-400 text-[var(--ui-accent-fg)] font-semibold rounded-lg transition-colors cursor-pointer text-xs shrink-0"
          >
            {isAr ? 'حفظ واعتماد' : 'Save'}
          </button>
        </div>
      </div>
    </div>
  );
};
