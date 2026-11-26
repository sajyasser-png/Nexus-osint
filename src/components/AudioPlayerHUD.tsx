import React, { useState, useEffect } from 'react';
import { Volume2, Pause, Play, Square, Settings, RefreshCw, AlertTriangle, X } from 'lucide-react';
import { audioEngine, AudioPlaybackState } from '../services/audioEngine';

interface AudioPlayerHUDProps {
  lang: 'ar' | 'en';
  onOpenAudioSettings?: () => void;
  selectedVoiceId?: string;
  selectedModelId?: string;
}

export const AudioPlayerHUD: React.FC<AudioPlayerHUDProps> = ({
  lang,
  onOpenAudioSettings,
  selectedVoiceId = 'Aoede',
  selectedModelId = 'gemini-3.8-flash-lite-tts',
}) => {
  const isAr = lang === 'ar';
  const [playbackState, setPlaybackState] = useState<AudioPlaybackState>('idle');
  const [currentTitle, setCurrentTitle] = useState<string>('');
  const [usedModel, setUsedModel] = useState<string>(selectedModelId);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [currentRate, setCurrentRate] = useState<number>(1.0);

  useEffect(() => {
    const unsub = audioEngine.subscribe((state, _text, title, meta) => {
      setPlaybackState(state);
      setCurrentTitle(title);
      if (meta?.usedModel) setUsedModel(meta.usedModel);
      setErrorMessage(meta?.errorMessage || null);
    });
    return unsub;
  }, []);

  if (playbackState === 'idle' && !errorMessage) return null;

  const isLoading = playbackState === 'loading';
  const isPlaying = playbackState === 'playing';

  const cycleRate = () => {
    const rates = [1.0, 1.25, 1.5, 0.8];
    const nextIdx = (rates.indexOf(currentRate) + 1) % rates.length;
    const nextRate = rates[nextIdx];
    setCurrentRate(nextRate);
    audioEngine.updateSettings({ speechRate: nextRate });
  };

  return (
    <div
      className={`fixed bottom-3 ${isAr ? 'left-3' : 'right-3'} z-50 bg-slate-900/95 border ${
        errorMessage ? 'border-rose-500/50' : 'border-slate-700/80'
      } rounded-xl px-3 py-2 shadow-xl backdrop-blur-md flex items-center gap-2.5 max-w-sm`}
      dir={isAr ? 'rtl' : 'ltr'}
    >
      {errorMessage ? (
        <>
          <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
          <div className="min-w-0 flex-1">
            <div className="text-[11px] font-semibold text-rose-300">
              {isAr ? 'خطأ قارئ Gemini TTS' : 'Gemini TTS Error'}
            </div>
            <div className="text-[10px] text-rose-200/80 line-clamp-2">{errorMessage}</div>
          </div>
          {onOpenAudioSettings && (
            <button
              type="button"
              onClick={onOpenAudioSettings}
              className="w-7 h-7 rounded-md text-slate-300 hover:text-slate-100 hover:bg-slate-800 flex items-center justify-center transition-colors cursor-pointer shrink-0"
              title={isAr ? 'إعدادات الصوت' : 'Audio Settings'}
            >
              <Settings className="w-3.5 h-3.5" />
            </button>
          )}
          <button
            type="button"
            onClick={() => audioEngine.clearError()}
            className="w-7 h-7 rounded-md text-slate-400 hover:text-slate-100 hover:bg-slate-800 flex items-center justify-center transition-colors cursor-pointer shrink-0"
            title={isAr ? 'إغلاق' : 'Dismiss'}
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </>
      ) : (
        <>
          {isLoading ? (
            <RefreshCw className="w-4 h-4 text-amber-400 animate-spin shrink-0" />
          ) : (
            <Volume2 className="w-4 h-4 text-amber-400 shrink-0" />
          )}

          <div className="min-w-0 flex-1">
            <div className="text-xs font-medium text-slate-100 truncate">
              {isLoading
                ? isAr
                  ? 'جاري التوليد عبر Gemini TTS...'
                  : 'Synthesizing via Gemini TTS...'
                : currentTitle || (isAr ? 'قراءة التقرير' : 'Reading Report')}
            </div>
            <div className="text-[10px] text-slate-400 font-mono truncate">
              {usedModel || selectedModelId} · {selectedVoiceId} · {currentRate}x
            </div>
          </div>

          <div className="flex items-center gap-1 shrink-0">
            <button
              type="button"
              onClick={cycleRate}
              className="h-7 px-1.5 rounded-md text-[11px] font-mono text-slate-300 hover:bg-slate-800 transition-colors cursor-pointer tabular-nums"
              title={isAr ? 'تغيير السرعة' : 'Speed'}
            >
              {currentRate}x
            </button>

            {!isLoading && (
              <button
                type="button"
                onClick={() => (isPlaying ? audioEngine.pause() : audioEngine.resume())}
                className="w-7 h-7 rounded-md bg-accent-500 hover:bg-accent-400 text-[var(--ui-accent-fg)] flex items-center justify-center transition-colors cursor-pointer"
                title={isPlaying ? (isAr ? 'إيقاف مؤقت' : 'Pause') : (isAr ? 'استئناف' : 'Resume')}
              >
                {isPlaying ? <Pause className="w-3.5 h-3.5 fill-current" /> : <Play className="w-3.5 h-3.5 fill-current" />}
              </button>
            )}

            <button
              type="button"
              onClick={() => audioEngine.stop()}
              className="w-7 h-7 rounded-md text-slate-400 hover:text-rose-400 hover:bg-slate-800 flex items-center justify-center transition-colors cursor-pointer"
              title={isAr ? 'إيقاف' : 'Stop'}
            >
              <Square className="w-3.5 h-3.5 fill-current" />
            </button>

            {onOpenAudioSettings && (
              <button
                type="button"
                onClick={onOpenAudioSettings}
                className="w-7 h-7 rounded-md text-slate-400 hover:text-slate-100 hover:bg-slate-800 flex items-center justify-center transition-colors cursor-pointer"
                title={isAr ? 'إعدادات الصوت' : 'Audio Settings'}
              >
                <Settings className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </>
      )}
    </div>
  );
};
