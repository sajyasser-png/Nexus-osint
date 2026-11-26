import React from 'react';
import { Eye, EyeOff, Sliders, Volume2 } from 'lucide-react';
import { WindowVisibilityState } from '../types/osint';
import { audioEngine } from '../services/audioEngine';

interface WindowVisibilityBarProps {
  visibility: WindowVisibilityState;
  onChangeVisibility: (updater: (prev: WindowVisibilityState) => WindowVisibilityState) => void;
  onOpenAdvancedSettings: () => void;
  onOpenAudioModal: () => void;
  lang: 'ar' | 'en';
}

export const WindowVisibilityBar: React.FC<WindowVisibilityBarProps> = ({
  visibility,
  onChangeVisibility,
  onOpenAdvancedSettings,
  onOpenAudioModal,
  lang,
}) => {
  const isAr = lang === 'ar';

  const applyPreset = (mode: 'full' | 'compact' | 'focus') => {
    audioEngine.playTacticalCue('click');
    if (mode === 'full') {
      onChangeVisibility(() => ({
        showHeroHUD: true,
        showLiveClock: true,
        showActionPresets: true,
        showNetworkGraphQuick: true,
        showAnalystQuickBar: true,
        fullscreenModule: null,
      }));
    } else if (mode === 'compact') {
      onChangeVisibility(() => ({
        showHeroHUD: false,
        showLiveClock: true,
        showActionPresets: false,
        showNetworkGraphQuick: false,
        showAnalystQuickBar: false,
        fullscreenModule: null,
      }));
    } else {
      onChangeVisibility(() => ({
        showHeroHUD: false,
        showLiveClock: false,
        showActionPresets: false,
        showNetworkGraphQuick: false,
        showAnalystQuickBar: false,
        fullscreenModule: 'focus',
      }));
    }
  };

  return (
    <div
      className="shrink-0 bg-slate-900/70 border-b border-slate-800/80 px-3 sm:px-4 py-1.5 flex flex-nowrap items-center justify-between gap-2 text-[11px] overflow-x-auto overflow-y-hidden"
      dir={isAr ? 'rtl' : 'ltr'}
    >
      <div className="flex flex-nowrap items-center gap-1.5 shrink-0">
        <button
          type="button"
          onClick={() => {
            audioEngine.playTacticalCue('click');
            onChangeVisibility((prev) => ({ ...prev, showHeroHUD: !prev.showHeroHUD }));
          }}
          className={`h-7 px-2 rounded-md inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap ${
            visibility.showHeroHUD
              ? 'bg-slate-800 text-slate-100'
              : 'text-slate-500 hover:text-slate-300 hover:bg-slate-800/50'
          }`}
        >
          {visibility.showHeroHUD ? <Eye className="w-3 h-3 text-accent-400" /> : <EyeOff className="w-3 h-3" />}
          <span>{isAr ? 'شريط الملخص' : 'Overview Strip'}</span>
        </button>

        <button
          type="button"
          onClick={() => {
            audioEngine.playTacticalCue('click');
            onChangeVisibility((prev) => ({ ...prev, showLiveClock: !prev.showLiveClock }));
          }}
          className={`h-7 px-2 rounded-md inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap ${
            visibility.showLiveClock
              ? 'bg-slate-800 text-slate-100'
              : 'text-slate-500 hover:text-slate-300 hover:bg-slate-800/50'
          }`}
        >
          {visibility.showLiveClock ? <Eye className="w-3 h-3 text-accent-400" /> : <EyeOff className="w-3 h-3" />}
          <span>{isAr ? 'الساعة' : 'Clock'}</span>
        </button>

        <div className="h-3.5 w-px bg-slate-800 mx-1" aria-hidden="true" />

        <div className="inline-flex items-center gap-0.5 bg-slate-950 p-0.5 rounded-md border border-slate-800">
          {(
            [
              { id: 'compact', ar: 'مدمج', en: 'Compact' },
              { id: 'full', ar: 'كامل', en: 'Full' },
              { id: 'focus', ar: 'تركيز', en: 'Focus' },
            ] as const
          ).map((preset) => (
            <button
              key={preset.id}
              type="button"
              onClick={() => applyPreset(preset.id)}
              className="h-6 px-2 rounded text-[11px] text-slate-400 hover:text-slate-100 hover:bg-slate-800 transition-colors cursor-pointer whitespace-nowrap"
            >
              {isAr ? preset.ar : preset.en}
            </button>
          ))}
        </div>
      </div>

      <div className="flex items-center gap-1.5">
        <button
          type="button"
          onClick={onOpenAudioModal}
          className="h-7 px-2 rounded-md text-slate-400 hover:text-slate-100 hover:bg-slate-800 inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
        >
          <Volume2 className="w-3.5 h-3.5 text-amber-400" />
          <span>{isAr ? 'الصوت' : 'Audio'}</span>
        </button>
        <button
          type="button"
          onClick={onOpenAdvancedSettings}
          className="h-7 px-2 rounded-md text-slate-400 hover:text-slate-100 hover:bg-slate-800 inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
        >
          <Sliders className="w-3.5 h-3.5 text-accent-400" />
          <span>{isAr ? 'الإعدادات' : 'Settings'}</span>
        </button>
      </div>
    </div>
  );
};
