import React from 'react';
import { X } from 'lucide-react';

interface HeroHUDProps {
  totalScans: number;
  activeCaseName?: string;
  selectedModel?: string;
  onDismiss?: () => void;
  lang: 'ar' | 'en';
}

export const HeroHUD: React.FC<HeroHUDProps> = ({
  totalScans,
  activeCaseName,
  selectedModel = 'gemini-4-hydrogen',
  onDismiss,
  lang,
}) => {
  const isAr = lang === 'ar';

  return (
    <div className="shrink-0 bg-slate-900/50 border-b border-slate-800/80 px-3 sm:px-4 py-2 flex flex-nowrap items-center justify-between gap-4 text-xs overflow-x-auto overflow-y-hidden">
      <div className="flex items-center gap-3 flex-nowrap shrink-0 text-slate-400">
        <span className="text-slate-200 font-medium whitespace-nowrap">
          {isAr ? 'ملخص الجلسة' : 'Session Overview'}
        </span>
        <span className="text-slate-700" aria-hidden="true">·</span>
        <span className="whitespace-nowrap">
          {isAr ? 'عمليات الفحص:' : 'Scans:'}{' '}
          <strong className="font-mono text-slate-100 tabular-nums">{totalScans}</strong>
        </span>
        <span className="text-slate-700" aria-hidden="true">·</span>
        <span className="whitespace-nowrap">
          {isAr ? 'المحرك:' : 'Model:'}{' '}
          <strong className="font-mono text-accent-400">{selectedModel}</strong>
        </span>
        {activeCaseName && (
          <>
            <span className="text-slate-700" aria-hidden="true">·</span>
            <span className="truncate max-w-[200px]">
              {isAr ? 'القضية:' : 'Case:'}{' '}
              <strong className="text-slate-200">{activeCaseName}</strong>
            </span>
          </>
        )}
      </div>

      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          className="w-6 h-6 rounded flex items-center justify-center text-slate-500 hover:text-slate-200 hover:bg-slate-800 transition-colors cursor-pointer shrink-0"
          title={isAr ? 'إخفاء الشريط' : 'Hide Strip'}
        >
          <X className="w-3.5 h-3.5" />
        </button>
      )}
    </div>
  );
};
