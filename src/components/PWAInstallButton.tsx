import React, { useState } from 'react';
import { Download, Share, X, WifiOff, Smartphone, Monitor } from 'lucide-react';
import { usePWAInstall } from '../hooks/usePWAInstall';
import { useOnlineStatus } from '../hooks/useOnlineStatus';
import { audioEngine } from '../services/audioEngine';

interface PWAInstallButtonProps {
  lang: 'ar' | 'en';
  compact?: boolean;
}

export const PWAInstallButton: React.FC<PWAInstallButtonProps> = ({ lang, compact = false }) => {
  const { isInstallable, isInstalled, isIOS, isInIframe, install } = usePWAInstall();
  const [showGuideModal, setShowGuideModal] = useState(false);
  const isAr = lang === 'ar';

  // Suppress automatically when already running as an installed standalone PWA
  if (isInstalled) {
    return null;
  }

  const handleClick = async () => {
    audioEngine.playTacticalCue('click');
    if (isInstallable) {
      await install();
      return;
    }
    setShowGuideModal(true);
  };

  return (
    <>
      <button
        type="button"
        onClick={handleClick}
        className={`h-7 px-2 rounded-md text-[11px] font-medium inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
          isInstallable
            ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/35 hover:bg-emerald-500/25'
            : 'text-slate-300 hover:text-emerald-400 hover:bg-slate-800/70 border border-slate-800/80'
        }`}
        title={isAr ? 'تثبيت التطبيق على الجهاز (PWA)' : 'Install App (PWA)'}
      >
        <Download className="w-3.5 h-3.5 shrink-0" />
        {!compact && (
          <span className="hidden sm:inline">{isAr ? 'تثبيت' : 'Install'}</span>
        )}
      </button>

      {showGuideModal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-xs p-4"
          onClick={() => setShowGuideModal(false)}
        >
          <div
            className="w-full max-w-md rounded-xl bg-slate-900 border border-slate-800 p-5 shadow-2xl space-y-4 text-start"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <Download className="w-4 h-4 text-emerald-400" />
                <span>{isAr ? 'تثبيت NEXUS OSINT كتطبيق' : 'Install NEXUS OSINT App'}</span>
              </div>
              <button
                type="button"
                onClick={() => setShowGuideModal(false)}
                className="w-7 h-7 rounded-lg flex items-center justify-center text-slate-400 hover:text-slate-100 hover:bg-slate-800 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {isIOS ? (
              <div className="space-y-3 text-xs text-slate-300 leading-relaxed">
                <div className="flex items-center gap-2 text-emerald-400 font-medium">
                  <Smartphone className="w-4 h-4 shrink-0" />
                  <span>{isAr ? 'خطوات التثبيت على iPhone / iPad (Safari):' : 'Install on iPhone / iPad (Safari):'}</span>
                </div>
                <ol className="space-y-2 list-decimal list-inside text-slate-300">
                  <li>
                    {isAr ? 'افتح رابط الإنتاج مباشرة في متصفح Safari ثم اضغط على زر ' : 'Open the production URL in Safari and tap the '}
                    <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-slate-800 text-slate-100 font-medium">
                      <Share className="w-3 h-3" />
                      {isAr ? 'المشاركة' : 'Share'}
                    </span>
                    .
                  </li>
                  <li>
                    {isAr
                      ? 'مرّر للأسفل واختر "إضافة إلى الشاشة الرئيسية" (Add to Home Screen).'
                      : 'Scroll down and tap "Add to Home Screen".'}
                  </li>
                  <li>
                    {isAr ? 'اضغط "إضافة" ليظهر التطبيق بوضع مستقل كامل الشاشة.' : 'Tap "Add" to launch in standalone app mode.'}
                  </li>
                </ol>
              </div>
            ) : (
              <div className="space-y-3 text-xs text-slate-300 leading-relaxed">
                <div className="flex items-center gap-2 text-emerald-400 font-medium">
                  <Monitor className="w-4 h-4 shrink-0" />
                  <span>{isAr ? 'خطوات التثبيت على Chrome / Edge / Android:' : 'Install on Chrome / Edge / Android:'}</span>
                </div>
                {isInIframe && (
                  <p className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-amber-300">
                    {isAr
                      ? 'ملاحظة: المتصفحات لا تتيح زر التثبيت المباشر داخل إطار المعاينة. افتح رابط الإنتاج مباشرة في تبويب مستقل وسيتفعّل التثبيت بنقرة واحدة.'
                      : 'Note: Browsers block direct PWA installation inside preview iframes. Open the production URL directly in its own browser tab for 1-click install.'}
                  </p>
                )}
                <ol className="space-y-2 list-decimal list-inside text-slate-300">
                  <li>
                    {isAr
                      ? 'افتح رابط الإنتاج المباشر في متصفح Chrome أو Edge.'
                      : 'Open the production URL directly in Chrome or Edge.'}
                  </li>
                  <li>
                    {isAr
                      ? 'اضغط على أيقونة التثبيت في شريط العنوان أو زر "تثبيت" في أعلى المنصة، أو من القائمة اختر "تثبيت التطبيق" (Install App).'
                      : 'Click the install icon in the address bar, the top Install button, or choose "Install App" from the browser menu.'}
                  </li>
                </ol>
              </div>
            )}

            <button
              type="button"
              onClick={() => setShowGuideModal(false)}
              className="w-full h-8 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-100 text-xs font-medium transition-colors cursor-pointer"
            >
              {isAr ? 'إغلاق' : 'Close'}
            </button>
          </div>
        </div>
      )}
    </>
  );
};

export const OfflineIndicator: React.FC<{ lang: 'ar' | 'en' }> = ({ lang }) => {
  const isOnline = useOnlineStatus();
  const isAr = lang === 'ar';

  if (isOnline) return null;

  return (
    <div className="fixed bottom-4 left-4 z-50 flex items-center gap-2 rounded-lg bg-slate-900 border border-amber-500/40 px-3 py-1.5 text-xs font-medium text-amber-300 shadow-lg">
      <WifiOff className="w-3.5 h-3.5 text-amber-400 shrink-0" />
      <span>
        {isAr
          ? 'وضع عدم الاتصال — يتم استخدام البيانات المخزنة مؤقتاً'
          : 'Offline Mode — Using cached workspace data'}
      </span>
    </div>
  );
};
