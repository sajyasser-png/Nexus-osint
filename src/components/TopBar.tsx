import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  PanelRight,
  PanelLeft,
  Plus,
  Globe,
  Maximize2,
  Minimize2,
  LayoutGrid,
  Menu,
  Lock,
  ChevronLeft,
  ChevronRight,
} from 'lucide-react';
import { LiveClockHUD } from './LiveClockHUD';
import { PWAInstallButton } from './PWAInstallButton';
import { audioEngine } from '../services/audioEngine';

interface TopBarProps {
  activeTab: string;
  lang: 'ar' | 'en';
  setLang: (lang: 'ar' | 'en') => void;
  onNewCaseClick: () => void;
  activeCaseCount: number;
  showLiveClock?: boolean;
  isSidebarCollapsed: boolean;
  onToggleSidebar: () => void;
  onOpenMobileMenu: () => void;
  isFocusMode: boolean;
  onToggleFocusMode: () => void;
  showLayoutBar: boolean;
  onToggleLayoutBar: () => void;
  onLockScreen: () => void;
}

const MODULE_LABELS: Record<string, { ar: string; en: string }> = {
  analyst: { ar: 'المحلل الذكي', en: 'AI Analyst' },
  livepulse: { ar: 'رادار 360° المباشر', en: 'Live Pulse & 360°' },
  powerlab: { ar: 'مختبر التحري المتقدم', en: 'Power Recon Lab' },
  domain: { ar: 'استخبارات النطاق', en: 'Domain Recon' },
  ipintel: { ar: 'استخبارات الـ IP', en: 'IP & Network' },
  spoofing: { ar: 'الانتحال والأرشيف', en: 'Spoofing & Archive' },
  threatlab: { ar: 'الثغرات والبصمة', en: 'CVE & Surface' },
  tracer: { ar: 'تتبع الروابط', en: 'Link Tracer' },
  correlator: { ar: 'البصمة الرقمية', en: 'Account Recon' },
  ioclab: { ar: 'البريد والمحافظ وIOC', en: 'Email, Crypto & IOC' },
  forensics: { ar: 'البيانات الخفية', en: 'Forensics & EXIF' },
  graph: { ar: 'شبكة العلاقات', en: 'Entity Graph' },
  log: { ar: 'سجل التحقيقات', en: 'Investigation Log' },
};

export const TopBar: React.FC<TopBarProps> = ({
  activeTab,
  lang,
  setLang,
  onNewCaseClick,
  activeCaseCount,
  showLiveClock = true,
  isSidebarCollapsed,
  onToggleSidebar,
  onOpenMobileMenu,
  isFocusMode,
  onToggleFocusMode,
  showLayoutBar,
  onToggleLayoutBar,
  onLockScreen,
}) => {
  const isAr = lang === 'ar';
  const currentModule = MODULE_LABELS[activeTab] || MODULE_LABELS.tracer;
  const scrollContainerRef = useRef<HTMLDivElement>(null);
  const [hasOverflow, setHasOverflow] = useState(false);

  const checkOverflow = useCallback(() => {
    const el = scrollContainerRef.current;
    if (!el) return;
    setHasOverflow(el.scrollWidth - el.clientWidth > 6);
  }, []);

  useEffect(() => {
    checkOverflow();
    window.addEventListener('resize', checkOverflow);
    const el = scrollContainerRef.current;
    const ro = typeof ResizeObserver !== 'undefined' && el ? new ResizeObserver(checkOverflow) : null;
    if (ro && el) ro.observe(el);
    return () => {
      window.removeEventListener('resize', checkOverflow);
      ro?.disconnect();
    };
  }, [checkOverflow, activeTab, lang, showLiveClock, activeCaseCount, isFocusMode, showLayoutBar]);

  const handleWheelScroll = (e: React.WheelEvent<HTMLDivElement>) => {
    const el = scrollContainerRef.current;
    if (!el || el.scrollWidth <= el.clientWidth) return;
    if (Math.abs(e.deltaY) > Math.abs(e.deltaX) && e.deltaY !== 0) {
      el.scrollLeft += e.deltaY;
    }
  };

  const scrollByStep = (direction: 'left' | 'right') => {
    const el = scrollContainerRef.current;
    if (!el) return;
    const amount = direction === 'left' ? -180 : 180;
    el.scrollBy({ left: amount, behavior: 'smooth' });
  };

  return (
    <header className="h-12 shrink-0 bg-slate-950 border-b border-slate-800/80 flex items-center select-none z-30 relative">
      {hasOverflow && (
        <button
          type="button"
          onClick={() => scrollByStep('left')}
          aria-label={isAr ? 'تمرير لليسار' : 'Scroll left'}
          className="h-full w-6 shrink-0 flex items-center justify-center bg-slate-950/95 border-e border-slate-800/70 text-slate-400 hover:text-accent-400 hover:bg-slate-900 transition-colors cursor-pointer z-10"
        >
          <ChevronLeft className="w-3.5 h-3.5" />
        </button>
      )}

      <div
        ref={scrollContainerRef}
        onWheel={handleWheelScroll}
        className="flex-1 min-w-0 h-full px-2.5 sm:px-3 flex items-center justify-between gap-3 overflow-x-auto overflow-y-hidden flex-nowrap scroll-smooth"
      >
        {/* Zone 1: Sidebar Toggle + Clean Brand & Breadcrumb */}
        <div className="flex items-center gap-1.5 sm:gap-2 shrink-0 whitespace-nowrap">
          <button
            type="button"
            onClick={onOpenMobileMenu}
            className="lg:hidden w-8 h-8 rounded-lg flex items-center justify-center text-slate-300 hover:text-slate-100 hover:bg-slate-800/80 transition-colors cursor-pointer shrink-0"
            title={isAr ? 'القائمة' : 'Menu'}
          >
            <Menu className="w-4 h-4" />
          </button>

          <button
            type="button"
            onClick={() => {
              audioEngine.playTacticalCue('click');
              onToggleSidebar();
            }}
            className="hidden lg:flex w-8 h-8 rounded-lg items-center justify-center text-slate-400 hover:text-slate-100 hover:bg-slate-800/80 transition-colors cursor-pointer shrink-0"
            title={
              isSidebarCollapsed
                ? isAr
                  ? 'إظهار القائمة الجانبية'
                  : 'Expand Sidebar'
                : isAr
                ? 'إخفاء القائمة الجانبية'
                : 'Collapse Sidebar'
            }
          >
            {isAr ? <PanelRight className="w-4 h-4" /> : <PanelLeft className="w-4 h-4" />}
          </button>

          <div className="flex items-center gap-2 text-xs shrink-0 whitespace-nowrap">
            <span className="font-['Chakra_Petch',sans-serif] font-bold tracking-wider text-slate-100 whitespace-nowrap shrink-0">
              NEXUS OSINT
            </span>
            <span className="text-slate-700 shrink-0" aria-hidden="true">/</span>
            <span className="text-slate-300 font-medium whitespace-nowrap shrink-0">
              {isAr ? currentModule.ar : currentModule.en}
            </span>
          </div>
        </div>

        {/* Zone 2: Quiet Workspace Controls (Horizontally Scrollable) */}
        <div className="flex items-center gap-1.5 shrink-0 whitespace-nowrap">
          {showLiveClock && (
            <div className="flex items-center shrink-0">
              <LiveClockHUD lang={lang} />
            </div>
          )}

          <button
            type="button"
            onClick={() => {
              audioEngine.playTacticalCue('click');
              onToggleLayoutBar();
            }}
            className={`inline-flex h-7 px-2 rounded-md text-[11px] font-medium items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
              showLayoutBar
                ? 'bg-slate-800 text-accent-400'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/70'
            }`}
            title={isAr ? 'إظهار/إخفاء شريط ترتيب النوافذ' : 'Toggle Layout Controls'}
          >
            <LayoutGrid className="w-3.5 h-3.5 shrink-0" />
            <span>{isAr ? 'النوافذ' : 'Layout'}</span>
          </button>

          <button
            type="button"
            onClick={() => {
              audioEngine.playTacticalCue('click');
              onToggleFocusMode();
            }}
            className={`inline-flex h-7 px-2 rounded-md text-[11px] font-medium items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
              isFocusMode
                ? 'bg-accent-500/15 text-accent-400'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/70'
            }`}
            title={isAr ? 'وضع التركيز الكامل' : 'Focus Mode'}
          >
            {isFocusMode ? <Minimize2 className="w-3.5 h-3.5 shrink-0" /> : <Maximize2 className="w-3.5 h-3.5 shrink-0" />}
            <span>{isAr ? 'تركيز' : 'Focus'}</span>
          </button>

          <button
            type="button"
            onClick={() => setLang(lang === 'ar' ? 'en' : 'ar')}
            className="h-7 px-2 rounded-md text-[11px] font-mono text-slate-400 hover:text-slate-200 hover:bg-slate-800/70 inline-flex items-center gap-1 transition-colors cursor-pointer whitespace-nowrap shrink-0"
            title={isAr ? 'Switch to English' : 'التبديل للعربية'}
          >
            <Globe className="w-3.5 h-3.5 shrink-0" />
            <span>{lang === 'ar' ? 'EN' : 'عربي'}</span>
          </button>

          <div className="shrink-0">
            <PWAInstallButton lang={lang} />
          </div>

          <button
            type="button"
            onClick={() => {
              audioEngine.playTacticalCue('click');
              onLockScreen();
            }}
            className="h-7 px-2 rounded-md text-[11px] font-medium text-slate-400 hover:text-accent-400 hover:bg-slate-800/70 inline-flex items-center gap-1 transition-colors cursor-pointer whitespace-nowrap shrink-0"
            title={isAr ? 'قفل الشاشة فوراً (Alt+L)' : 'Lock Screen Now (Alt+L)'}
            aria-label={isAr ? 'قفل الشاشة فوراً' : 'Lock Screen Now'}
          >
            <Lock className="w-3.5 h-3.5 shrink-0" />
            <span>{isAr ? 'قفل' : 'Lock'}</span>
          </button>

          <div className="h-4 w-px bg-slate-800 mx-0.5 sm:mx-1 shrink-0" aria-hidden="true" />

          {/* Zone 3: Single Primary Action */}
          <button
            type="button"
            onClick={onNewCaseClick}
            className="h-7 px-2.5 sm:px-3 rounded-md bg-accent-500 hover:bg-accent-400 text-[var(--ui-accent-fg)] text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0"
            title={isAr ? 'قضية جديدة' : 'New Case'}
          >
            <Plus className="w-3.5 h-3.5 stroke-[2.5] shrink-0" />
            <span>{isAr ? 'قضية جديدة' : 'New Case'}</span>
            {activeCaseCount > 0 && (
              <span className="font-mono text-[10px] opacity-80 tabular-nums">({activeCaseCount})</span>
            )}
          </button>
        </div>
      </div>

      {hasOverflow && (
        <button
          type="button"
          onClick={() => scrollByStep('right')}
          aria-label={isAr ? 'تمرير لليمين' : 'Scroll right'}
          className="h-full w-6 shrink-0 flex items-center justify-center bg-slate-950/95 border-s border-slate-800/70 text-slate-400 hover:text-accent-400 hover:bg-slate-900 transition-colors cursor-pointer z-10"
        >
          <ChevronRight className="w-3.5 h-3.5" />
        </button>
      )}
    </header>
  );
};
