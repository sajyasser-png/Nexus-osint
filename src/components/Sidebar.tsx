import React from 'react';
import {
  Link2,
  Users,
  Network,
  FileSearch,
  Bot,
  Cpu,
  Volume2,
  Sliders,
  Folder,
  X,
  Globe,
  Radar,
  Mail,
  ShieldAlert,
  Fingerprint,
  Activity,
  Laptop,
  History,
  Layers,
} from 'lucide-react';
import { audioEngine } from '../services/audioEngine';

interface SidebarProps {
  activeTab: string;
  setActiveTab: (tab: string) => void;
  lang: 'ar' | 'en';
  isCollapsed: boolean;
  isMobileOpen: boolean;
  onCloseMobile: () => void;
  selectedModel: string;
  selectedVoice: string;
  caseCount: number;
  onOpenModelSelector: () => void;
  onOpenAudioModal: () => void;
  onOpenCases: () => void;
  onOpenSettings: () => void;
  onOpenLocalhostModal?: () => void;
  isLocalhost?: boolean;
  logCount?: number;
}

export const Sidebar: React.FC<SidebarProps> = ({
  activeTab,
  setActiveTab,
  lang,
  isCollapsed,
  isMobileOpen,
  onCloseMobile,
  selectedModel,
  selectedVoice,
  caseCount,
  onOpenModelSelector,
  onOpenAudioModal,
  onOpenCases,
  onOpenSettings,
  onOpenLocalhostModal,
  isLocalhost,
  logCount = 0,
}) => {
  const isAr = lang === 'ar';

  const navItems = [
    { id: 'analyst', labelAr: 'المحلل الذكي', labelEn: 'AI Analyst', icon: Bot },
    { id: 'livepulse', labelAr: 'رادار 360° المباشر', labelEn: 'Live Pulse & 360°', icon: Activity },
    { id: 'powerlab', labelAr: 'مختبر التحري المتقدم', labelEn: 'Power Recon Lab', icon: Layers },
    { id: 'domain', labelAr: 'استخبارات النطاق', labelEn: 'Domain Recon', icon: Globe },
    { id: 'ipintel', labelAr: 'استخبارات الـ IP', labelEn: 'IP & Network', icon: Radar },
    { id: 'spoofing', labelAr: 'الانتحال والأرشيف', labelEn: 'Spoofing & Archive', icon: ShieldAlert },
    { id: 'threatlab', labelAr: 'الثغرات والبصمة', labelEn: 'CVE & Surface', icon: Fingerprint },
    { id: 'tracer', labelAr: 'تتبع الروابط', labelEn: 'Link Tracer', icon: Link2 },
    { id: 'correlator', labelAr: 'البصمة الرقمية', labelEn: 'Account Recon', icon: Users },
    { id: 'ioclab', labelAr: 'البريد والمحافظ وIOC', labelEn: 'Email, Crypto & IOC', icon: Mail },
    { id: 'forensics', labelAr: 'البيانات الخفية', labelEn: 'Forensics & EXIF', icon: FileSearch },
    { id: 'graph', labelAr: 'شبكة العلاقات', labelEn: 'Entity Graph', icon: Network },
    { id: 'log', labelAr: 'سجل التحقيقات', labelEn: 'Investigation Log', icon: History },
  ];

  const handleSelectTab = (id: string) => {
    audioEngine.playTacticalCue('click');
    setActiveTab(id);
    onCloseMobile();
  };

  const renderContent = (compact: boolean) => (
    <div className="flex flex-col h-full bg-slate-950 border-slate-800/80 select-none">
      {/* Primary Navigation */}
      <nav className="flex-1 overflow-y-auto p-2 space-y-1">
        {!compact && (
          <div className="px-2.5 pt-1 pb-1.5 text-[11px] font-medium text-slate-500">
            {isAr ? 'أدوات التحري' : 'Workspace'}
          </div>
        )}

        {navItems.map((item) => {
          const Icon = item.icon;
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => handleSelectTab(item.id)}
              title={compact ? (isAr ? item.labelAr : item.labelEn) : undefined}
              className={`w-full h-9 rounded-lg flex items-center ${
                compact ? 'justify-center px-0' : 'px-2.5 gap-2.5'
              } text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                isActive
                  ? 'bg-accent-500/15 text-accent-400'
                  : 'text-slate-400 hover:text-slate-100 hover:bg-slate-900'
              }`}
            >
              <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-accent-400' : 'text-slate-500'}`} />
              {!compact && (
                <span className="flex-1 flex items-center justify-between gap-1.5 min-w-0">
                  <span className="truncate">{isAr ? item.labelAr : item.labelEn}</span>
                  {item.id === 'log' && logCount > 0 && (
                    <span className="text-[10px] font-mono text-slate-500 tabular-nums shrink-0">
                      {logCount}
                    </span>
                  )}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      {/* Bottom Tools & Configuration */}
      <div className="p-2 border-t border-slate-800/80 space-y-1 shrink-0">
        {!compact && (
          <div className="px-2.5 pt-0.5 pb-1 text-[11px] font-medium text-slate-500">
            {isAr ? 'المحرك والنظام' : 'Engine & Tools'}
          </div>
        )}

        <button
          type="button"
          onClick={() => {
            audioEngine.playTacticalCue('click');
            onOpenModelSelector();
            onCloseMobile();
          }}
          title={isAr ? `المحرك: ${selectedModel}` : `Engine: ${selectedModel}`}
          className={`w-full h-8 rounded-lg flex items-center ${
            compact ? 'justify-center px-0' : 'justify-between px-2.5 gap-2'
          } text-xs text-slate-300 hover:text-slate-100 hover:bg-slate-900 transition-colors cursor-pointer`}
        >
          <span className="flex items-center gap-2 min-w-0">
            <Cpu className="w-3.5 h-3.5 text-accent-400 shrink-0" />
            {!compact && <span className="font-mono text-[11px] truncate">{selectedModel}</span>}
          </span>
        </button>

        <button
          type="button"
          onClick={() => {
            audioEngine.playTacticalCue('click');
            onOpenAudioModal();
            onCloseMobile();
          }}
          title={isAr ? `محرك الصوت (${selectedVoice})` : `Audio Engine (${selectedVoice})`}
          className={`w-full h-8 rounded-lg flex items-center ${
            compact ? 'justify-center px-0' : 'justify-between px-2.5 gap-2'
          } text-xs text-slate-300 hover:text-slate-100 hover:bg-slate-900 transition-colors cursor-pointer`}
        >
          <span className="flex items-center gap-2 min-w-0">
            <Volume2 className="w-3.5 h-3.5 text-amber-400 shrink-0" />
            {!compact && <span className="truncate">{isAr ? 'محرك الصوت' : 'Audio Engine'}</span>}
          </span>
          {!compact && <span className="text-[10px] font-mono text-slate-500 shrink-0">{selectedVoice}</span>}
        </button>

        <button
          type="button"
          onClick={() => {
            audioEngine.playTacticalCue('click');
            onOpenCases();
            onCloseMobile();
          }}
          title={isAr ? 'القضايا المحفوظة' : 'Saved Cases'}
          className={`w-full h-8 rounded-lg flex items-center ${
            compact ? 'justify-center px-0' : 'justify-between px-2.5 gap-2'
          } text-xs text-slate-300 hover:text-slate-100 hover:bg-slate-900 transition-colors cursor-pointer`}
        >
          <span className="flex items-center gap-2 min-w-0">
            <Folder className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            {!compact && <span className="truncate">{isAr ? 'ملفات القضايا' : 'Cases'}</span>}
          </span>
          {!compact && (
            <span className="text-[10px] font-mono text-slate-500 tabular-nums shrink-0">{caseCount}</span>
          )}
        </button>

        {onOpenLocalhostModal && (
          <button
            type="button"
            onClick={() => {
              audioEngine.playTacticalCue('click');
              onOpenLocalhostModal();
              onCloseMobile();
            }}
            title={isAr ? 'التشغيل المحلي والأذونات (Localhost)' : 'Localhost & Permissions'}
            className={`w-full h-8 rounded-lg flex items-center ${
              compact ? 'justify-center px-0' : 'justify-between px-2.5 gap-2'
            } text-xs text-slate-300 hover:text-slate-100 hover:bg-slate-900 transition-colors cursor-pointer`}
          >
            <span className="flex items-center gap-2 min-w-0">
              <Laptop className={`w-3.5 h-3.5 shrink-0 ${isLocalhost ? 'text-emerald-400' : 'text-slate-400'}`} />
              {!compact && <span className="truncate">{isAr ? 'التشغيل المحلي والأذونات' : 'Localhost & Perms'}</span>}
            </span>
            {!compact && (
              <span
                className={`text-[10px] font-mono shrink-0 ${
                  isLocalhost ? 'text-emerald-400' : 'text-slate-500'
                }`}
              >
                {isLocalhost ? 'LOCAL' : 'CLOUD'}
              </span>
            )}
          </button>
        )}

        <button
          type="button"
          onClick={() => {
            audioEngine.playTacticalCue('click');
            onOpenSettings();
            onCloseMobile();
          }}
          title={isAr ? 'الإعدادات المتطورة' : 'Advanced Settings'}
          className={`w-full h-8 rounded-lg flex items-center ${
            compact ? 'justify-center px-0' : 'px-2.5 gap-2'
          } text-xs text-slate-300 hover:text-slate-100 hover:bg-slate-900 transition-colors cursor-pointer`}
        >
          <Sliders className="w-3.5 h-3.5 text-slate-400 shrink-0" />
          {!compact && <span className="truncate">{isAr ? 'الإعدادات' : 'Settings'}</span>}
        </button>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop Sidebar Rail */}
      <aside
        className={`hidden lg:block shrink-0 h-full ${
          isAr ? 'border-l' : 'border-r'
        } border-slate-800/80 transition-all duration-200 ${isCollapsed ? 'w-14' : 'w-56'}`}
      >
        {renderContent(isCollapsed)}
      </aside>

      {/* Mobile Slide-Over Drawer */}
      {isMobileOpen && (
        <div
          className="fixed inset-0 z-50 lg:hidden flex bg-slate-950/75 backdrop-blur-xs"
          onClick={onCloseMobile}
        >
          <div
            className={`w-64 max-w-[82vw] h-full bg-slate-950 pt-[env(safe-area-inset-top)] pb-[env(safe-area-inset-bottom)] ${
              isAr ? 'border-l' : 'border-r'
            } border-slate-800 flex flex-col shadow-2xl`}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="h-12 px-3 border-b border-slate-800/80 flex items-center justify-between shrink-0">
              <span className="font-['Chakra_Petch',sans-serif] font-bold text-sm tracking-wider text-slate-100">
                NEXUS OSINT
              </span>
              <button
                type="button"
                onClick={onCloseMobile}
                className="w-7 h-7 rounded-md flex items-center justify-center text-slate-400 hover:text-slate-100 hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="flex-1 min-h-0">{renderContent(false)}</div>
          </div>
        </div>
      )}
    </>
  );
};
