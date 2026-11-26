import React, { useMemo, useState } from 'react';
import {
  History,
  Search,
  Filter,
  Calendar,
  X,
  RotateCcw,
  Download,
  Trash2,
  Copy,
  Check,
  ExternalLink,
  Globe,
  Radar,
  Server,
  Link2,
  Users,
  Mail,
  ShieldAlert,
  Fingerprint,
  Activity,
  Terminal,
  FileSearch,
  Bot,
  Folder,
  AlertTriangle,
  FileText,
  FileJson,
  RefreshCw,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';
import {
  InvestigationLogEntry,
  InvestigationOperationType,
} from '../types/osint';
import { audioEngine } from '../services/audioEngine';
import {
  exportInvestigationLogJson,
  exportInvestigationLogPdf,
} from '../services/reportExporter';
import { ConfirmDialogModal } from './ConfirmDialogModal';

interface InvestigationLogModuleProps {
  logs: InvestigationLogEntry[];
  lang: 'ar' | 'en';
  onNavigateTab: (tabId: string) => void;
  onDeleteEntry: (id: string) => void;
  onClearLogs: () => void;
}

type DatePreset = 'all' | 'today' | '7d' | '30d' | 'custom';

interface OperationMeta {
  type: InvestigationOperationType;
  labelAr: string;
  labelEn: string;
  category: 'network' | 'web_identity' | 'threat' | 'forensics' | 'system';
  icon: React.ComponentType<{ className?: string }>;
}

export const OPERATION_META_LIST: OperationMeta[] = [
  { type: 'domain_recon', labelAr: 'استخبارات النطاق (DNS/SSL)', labelEn: 'Domain Recon', category: 'network', icon: Globe },
  { type: 'ip_intel', labelAr: 'استخبارات عنوان IP', labelEn: 'IP Threat Intel', category: 'network', icon: Radar },
  { type: 'shodan_intel', labelAr: 'فحص Shodan للبنية التحتية', labelEn: 'Shodan Infrastructure', category: 'network', icon: Server },
  { type: 'link_trace', labelAr: 'تتبع وفحص الروابط', labelEn: 'Link Tracer', category: 'web_identity', icon: Link2 },
  { type: 'username_recon', labelAr: 'البصمة الرقمية للحسابات', labelEn: 'Account Recon', category: 'web_identity', icon: Users },
  { type: 'email_intel', labelAr: 'استخبارات البريد الإلكتروني', labelEn: 'Email OSINT', category: 'web_identity', icon: Mail },
  { type: 'ioc_extract', labelAr: 'استخراج المؤشرات (IOC)', labelEn: 'IOC Extractor', category: 'threat', icon: Fingerprint },
  { type: 'crypto_intel', labelAr: 'تتبع المحافظ الرقمية', labelEn: 'Crypto Wallet Forensics', category: 'threat', icon: ShieldAlert },
  { type: 'typosquat_scan', labelAr: 'فحص انتحال النطاقات', labelEn: 'Typosquatting Scan', category: 'threat', icon: ShieldAlert },
  { type: 'wayback_history', labelAr: 'أرشيف Wayback التاريخي', labelEn: 'Wayback Archive', category: 'web_identity', icon: History },
  { type: 'cve_intel', labelAr: 'استخبارات الثغرات (CVE/KEV)', labelEn: 'CVE & KEV Intel', category: 'threat', icon: AlertTriangle },
  { type: 'surface_fingerprint', labelAr: 'بصمة سطح الهجوم', labelEn: 'Surface Fingerprint', category: 'network', icon: Fingerprint },
  { type: 'auto_360', labelAr: 'الفحص الشامل 360°', labelEn: '360° Auto-Investigate', category: 'system', icon: Activity },
  { type: 'js_miner', labelAr: 'تنقيب JS و API والأسرار', labelEn: 'JS & API Endpoint Miner', category: 'web_identity', icon: Terminal },
  { type: 'cloud_recon', labelAr: 'فحص السحابة و SPF و Takeover', labelEn: 'Cloud & Subdomain Takeover', category: 'network', icon: Globe },
  { type: 'origin_hunter', labelAr: 'صيد خادم الأصل خلف CDN', labelEn: 'Origin-IP Hunter', category: 'network', icon: Radar },
  { type: 'package_audit', labelAr: 'تدقيق سلسلة التوريد (OSV)', labelEn: 'Supply-Chain Audit', category: 'threat', icon: ShieldAlert },
  { type: 'entity_dossier', labelAr: 'ملف الجهة الاستخباري المفتوح', labelEn: 'Entity Public Dossier', category: 'web_identity', icon: FileSearch },
  { type: 'exposed_audit', labelAr: 'كشف الملفات والمسارات الحساسة', labelEn: 'Exposed Config & Path Audit', category: 'threat', icon: ShieldAlert },
  { type: 'ct_timeline', labelAr: 'الخط الزمني لشهادات CT', labelEn: 'Cert Transparency Timeline', category: 'network', icon: History },
  { type: 'email_auth_audit', labelAr: 'تدقيق DKIM و MTA-STS و DNSSEC', labelEn: 'Deep Email Auth & DNSSEC', category: 'web_identity', icon: Mail },
  { type: 'bgp_peering', labelAr: 'خريطة BGP و PeeringDB و IXP', labelEn: 'BGP & PeeringDB Topology', category: 'network', icon: Server },
  { type: 'blockchain_tx', labelAr: 'محلل معاملات BTC/ETH و ENS', labelEn: 'Blockchain TX & ENS Inspector', category: 'threat', icon: Fingerprint },
  { type: 'cli_command', labelAr: 'أداة سطر الأوامر (CLI)', labelEn: 'Run Command CLI', category: 'system', icon: Terminal },
  { type: 'forensics_exif', labelAr: 'تحليل الصور (EXIF)', labelEn: 'EXIF Image Forensics', category: 'forensics', icon: FileSearch },
  { type: 'email_header', labelAr: 'تحليل ترويسة البريد', labelEn: 'Email Header Forensics', category: 'forensics', icon: Mail },
  { type: 'ai_analyst', labelAr: 'المحلل الذكي AI', labelEn: 'AI Analyst Query', category: 'system', icon: Bot },
  { type: 'case_event', labelAr: 'إدارة القضايا', labelEn: 'Case Management', category: 'system', icon: Folder },
];

const OPERATION_META_MAP: Record<InvestigationOperationType, OperationMeta> =
  OPERATION_META_LIST.reduce((acc, item) => {
    acc[item.type] = item;
    return acc;
  }, {} as Record<InvestigationOperationType, OperationMeta>);

function toLocalYmd(date: Date): string {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, '0');
  const d = String(date.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

export const InvestigationLogModule: React.FC<InvestigationLogModuleProps> = ({
  logs,
  lang,
  onNavigateTab,
  onDeleteEntry,
  onClearLogs,
}) => {
  const isAr = lang === 'ar';

  // Advanced Search & Filter State
  const [targetQuery, setTargetQuery] = useState<string>('');
  const [selectedOperation, setSelectedOperation] = useState<'all' | InvestigationOperationType>('all');
  const [selectedRisk, setSelectedRisk] = useState<'all' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO'>('all');
  const [datePreset, setDatePreset] = useState<DatePreset>('all');
  const [fromDate, setFromDate] = useState<string>('');
  const [toDate, setToDate] = useState<string>('');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [confirmClearAll, setConfirmClearAll] = useState<boolean>(false);
  const [pendingDeleteEntry, setPendingDeleteEntry] = useState<InvestigationLogEntry | null>(null);
  const [pdfExporting, setPdfExporting] = useState<boolean>(false);
  const [exportNotice, setExportNotice] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [showFilters, setShowFilters] = useState<boolean>(true);

  const operationLabelsMap = useMemo(() => {
    const map: Record<string, { ar: string; en: string }> = {};
    for (const op of OPERATION_META_LIST) {
      map[op.type] = { ar: op.labelAr, en: op.labelEn };
    }
    return map;
  }, []);

  const applyDatePreset = (preset: DatePreset) => {
    audioEngine.playTacticalCue('click');
    setDatePreset(preset);
    const now = new Date();
    if (preset === 'all') {
      setFromDate('');
      setToDate('');
    } else if (preset === 'today') {
      const today = toLocalYmd(now);
      setFromDate(today);
      setToDate(today);
    } else if (preset === '7d') {
      const past = new Date(now.getTime() - 6 * 24 * 60 * 60 * 1000);
      setFromDate(toLocalYmd(past));
      setToDate(toLocalYmd(now));
    } else if (preset === '30d') {
      const past = new Date(now.getTime() - 29 * 24 * 60 * 60 * 1000);
      setFromDate(toLocalYmd(past));
      setToDate(toLocalYmd(now));
    }
  };

  const handleResetFilters = () => {
    audioEngine.playTacticalCue('click');
    setTargetQuery('');
    setSelectedOperation('all');
    setSelectedRisk('all');
    setDatePreset('all');
    setFromDate('');
    setToDate('');
  };

  const hasActiveFilters =
    targetQuery.trim().length > 0 ||
    selectedOperation !== 'all' ||
    selectedRisk !== 'all' ||
    fromDate !== '' ||
    toDate !== '';

  const filteredLogs = useMemo(() => {
    const q = targetQuery.trim().toLowerCase();

    let fromMs: number | null = null;
    if (fromDate) {
      const [y, m, d] = fromDate.split('-').map(Number);
      if (y && m && d) {
        fromMs = new Date(y, m - 1, d, 0, 0, 0, 0).getTime();
      }
    }

    let toMs: number | null = null;
    if (toDate) {
      const [y, m, d] = toDate.split('-').map(Number);
      if (y && m && d) {
        toMs = new Date(y, m - 1, d, 23, 59, 59, 999).getTime();
      }
    }

    return logs.filter((entry) => {
      if (selectedOperation !== 'all' && entry.operationType !== selectedOperation) {
        return false;
      }

      if (selectedRisk !== 'all' && (entry.riskLevel || 'INFO') !== selectedRisk) {
        return false;
      }

      if (fromMs !== null || toMs !== null) {
        const entryMs = new Date(entry.timestamp).getTime();
        if (!Number.isFinite(entryMs)) return false;
        if (fromMs !== null && entryMs < fromMs) return false;
        if (toMs !== null && entryMs > toMs) return false;
      }

      if (q) {
        const meta = OPERATION_META_MAP[entry.operationType];
        const haystack = [
          entry.target,
          entry.summaryAr,
          entry.summaryEn,
          entry.caseName || '',
          meta?.labelAr || '',
          meta?.labelEn || '',
          ...(entry.tags || []),
        ]
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(q)) return false;
      }

      return true;
    });
  }, [logs, targetQuery, selectedOperation, selectedRisk, fromDate, toDate]);

  // Available operation types that actually exist in logs (plus all options in dropdown)
  const operationCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const item of logs) {
      counts[item.operationType] = (counts[item.operationType] || 0) + 1;
    }
    return counts;
  }, [logs]);

  const showExportNotice = (type: 'ok' | 'err', text: string) => {
    setExportNotice({ type, text });
    setTimeout(() => {
      setExportNotice((prev) => (prev?.text === text ? null : prev));
    }, 3500);
  };

  const buildActiveFilterSnapshot = () => {
    const selectedOpMeta =
      selectedOperation !== 'all' ? OPERATION_META_MAP[selectedOperation] : undefined;
    return {
      targetQuery: targetQuery.trim() || undefined,
      operationType: selectedOperation,
      operationLabel: selectedOpMeta
        ? isAr
          ? selectedOpMeta.labelAr
          : selectedOpMeta.labelEn
        : undefined,
      riskLevel: selectedRisk,
      fromDate: fromDate || undefined,
      toDate: toDate || undefined,
    };
  };

  const handleExportJson = () => {
    if (filteredLogs.length === 0) return;
    audioEngine.playTacticalCue('click');
    exportInvestigationLogJson(filteredLogs, buildActiveFilterSnapshot());
    showExportNotice(
      'ok',
      isAr
        ? `تم تصدير ${filteredLogs.length} سجل بصيغة JSON بنجاح.`
        : `Exported ${filteredLogs.length} log entries as JSON.`
    );
  };

  const handleExportPdf = async () => {
    if (filteredLogs.length === 0 || pdfExporting) return;
    audioEngine.playTacticalCue('click');
    setPdfExporting(true);
    try {
      await exportInvestigationLogPdf(filteredLogs, {
        lang,
        filters: buildActiveFilterSnapshot(),
        operationLabelsMap,
      });
      showExportNotice(
        'ok',
        isAr
          ? `تم إنشاء وتنزيل تقرير PDF (${filteredLogs.length} عملية).`
          : `PDF report generated and downloaded (${filteredLogs.length} entries).`
      );
    } catch {
      showExportNotice(
        'err',
        isAr
          ? 'تعذر إنشاء ملف PDF، يرجى المحاولة مرة أخرى.'
          : 'Failed to generate PDF report. Please try again.'
      );
    } finally {
      setPdfExporting(false);
    }
  };

  const handleCopyTarget = (id: string, target: string) => {
    navigator.clipboard.writeText(target);
    audioEngine.playTacticalCue('copy');
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  };

  const getRiskBadgeClass = (risk?: InvestigationLogEntry['riskLevel']) => {
    switch (risk) {
      case 'CRITICAL':
      case 'HIGH':
        return 'bg-rose-500/12 border-rose-500/35 text-rose-400';
      case 'MEDIUM':
        return 'bg-amber-500/12 border-amber-500/35 text-amber-400';
      case 'LOW':
        return 'bg-emerald-500/12 border-emerald-500/35 text-emerald-400';
      default:
        return 'bg-slate-800/80 border-slate-700 text-slate-300';
    }
  };

  const activeFilterCount = [
    targetQuery.trim().length > 0,
    selectedOperation !== 'all',
    selectedRisk !== 'all',
    fromDate !== '' || toDate !== '',
  ].filter(Boolean).length;

  const highRiskCount = useMemo(
    () => logs.filter((l) => l.riskLevel === 'CRITICAL' || l.riskLevel === 'HIGH').length,
    [logs]
  );

  return (
    <div
      className="flex-1 h-full min-h-0 flex flex-col overflow-hidden bg-slate-950 text-slate-100"
      dir={isAr ? 'rtl' : 'ltr'}
    >
      {/* Slim Sticky Top Toolbar */}
      <div className="shrink-0 px-3 sm:px-5 py-2.5 border-b border-slate-800/80 bg-slate-950 flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-8 h-8 rounded-lg bg-accent-500/15 border border-accent-500/30 flex items-center justify-center text-accent-400 shrink-0">
            <History className="w-4 h-4" />
          </div>
          <div className="min-w-0">
            <h1 className="text-sm font-semibold text-slate-100 truncate">
              {isAr ? 'سجل التحقيقات والعمليات الاستخبارية' : 'Investigation Operations Log'}
            </h1>
            <p className="text-[11px] text-slate-400 truncate tabular-nums">
              {isAr
                ? `إجمالي العمليات: ${logs.length} · المطابقة: ${filteredLogs.length}`
                : `Total operations: ${logs.length} · Matching: ${filteredLogs.length}`}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 sm:gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setShowFilters((v) => !v)}
            className={`h-8 px-2.5 rounded-lg border text-xs font-medium inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
              showFilters
                ? 'bg-slate-900 border-slate-700 text-slate-200'
                : 'bg-slate-900/60 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
            title={isAr ? 'إظهار أو إخفاء أدوات البحث والتصفية' : 'Toggle search & filter controls'}
          >
            <Filter className="w-3.5 h-3.5 text-accent-400" />
            <span>{isAr ? 'التصفية' : 'Filters'}</span>
            {activeFilterCount > 0 && (
              <span className="px-1.5 py-0.5 rounded bg-accent-500/20 text-accent-300 font-mono text-[10px] tabular-nums">
                {activeFilterCount}
              </span>
            )}
            {showFilters ? <ChevronUp className="w-3.5 h-3.5 opacity-75" /> : <ChevronDown className="w-3.5 h-3.5 opacity-75" />}
          </button>

          <button
            type="button"
            disabled={filteredLogs.length === 0 || pdfExporting}
            onClick={handleExportPdf}
            title={isAr ? 'تصدير السجل الحالي بصيغة PDF' : 'Export current log as PDF'}
            className="h-8 px-2.5 sm:px-3 rounded-lg bg-accent-500/15 hover:bg-accent-500/25 disabled:opacity-40 border border-accent-500/35 text-accent-400 text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer disabled:cursor-not-allowed"
          >
            {pdfExporting ? (
              <RefreshCw className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <FileText className="w-3.5 h-3.5" />
            )}
            <span>
              {pdfExporting
                ? isAr
                  ? 'تجهيز PDF...'
                  : 'Generating...'
                : isAr
                ? `PDF (${filteredLogs.length})`
                : `PDF (${filteredLogs.length})`}
            </span>
          </button>

          <button
            type="button"
            disabled={filteredLogs.length === 0}
            onClick={handleExportJson}
            title={isAr ? 'تصدير السجل الحالي بصيغة JSON' : 'Export current log as JSON'}
            className="h-8 px-2.5 sm:px-3 rounded-lg bg-slate-900 hover:bg-slate-800 disabled:opacity-40 border border-slate-800 text-slate-200 text-xs font-medium inline-flex items-center gap-1.5 transition-colors cursor-pointer disabled:cursor-not-allowed"
          >
            <FileJson className="w-3.5 h-3.5 text-cyan-400" />
            <span>{`JSON (${filteredLogs.length})`}</span>
          </button>

          {logs.length > 0 && (
            <button
              type="button"
              onClick={() => {
                audioEngine.playTacticalCue('click');
                setConfirmClearAll(true);
              }}
              className="h-8 px-2.5 sm:px-3 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-rose-300 text-xs font-medium inline-flex items-center gap-1.5 transition-colors cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>{isAr ? 'مسح السجل' : 'Clear Log'}</span>
            </button>
          )}
        </div>
      </div>

      {exportNotice && (
        <div
          className={`shrink-0 px-4 py-2 text-xs font-medium border-b flex items-center justify-between gap-2 ${
            exportNotice.type === 'ok'
              ? 'bg-emerald-500/10 border-emerald-500/25 text-emerald-300'
              : 'bg-rose-500/10 border-rose-500/25 text-rose-300'
          }`}
        >
          <span>{exportNotice.text}</span>
          <button
            type="button"
            onClick={() => setExportNotice(null)}
            className="text-slate-400 hover:text-slate-100 cursor-pointer"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Unified Smooth Scrollable Canvas */}
      <div className="flex-1 min-h-0 overflow-y-auto overscroll-contain px-3 sm:px-6 py-4 sm:py-5 pb-[max(2rem,env(safe-area-inset-bottom))]">
        <div className="max-w-6xl mx-auto space-y-4">
          {/* Compact Summary Strip */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
            <div className="rounded-xl border border-slate-800/80 bg-slate-900/50 px-3.5 py-2.5">
              <div className="text-[11px] text-slate-400">{isAr ? 'إجمالي العمليات' : 'Total Recorded'}</div>
              <div className="text-lg font-bold font-mono text-slate-100 tabular-nums mt-0.5">{logs.length}</div>
            </div>
            <div className="rounded-xl border border-slate-800/80 bg-slate-900/50 px-3.5 py-2.5">
              <div className="text-[11px] text-slate-400">{isAr ? 'المطابقة للبحث' : 'Matching View'}</div>
              <div className="text-lg font-bold font-mono text-accent-400 tabular-nums mt-0.5">{filteredLogs.length}</div>
            </div>
            <div className="rounded-xl border border-slate-800/80 bg-slate-900/50 px-3.5 py-2.5">
              <div className="text-[11px] text-slate-400">{isAr ? 'تنبيهات عالية/حرجة' : 'High / Critical'}</div>
              <div className="text-lg font-bold font-mono text-rose-400 tabular-nums mt-0.5">{highRiskCount}</div>
            </div>
            <div className="rounded-xl border border-slate-800/80 bg-slate-900/50 px-3.5 py-2.5">
              <div className="text-[11px] text-slate-400">{isAr ? 'أنواع العمليات النشطة' : 'Active Modules'}</div>
              <div className="text-lg font-bold font-mono text-cyan-400 tabular-nums mt-0.5">
                {Object.keys(operationCounts).length}
              </div>
            </div>
          </div>

          {/* Collapsible Advanced Search & Filter Card (Inside Scrollable Area) */}
          {showFilters && (
            <div className="rounded-xl border border-slate-800/90 bg-slate-900/55 p-3.5 sm:p-4 space-y-3.5">
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-12 gap-3 items-end">
                {/* 1. Target Name & Keyword Search */}
                <div className="sm:col-span-2 lg:col-span-5 space-y-1">
                  <label
                    htmlFor="log-search-target"
                    className="text-[11px] font-medium text-slate-400 flex items-center gap-1.5"
                  >
                    <Search className="w-3 h-3 text-accent-400" />
                    <span>{isAr ? 'البحث باسم الهدف أو المحتوى' : 'Search Target Name or Details'}</span>
                  </label>
                  <div className="relative">
                    <input
                      id="log-search-target"
                      type="text"
                      value={targetQuery}
                      onChange={(e) => setTargetQuery(e.target.value)}
                      placeholder={
                        isAr
                          ? 'مثال: example.com، 1.1.1.1، @handle، CVE-2024...'
                          : 'e.g. example.com, 1.1.1.1, @handle, CVE...'
                      }
                      className="w-full h-9 px-3 pe-8 rounded-lg bg-slate-950 border border-slate-800 focus:border-accent-500 focus:outline-none text-xs text-slate-100 placeholder:text-slate-500"
                    />
                    {targetQuery && (
                      <button
                        type="button"
                        onClick={() => setTargetQuery('')}
                        className="absolute inset-y-0 end-0 px-2.5 flex items-center text-slate-400 hover:text-slate-100 cursor-pointer"
                        aria-label={isAr ? 'مسح البحث' : 'Clear search'}
                      >
                        <X className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                </div>

                {/* 2. Operation Type Selector */}
                <div className="sm:col-span-2 lg:col-span-3 space-y-1">
                  <label
                    htmlFor="log-filter-operation"
                    className="text-[11px] font-medium text-slate-400 flex items-center gap-1.5"
                  >
                    <Filter className="w-3 h-3 text-accent-400" />
                    <span>{isAr ? 'نوع العملية' : 'Operation Type'}</span>
                  </label>
                  <select
                    id="log-filter-operation"
                    value={selectedOperation}
                    onChange={(e) => setSelectedOperation(e.target.value as any)}
                    className="w-full h-9 px-2.5 rounded-lg bg-slate-950 border border-slate-800 focus:border-accent-500 focus:outline-none text-xs text-slate-100 cursor-pointer"
                  >
                    <option value="all">
                      {isAr ? `جميع العمليات (${logs.length})` : `All Operations (${logs.length})`}
                    </option>
                    {OPERATION_META_LIST.map((op) => {
                      const count = operationCounts[op.type] || 0;
                      return (
                        <option key={op.type} value={op.type}>
                          {isAr ? op.labelAr : op.labelEn}
                          {count > 0 ? ` (${count})` : ''}
                        </option>
                      );
                    })}
                  </select>
                </div>

                {/* 3. Date Range Inputs (From & To) */}
                <div className="lg:col-span-2 space-y-1">
                  <label
                    htmlFor="log-filter-from-date"
                    className="text-[11px] font-medium text-slate-400 flex items-center gap-1.5"
                  >
                    <Calendar className="w-3 h-3 text-accent-400" />
                    <span>{isAr ? 'من تاريخ' : 'From Date'}</span>
                  </label>
                  <input
                    id="log-filter-from-date"
                    type="date"
                    dir="ltr"
                    value={fromDate}
                    onChange={(e) => {
                      setFromDate(e.target.value);
                      setDatePreset(e.target.value || toDate ? 'custom' : 'all');
                    }}
                    className="w-full h-9 px-2.5 rounded-lg bg-slate-950 border border-slate-800 focus:border-accent-500 focus:outline-none text-xs text-slate-100 font-mono"
                  />
                </div>

                <div className="lg:col-span-2 space-y-1">
                  <label
                    htmlFor="log-filter-to-date"
                    className="text-[11px] font-medium text-slate-400 flex items-center gap-1.5"
                  >
                    <Calendar className="w-3 h-3 text-accent-400" />
                    <span>{isAr ? 'إلى تاريخ' : 'To Date'}</span>
                  </label>
                  <input
                    id="log-filter-to-date"
                    type="date"
                    dir="ltr"
                    value={toDate}
                    onChange={(e) => {
                      setToDate(e.target.value);
                      setDatePreset(fromDate || e.target.value ? 'custom' : 'all');
                    }}
                    className="w-full h-9 px-2.5 rounded-lg bg-slate-950 border border-slate-800 focus:border-accent-500 focus:outline-none text-xs text-slate-100 font-mono"
                  />
                </div>
              </div>

              {/* Quick Date Presets, Risk Filter Strip & Reset */}
              <div className="pt-3 border-t border-slate-800/70 flex flex-wrap items-center justify-between gap-2.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[11px] text-slate-500 me-1">
                    {isAr ? 'نطاق التاريخ:' : 'Date Range:'}
                  </span>
                  {(
                    [
                      { id: 'all', ar: 'الكل', en: 'All' },
                      { id: 'today', ar: 'اليوم', en: 'Today' },
                      { id: '7d', ar: 'آخر 7 أيام', en: 'Last 7d' },
                      { id: '30d', ar: 'آخر 30 يوماً', en: 'Last 30d' },
                    ] as const
                  ).map((p) => {
                    const active = datePreset === p.id;
                    return (
                      <button
                        key={p.id}
                        type="button"
                        onClick={() => applyDatePreset(p.id)}
                        className={`h-7 px-2.5 rounded-md text-[11px] font-medium border transition-colors cursor-pointer ${
                          active
                            ? 'bg-accent-500/15 border-accent-500 text-accent-400'
                            : 'bg-slate-950/80 border-slate-800 text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {isAr ? p.ar : p.en}
                      </button>
                    );
                  })}
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[11px] text-slate-500 me-1">
                    {isAr ? 'مستوى الخطورة:' : 'Severity:'}
                  </span>
                  {(['all', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as const).map((lvl) => {
                    const active = selectedRisk === lvl;
                    return (
                      <button
                        key={lvl}
                        type="button"
                        onClick={() => {
                          audioEngine.playTacticalCue('click');
                          setSelectedRisk(lvl);
                        }}
                        className={`h-7 px-2 rounded-md text-[10px] font-mono border transition-colors cursor-pointer ${
                          active
                            ? 'bg-accent-500/15 border-accent-500 text-accent-400 font-semibold'
                            : 'bg-slate-950/80 border-slate-800 text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {lvl === 'all' ? (isAr ? 'الكل' : 'ALL') : lvl}
                      </button>
                    );
                  })}

                  {hasActiveFilters && (
                    <button
                      type="button"
                      onClick={handleResetFilters}
                      className="h-7 px-2.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-300 text-[11px] inline-flex items-center gap-1 transition-colors cursor-pointer ms-1"
                    >
                      <RotateCcw className="w-3 h-3 shrink-0" />
                      <span>{isAr ? 'إعادة ضبط' : 'Reset'}</span>
                    </button>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* Results List */}
          {logs.length === 0 ? (
            <div className="py-12 px-6 flex flex-col items-center justify-center text-center border border-dashed border-slate-800 rounded-xl bg-slate-900/30 space-y-2.5">
              <History className="w-8 h-8 text-slate-600" />
              <div className="text-sm font-medium text-slate-300">
                {isAr ? 'سجل التحقيقات فارغ حالياً' : 'Investigation Log is Empty'}
              </div>
              <p className="text-xs text-slate-500 max-w-md leading-relaxed">
                {isAr
                  ? 'سيتم تسجيل كل عملية فحص تجريها تلقائياً هنا (فحص النطاقات، IP و Shodan، الروابط، الحسابات، البريد، الثغرات، أوامر CLI، والقضايا) لتتمكن من البحث فيها وتصفيتها لاحقاً.'
                  : 'Every scan you perform across modules (Domain, IP/Shodan, Links, Accounts, Email/IOC, CVEs, CLI, Cases) will be logged here automatically for fast search and filtering.'}
              </p>
            </div>
          ) : filteredLogs.length === 0 ? (
            <div className="py-12 px-6 flex flex-col items-center justify-center text-center border border-dashed border-slate-800 rounded-xl bg-slate-900/30 space-y-3">
              <Search className="w-7 h-7 text-slate-600" />
              <div className="space-y-1">
                <div className="text-sm font-medium text-slate-300">
                  {isAr ? 'لا توجد عمليات مطابقة لمعايير البحث الحالية' : 'No Operations Match Your Filters'}
                </div>
                <p className="text-xs text-slate-500">
                  {isAr
                    ? 'جرّب تعديل اسم الهدف أو توسيع نطاق التاريخ أو اختيار جميع العمليات.'
                    : 'Try adjusting the target name query, date range, or operation type filter.'}
                </p>
              </div>
              <button
                type="button"
                onClick={handleResetFilters}
                className="h-8 px-3.5 rounded-lg bg-accent-500 hover:bg-accent-400 text-[var(--ui-accent-fg)] text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>{isAr ? 'عرض جميع العمليات' : 'Show All Entries'}</span>
              </button>
            </div>
          ) : (
            <div className="space-y-2.5">
              {filteredLogs.map((entry) => {
                const meta = OPERATION_META_MAP[entry.operationType];
                const OpIcon = meta?.icon || History;
                const formattedTs = (() => {
                  try {
                    const d = new Date(entry.timestamp);
                    return `${toLocalYmd(d)} · ${d.toLocaleTimeString(isAr ? 'ar-SA' : 'en-US', {
                      hour: '2-digit',
                      minute: '2-digit',
                      second: '2-digit',
                    })}`;
                  } catch {
                    return entry.timestamp;
                  }
                })();

                return (
                  <div
                    key={entry.id}
                    className="p-3.5 sm:p-4 rounded-xl bg-slate-900/65 border border-slate-800/80 hover:border-slate-700 transition-colors flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                  >
                    <div className="flex items-start gap-3 min-w-0 flex-1">
                      <div className="w-9 h-9 rounded-lg bg-accent-500/10 border border-accent-500/25 flex items-center justify-center text-accent-400 shrink-0 mt-0.5">
                        <OpIcon className="w-4 h-4" />
                      </div>

                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-[11px] font-semibold text-accent-400">
                            {meta ? (isAr ? meta.labelAr : meta.labelEn) : entry.operationType}
                          </span>

                          {entry.riskLevel && (
                            <span
                              className={`px-1.5 py-0.5 rounded text-[10px] font-mono border ${getRiskBadgeClass(
                                entry.riskLevel
                              )}`}
                            >
                              {entry.riskLevel}
                            </span>
                          )}

                          {entry.caseName && (
                            <span className="px-1.5 py-0.5 rounded bg-slate-950 border border-slate-800 text-[10px] text-slate-300 inline-flex items-center gap-1">
                              <Folder className="w-2.5 h-2.5 text-cyan-400" />
                              <span>{entry.caseName}</span>
                            </span>
                          )}

                          <span className="text-[11px] font-mono text-slate-500 tabular-nums">
                            {formattedTs}
                          </span>
                        </div>

                        <div className="text-xs font-mono font-semibold text-slate-100 break-all" dir="ltr">
                          {entry.target}
                        </div>

                        <p className="text-[11px] text-slate-400 leading-relaxed">
                          {isAr ? entry.summaryAr : entry.summaryEn}
                        </p>

                        {entry.tags && entry.tags.length > 0 && (
                          <div className="flex flex-wrap gap-1 pt-0.5">
                            {entry.tags.slice(0, 6).map((t, i) => (
                              <span
                                key={`${entry.id}_t_${i}`}
                                className="px-1.5 py-0.5 rounded bg-slate-950 border border-slate-800/80 text-[10px] font-mono text-slate-400"
                              >
                                {t}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0 self-end sm:self-center">
                      <button
                        type="button"
                        onClick={() => handleCopyTarget(entry.id, entry.target)}
                        className="h-8 px-2.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 text-[11px] inline-flex items-center gap-1 cursor-pointer"
                        title={isAr ? 'نسخ الهدف' : 'Copy Target'}
                      >
                        {copiedId === entry.id ? (
                          <Check className="w-3.5 h-3.5 text-emerald-400" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" />
                        )}
                        <span>{copiedId === entry.id ? (isAr ? 'نُسخ' : 'Copied') : isAr ? 'نسخ' : 'Copy'}</span>
                      </button>

                      {entry.moduleTab && entry.moduleTab !== 'log' && (
                        <button
                          type="button"
                          onClick={() => {
                            audioEngine.playTacticalCue('click');
                            onNavigateTab(entry.moduleTab);
                          }}
                          className="h-8 px-2.5 rounded-lg bg-accent-500/12 hover:bg-accent-500/20 border border-accent-500/30 text-accent-400 text-[11px] font-medium inline-flex items-center gap-1 cursor-pointer"
                          title={isAr ? 'الانتقال إلى الأداة' : 'Open Module'}
                        >
                          <ExternalLink className="w-3.5 h-3.5" />
                          <span>{isAr ? 'فتح الأداة' : 'Open'}</span>
                        </button>
                      )}

                      <button
                        type="button"
                        onClick={() => setPendingDeleteEntry(entry)}
                        className="h-8 w-8 rounded-lg bg-slate-950 hover:bg-rose-500/15 border border-slate-800 hover:border-rose-500/30 text-slate-500 hover:text-rose-400 flex items-center justify-center cursor-pointer"
                        title={isAr ? 'حذف السجل' : 'Delete Entry'}
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      <ConfirmDialogModal
        isOpen={confirmClearAll}
        title={isAr ? 'تأكيد مسح سجل التحقيقات بالكامل' : 'Confirm Clear Investigation Log'}
        message={
          isAr
            ? `هل أنت متأكد من حذف جميع سجلات التحقيقات والعمليات (${logs.length} سجل)؟ لا يمكن التراجع عن هذا الإجراء وسيتم مسحه من الذاكرة والخادم.`
            : `Are you sure you want to permanently delete all ${logs.length} investigation log entries? This action cannot be undone.`
        }
        detailItems={[
          isAr
            ? `سيتم مسح ${logs.length} عملية مسجلة بالكامل`
            : `${logs.length} recorded operations will be removed`,
          isAr
            ? 'يفضّل تصدير السجل بصيغة PDF أو JSON قبل المسح إذا كنت بحاجة لأرشفته'
            : 'Consider exporting to PDF or JSON before clearing if you need an archive',
        ]}
        confirmLabel={isAr ? 'نعم، مسح السجل بالكامل' : 'Yes, Clear All Logs'}
        cancelLabel={isAr ? 'إلغاء' : 'Cancel'}
        tone="danger"
        lang={lang}
        onConfirm={() => {
          onClearLogs();
          setConfirmClearAll(false);
        }}
        onCancel={() => setConfirmClearAll(false)}
      />

      <ConfirmDialogModal
        isOpen={Boolean(pendingDeleteEntry)}
        title={isAr ? 'تأكيد حذف السجل' : 'Confirm Delete Log Entry'}
        message={
          isAr
            ? `هل تريد حذف سجل العملية الخاصة بالهدف "${pendingDeleteEntry?.target || ''}"؟`
            : `Are you sure you want to delete the log entry for "${pendingDeleteEntry?.target || ''}"?`
        }
        confirmLabel={isAr ? 'حذف السجل' : 'Delete Entry'}
        cancelLabel={isAr ? 'إلغاء' : 'Cancel'}
        tone="danger"
        lang={lang}
        onConfirm={() => {
          if (pendingDeleteEntry) {
            onDeleteEntry(pendingDeleteEntry.id);
          }
          setPendingDeleteEntry(null);
        }}
        onCancel={() => setPendingDeleteEntry(null)}
      />
    </div>
  );
};
