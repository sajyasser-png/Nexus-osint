import React, { useState } from 'react';
import {
  ShieldAlert,
  History,
  Search,
  RefreshCw,
  AlertTriangle,
  ExternalLink,
  Network,
  Globe,
  Mail,
  Server,
  Clock,
  FileWarning,
  Filter,
} from 'lucide-react';
import {
  GraphEdge,
  GraphNode,
  InvestigationLogEntry,
  TyposquatScanResponse,
  WaybackHistoryResponse,
} from '../types/osint';
import { ActionToolbar } from './ActionToolbar';
import { apiFetch } from '../services/geminiService';

interface SpoofingArchiveModuleProps {
  lang: 'ar' | 'en';
  onAddToGraph?: (nodes: GraphNode[], edges: GraphEdge[]) => void;
  onScanComplete?: () => void;
  onLogOperation?: (entry: Omit<InvestigationLogEntry, 'id' | 'timestamp'>) => void;
}

function isSafeHttpUrl(url: string): boolean {
  return typeof url === 'string' && /^https?:\/\//i.test(url);
}

export const SpoofingArchiveModule: React.FC<SpoofingArchiveModuleProps> = ({
  lang,
  onAddToGraph,
  onScanComplete,
  onLogOperation,
}) => {
  const isAr = lang === 'ar';
  const [subTab, setSubTab] = useState<'typosquat' | 'wayback'>('typosquat');

  // Typosquatting Hunter state
  const [typoInput, setTypoInput] = useState('');
  const [typoLoading, setTypoLoading] = useState(false);
  const [typoError, setTypoError] = useState<string | null>(null);
  const [typoResult, setTypoResult] = useState<TyposquatScanResponse | null>(null);
  const [typoFilter, setTypoFilter] = useState<'ACTIVE' | 'CRITICAL' | 'MX' | 'ALL'>('ACTIVE');
  const [typoAddedToGraph, setTypoAddedToGraph] = useState(false);

  // Wayback Machine Time-Machine state
  const [wbInput, setWbInput] = useState('');
  const [wbLoading, setWbLoading] = useState(false);
  const [wbError, setWbError] = useState<string | null>(null);
  const [wbResult, setWbResult] = useState<WaybackHistoryResponse | null>(null);
  const [wbUrlSearch, setWbUrlSearch] = useState('');
  const [wbViewMode, setWbViewMode] = useState<'interesting' | 'recent' | 'all'>('interesting');
  const [wbAddedToGraph, setWbAddedToGraph] = useState(false);

  const handleTypoScan = async (e?: React.FormEvent, preset?: string) => {
    if (e) e.preventDefault();
    const target = (preset ?? typoInput).trim();
    if (!target || typoLoading) return;
    if (preset) setTypoInput(preset);

    setTypoLoading(true);
    setTypoError(null);
    setTypoAddedToGraph(false);
    try {
      const resp = await apiFetch('/api/osint/typosquat-scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: target }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.success) {
        throw new Error(data.error || (isAr ? 'فشل فحص النطاقات المنتحلة' : 'Typosquatting scan failed'));
      }
      const typed = data as TyposquatScanResponse;
      setTypoResult(typed);
      setTypoFilter(typed.activeCount > 0 ? 'ACTIVE' : 'ALL');
      onScanComplete?.();
      onLogOperation?.({
        operationType: 'typosquat_scan',
        target: typed.domain || target,
        summaryAr: `نطاقات شبيهة نشطة: ${typed.activeCount} · حرجة: ${typed.criticalCount} · جاهزة للبريد MX: ${typed.mxReadyCount}`,
        summaryEn: `Active lookalikes: ${typed.activeCount} · Critical: ${typed.criticalCount} · MX Ready: ${typed.mxReadyCount}`,
        moduleTab: 'spoofing',
        riskLevel: typed.criticalCount > 0 ? 'HIGH' : typed.activeCount > 0 ? 'MEDIUM' : 'LOW',
        tags: ['Typosquatting', 'Brand'].filter(Boolean),
      });
    } catch (err: any) {
      setTypoError(err?.message || 'Error');
    } finally {
      setTypoLoading(false);
    }
  };

  const handleWaybackScan = async (e?: React.FormEvent, preset?: string) => {
    if (e) e.preventDefault();
    const target = (preset ?? wbInput).trim();
    if (!target || wbLoading) return;
    if (preset) setWbInput(preset);

    setWbLoading(true);
    setWbError(null);
    setWbAddedToGraph(false);
    setWbUrlSearch('');
    try {
      const resp = await apiFetch('/api/osint/wayback-history', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: target }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.success) {
        throw new Error(data.error || (isAr ? 'فشل استعلام أرشيف الإنترنت' : 'Wayback query failed'));
      }
      const typed = data as WaybackHistoryResponse;
      setWbResult(typed);
      setWbViewMode(typed.interestingUrls.length > 0 ? 'interesting' : 'recent');
      onScanComplete?.();
      onLogOperation?.({
        operationType: 'wayback_history',
        target: typed.domain || target,
        summaryAr: `أرشيف Wayback: ${typed.totalSnapshotsSampled} لقطة · أول ظهور: ${typed.firstSeen || '-'} · مسارات حساسة: ${typed.interestingUrls.length}`,
        summaryEn: `Wayback: ${typed.totalSnapshotsSampled} snapshots · First: ${typed.firstSeen || '-'} · Interesting URLs: ${typed.interestingUrls.length}`,
        moduleTab: 'spoofing',
        riskLevel: typed.interestingUrls.length > 0 ? 'MEDIUM' : 'INFO',
        tags: ['Wayback', 'Archive'],
      });
    } catch (err: any) {
      setWbError(err?.message || 'Error');
    } finally {
      setWbLoading(false);
    }
  };

  const handleSendTypoToGraph = () => {
    if (!typoResult || !onAddToGraph) return;
    const ts = Date.now();
    const rootId = `brand_${typoResult.domain}_${ts}`;
    const newNodes: GraphNode[] = [
      {
        id: rootId,
        label: typoResult.domain,
        type: 'TARGET',
        riskLevel: 'LOW',
        notes: `Lookalike scan: ${typoResult.activeCount} active / ${typoResult.criticalCount} critical`,
      },
    ];
    const newEdges: GraphEdge[] = [];

    typoResult.results
      .filter((r) => r.registered)
      .slice(0, 12)
      .forEach((item, idx) => {
        const nodeId = `typo_${idx}_${item.domain}_${ts}`;
        newNodes.push({
          id: nodeId,
          label: item.domain,
          type: 'DOMAIN',
          riskLevel: item.riskLevel === 'CRITICAL' || item.riskLevel === 'HIGH' ? 'HIGH' : 'MEDIUM',
          notes: `${item.technique} | A: ${item.aRecords.join(', ')} | MX: ${item.mxRecords.join(', ')}`,
        });
        newEdges.push({
          id: `e_${rootId}_${nodeId}`,
          source: rootId,
          target: nodeId,
          relation: item.mxRecords.length > 0 ? 'Lookalike + MX' : item.technique,
        });
      });

    onAddToGraph(newNodes, newEdges);
    setTypoAddedToGraph(true);
  };

  const handleSendWaybackToGraph = () => {
    if (!wbResult || !onAddToGraph) return;
    const ts = Date.now();
    const rootId = `wb_${wbResult.domain}_${ts}`;
    const newNodes: GraphNode[] = [
      {
        id: rootId,
        label: wbResult.domain,
        type: 'DOMAIN',
        riskLevel: wbResult.interestingUrls.length > 0 ? 'MEDIUM' : 'LOW',
        notes: `Wayback: ${wbResult.firstSeen || '?'} -> ${wbResult.lastSeen || '?'}`,
      },
    ];
    const newEdges: GraphEdge[] = [];

    const sourceList = wbResult.interestingUrls.length > 0 ? wbResult.interestingUrls : wbResult.recentSnapshots;
    sourceList.slice(0, 8).forEach((item, idx) => {
      const nodeId = `wb_url_${idx}_${ts}`;
      let shortLabel = item.originalUrl;
      try {
        const u = new URL(item.originalUrl);
        shortLabel = `${u.pathname}${u.search}`.slice(0, 34) || '/';
      } catch {
        shortLabel = item.originalUrl.slice(0, 34);
      }
      newNodes.push({
        id: nodeId,
        label: shortLabel,
        type: 'LINK',
        riskLevel: wbResult.interestingUrls.length > 0 ? 'MEDIUM' : 'LOW',
        notes: `Archived ${item.date} (${item.statusCode})`,
      });
      newEdges.push({
        id: `e_${rootId}_${nodeId}`,
        source: rootId,
        target: nodeId,
        relation: `Wayback ${item.year}`,
      });
    });

    onAddToGraph(newNodes, newEdges);
    setWbAddedToGraph(true);
  };

  const filteredTypoResults = typoResult
    ? typoResult.results.filter((r) => {
        if (typoFilter === 'ACTIVE') return r.registered;
        if (typoFilter === 'CRITICAL') return r.riskLevel === 'CRITICAL' || r.riskLevel === 'HIGH';
        if (typoFilter === 'MX') return r.mxRecords.length > 0;
        return true;
      })
    : [];

  const maxYearCount = wbResult
    ? Math.max(1, ...wbResult.yearlyDistribution.map((y) => y.count))
    : 1;

  const activeWaybackList = wbResult
    ? (wbViewMode === 'interesting'
        ? wbResult.interestingUrls
        : wbViewMode === 'recent'
        ? wbResult.recentSnapshots
        : wbResult.allDiscoveredUrls
      ).filter((item) =>
        wbUrlSearch.trim()
          ? item.originalUrl.toLowerCase().includes(wbUrlSearch.trim().toLowerCase()) ||
            item.date.includes(wbUrlSearch.trim())
          : true
      )
    : [];

  const riskTextClass = (risk: string) => {
    switch (risk) {
      case 'CRITICAL':
        return 'text-rose-400';
      case 'HIGH':
        return 'text-amber-400';
      case 'MEDIUM':
        return 'text-cyan-400';
      default:
        return 'text-slate-500';
    }
  };

  return (
    <div className="h-full min-h-0 flex flex-col overflow-hidden bg-slate-950">
      {/* Slim Header with Segmented Switcher */}
      <div className="shrink-0 min-h-10 px-3 sm:px-4 py-1.5 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0 text-xs">
          {subTab === 'typosquat' ? (
            <ShieldAlert className="w-3.5 h-3.5 text-rose-400 shrink-0" />
          ) : (
            <History className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          )}
          <span className="font-medium text-slate-200 truncate">
            {isAr ? 'كشف الانتحال وآلة الزمن الأرشيفية' : 'Brand Spoofing & Wayback Archive'}
          </span>
        </div>

        <div className="flex items-center gap-1 p-0.5 rounded-lg bg-slate-900 border border-slate-800">
          <button
            type="button"
            onClick={() => setSubTab('typosquat')}
            className={`h-6 px-2.5 rounded-md text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap ${
              subTab === 'typosquat' ? 'bg-slate-800 text-emerald-400' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {isAr ? 'صائد الانتحال (Typosquat)' : 'Typosquat Hunter'}
          </button>
          <button
            type="button"
            onClick={() => setSubTab('wayback')}
            className={`h-6 px-2.5 rounded-md text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap ${
              subTab === 'wayback' ? 'bg-slate-800 text-emerald-400' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {isAr ? 'آلة الزمن (Wayback)' : 'Wayback Time-Machine'}
          </button>
        </div>
      </div>

      {/* Scrollable Body */}
      <div className="flex-1 min-h-0 overflow-y-auto px-3 sm:px-4 py-4 pb-[max(1.25rem,env(safe-area-inset-bottom))]">
        <div className="max-w-5xl mx-auto space-y-4">
          {subTab === 'typosquat' ? (
            <>
              <form onSubmit={(e) => handleTypoScan(e)} className="flex flex-col sm:flex-row gap-2">
                <div className="relative flex-1">
                  <Search className="w-4 h-4 text-slate-500 absolute top-1/2 -translate-y-1/2 start-3 pointer-events-none" />
                  <input
                    type="text"
                    value={typoInput}
                    onChange={(e) => setTypoInput(e.target.value)}
                    placeholder={
                      isAr
                        ? 'أدخل النطاق لكشف النطاقات المشابهة والمنتحلة حيّاً عبر DNS (مثال: github.com)...'
                        : 'Enter brand domain to hunt live lookalike/typosquatting domains (e.g. github.com)...'
                    }
                    dir="ltr"
                    className="w-full h-10 ps-9 pe-3 rounded-xl bg-slate-900/70 border border-slate-800 focus:border-accent-500/60 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-500"
                  />
                </div>
                <button
                  type="submit"
                  disabled={typoLoading || !typoInput.trim()}
                  className="h-10 px-5 rounded-xl bg-accent-500 hover:bg-accent-400 disabled:opacity-40 text-[var(--ui-accent-fg)] font-semibold text-xs inline-flex items-center justify-center gap-2 transition-colors cursor-pointer shrink-0"
                >
                  {typoLoading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <ShieldAlert className="w-3.5 h-3.5" />}
                  <span>{typoLoading ? (isAr ? 'جاري المسح الحي...' : 'Scanning DNS...') : isAr ? 'صيد النطاقات المنتحلة' : 'Hunt Lookalikes'}</span>
                </button>
              </form>

              {!typoResult && !typoLoading && (
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
                  <span>{isAr ? 'أمثلة فحص سريع:' : 'Quick presets:'}</span>
                  {['github.com', 'google.com', 'cloudflare.com'].map((dom) => (
                    <button
                      key={dom}
                      type="button"
                      onClick={() => handleTypoScan(undefined, dom)}
                      className="px-2.5 py-1 rounded-lg bg-slate-900/60 hover:bg-slate-900 border border-slate-800 text-slate-300 hover:text-emerald-300 font-mono transition-colors cursor-pointer"
                    >
                      {dom}
                    </button>
                  ))}
                </div>
              )}

              {typoError && (
                <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span>{typoError}</span>
                </div>
              )}

              {typoResult && (
                <div className="space-y-4">
                  {/* Summary Header */}
                  <div className="rounded-xl border border-slate-800/90 bg-slate-900/40 p-4 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800/80">
                      <div>
                        <div className="text-sm font-mono font-semibold text-slate-100">{typoResult.domain}</div>
                        <div className="text-[11px] text-slate-400 font-mono tabular-nums mt-0.5">
                          {isAr
                            ? `تم توليد وفحص ${typoResult.totalGenerated} متغيّر انتحال حيّاً خلال ${typoResult.durationMs}ms`
                            : `Generated & DNS-probed ${typoResult.totalGenerated} lookalike variants in ${typoResult.durationMs}ms`}
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        {onAddToGraph && typoResult.activeCount > 0 && (
                          <button
                            type="button"
                            onClick={handleSendTypoToGraph}
                            className={`h-7 px-2.5 rounded-lg border text-[11px] inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                              typoAddedToGraph
                                ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                                : 'bg-slate-900 border-slate-800 text-slate-300 hover:border-emerald-500/40 hover:text-emerald-300'
                            }`}
                          >
                            <Network className="w-3.5 h-3.5" />
                            <span>
                              {typoAddedToGraph
                                ? isAr
                                  ? 'أُرسلت للشبكة'
                                  : 'Sent to Graph'
                                : isAr
                                ? 'إرسال النشطة للشبكة'
                                : 'Send Active to Graph'}
                            </span>
                          </button>
                        )}
                        <ActionToolbar
                          content={`Typosquatting Scan: ${typoResult.domain}\nChecked: ${typoResult.totalGenerated}\nActive Lookalikes: ${typoResult.activeCount}\nCritical/High: ${typoResult.criticalCount}\nMX-Ready Phishing: ${typoResult.mxReadyCount}\n\nActive Domains:\n${typoResult.results
                            .filter((r) => r.registered)
                            .map((r) => `- ${r.domain} [${r.riskLevel}] (${r.technique}) A=${r.aRecords.join(',')} MX=${r.mxRecords.join(',')}`)
                            .join('\n')}`}
                          title={`Typosquat Scan - ${typoResult.domain}`}
                          lang={lang}
                          size="sm"
                        />
                      </div>
                    </div>

                    {/* KPI Metrics */}
                    <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                      <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                        <div className="text-[11px] text-slate-500">{isAr ? 'متغيرات مفحوصة' : 'Variants Probed'}</div>
                        <div className="mt-1 text-base font-mono font-bold tabular-nums text-slate-100">
                          {typoResult.totalGenerated}
                        </div>
                      </div>
                      <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                        <div className="text-[11px] text-slate-500">{isAr ? 'نطاقات مسجّلة ونشطة' : 'Active Registered'}</div>
                        <div className="mt-1 text-base font-mono font-bold tabular-nums text-amber-400">
                          {typoResult.activeCount}
                        </div>
                      </div>
                      <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                        <div className="text-[11px] text-slate-500">{isAr ? 'مخاطر حرجة' : 'Critical Risk'}</div>
                        <div className="mt-1 text-base font-mono font-bold tabular-nums text-rose-400">
                          {typoResult.criticalCount}
                        </div>
                      </div>
                      <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                        <div className="text-[11px] text-slate-500">{isAr ? 'جاهزة للبريد (MX)' : 'Mail-Ready (MX)'}</div>
                        <div className="mt-1 text-base font-mono font-bold tabular-nums text-cyan-400">
                          {typoResult.mxReadyCount}
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Filter Bar */}
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-1.5 text-slate-400">
                      <Filter className="w-3.5 h-3.5" />
                      <span>{isAr ? 'تصفية النتائج:' : 'Filter:'}</span>
                    </div>
                    <div className="flex flex-wrap items-center gap-1">
                      {(
                        [
                          { id: 'ACTIVE', ar: `النشطة (${typoResult.activeCount})`, en: `Active (${typoResult.activeCount})` },
                          { id: 'CRITICAL', ar: `عالية/حرجة (${typoResult.results.filter((r) => r.riskLevel === 'CRITICAL' || r.riskLevel === 'HIGH').length})`, en: `High/Critical` },
                          { id: 'MX', ar: `بها MX (${typoResult.mxReadyCount})`, en: `Has MX (${typoResult.mxReadyCount})` },
                          { id: 'ALL', ar: `الكل (${typoResult.totalGenerated})`, en: `All (${typoResult.totalGenerated})` },
                        ] as const
                      ).map((tab) => (
                        <button
                          key={tab.id}
                          type="button"
                          onClick={() => setTypoFilter(tab.id)}
                          className={`h-7 px-2.5 rounded-lg border text-[11px] font-mono transition-colors cursor-pointer ${
                            typoFilter === tab.id
                              ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                              : 'bg-slate-900/60 border-slate-800 text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          {isAr ? tab.ar : tab.en}
                        </button>
                      ))}
                    </div>
                  </div>

                  {/* Results List */}
                  <div className="rounded-xl border border-slate-800/90 bg-slate-900/30 divide-y divide-slate-800/70 overflow-hidden">
                    {filteredTypoResults.length === 0 ? (
                      <div className="p-6 text-center text-xs text-slate-500">
                        {isAr ? 'لا توجد نطاقات مطابقة لهذه التصفية.' : 'No lookalike domains match this filter.'}
                      </div>
                    ) : (
                      filteredTypoResults.map((item) => (
                        <div key={item.domain} className="p-3 hover:bg-slate-900/60 transition-colors space-y-1.5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2 min-w-0">
                              <Globe className={`w-3.5 h-3.5 shrink-0 ${item.registered ? 'text-amber-400' : 'text-slate-600'}`} />
                              <span className="font-mono text-xs font-semibold text-slate-100 break-all" dir="ltr">
                                {item.domain}
                              </span>
                            </div>
                            <div className="flex items-center gap-3 text-[11px] font-mono shrink-0">
                              <span className="text-slate-400">{isAr ? item.techniqueAr : item.technique}</span>
                              <span className={`font-bold ${riskTextClass(item.riskLevel)}`}>
                                {item.registered ? item.riskLevel : isAr ? 'غير مسجّل' : 'UNREGISTERED'}
                              </span>
                            </div>
                          </div>

                          {item.registered && (
                            <div className="grid grid-cols-1 md:grid-cols-3 gap-2 pt-1 text-[11px] font-mono text-slate-400">
                              <div className="flex items-start gap-1.5 min-w-0">
                                <Server className="w-3 h-3 text-emerald-400 shrink-0 mt-0.5" />
                                <span className="truncate" title={item.aRecords.join(', ')}>
                                  A: <span className="text-slate-200">{item.aRecords.slice(0, 2).join(', ') || '--'}</span>
                                </span>
                              </div>
                              <div className="flex items-start gap-1.5 min-w-0">
                                <Mail className="w-3 h-3 text-rose-400 shrink-0 mt-0.5" />
                                <span className="truncate" title={item.mxRecords.join(', ')}>
                                  MX: <span className={item.mxRecords.length > 0 ? 'text-rose-300' : 'text-slate-500'}>
                                    {item.mxRecords.slice(0, 2).join(', ') || '--'}
                                  </span>
                                </span>
                              </div>
                              <div className="truncate" title={item.nsRecords.join(', ')}>
                                NS: <span className="text-slate-300">{item.nsRecords.slice(0, 2).join(', ') || '--'}</span>
                              </div>
                            </div>
                          )}

                          {item.riskReasonAr && (
                            <div className="text-[11px] text-slate-400">{item.riskReasonAr}</div>
                          )}
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}
            </>
          ) : (
            /* Tab 2: Wayback Machine Historical Time-Machine */
            <>
              <form onSubmit={(e) => handleWaybackScan(e)} className="flex flex-col sm:flex-row gap-2">
                <div className="relative flex-1">
                  <Search className="w-4 h-4 text-slate-500 absolute top-1/2 -translate-y-1/2 start-3 pointer-events-none" />
                  <input
                    type="text"
                    value={wbInput}
                    onChange={(e) => setWbInput(e.target.value)}
                    placeholder={
                      isAr
                        ? 'أدخل النطاق لاسترجاع تاريخه الأرشيفي والمسارات الحساسة من Wayback Machine (مثال: example.com)...'
                        : 'Enter domain to inspect Wayback Machine history & archived sensitive endpoints...'
                    }
                    dir="ltr"
                    className="w-full h-10 ps-9 pe-3 rounded-xl bg-slate-900/70 border border-slate-800 focus:border-accent-500/60 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-500"
                  />
                </div>
                <button
                  type="submit"
                  disabled={wbLoading || !wbInput.trim()}
                  className="h-10 px-5 rounded-xl bg-accent-500 hover:bg-accent-400 disabled:opacity-40 text-[var(--ui-accent-fg)] font-semibold text-xs inline-flex items-center justify-center gap-2 transition-colors cursor-pointer shrink-0"
                >
                  {wbLoading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <History className="w-3.5 h-3.5" />}
                  <span>{wbLoading ? (isAr ? 'جاري الاسترجاع...' : 'Querying Archive...') : isAr ? 'استكشاف الأرشيف' : 'Query Wayback'}</span>
                </button>
              </form>

              {!wbResult && !wbLoading && (
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
                  <span>{isAr ? 'أمثلة:' : 'Samples:'}</span>
                  {['example.com', 'github.com', 'cloudflare.com'].map((dom) => (
                    <button
                      key={dom}
                      type="button"
                      onClick={() => handleWaybackScan(undefined, dom)}
                      className="px-2.5 py-1 rounded-lg bg-slate-900/60 hover:bg-slate-900 border border-slate-800 text-slate-300 hover:text-emerald-300 font-mono transition-colors cursor-pointer"
                    >
                      {dom}
                    </button>
                  ))}
                </div>
              )}

              {wbError && (
                <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span>{wbError}</span>
                </div>
              )}

              {wbResult && (
                <div className="space-y-4">
                  {/* Summary Header */}
                  <div className="rounded-xl border border-slate-800/90 bg-slate-900/40 p-4 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800/80">
                      <div>
                        <div className="text-sm font-mono font-semibold text-slate-100">{wbResult.domain}</div>
                        <div className="text-[11px] text-slate-400 font-mono tabular-nums mt-0.5">
                          Internet Archive CDX · {wbResult.durationMs}ms
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        {onAddToGraph && (
                          <button
                            type="button"
                            onClick={handleSendWaybackToGraph}
                            className={`h-7 px-2.5 rounded-lg border text-[11px] inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                              wbAddedToGraph
                                ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                                : 'bg-slate-900 border-slate-800 text-slate-300 hover:border-emerald-500/40 hover:text-emerald-300'
                            }`}
                          >
                            <Network className="w-3.5 h-3.5" />
                            <span>{wbAddedToGraph ? (isAr ? 'أُرسل للشبكة' : 'Sent') : isAr ? 'إرسال للشبكة' : 'To Graph'}</span>
                          </button>
                        )}
                        <ActionToolbar
                          content={`Wayback Archive OSINT: ${wbResult.domain}\nFirst Seen: ${wbResult.firstSeen || 'N/A'}\nLast Seen: ${wbResult.lastSeen || 'N/A'}\nSnapshots Sampled: ${wbResult.totalSnapshotsSampled}\nArchived URLs: ${wbResult.totalArchivedUrlsSampled}\nInteresting Endpoints: ${wbResult.interestingUrls.length}`}
                          title={`Wayback - ${wbResult.domain}`}
                          lang={lang}
                          size="sm"
                        />
                      </div>
                    </div>

                    <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                      <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                        <div className="text-[11px] text-slate-500">{isAr ? 'أول أرشفة مسجّلة' : 'First Archived'}</div>
                        <div className="mt-1 text-sm font-mono font-bold tabular-nums text-emerald-400">
                          {wbResult.firstSeen || '--'}
                        </div>
                      </div>
                      <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                        <div className="text-[11px] text-slate-500">{isAr ? 'آخر لقطة مسجّلة' : 'Last Snapshot'}</div>
                        <div className="mt-1 text-sm font-mono font-bold tabular-nums text-cyan-400">
                          {wbResult.lastSeen || '--'}
                        </div>
                      </div>
                      <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                        <div className="text-[11px] text-slate-500">{isAr ? 'روابط أرشيفية مكتشفة' : 'Archived URLs'}</div>
                        <div className="mt-1 text-base font-mono font-bold tabular-nums text-slate-100">
                          {wbResult.totalArchivedUrlsSampled}
                        </div>
                      </div>
                      <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                        <div className="text-[11px] text-slate-500">{isAr ? 'مسارات حساسة/مثيرة' : 'Interesting Paths'}</div>
                        <div className="mt-1 text-base font-mono font-bold tabular-nums text-amber-400">
                          {wbResult.interestingUrls.length}
                        </div>
                      </div>
                    </div>

                    {/* Yearly Timeline Bar Chart */}
                    {wbResult.yearlyDistribution.length > 0 && (
                      <div className="pt-2 space-y-2">
                        <div className="flex items-center gap-1.5 text-[11px] text-slate-400">
                          <Clock className="w-3.5 h-3.5 text-cyan-400" />
                          <span>{isAr ? 'التوزيع السنوي للقطات الأرشيف' : 'Yearly Archive Activity'}</span>
                        </div>
                        <div className="flex items-end gap-1.5 h-24 px-2 pt-3 pb-1 rounded-lg bg-slate-950/80 border border-slate-800/70 overflow-x-auto">
                          {wbResult.yearlyDistribution.map((y) => {
                            const heightPct = Math.max(10, Math.round((y.count / maxYearCount) * 100));
                            return (
                              <div
                                key={y.year}
                                className="flex flex-col items-center justify-end gap-1 min-w-[28px] flex-1 h-full"
                                title={`${y.year}: ${y.count}`}
                              >
                                <div className="text-[9px] font-mono tabular-nums text-slate-500">{y.count}</div>
                                <div
                                  className="w-full max-w-[20px] rounded-t bg-emerald-500/70 hover:bg-emerald-400 transition-colors"
                                  style={{ height: `${heightPct}%` }}
                                />
                                <div className="text-[9px] font-mono tabular-nums text-slate-400">{y.year.slice(-2)}</div>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    )}
                  </div>

                  {/* View Switcher & Quick Filter */}
                  <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1">
                      {(
                        [
                          { id: 'interesting', ar: `مسارات حساسة (${wbResult.interestingUrls.length})`, en: `Interesting (${wbResult.interestingUrls.length})` },
                          { id: 'recent', ar: `أحدث اللقطات (${wbResult.recentSnapshots.length})`, en: `Recent (${wbResult.recentSnapshots.length})` },
                          { id: 'all', ar: `كل الروابط (${wbResult.allDiscoveredUrls.length})`, en: `All URLs (${wbResult.allDiscoveredUrls.length})` },
                        ] as const
                      ).map((v) => (
                        <button
                          key={v.id}
                          type="button"
                          onClick={() => setWbViewMode(v.id)}
                          className={`h-7 px-2.5 rounded-lg border text-[11px] font-mono transition-colors cursor-pointer ${
                            wbViewMode === v.id
                              ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                              : 'bg-slate-900/60 border-slate-800 text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          {isAr ? v.ar : v.en}
                        </button>
                      ))}
                    </div>

                    <input
                      type="text"
                      value={wbUrlSearch}
                      onChange={(e) => setWbUrlSearch(e.target.value)}
                      placeholder={isAr ? 'تصفية الروابط (مثال: api, admin, .json)...' : 'Filter URLs (e.g. api, admin, .json)...'}
                      dir="ltr"
                      className="h-7 px-2.5 rounded-lg bg-slate-900/70 border border-slate-800 focus:border-emerald-500/50 focus:outline-none text-[11px] font-mono text-slate-200 placeholder:text-slate-500 sm:w-56"
                    />
                  </div>

                  {/* Archived URLs List */}
                  <div className="rounded-xl border border-slate-800/90 bg-slate-900/30 divide-y divide-slate-800/70 overflow-hidden">
                    {activeWaybackList.length === 0 ? (
                      <div className="p-6 text-center text-xs text-slate-500">
                        {isAr ? 'لا توجد لقطات مطابقة في هذه القائمة.' : 'No archived snapshots match this view.'}
                      </div>
                    ) : (
                      activeWaybackList.slice(0, 60).map((snap, idx) => (
                        <div
                          key={`${snap.timestamp}_${idx}`}
                          className="p-3 hover:bg-slate-900/60 transition-colors flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                        >
                          <div className="min-w-0 space-y-0.5">
                            <div className="flex items-center gap-1.5 min-w-0">
                              {wbViewMode === 'interesting' && (
                                <FileWarning className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                              )}
                              <span className="font-mono text-xs text-slate-200 break-all" dir="ltr">
                                {snap.originalUrl}
                              </span>
                            </div>
                            <div className="text-[11px] font-mono text-slate-500 tabular-nums">
                              {snap.date} · HTTP {snap.statusCode} · {snap.mimeType}
                            </div>
                          </div>

                          {isSafeHttpUrl(snap.archiveUrl) && (
                            <a
                              href={snap.archiveUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="h-7 px-2.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[11px] font-mono text-cyan-300 inline-flex items-center gap-1.5 shrink-0 self-start sm:self-center transition-colors"
                            >
                              <span>{isAr ? 'فتح اللقطة' : 'Open Archive'}</span>
                              <ExternalLink className="w-3 h-3" />
                            </a>
                          )}
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
};
