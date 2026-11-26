import React, { useState } from 'react';
import {
  Bug,
  Fingerprint,
  Search,
  RefreshCw,
  AlertTriangle,
  ShieldAlert,
  ExternalLink,
  Copy,
  Check,
  Network,
  Cookie,
  Layers,
  Lock,
  FileCode2,
} from 'lucide-react';
import {
  CveIntelResponse,
  GraphEdge,
  GraphNode,
  InvestigationLogEntry,
  SurfaceFingerprintResponse,
} from '../types/osint';
import { ActionToolbar } from './ActionToolbar';
import { apiFetch } from '../services/geminiService';

interface ThreatSurfaceModuleProps {
  lang: 'ar' | 'en';
  onAddToGraph?: (nodes: GraphNode[], edges: GraphEdge[]) => void;
  onScanComplete?: () => void;
  onLogOperation?: (entry: Omit<InvestigationLogEntry, 'id' | 'timestamp'>) => void;
}

function isSafeHttpUrl(url: string): boolean {
  return typeof url === 'string' && /^https?:\/\//i.test(url);
}

export const ThreatSurfaceModule: React.FC<ThreatSurfaceModuleProps> = ({
  lang,
  onAddToGraph,
  onScanComplete,
  onLogOperation,
}) => {
  const isAr = lang === 'ar';
  const [subTab, setSubTab] = useState<'cve' | 'surface'>('cve');

  // CVE / EPSS / CISA KEV Correlator state
  const [cveInput, setCveInput] = useState('');
  const [cveLoading, setCveLoading] = useState(false);
  const [cveError, setCveError] = useState<string | null>(null);
  const [cveResult, setCveResult] = useState<CveIntelResponse | null>(null);

  // Surface Fingerprinter state
  const [surfaceInput, setSurfaceInput] = useState('');
  const [surfaceLoading, setSurfaceLoading] = useState(false);
  const [surfaceError, setSurfaceError] = useState<string | null>(null);
  const [surfaceResult, setSurfaceResult] = useState<SurfaceFingerprintResponse | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [surfaceAddedToGraph, setSurfaceAddedToGraph] = useState(false);

  const handleCopy = (key: string, value: string) => {
    navigator.clipboard.writeText(value);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  const handleCveSearch = async (e?: React.FormEvent, preset?: string) => {
    if (e) e.preventDefault();
    const target = (preset ?? cveInput).trim();
    if (!target || cveLoading) return;
    if (preset) setCveInput(preset);

    setCveLoading(true);
    setCveError(null);
    try {
      const resp = await apiFetch('/api/osint/cve-intel', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: target }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.success) {
        throw new Error(data.error || (isAr ? 'فشل استعلام الثغرات' : 'CVE lookup failed'));
      }
      const cveTyped = data as CveIntelResponse;
      setCveResult(cveTyped);
      onScanComplete?.();
      const maxSeverity = cveTyped.items.some((i) => i.cvssSeverity === 'CRITICAL')
        ? 'CRITICAL'
        : cveTyped.items.some((i) => i.cvssSeverity === 'HIGH')
        ? 'HIGH'
        : 'MEDIUM';
      onLogOperation?.({
        operationType: 'cve_intel',
        target: cveTyped.query || target,
        summaryAr: `نتائج CVE: ${cveTyped.totalFound} · ضمن قائمة CISA KEV: ${cveTyped.kevMatchesCount}`,
        summaryEn: `CVE matches: ${cveTyped.totalFound} · In CISA KEV: ${cveTyped.kevMatchesCount}`,
        moduleTab: 'threatlab',
        riskLevel: cveTyped.kevMatchesCount > 0 ? 'CRITICAL' : maxSeverity,
        tags: ['CVE', ...(cveTyped.items.slice(0, 2).map((i) => i.cveId))],
      });
    } catch (err: any) {
      setCveError(err?.message || 'Error');
    } finally {
      setCveLoading(false);
    }
  };

  const handleSurfaceScan = async (e?: React.FormEvent, preset?: string) => {
    if (e) e.preventDefault();
    const target = (preset ?? surfaceInput).trim();
    if (!target || surfaceLoading) return;
    if (preset) setSurfaceInput(preset);

    setSurfaceLoading(true);
    setSurfaceError(null);
    setSurfaceAddedToGraph(false);
    try {
      const resp = await apiFetch('/api/osint/surface-fingerprint', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: target }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.success) {
        throw new Error(data.error || (isAr ? 'فشل تحليل بصمة السطح' : 'Surface fingerprinting failed'));
      }
      const surfTyped = data as SurfaceFingerprintResponse;
      setSurfaceResult(surfTyped);
      onScanComplete?.();
      onLogOperation?.({
        operationType: 'surface_fingerprint',
        target: surfTyped.host || surfTyped.targetUrl || target,
        summaryAr: `بصمة السطح (${surfTyped.status}) · WAF/CDN: ${surfTyped.wafAndCdn.join(', ') || 'لا يوجد'} · تقنيات: ${surfTyped.frameworks.length}`,
        summaryEn: `Surface (${surfTyped.status}) · WAF/CDN: ${surfTyped.wafAndCdn.join(', ') || 'None'} · Tech: ${surfTyped.frameworks.length}`,
        moduleTab: 'threatlab',
        riskLevel: 'LOW',
        tags: [...surfTyped.wafAndCdn.slice(0, 2), ...surfTyped.frameworks.slice(0, 2)],
      });
    } catch (err: any) {
      setSurfaceError(err?.message || 'Error');
    } finally {
      setSurfaceLoading(false);
    }
  };

  const handleSendSurfaceToGraph = () => {
    if (!surfaceResult || !onAddToGraph) return;
    const ts = Date.now();
    const rootId = `surf_${surfaceResult.host}_${ts}`;
    const newNodes: GraphNode[] = [
      {
        id: rootId,
        label: surfaceResult.host,
        type: 'DOMAIN',
        riskLevel: 'LOW',
        notes: surfaceResult.favicon ? surfaceResult.favicon.shodanQuery : surfaceResult.server,
      },
    ];
    const newEdges: GraphEdge[] = [];

    if (surfaceResult.resolvedIp) {
      const ipId = `surf_ip_${surfaceResult.resolvedIp}_${ts}`;
      newNodes.push({ id: ipId, label: surfaceResult.resolvedIp, type: 'IP', riskLevel: 'LOW' });
      newEdges.push({ id: `e_${rootId}_${ipId}`, source: rootId, target: ipId, relation: 'Resolves To' });
    }

    const allPivots = [
      ...surfaceResult.pivotIds.ga4Ids,
      ...surfaceResult.pivotIds.uaIds,
      ...surfaceResult.pivotIds.gtmIds,
      ...surfaceResult.pivotIds.adsenseIds,
    ];
    allPivots.slice(0, 6).forEach((pid, idx) => {
      const id = `pivot_${idx}_${ts}`;
      newNodes.push({ id, label: pid, type: 'HANDLE', riskLevel: 'MEDIUM', notes: 'Cross-site Owner Pivot ID' });
      newEdges.push({ id: `e_${rootId}_${id}`, source: rootId, target: id, relation: 'Analytics Pivot' });
    });

    surfaceResult.thirdPartyDomains.slice(0, 6).forEach((dom, idx) => {
      const id = `tp_${idx}_${ts}`;
      newNodes.push({ id, label: dom, type: 'DOMAIN', riskLevel: 'LOW', notes: '3rd-party dependency' });
      newEdges.push({ id: `e_${rootId}_${id}`, source: rootId, target: id, relation: '3rd-Party Script' });
    });

    onAddToGraph(newNodes, newEdges);
    setSurfaceAddedToGraph(true);
  };

  const severityColor = (sev: string) => {
    switch (sev) {
      case 'CRITICAL':
        return 'text-rose-400';
      case 'HIGH':
        return 'text-amber-400';
      case 'MEDIUM':
        return 'text-cyan-400';
      case 'LOW':
        return 'text-emerald-400';
      default:
        return 'text-slate-400';
    }
  };

  return (
    <div className="h-full min-h-0 flex flex-col overflow-hidden bg-slate-950">
      {/* Slim Header */}
      <div className="shrink-0 min-h-10 px-3 sm:px-4 py-1.5 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0 text-xs">
          {subTab === 'cve' ? (
            <Bug className="w-3.5 h-3.5 text-rose-400 shrink-0" />
          ) : (
            <Fingerprint className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
          )}
          <span className="font-medium text-slate-200 truncate">
            {isAr ? 'مختبر الثغرات وبصمة سطح الهجوم' : 'CVE Intelligence & Attack Surface Lab'}
          </span>
        </div>

        <div className="flex items-center gap-1 p-0.5 rounded-lg bg-slate-900 border border-slate-800">
          <button
            type="button"
            onClick={() => setSubTab('cve')}
            className={`h-6 px-2.5 rounded-md text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap ${
              subTab === 'cve' ? 'bg-slate-800 text-emerald-400' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {isAr ? 'الثغرات CVE / EPSS / KEV' : 'CVE · EPSS · KEV'}
          </button>
          <button
            type="button"
            onClick={() => setSubTab('surface')}
            className={`h-6 px-2.5 rounded-md text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap ${
              subTab === 'surface' ? 'bg-slate-800 text-emerald-400' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {isAr ? 'بصمة Shodan و Pivot IDs' : 'Surface & Favicon Hash'}
          </button>
        </div>
      </div>

      {/* Scrollable Content */}
      <div className="flex-1 min-h-0 overflow-y-auto px-3 sm:px-4 py-4 pb-[max(1.25rem,env(safe-area-inset-bottom))]">
        <div className="max-w-5xl mx-auto space-y-4">
          {subTab === 'cve' ? (
            <>
              <form onSubmit={(e) => handleCveSearch(e)} className="flex flex-col sm:flex-row gap-2">
                <div className="relative flex-1">
                  <Search className="w-4 h-4 text-slate-500 absolute top-1/2 -translate-y-1/2 start-3 pointer-events-none" />
                  <input
                    type="text"
                    value={cveInput}
                    onChange={(e) => setCveInput(e.target.value)}
                    placeholder={
                      isAr
                        ? 'أدخل رقم CVE (مثال: CVE-2021-44228) أو اسم منتج (مثال: openssl, fortinet)...'
                        : 'Enter CVE ID (e.g. CVE-2021-44228) or product/vendor keyword (e.g. openssl)...'
                    }
                    dir="ltr"
                    className="w-full h-10 ps-9 pe-3 rounded-xl bg-slate-900/70 border border-slate-800 focus:border-accent-500/60 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-500"
                  />
                </div>
                <button
                  type="submit"
                  disabled={cveLoading || !cveInput.trim()}
                  className="h-10 px-5 rounded-xl bg-accent-500 hover:bg-accent-400 disabled:opacity-40 text-[var(--ui-accent-fg)] font-semibold text-xs inline-flex items-center justify-center gap-2 transition-colors cursor-pointer shrink-0"
                >
                  {cveLoading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Bug className="w-3.5 h-3.5" />}
                  <span>{cveLoading ? (isAr ? 'جاري الربط الحي...' : 'Correlating...') : isAr ? 'تحري الثغرة' : 'Correlate CVE'}</span>
                </button>
              </form>

              {!cveResult && !cveLoading && (
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
                  <span>{isAr ? 'أمثلة حية:' : 'Live examples:'}</span>
                  {['CVE-2021-44228', 'CVE-2024-3094', 'fortinet', 'openssl'].map((q) => (
                    <button
                      key={q}
                      type="button"
                      onClick={() => handleCveSearch(undefined, q)}
                      className="px-2.5 py-1 rounded-lg bg-slate-900/60 hover:bg-slate-900 border border-slate-800 text-slate-300 hover:text-emerald-300 font-mono transition-colors cursor-pointer"
                    >
                      {q}
                    </button>
                  ))}
                </div>
              )}

              {cveError && (
                <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span>{cveError}</span>
                </div>
              )}

              {cveResult && (
                <div className="space-y-4">
                  {/* Meta Strip */}
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400 font-mono tabular-nums">
                    <div>
                      NVD v2 + MITRE + FIRST EPSS + CISA KEV · {cveResult.totalFound}{' '}
                      {isAr ? 'نتيجة' : 'results'} · KEV:{' '}
                      <span className={cveResult.kevMatchesCount > 0 ? 'text-rose-400 font-bold' : 'text-emerald-400'}>
                        {cveResult.kevMatchesCount}
                      </span>{' '}
                      · {cveResult.durationMs}ms
                    </div>
                    <ActionToolbar
                      content={cveResult.items
                        .map(
                          (item) =>
                            `${item.cveId} | CVSS: ${item.cvssScore ?? 'N/A'} (${item.cvssSeverity}) | EPSS: ${
                              item.epssProbability !== undefined ? item.epssProbability.toFixed(2) + '%' : 'N/A'
                            } | CISA KEV: ${item.inCisaKev ? 'YES - ACTIVELY EXPLOITED' : 'No'}\n${item.description}`
                        )
                        .join('\n\n')}
                      title={`CVE Intel - ${cveResult.query}`}
                      lang={lang}
                      size="sm"
                    />
                  </div>

                  {cveResult.items.length === 0 ? (
                    <div className="p-6 rounded-xl border border-slate-800 bg-slate-900/30 text-center text-xs text-slate-400">
                      {isAr ? 'لم يتم العثور على ثغرات مطابقة لهذا الاستعلام.' : 'No vulnerabilities matched this query.'}
                    </div>
                  ) : (
                    <div className="space-y-3">
                      {cveResult.items.map((item) => {
                        const epssPct =
                          item.epssProbability !== undefined ? Math.min(100, Math.max(0, Number(item.epssProbability))) : null;
                        const epssRank =
                          item.epssPercentile !== undefined ? Math.min(100, Math.max(0, Number(item.epssPercentile))) : null;
                        return (
                          <div
                            key={item.cveId}
                            className="rounded-xl border border-slate-800/90 bg-slate-900/40 p-4 space-y-3"
                          >
                            {/* Top Row */}
                            <div className="flex flex-wrap items-start justify-between gap-2 pb-2.5 border-b border-slate-800/70">
                              <div className="space-y-0.5">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span className="font-mono text-sm font-bold text-slate-100">{item.cveId}</span>
                                  <span className={`font-mono text-xs font-bold tabular-nums ${severityColor(item.cvssSeverity)}`}>
                                    CVSS {item.cvssScore ?? '--'} ({item.cvssSeverity})
                                  </span>
                                  {item.inCisaKev && (
                                    <span className="font-mono text-[11px] font-bold text-rose-400">
                                      · CISA KEV {isAr ? 'مُستغلّة فعلياً' : 'ACTIVELY EXPLOITED'}
                                    </span>
                                  )}
                                </div>
                                <div className="text-[11px] font-mono text-slate-500 tabular-nums">
                                  {item.published ? `Published: ${item.published.slice(0, 10)}` : ''}
                                  {item.cwes.length > 0 ? ` · ${item.cwes.slice(0, 3).join(', ')}` : ''}
                                </div>
                              </div>

                              <a
                                href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(item.cveId)}`}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="h-7 px-2.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[11px] font-mono text-cyan-300 inline-flex items-center gap-1.5 shrink-0"
                              >
                                <span>NVD</span>
                                <ExternalLink className="w-3 h-3" />
                              </a>
                            </div>

                            {/* Description */}
                            <p className="text-xs text-slate-300 leading-relaxed" dir="ltr">
                              {item.description}
                            </p>

                            {/* EPSS Probability & CVSS Vector */}
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                              <div className="p-2.5 rounded-lg bg-slate-950/75 border border-slate-800/80 space-y-1.5">
                                <div className="flex items-center justify-between text-[11px]">
                                  <span className="text-slate-400">
                                    {isAr ? 'احتمالية الاستغلال (FIRST EPSS)' : 'Exploit Probability (FIRST EPSS)'}
                                  </span>
                                  <span className="font-mono font-bold tabular-nums text-amber-300">
                                    {epssPct !== null ? `${epssPct}%` : '--'}
                                  </span>
                                </div>
                                <div className="h-1.5 w-full rounded bg-slate-800 overflow-hidden">
                                  <div
                                    className={`h-full ${
                                      (epssPct ?? 0) >= 50
                                        ? 'bg-rose-500'
                                        : (epssPct ?? 0) >= 10
                                        ? 'bg-amber-400'
                                        : 'bg-emerald-400'
                                    }`}
                                    style={{ width: `${Math.min(100, Math.max(2, epssPct ?? 0))}%` }}
                                  />
                                </div>
                                <div className="text-[10px] font-mono text-slate-500 tabular-nums">
                                  {epssRank !== null
                                    ? isAr
                                      ? `الشريحة المئوية: أعلى من ${epssRank}% من كل الثغرات`
                                      : `Percentile: higher than ${epssRank}% of all CVEs`
                                    : isAr
                                    ? 'لا تتوفر بيانات EPSS بعد'
                                    : 'EPSS data pending'}
                                </div>
                              </div>

                              <div className="p-2.5 rounded-lg bg-slate-950/75 border border-slate-800/80 space-y-1">
                                <div className="text-[11px] text-slate-400">CVSS Vector</div>
                                <div className="font-mono text-[11px] text-slate-200 break-all" dir="ltr">
                                  {item.cvssVector || '--'}
                                </div>
                              </div>
                            </div>

                            {/* CISA KEV Active Exploitation Alert */}
                            {item.inCisaKev && item.kevDetails && (
                              <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/35 space-y-1.5 text-xs">
                                <div className="flex flex-wrap items-center justify-between gap-2 text-rose-300 font-semibold">
                                  <span className="inline-flex items-center gap-1.5">
                                    <ShieldAlert className="w-4 h-4 shrink-0" />
                                    <span>
                                      {isAr
                                        ? 'تحذير CISA KEV: ثغرة مُستغلّة نشطاً في البرية'
                                        : 'CISA KEV Alert: Actively Exploited in the Wild'}
                                    </span>
                                  </span>
                                  <span className="font-mono text-[11px] tabular-nums">
                                    Ransomware: {item.kevDetails.ransomwareUse}
                                  </span>
                                </div>
                                <div className="text-[11px] text-rose-200/90 font-mono">
                                  {item.kevDetails.vendorProject} / {item.kevDetails.product} · Added:{' '}
                                  {item.kevDetails.dateAdded} · Due: {item.kevDetails.dueDate}
                                </div>
                                <div className="text-[11px] text-slate-200 leading-relaxed" dir="ltr">
                                  {item.kevDetails.requiredAction}
                                </div>
                              </div>
                            )}

                            {/* References */}
                            {item.references.length > 0 && (
                              <div className="pt-1 flex flex-wrap gap-x-3 gap-y-1 text-[11px] font-mono">
                                {item.references.filter(isSafeHttpUrl).slice(0, 4).map((refUrl, rIdx) => (
                                  <a
                                    key={rIdx}
                                    href={refUrl}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 truncate max-w-[260px]"
                                    dir="ltr"
                                  >
                                    <ExternalLink className="w-3 h-3 shrink-0" />
                                    <span className="truncate">{refUrl.replace(/^https?:\/\//i, '')}</span>
                                  </a>
                                ))}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              )}
            </>
          ) : (
            /* Tab 2: Deep Attack-Surface & Shodan Favicon/Pivot Fingerprinter */
            <>
              <form onSubmit={(e) => handleSurfaceScan(e)} className="flex flex-col sm:flex-row gap-2">
                <div className="relative flex-1">
                  <Search className="w-4 h-4 text-slate-500 absolute top-1/2 -translate-y-1/2 start-3 pointer-events-none" />
                  <input
                    type="text"
                    value={surfaceInput}
                    onChange={(e) => setSurfaceInput(e.target.value)}
                    placeholder={
                      isAr
                        ? 'أدخل رابطاً أو نطاقاً لحساب بصمة Shodan Favicon واستخراج معرفات الربط (مثال: https://github.com)...'
                        : 'Enter URL or domain for Shodan Favicon hash, Pivot IDs, WAF, Cookies & robots.txt...'
                    }
                    dir="ltr"
                    className="w-full h-10 ps-9 pe-3 rounded-xl bg-slate-900/70 border border-slate-800 focus:border-accent-500/60 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-500"
                  />
                </div>
                <button
                  type="submit"
                  disabled={surfaceLoading || !surfaceInput.trim()}
                  className="h-10 px-5 rounded-xl bg-accent-500 hover:bg-accent-400 disabled:opacity-40 text-[var(--ui-accent-fg)] font-semibold text-xs inline-flex items-center justify-center gap-2 transition-colors cursor-pointer shrink-0"
                >
                  {surfaceLoading ? (
                    <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Fingerprint className="w-3.5 h-3.5" />
                  )}
                  <span>{surfaceLoading ? (isAr ? 'جاري البصم...' : 'Fingerprinting...') : isAr ? 'استخراج البصمة العميقة' : 'Fingerprint Surface'}</span>
                </button>
              </form>

              {!surfaceResult && !surfaceLoading && (
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
                  <span>{isAr ? 'أمثلة:' : 'Samples:'}</span>
                  {['https://github.com', 'https://cloudflare.com', 'https://example.com'].map((u) => (
                    <button
                      key={u}
                      type="button"
                      onClick={() => handleSurfaceScan(undefined, u)}
                      className="px-2.5 py-1 rounded-lg bg-slate-900/60 hover:bg-slate-900 border border-slate-800 text-slate-300 hover:text-emerald-300 font-mono transition-colors cursor-pointer"
                    >
                      {u}
                    </button>
                  ))}
                </div>
              )}

              {surfaceError && (
                <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span>{surfaceError}</span>
                </div>
              )}

              {surfaceResult && (
                <div className="space-y-4">
                  {/* Main Summary Card */}
                  <div className="rounded-xl border border-slate-800/90 bg-slate-900/40 p-4 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800/80">
                      <div className="min-w-0">
                        <div className="text-sm font-mono font-semibold text-slate-100 break-all" dir="ltr">
                          {surfaceResult.host}
                        </div>
                        <div className="text-[11px] font-mono text-slate-400 tabular-nums mt-0.5">
                          IP: {surfaceResult.resolvedIp} · HTTP {surfaceResult.status} · Server:{' '}
                          {surfaceResult.server || '--'} · {surfaceResult.durationMs}ms
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        {onAddToGraph && (
                          <button
                            type="button"
                            onClick={handleSendSurfaceToGraph}
                            className={`h-7 px-2.5 rounded-lg border text-[11px] inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                              surfaceAddedToGraph
                                ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                                : 'bg-slate-900 border-slate-800 text-slate-300 hover:border-emerald-500/40 hover:text-emerald-300'
                            }`}
                          >
                            <Network className="w-3.5 h-3.5" />
                            <span>{surfaceAddedToGraph ? (isAr ? 'أُرسل للشبكة' : 'Sent') : isAr ? 'إرسال للشبكة' : 'To Graph'}</span>
                          </button>
                        )}
                        <ActionToolbar
                          content={`Surface Fingerprint: ${surfaceResult.targetUrl}\nIP: ${surfaceResult.resolvedIp}\nShodan Favicon: ${surfaceResult.favicon?.shodanQuery || 'N/A'}\nWAF/CDN: ${surfaceResult.wafAndCdn.join(', ') || 'None'}\nFrameworks: ${surfaceResult.frameworks.join(', ') || 'None'}\nGA4/UA/GTM: ${[...surfaceResult.pivotIds.ga4Ids, ...surfaceResult.pivotIds.uaIds, ...surfaceResult.pivotIds.gtmIds].join(', ') || 'None'}`}
                          title={`Surface Fingerprint - ${surfaceResult.host}`}
                          lang={lang}
                          size="sm"
                        />
                      </div>
                    </div>

                    {/* Shodan Favicon MurmurHash3 Box */}
                    <div className="p-3 rounded-lg bg-slate-950/80 border border-emerald-500/30 space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2 text-xs font-semibold text-emerald-400">
                          <Fingerprint className="w-4 h-4" />
                          <span>{isAr ? 'بصمة Shodan Favicon (MurmurHash3 32-bit)' : 'Shodan Favicon Hash (MurmurHash3)'}</span>
                        </div>
                        {surfaceResult.favicon && (
                          <div className="flex items-center gap-2">
                            <button
                              type="button"
                              onClick={() => handleCopy('shodan', surfaceResult.favicon!.shodanQuery)}
                              className="h-6 px-2 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 inline-flex items-center gap-1 cursor-pointer"
                            >
                              {copiedKey === 'shodan' ? (
                                <Check className="w-3 h-3 text-emerald-400" />
                              ) : (
                                <Copy className="w-3 h-3" />
                              )}
                              <span>{isAr ? 'نسخ استعلام Shodan' : 'Copy Query'}</span>
                            </button>
                            <a
                              href={`https://www.shodan.io/search?query=${encodeURIComponent(surfaceResult.favicon.shodanQuery)}`}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="h-6 px-2 rounded-md bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-[11px] font-mono text-emerald-300 inline-flex items-center gap-1"
                            >
                              <span>Shodan</span>
                              <ExternalLink className="w-3 h-3" />
                            </a>
                          </div>
                        )}
                      </div>

                      {surfaceResult.favicon ? (
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px] font-mono">
                          <div className="text-slate-300 break-all" dir="ltr">
                            Query: <span className="text-emerald-300 font-bold">{surfaceResult.favicon.shodanQuery}</span>
                          </div>
                          <div className="text-slate-400 tabular-nums">
                            {surfaceResult.favicon.sizeBytes} bytes · {surfaceResult.favicon.contentType}
                          </div>
                          <div className="md:col-span-2 text-slate-400 break-all" dir="ltr">
                            SHA256: <span className="text-slate-300">{surfaceResult.favicon.sha256}</span>
                          </div>
                        </div>
                      ) : (
                        <div className="text-xs text-slate-500">
                          {isAr ? 'لم يتم العثور على أيقونة favicon قابلة للحساب.' : 'No retrievable favicon found.'}
                        </div>
                      )}
                    </div>

                    {/* Stack, WAF/CDN & Owner Pivot IDs */}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                      <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/80 space-y-2">
                        <div className="flex items-center gap-1.5 font-semibold text-cyan-400">
                          <Layers className="w-3.5 h-3.5" />
                          <span>{isAr ? 'الطبقة الأمنية والتقنيات (WAF / Stack)' : 'WAF / CDN & Frameworks'}</span>
                        </div>
                        <div className="font-mono text-[11px] space-y-1">
                          <div className="text-slate-400">
                            WAF/CDN:{' '}
                            <span className="text-slate-200">
                              {surfaceResult.wafAndCdn.length > 0 ? surfaceResult.wafAndCdn.join(' · ') : '--'}
                            </span>
                          </div>
                          <div className="text-slate-400">
                            Frameworks:{' '}
                            <span className="text-slate-200">
                              {surfaceResult.frameworks.length > 0 ? surfaceResult.frameworks.join(' · ') : '--'}
                            </span>
                          </div>
                          {surfaceResult.poweredBy && (
                            <div className="text-slate-400">
                              X-Powered-By: <span className="text-amber-300">{surfaceResult.poweredBy}</span>
                            </div>
                          )}
                        </div>
                      </div>

                      <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/80 space-y-2">
                        <div className="flex items-center gap-1.5 font-semibold text-amber-400">
                          <FileCode2 className="w-3.5 h-3.5" />
                          <span>{isAr ? 'معرفات ربط المالك (Cross-Site Pivot IDs)' : 'Cross-Site Owner Pivot IDs'}</span>
                        </div>
                        <div className="font-mono text-[11px] space-y-1 break-all" dir="ltr">
                          <div>
                            GA4: <span className="text-slate-200">{surfaceResult.pivotIds.ga4Ids.join(', ') || '--'}</span>
                          </div>
                          <div>
                            GTM: <span className="text-slate-200">{surfaceResult.pivotIds.gtmIds.join(', ') || '--'}</span>
                          </div>
                          <div>
                            UA / AdSense:{' '}
                            <span className="text-slate-200">
                              {[...surfaceResult.pivotIds.uaIds, ...surfaceResult.pivotIds.adsenseIds].join(', ') || '--'}
                            </span>
                          </div>
                          {surfaceResult.pivotIds.metaVerification.length > 0 && (
                            <div className="text-cyan-300">
                              Meta Verify: {surfaceResult.pivotIds.metaVerification.slice(0, 3).join(' | ')}
                            </div>
                          )}
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Cookie Security Audit */}
                  {surfaceResult.cookieAudit.length > 0 && (
                    <div className="rounded-xl border border-slate-800/90 bg-slate-900/35 p-4 space-y-2.5">
                      <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
                        <Cookie className="w-3.5 h-3.5 text-amber-400" />
                        <span>
                          {isAr
                            ? `تدقيق أمان ملفات تعريف الارتباط (${surfaceResult.cookieAudit.length})`
                            : `Cookie Security Audit (${surfaceResult.cookieAudit.length})`}
                        </span>
                      </div>
                      <div className="overflow-x-auto">
                        <table className="w-full text-[11px] font-mono text-start" dir="ltr">
                          <thead>
                            <tr className="border-b border-slate-800 text-slate-500">
                              <th className="py-1.5 pe-3 text-left font-medium">Cookie</th>
                              <th className="py-1.5 px-2 text-left font-medium">HttpOnly</th>
                              <th className="py-1.5 px-2 text-left font-medium">Secure</th>
                              <th className="py-1.5 ps-2 text-left font-medium">SameSite</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/60">
                            {surfaceResult.cookieAudit.map((ck, idx) => (
                              <tr key={`${ck.name}_${idx}`}>
                                <td className="py-1.5 pe-3 text-slate-200">{ck.name}</td>
                                <td className={`py-1.5 px-2 ${ck.httpOnly ? 'text-emerald-400' : 'text-rose-400'}`}>
                                  {ck.httpOnly ? 'YES' : 'MISSING'}
                                </td>
                                <td className={`py-1.5 px-2 ${ck.secure ? 'text-emerald-400' : 'text-rose-400'}`}>
                                  {ck.secure ? 'YES' : 'MISSING'}
                                </td>
                                <td className="py-1.5 ps-2 text-cyan-300">{ck.sameSite}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}

                  {/* robots.txt, security.txt & 3rd-party scripts */}
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 text-xs">
                    <div className="rounded-xl border border-slate-800/90 bg-slate-900/35 p-3.5 space-y-2">
                      <div className="flex items-center gap-1.5 font-semibold text-slate-200">
                        <Lock className="w-3.5 h-3.5 text-emerald-400" />
                        <span>robots.txt & security.txt</span>
                      </div>
                      <div className="font-mono text-[11px] space-y-1.5" dir="ltr">
                        <div className="text-slate-400">
                          robots.txt:{' '}
                          <span className={surfaceResult.robots?.found ? 'text-emerald-400' : 'text-slate-500'}>
                            {surfaceResult.robots?.found
                              ? `Found (${surfaceResult.robots.disallowedPaths.length} Disallow)`
                              : 'Not found'}
                          </span>
                        </div>
                        {surfaceResult.robots?.found && surfaceResult.robots.disallowedPaths.length > 0 && (
                          <div className="p-2 rounded-lg bg-slate-950 border border-slate-800/70 max-h-32 overflow-y-auto space-y-0.5 text-amber-300/90">
                            {surfaceResult.robots.disallowedPaths.slice(0, 20).map((p, idx) => (
                              <div key={idx} className="truncate">
                                Disallow: {p}
                              </div>
                            ))}
                          </div>
                        )}

                        <div className="text-slate-400 pt-1">
                          security.txt:{' '}
                          <span className={surfaceResult.securityTxt?.found ? 'text-emerald-400' : 'text-slate-500'}>
                            {surfaceResult.securityTxt?.found ? 'Present' : 'Missing'}
                          </span>
                        </div>
                        {surfaceResult.securityTxt?.found && (
                          <div className="p-2 rounded-lg bg-slate-950 border border-slate-800/70 space-y-0.5 text-cyan-300">
                            {Object.entries(surfaceResult.securityTxt.fields)
                              .slice(0, 6)
                              .map(([k, vals]) => (
                                <div key={k} className="break-all">
                                  {k}: {vals.join(', ')}
                                </div>
                              ))}
                          </div>
                        )}
                      </div>
                    </div>

                    <div className="rounded-xl border border-slate-800/90 bg-slate-900/35 p-3.5 space-y-2">
                      <div className="font-semibold text-slate-200">
                        {isAr
                          ? `نطاقات الأطراف الثالثة والسكربتات (${surfaceResult.thirdPartyDomains.length})`
                          : `Third-Party Script Domains (${surfaceResult.thirdPartyDomains.length})`}
                      </div>
                      {surfaceResult.thirdPartyDomains.length === 0 ? (
                        <div className="text-[11px] text-slate-500">
                          {isAr ? 'لا توجد نطاقات خارجية محمّلة.' : 'No external domains detected.'}
                        </div>
                      ) : (
                        <div className="font-mono text-[11px] grid grid-cols-1 sm:grid-cols-2 gap-1.5 max-h-48 overflow-y-auto" dir="ltr">
                          {surfaceResult.thirdPartyDomains.map((dom) => (
                            <div
                              key={dom}
                              className="px-2 py-1 rounded bg-slate-950/80 border border-slate-800/70 text-slate-300 truncate"
                              title={dom}
                            >
                              {dom}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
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
