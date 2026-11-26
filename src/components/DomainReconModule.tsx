import React, { useState } from 'react';
import {
  Globe,
  Search,
  RefreshCw,
  ShieldCheck,
  ShieldAlert,
  Lock,
  Layers,
  Network,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Calendar,
} from 'lucide-react';
import { DomainReconResponse, GraphEdge, GraphNode, InvestigationLogEntry } from '../types/osint';
import { ActionToolbar } from './ActionToolbar';
import { apiFetch } from '../services/geminiService';

interface DomainReconModuleProps {
  lang: 'ar' | 'en';
  selectedModel?: string;
  onAddToGraph?: (nodes: GraphNode[], edges: GraphEdge[]) => void;
  onScanComplete?: () => void;
  onLogOperation?: (entry: Omit<InvestigationLogEntry, 'id' | 'timestamp'>) => void;
}

export const DomainReconModule: React.FC<DomainReconModuleProps> = ({
  lang,
  selectedModel,
  onAddToGraph,
  onScanComplete,
  onLogOperation,
}) => {
  const isAr = lang === 'ar';
  const [domainInput, setDomainInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<DomainReconResponse | null>(null);
  const [subFilter, setSubFilter] = useState('');
  const [activeSection, setActiveSection] = useState<'overview' | 'dns' | 'ssl' | 'subdomains'>('overview');
  const [addedToGraph, setAddedToGraph] = useState(false);

  const handleScan = async (e?: React.FormEvent, preset?: string) => {
    if (e) e.preventDefault();
    const target = (preset ?? domainInput).trim();
    if (!target || loading) return;
    if (preset) setDomainInput(preset);

    setLoading(true);
    setError(null);
    setAddedToGraph(false);

    try {
      const resp = await apiFetch('/api/osint/domain-recon', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: target, model: selectedModel }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.success) {
        throw new Error(data.error || (isAr ? 'فشل مسح النطاق' : 'Domain recon failed'));
      }
      const typed = data as DomainReconResponse;
      setResult(typed);
      onScanComplete?.();
      onLogOperation?.({
        operationType: 'domain_recon',
        target: typed.domain || target,
        summaryAr: `DNS (A: ${typed.dns.A.length}) · نطاقات فرعية: ${typed.subdomains.count} · DMARC: ${typed.emailSecurity.dmarcPolicy}`,
        summaryEn: `DNS (A: ${typed.dns.A.length}) · Subdomains: ${typed.subdomains.count} · DMARC: ${typed.emailSecurity.dmarcPolicy}`,
        moduleTab: 'domain',
        riskLevel: typed.emailSecurity.dmarcPolicy === 'missing' ? 'MEDIUM' : 'LOW',
        tags: ['DNS', 'SSL', 'RDAP'].filter(Boolean),
      });
    } catch (err: any) {
      setError(err?.message || (isAr ? 'تعذر إكمال الفحص' : 'Scan failed'));
    } finally {
      setLoading(false);
    }
  };

  const handleSendToGraph = () => {
    if (!result || !onAddToGraph) return;
    const domId = `dom_${result.domain}_${Date.now()}`;
    const newNodes: GraphNode[] = [
      {
        id: domId,
        label: result.domain,
        type: 'DOMAIN',
        riskLevel: result.rdap.isNewlyRegistered || result.ssl.isExpired ? 'HIGH' : 'LOW',
        notes: result.rdap.registrar || undefined,
      },
    ];
    const newEdges: GraphEdge[] = [];

    result.dns.A.slice(0, 4).forEach((ip) => {
      const ipId = `ip_${ip}_${Date.now()}`;
      newNodes.push({ id: ipId, label: ip, type: 'IP', riskLevel: 'LOW' });
      newEdges.push({ id: `e_${domId}_${ipId}`, source: domId, target: ipId, relation: 'A Record' });
    });

    result.subdomains.subdomains
      .filter((s) => s !== result.domain)
      .slice(0, 6)
      .forEach((sub) => {
        const subId = `sub_${sub}_${Date.now()}`;
        newNodes.push({ id: subId, label: sub, type: 'DOMAIN', riskLevel: 'LOW' });
        newEdges.push({ id: `e_${domId}_${subId}`, source: domId, target: subId, relation: 'Subdomain (CT)' });
      });

    onAddToGraph(newNodes, newEdges);
    setAddedToGraph(true);
  };

  const filteredSubs = result
    ? result.subdomains.subdomains.filter((s) =>
        subFilter.trim() ? s.toLowerCase().includes(subFilter.trim().toLowerCase()) : true
      )
    : [];

  const summaryTextForToolbar = result
    ? [
        `${isAr ? 'تقرير استخبارات النطاق:' : 'Domain Recon Report:'} ${result.domain}`,
        result.aiAssessment?.summaryAr || '',
        `IPv4: ${result.dns.A.join(', ') || 'None'}`,
        `SSL: ${result.ssl.available ? `${result.ssl.issuerOrg || result.ssl.issuerCN} (${result.ssl.daysRemaining}d left)` : 'Unavailable'}`,
        `RDAP: ${result.rdap.registrar || 'Unknown'} | Age: ${result.rdap.domainAgeDays ?? '--'}d`,
        `DMARC: ${result.emailSecurity.dmarcPolicy} | Subdomains: ${result.subdomains.count}`,
      ]
        .filter(Boolean)
        .join('\n')
    : '';

  return (
    <div className="h-full min-h-0 flex flex-col overflow-hidden bg-slate-950">
      {/* Slim 1-Row Context Header */}
      <div className="shrink-0 h-10 px-4 border-b border-slate-800/80 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2 min-w-0 text-xs">
          <Globe className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
          <span className="font-medium text-slate-200 truncate">
            {isAr ? 'استخبارات النطاق والشهادات' : 'Domain & SSL Recon Suite'}
          </span>
          <span className="text-slate-700 hidden sm:inline">·</span>
          <span className="text-[11px] text-slate-500 hidden sm:inline truncate">
            DNS · TLS/SSL · RDAP · crt.sh · Security Headers
          </span>
        </div>

        {result && (
          <div className="flex items-center gap-2 shrink-0">
            <span className="text-[11px] font-mono text-slate-500 tabular-nums hidden md:inline">
              {result.durationMs}ms
            </span>
            {onAddToGraph && (
              <button
                type="button"
                onClick={handleSendToGraph}
                className={`h-7 px-2.5 rounded-lg border text-[11px] inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                  addedToGraph
                    ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                    : 'bg-slate-900 border-slate-800 text-slate-300 hover:border-emerald-500/40 hover:text-emerald-300'
                }`}
              >
                <Network className="w-3 h-3" />
                <span>{addedToGraph ? (isAr ? 'أُضيف للشبكة' : 'Added') : isAr ? 'أضف للشبكة' : 'To Graph'}</span>
              </button>
            )}
          </div>
        )}
      </div>

      {/* Main Scrollable Content */}
      <div className="flex-1 min-h-0 overflow-y-auto px-4 py-4">
        <div className="max-w-5xl mx-auto space-y-4">
          {/* Search Bar */}
          <form onSubmit={(e) => handleScan(e)} className="flex flex-col sm:flex-row gap-2">
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-slate-500 absolute top-1/2 -translate-y-1/2 start-3 pointer-events-none" />
              <input
                type="text"
                value={domainInput}
                onChange={(e) => setDomainInput(e.target.value)}
                placeholder={isAr ? 'أدخل اسم النطاق للفحص الشامل (مثال: github.com أو cloudflare.com)...' : 'Enter target domain (e.g. github.com)...'}
                dir="ltr"
                className="w-full h-10 ps-9 pe-3 rounded-xl bg-slate-900/70 border border-slate-800 focus:border-accent-500/60 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-500"
              />
            </div>
            <button
              type="submit"
              disabled={loading || !domainInput.trim()}
              className="h-10 px-5 rounded-xl bg-accent-500 hover:bg-accent-400 disabled:opacity-40 text-[var(--ui-accent-fg)] font-semibold text-xs inline-flex items-center justify-center gap-2 transition-colors cursor-pointer shrink-0"
            >
              {loading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Globe className="w-3.5 h-3.5" />}
              <span>{loading ? (isAr ? 'جاري المسح...' : 'Scanning...') : isAr ? 'مسح شامل' : 'Run Recon'}</span>
            </button>
          </form>

          {/* Quick Targets */}
          {!result && !loading && (
            <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
              <span>{isAr ? 'أهداف سريعة للتجربة:' : 'Quick targets:'}</span>
              {['github.com', 'cloudflare.com', 'openai.com', 'example.com'].map((d) => (
                <button
                  key={d}
                  type="button"
                  onClick={() => handleScan(undefined, d)}
                  className="px-2.5 py-1 rounded-lg bg-slate-900/60 hover:bg-slate-900 border border-slate-800 text-slate-300 hover:text-emerald-300 font-mono transition-colors cursor-pointer"
                >
                  {d}
                </button>
              ))}
            </div>
          )}

          {error && (
            <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {result && (
            <div className="space-y-4">
              {/* Executive KPI Strip (Clean unboxed typography separated by dividers) */}
              <div className="rounded-xl border border-slate-800/90 bg-slate-900/40 p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800/80">
                  <div className="space-y-0.5">
                    <div className="text-sm font-mono font-semibold text-slate-100">{result.domain}</div>
                    <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400 font-mono tabular-nums">
                      <span>IPv4: {result.dns.A[0] || '--'}</span>
                      <span>·</span>
                      <span>{result.rdap.registrar || (isAr ? 'المسجّل غير مكشوف' : 'Registrar hidden')}</span>
                      {typeof result.rdap.domainAgeDays === 'number' && (
                        <>
                          <span>·</span>
                          <span className={result.rdap.isNewlyRegistered ? 'text-amber-400' : 'text-slate-400'}>
                            {isAr ? `العمر: ${result.rdap.domainAgeDays} يوم` : `Age: ${result.rdap.domainAgeDays}d`}
                          </span>
                        </>
                      )}
                    </div>
                  </div>
                  <ActionToolbar
                    content={summaryTextForToolbar}
                    title={`Domain Recon - ${result.domain}`}
                    lang={lang}
                    size="sm"
                  />
                </div>

                {/* 4 Clean Key Metrics */}
                <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                  <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                    <div className="text-[11px] text-slate-500">{isAr ? 'تقييم الأمان HTTP' : 'HTTP Security'}</div>
                    <div className="mt-1 text-base font-mono font-bold tabular-nums text-emerald-400">
                      {result.web.securityAudit ? `${result.web.securityAudit.grade} (${result.web.securityAudit.score}%)` : '--'}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                    <div className="text-[11px] text-slate-500">{isAr ? 'شهادة TLS/SSL' : 'TLS Certificate'}</div>
                    <div
                      className={`mt-1 text-base font-mono font-bold tabular-nums ${
                        !result.ssl.available || result.ssl.isExpired ? 'text-rose-400' : 'text-cyan-400'
                      }`}
                    >
                      {result.ssl.available
                        ? isAr
                          ? `${result.ssl.daysRemaining ?? '?'} يوم متبقي`
                          : `${result.ssl.daysRemaining ?? '?'}d left`
                        : isAr
                        ? 'غير متوفرة'
                        : 'Missing'}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                    <div className="text-[11px] text-slate-500">{isAr ? 'حماية البريد (DMARC)' : 'Email DMARC'}</div>
                    <div
                      className={`mt-1 text-base font-mono font-bold uppercase ${
                        result.emailSecurity.dmarcPolicy === 'reject'
                          ? 'text-emerald-400'
                          : result.emailSecurity.dmarcPolicy === 'quarantine'
                          ? 'text-amber-400'
                          : 'text-rose-400'
                      }`}
                    >
                      {result.emailSecurity.dmarcPolicy}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                    <div className="text-[11px] text-slate-500">{isAr ? 'نطاقات فرعية (CT)' : 'CT Subdomains'}</div>
                    <div className="mt-1 text-base font-mono font-bold tabular-nums text-slate-100">
                      {result.subdomains.count}
                    </div>
                  </div>
                </div>

                {/* AI Summary */}
                {result.aiAssessment && (
                  <div className="pt-2 border-t border-slate-800/70 space-y-2 text-xs text-slate-300">
                    <p className="leading-relaxed">{result.aiAssessment.summaryAr}</p>
                    {result.aiAssessment.keyFindingsAr?.length > 0 && (
                      <ul className="space-y-1 text-[11px] text-slate-400 list-disc list-inside">
                        {result.aiAssessment.keyFindingsAr.map((f, i) => (
                          <li key={i}>{f}</li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}
              </div>

              {/* Segmented Section Tabs */}
              <div className="flex items-center gap-1 p-1 rounded-xl bg-slate-900/70 border border-slate-800/80 w-fit">
                {(
                  [
                    { id: 'overview', labelAr: 'الويب والملكية RDAP', labelEn: 'Web & RDAP' },
                    { id: 'dns', labelAr: 'مصفوفة DNS والبريد', labelEn: 'DNS & Mail' },
                    { id: 'ssl', labelAr: 'شهادة SSL/TLS', labelEn: 'SSL/TLS Cert' },
                    {
                      id: 'subdomains',
                      labelAr: `النطاقات الفرعية (${result.subdomains.count})`,
                      labelEn: `Subdomains (${result.subdomains.count})`,
                    },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setActiveSection(tab.id)}
                    className={`h-7 px-3 rounded-lg text-[11px] font-medium transition-colors cursor-pointer ${
                      activeSection === tab.id
                        ? 'bg-slate-800 text-emerald-400'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {isAr ? tab.labelAr : tab.labelEn}
                  </button>
                ))}
              </div>

              {/* Section 1: Web Security & RDAP */}
              {activeSection === 'overview' && (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  {/* RDAP Ownership */}
                  <div className="rounded-xl border border-slate-800/80 bg-slate-900/35 p-4 space-y-2.5 text-xs">
                    <div className="flex items-center gap-2 text-slate-200 font-semibold">
                      <Calendar className="w-3.5 h-3.5 text-cyan-400" />
                      <span>{isAr ? 'بيانات التسجيل والملكية (RDAP/WHOIS)' : 'RDAP Registration'}</span>
                    </div>
                    {result.rdap.available ? (
                      <div className="space-y-1.5 text-[11px] font-mono">
                        <div className="flex justify-between gap-2 py-1 border-b border-slate-800/60">
                          <span className="text-slate-500">{isAr ? 'المسجّل' : 'Registrar'}</span>
                          <span className="text-slate-200 truncate">{result.rdap.registrar || '--'}</span>
                        </div>
                        <div className="flex justify-between gap-2 py-1 border-b border-slate-800/60">
                          <span className="text-slate-500">{isAr ? 'تاريخ الإنشاء' : 'Created'}</span>
                          <span className="text-slate-200 tabular-nums">
                            {result.rdap.createdAt ? new Date(result.rdap.createdAt).toLocaleDateString() : '--'}
                          </span>
                        </div>
                        <div className="flex justify-between gap-2 py-1 border-b border-slate-800/60">
                          <span className="text-slate-500">{isAr ? 'تاريخ الانتهاء' : 'Expires'}</span>
                          <span className="text-slate-200 tabular-nums">
                            {result.rdap.expiresAt ? new Date(result.rdap.expiresAt).toLocaleDateString() : '--'}
                          </span>
                        </div>
                        <div className="flex justify-between gap-2 py-1 border-b border-slate-800/60">
                          <span className="text-slate-500">{isAr ? 'بريد الإبلاغ (Abuse)' : 'Abuse Contact'}</span>
                          <span className="text-slate-300 truncate">{result.rdap.abuseContact || '--'}</span>
                        </div>
                        <div className="flex justify-between gap-2 py-1">
                          <span className="text-slate-500">robots.txt / security.txt</span>
                          <span className="text-slate-200">
                            {result.web.hasRobotsTxt ? 'robots ✓' : 'robots ✗'} ·{' '}
                            {result.web.hasSecurityTxt ? 'security.txt ✓' : 'security.txt ✗'}
                          </span>
                        </div>
                      </div>
                    ) : (
                      <p className="text-[11px] text-slate-500">{result.rdap.error}</p>
                    )}
                  </div>

                  {/* HTTP Security Headers & Tech Stack */}
                  <div className="rounded-xl border border-slate-800/80 bg-slate-900/35 p-4 space-y-3 text-xs">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2 text-slate-200 font-semibold">
                        <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                        <span>{isAr ? 'ترويسات الأمان والبنية التقنية' : 'Security Headers & Stack'}</span>
                      </div>
                      {result.web.securityAudit && (
                        <span className="font-mono text-xs font-bold text-emerald-400 tabular-nums">
                          {result.web.securityAudit.grade} · {result.web.securityAudit.score}/100
                        </span>
                      )}
                    </div>

                    {result.web.securityAudit ? (
                      <div className="space-y-2.5 text-[11px]">
                        {result.web.securityAudit.technologies.length > 0 && (
                          <div className="text-slate-400">
                            <span className="text-slate-500">{isAr ? 'التقنيات: ' : 'Tech: '}</span>
                            <span className="text-cyan-300 font-mono">
                              {result.web.securityAudit.technologies.join(' · ')}
                            </span>
                          </div>
                        )}
                        <div className="space-y-1">
                          {result.web.securityAudit.present.map((h, i) => (
                            <div key={i} className="flex items-center gap-1.5 text-emerald-300/90 font-mono">
                              <CheckCircle2 className="w-3 h-3 shrink-0" />
                              <span className="truncate">{h.header}</span>
                            </div>
                          ))}
                          {result.web.securityAudit.missing.map((h, i) => (
                            <div key={i} className="flex items-center gap-1.5 text-slate-500 font-mono">
                              <XCircle className="w-3 h-3 text-rose-400/80 shrink-0" />
                              <span className="truncate">{h}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    ) : (
                      <p className="text-[11px] text-slate-500">{result.web.error || 'غير متاح'}</p>
                    )}
                  </div>
                </div>
              )}

              {/* Section 2: Full DNS Matrix */}
              {activeSection === 'dns' && (
                <div className="rounded-xl border border-slate-800/80 bg-slate-900/35 p-4 space-y-3 text-xs">
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono text-[11px]">
                    <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/70 space-y-1">
                      <div className="text-emerald-400 font-semibold">A / AAAA Records</div>
                      {[...result.dns.A, ...result.dns.AAAA].length > 0 ? (
                        [...result.dns.A, ...result.dns.AAAA].map((ip, i) => (
                          <div key={i} className="text-slate-200 tabular-nums">{ip}</div>
                        ))
                      ) : (
                        <div className="text-slate-600">--</div>
                      )}
                    </div>
                    <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/70 space-y-1">
                      <div className="text-cyan-400 font-semibold">NS (Name Servers)</div>
                      {result.dns.NS.length > 0 ? (
                        result.dns.NS.map((n, i) => <div key={i} className="text-slate-200">{n}</div>)
                      ) : (
                        <div className="text-slate-600">--</div>
                      )}
                    </div>
                    <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/70 space-y-1">
                      <div className="text-amber-400 font-semibold">MX (Mail Exchangers)</div>
                      {result.dns.MX.length > 0 ? (
                        result.dns.MX.map((m, i) => (
                          <div key={i} className="text-slate-200 tabular-nums">
                            [{m.priority}] {m.exchange}
                          </div>
                        ))
                      ) : (
                        <div className="text-slate-600">--</div>
                      )}
                    </div>
                    <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/70 space-y-1">
                      <div className="text-emerald-400 font-semibold">SPF & DMARC Policies</div>
                      <div className="text-slate-300 break-all">
                        <span className="text-slate-500">SPF: </span>
                        {result.emailSecurity.spfRecord || 'غير موجود'}
                      </div>
                      <div className="text-slate-300 break-all">
                        <span className="text-slate-500">DMARC: </span>
                        {result.emailSecurity.dmarcRecord || 'غير موجود'}
                      </div>
                    </div>
                  </div>

                  {result.dns.TXT.length > 0 && (
                    <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/70 space-y-1 font-mono text-[11px]">
                      <div className="text-slate-400 font-semibold">TXT Records ({result.dns.TXT.length})</div>
                      <div className="max-h-40 overflow-y-auto space-y-1">
                        {result.dns.TXT.map((t, i) => (
                          <div key={i} className="text-slate-300 break-all py-0.5 border-b border-slate-900">
                            {t}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* Section 3: SSL/TLS Certificate Forensics */}
              {activeSection === 'ssl' && (
                <div className="rounded-xl border border-slate-800/80 bg-slate-900/35 p-4 space-y-3 text-xs">
                  <div className="flex items-center gap-2 font-semibold text-slate-200">
                    <Lock className="w-3.5 h-3.5 text-cyan-400" />
                    <span>{isAr ? 'تفاصيل شهادة SSL/TLS الحية' : 'Live SSL/TLS Certificate Forensics'}</span>
                  </div>
                  {result.ssl.available ? (
                    <div className="space-y-3">
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 font-mono text-[11px]">
                        <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/70">
                          <span className="text-slate-500 block">Subject CN</span>
                          <span className="text-slate-100">{result.ssl.subjectCN || '--'}</span>
                        </div>
                        <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/70">
                          <span className="text-slate-500 block">Issuer</span>
                          <span className="text-slate-100">
                            {result.ssl.issuerOrg || result.ssl.issuerCN || '--'}
                          </span>
                        </div>
                        <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/70">
                          <span className="text-slate-500 block">Protocol / Cipher</span>
                          <span className="text-emerald-400">
                            {result.ssl.protocol || '--'} · {result.ssl.cipher || '--'}
                          </span>
                        </div>
                        <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/70">
                          <span className="text-slate-500 block">Validity</span>
                          <span className="text-slate-200 tabular-nums">
                            {result.ssl.validFrom ? new Date(result.ssl.validFrom).toLocaleDateString() : '--'} →{' '}
                            {result.ssl.validTo ? new Date(result.ssl.validTo).toLocaleDateString() : '--'}
                          </span>
                        </div>
                      </div>
                      {result.ssl.fingerprint256 && (
                        <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/70 font-mono text-[10px] text-slate-400 break-all">
                          SHA-256: {result.ssl.fingerprint256}
                        </div>
                      )}
                      {result.ssl.sanList.length > 0 && (
                        <div className="space-y-1.5">
                          <div className="text-[11px] text-slate-400">
                            {isAr ? `النطاقات البديلة في الشهادة (SANs — ${result.ssl.sanList.length}):` : `Certificate SANs (${result.ssl.sanList.length}):`}
                          </div>
                          <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/70 font-mono text-[11px] text-cyan-300/90 max-h-40 overflow-y-auto flex flex-wrap gap-x-3 gap-y-1">
                            {result.ssl.sanList.map((s, i) => (
                              <span key={i}>{s}</span>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  ) : (
                    <div className="text-xs text-rose-300 flex items-center gap-2">
                      <ShieldAlert className="w-4 h-4" />
                      <span>{result.ssl.error || 'شهادة TLS غير متاحة'}</span>
                    </div>
                  )}
                </div>
              )}

              {/* Section 4: Passive CT-Log Subdomains */}
              {activeSection === 'subdomains' && (
                <div className="rounded-xl border border-slate-800/80 bg-slate-900/35 p-4 space-y-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 font-semibold text-slate-200">
                      <Layers className="w-3.5 h-3.5 text-emerald-400" />
                      <span>
                        {isAr
                          ? `النطاقات الفرعية المكتشفة (${filteredSubs.length})`
                          : `Discovered Subdomains (${filteredSubs.length})`}
                      </span>
                    </div>
                    <input
                      type="text"
                      value={subFilter}
                      onChange={(e) => setSubFilter(e.target.value)}
                      placeholder={isAr ? 'تصفية النطاقات...' : 'Filter subdomains...'}
                      dir="ltr"
                      className="h-7 px-2.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-200 placeholder:text-slate-500 focus:border-emerald-500/50 focus:outline-none"
                    />
                  </div>

                  {result.subdomains.error && result.subdomains.count === 0 ? (
                    <p className="text-[11px] text-amber-300">{result.subdomains.error}</p>
                  ) : (
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-1.5 max-h-72 overflow-y-auto font-mono text-[11px]">
                      {filteredSubs.map((sub) => (
                        <button
                          key={sub}
                          type="button"
                          onClick={() => handleScan(undefined, sub)}
                          title={isAr ? 'انقر لفحص هذا النطاق الفرعي' : 'Click to scan this subdomain'}
                          className="text-start px-2.5 py-1.5 rounded-lg bg-slate-950/70 hover:bg-slate-900 border border-slate-800/70 hover:border-emerald-500/40 text-slate-300 hover:text-emerald-300 truncate transition-colors cursor-pointer"
                        >
                          {sub}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
