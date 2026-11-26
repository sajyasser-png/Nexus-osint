import React, { useEffect, useState } from 'react';
import {
  Activity,
  Crosshair,
  RefreshCw,
  AlertTriangle,
  ShieldAlert,
  ExternalLink,
  Bot,
  Network,
  Cloud,
  Server,
  Bug,
  FileWarning,
  CheckCircle2,
  Search,
  Sparkles,
  Terminal,
  Play,
  FolderSearch,
} from 'lucide-react';
import {
  AutoInvestigate360Response,
  CliCategoryId,
  CliRunResponse,
  CliToolsDiscoveryResponse,
  GraphEdge,
  GraphNode,
  InvestigationLogEntry,
  LiveThreatPulseResponse,
} from '../types/osint';
import { ActionToolbar } from './ActionToolbar';
import { apiFetch } from '../services/geminiService';

interface CommandPulseModuleProps {
  lang: 'ar' | 'en';
  onAddToGraph?: (nodes: GraphNode[], edges: GraphEdge[]) => void;
  onLaunchAiPrompt?: (prompt: string) => void;
  onScanComplete?: () => void;
  onLogOperation?: (entry: Omit<InvestigationLogEntry, 'id' | 'timestamp'>) => void;
}

function isSafeHttpUrl(url: string): boolean {
  return typeof url === 'string' && /^https?:\/\//i.test(url);
}

export const CommandPulseModule: React.FC<CommandPulseModuleProps> = ({
  lang,
  onAddToGraph,
  onLaunchAiPrompt,
  onScanComplete,
  onLogOperation,
}) => {
  const isAr = lang === 'ar';
  const [subTab, setSubTab] = useState<'pulse' | 'auto360' | 'cli'>('pulse');

  // Live Threat Pulse state
  const [pulse, setPulse] = useState<LiveThreatPulseResponse | null>(null);
  const [pulseLoading, setPulseLoading] = useState(false);
  const [pulseError, setPulseError] = useState<string | null>(null);
  const [pulseFeedTab, setPulseFeedTab] = useState<'kev' | 'advisories' | 'cves' | 'c2' | 'cloud'>('kev');
  const [pushedIds, setPushedIds] = useState<Record<string, boolean>>({});

  // Auto-360° Investigator state
  const [autoInput, setAutoInput] = useState('');
  const [autoLoading, setAutoLoading] = useState(false);
  const [autoError, setAutoError] = useState<string | null>(null);
  const [autoResult, setAutoResult] = useState<AutoInvestigate360Response | null>(null);
  const [autoGraphPushed, setAutoGraphPushed] = useState(false);

  // Run-Command CLI Toolkit state
  const [cliTools, setCliTools] = useState<CliToolsDiscoveryResponse | null>(null);
  const [cliToolsLoading, setCliToolsLoading] = useState(false);
  const [cliCategory, setCliCategory] = useState<CliCategoryId | 'all'>('all');
  const [cliSearchFilter, setCliSearchFilter] = useState('');
  const [cliCommand, setCliCommand] = useState('grep');
  const [cliArgsText, setCliArgsText] = useState('-rn export src');
  const [cliStdin, setCliStdin] = useState('');
  const [cliRunning, setCliRunning] = useState(false);
  const [cliError, setCliError] = useState<string | null>(null);
  const [cliResult, setCliResult] = useState<CliRunResponse | null>(null);

  const loadLivePulse = async (forceRefresh = false) => {
    setPulseLoading(true);
    setPulseError(null);
    try {
      const resp = await apiFetch(`/api/osint/live-pulse${forceRefresh ? '?refresh=1' : ''}`);
      const data = await resp.json();
      if (!resp.ok || !data.success) {
        throw new Error(data.error || (isAr ? 'تعذر جلب رادار التهديدات' : 'Failed to fetch live threat pulse'));
      }
      setPulse(data as LiveThreatPulseResponse);
    } catch (err: any) {
      setPulseError(err?.message || 'Error');
    } finally {
      setPulseLoading(false);
    }
  };

  const loadCliTools = async (forceRefresh = false) => {
    setCliToolsLoading(true);
    try {
      const resp = await apiFetch(`/api/osint/cli-tools${forceRefresh ? '?refresh=1' : ''}`);
      const data = await resp.json();
      if (resp.ok && data.success) {
        setCliTools(data as CliToolsDiscoveryResponse);
      }
    } catch {
      // ignore discovery error; user can retry via refresh button
    } finally {
      setCliToolsLoading(false);
    }
  };

  useEffect(() => {
    loadLivePulse(false);
    loadCliTools(false);
  }, []);

  const handleRunCliCommand = async (e?: React.FormEvent, overrideCmd?: string, overrideArgs?: string) => {
    if (e) e.preventDefault();
    const cmd = (overrideCmd ?? cliCommand).trim();
    const argsStr = (overrideArgs ?? cliArgsText).trim();
    if (!cmd || cliRunning) return;
    if (overrideCmd !== undefined) setCliCommand(overrideCmd);
    if (overrideArgs !== undefined) setCliArgsText(overrideArgs);

    setCliRunning(true);
    setCliError(null);
    try {
      const resp = await apiFetch('/api/osint/run-command', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          command: cmd,
          args: argsStr,
          stdin: cliStdin.trim() ? cliStdin : undefined,
        }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.success) {
        throw new Error(data.error || (isAr ? 'تعذر تنفيذ الأمر' : 'Failed to run command'));
      }
      const cliTyped = data as CliRunResponse;
      setCliResult(cliTyped);
      onScanComplete?.();
      onLogOperation?.({
        operationType: 'cli_command',
        target: `${cmd}${argsStr ? ` ${argsStr}` : ''}`.slice(0, 120),
        summaryAr: `تنفيذ الأمر ${cliTyped.binary} (${cliTyped.mode}) · رمز الخروج: ${cliTyped.exitCode ?? 0}`,
        summaryEn: `CLI ${cliTyped.binary} (${cliTyped.mode}) · Exit: ${cliTyped.exitCode ?? 0}`,
        moduleTab: 'livepulse',
        riskLevel: cliTyped.ok ? 'INFO' : 'MEDIUM',
        tags: ['CLI', cliTyped.binary],
      });
    } catch (err: any) {
      setCliError(err?.message || 'Error');
    } finally {
      setCliRunning(false);
    }
  };

  const handleAutoInvestigate = async (e?: React.FormEvent, preset?: string) => {
    if (e) e.preventDefault();
    const target = (preset ?? autoInput).trim();
    if (!target || autoLoading) return;
    if (preset) setAutoInput(preset);

    setAutoLoading(true);
    setAutoError(null);
    setAutoGraphPushed(false);
    try {
      const resp = await apiFetch('/api/osint/auto-investigate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.success) {
        throw new Error(data.error || (isAr ? 'تعذر إتمام الفحص الشامل' : 'Auto-360 investigation failed'));
      }
      const autoTyped = data as AutoInvestigate360Response;
      setAutoResult(autoTyped);
      onScanComplete?.();
      onLogOperation?.({
        operationType: 'auto_360',
        target: autoTyped.target || target,
        summaryAr: `فحص 360° (${autoTyped.targetType.toUpperCase()}) · الخطورة: ${autoTyped.riskLevel} (${autoTyped.riskScore}/100) · محركات: ${autoTyped.enginesRun.length}`,
        summaryEn: `360° (${autoTyped.targetType.toUpperCase()}) · Risk: ${autoTyped.riskLevel} (${autoTyped.riskScore}/100) · Engines: ${autoTyped.enginesRun.length}`,
        moduleTab: 'livepulse',
        riskLevel: autoTyped.riskLevel,
        tags: ['360°', autoTyped.targetType.toUpperCase()],
      });
    } catch (err: any) {
      setAutoError(err?.message || 'Error');
    } finally {
      setAutoLoading(false);
    }
  };

  const pushSingleEntityToGraph = (key: string, node: GraphNode) => {
    if (!onAddToGraph) return;
    onAddToGraph([node], []);
    setPushedIds((prev) => ({ ...prev, [key]: true }));
  };

  const riskColor = (level: string) => {
    switch (level) {
      case 'CRITICAL':
        return 'text-rose-400';
      case 'HIGH':
        return 'text-amber-400';
      case 'MEDIUM':
        return 'text-cyan-400';
      default:
        return 'text-emerald-400';
    }
  };

  const cloudIndicatorClass = (indicator: string) => {
    if (indicator === 'none') return 'text-emerald-400';
    if (indicator === 'minor') return 'text-amber-400';
    if (indicator === 'major' || indicator === 'critical') return 'text-rose-400';
    return 'text-slate-400';
  };

  const buildAutoExportText = (res: AutoInvestigate360Response) => {
    const lines = [
      `NEXUS OSINT 360° Auto-Investigation Dossier`,
      `Target: ${res.target} (${res.targetType.toUpperCase()})`,
      `Risk Score: ${res.riskScore}/100 (${res.riskLevel})`,
      `Engines: ${res.enginesRun.join(', ')}`,
      `Duration: ${res.durationMs}ms`,
      ``,
      `Key Signals:`,
      ...(isAr ? res.signalsAr : res.signalsEn).map((s) => `- ${s}`),
      ``,
      `Raw Findings JSON:`,
      JSON.stringify(res.findings, null, 2),
    ];
    return lines.join('\n');
  };

  return (
    <div className="h-full min-h-0 flex flex-col overflow-hidden bg-slate-950">
      {/* Slim Header */}
      <div className="shrink-0 min-h-10 px-3 sm:px-4 py-1.5 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0 text-xs">
          {subTab === 'pulse' ? (
            <Activity className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
          ) : subTab === 'auto360' ? (
            <Crosshair className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          ) : (
            <Terminal className="w-3.5 h-3.5 text-accent-400 shrink-0" />
          )}
          <span className="font-medium text-slate-200 truncate">
            {isAr
              ? 'رادار التهديدات اللحظي ومحقق 360° وأدوات الأوامر'
              : 'Live Threat Pulse · 360° Pivot · Run Command CLI'}
          </span>
        </div>

        <div className="flex items-center gap-1.5">
          <div className="flex items-center gap-1 p-0.5 rounded-lg bg-slate-900 border border-slate-800">
            <button
              type="button"
              onClick={() => setSubTab('pulse')}
              className={`h-6 px-2.5 rounded-md text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap ${
                subTab === 'pulse' ? 'bg-slate-800 text-emerald-400' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {isAr ? 'رادار التهديدات الآن' : 'Live Threat Pulse'}
            </button>
            <button
              type="button"
              onClick={() => setSubTab('auto360')}
              className={`h-6 px-2.5 rounded-md text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap ${
                subTab === 'auto360' ? 'bg-slate-800 text-emerald-400' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {isAr ? 'محقق 360° التلقائي' : 'Auto-Pivot 360°'}
            </button>
            <button
              type="button"
              onClick={() => setSubTab('cli')}
              className={`h-6 px-2.5 rounded-md text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap inline-flex items-center gap-1 ${
                subTab === 'cli' ? 'bg-slate-800 text-accent-400' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Terminal className="w-3 h-3" />
              <span>{isAr ? 'أدوات Run Command' : 'Run Command CLI'}</span>
            </button>
          </div>
        </div>
      </div>

      {/* Scrollable Body */}
      <div className="flex-1 min-h-0 overflow-y-auto px-3 sm:px-4 py-4 pb-[max(1.25rem,env(safe-area-inset-bottom))]">
        <div className="max-w-5xl mx-auto space-y-4">
          {subTab === 'pulse' ? (
            <>
              {/* Live Sync Bar */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-[11px] font-mono text-slate-400 tabular-nums">
                  {pulse
                    ? isAr
                      ? `مزامنة حية: ${new Date(pulse.fetchedAt).toLocaleTimeString()} · ${pulse.durationMs}ms · CISA KEV + NVD + EPSS + Feodo C2 + Cloud`
                      : `Synced: ${new Date(pulse.fetchedAt).toLocaleTimeString()} · ${pulse.durationMs}ms · CISA KEV + NVD + EPSS + Feodo C2 + Cloud`
                    : isAr
                    ? 'جاري مزامنة خلاصات الاستخبارات العالمية الحية...'
                    : 'Synchronizing live global threat feeds...'}
                </div>

                <div className="flex items-center gap-2">
                  {onLaunchAiPrompt && (
                    <button
                      type="button"
                      onClick={() =>
                        onLaunchAiPrompt(
                          isAr
                            ? 'استخدم أداة live_threat_pulse مع web_search لإعداد موجز استخباري تنفيذي فوري لأهم تهديدات اليوم (CISA KEV، الثغرات الحرجة، خوادم C2، وحالة السحابة الآن).'
                            : 'Use live_threat_pulse and web_search to produce an executive real-time threat briefing covering today’s newest CISA KEV exploits, critical CVEs, active C2 servers, and cloud status.'
                        )
                      }
                      className="h-7 px-2.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-emerald-300 text-[11px] font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors"
                    >
                      <Bot className="w-3.5 h-3.5" />
                      <span>{isAr ? 'موجز ذكي للرادار الآن' : 'AI Brief Now'}</span>
                    </button>
                  )}

                  <button
                    type="button"
                    disabled={pulseLoading}
                    onClick={() => loadLivePulse(true)}
                    className="h-7 px-2.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-200 text-[11px] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50 transition-colors"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${pulseLoading ? 'animate-spin text-emerald-400' : ''}`} />
                    <span>{isAr ? 'تحديث مباشر' : 'Live Sync'}</span>
                  </button>
                </div>
              </div>

              {pulseError && (
                <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span>{pulseError}</span>
                </div>
              )}

              {pulse && (
                <>
                  {/* KPI Summary Strip */}
                  <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                    <div className="p-3 rounded-xl bg-slate-900/40 border border-slate-800/80">
                      <div className="text-[11px] text-slate-500">{isAr ? 'كتالوج CISA KEV المستغلّ' : 'CISA KEV Catalog'}</div>
                      <div className="mt-1 text-base font-mono font-bold tabular-nums text-rose-400">
                        {pulse.summary.kevCatalogTotal.toLocaleString()}
                      </div>
                      <div className="text-[10px] font-mono text-slate-500 tabular-nums mt-0.5">
                        {isAr ? `مرتبط بالفدية: ${pulse.summary.kevRansomwareTotal}` : `Ransomware-linked: ${pulse.summary.kevRansomwareTotal}`}
                      </div>
                    </div>

                    <div className="p-3 rounded-xl bg-slate-900/40 border border-slate-800/80">
                      <div className="text-[11px] text-slate-500">{isAr ? 'خوادم Botnet C2 النشطة' : 'Active Botnet C2s'}</div>
                      <div className="mt-1 text-base font-mono font-bold tabular-nums text-amber-400">
                        {pulse.summary.activeBotnetC2Count}
                      </div>
                      <div className="text-[10px] font-mono text-slate-500 mt-0.5">Abuse.ch Feodo Live</div>
                    </div>

                    <div className="p-3 rounded-xl bg-slate-900/40 border border-slate-800/80">
                      <div className="text-[11px] text-slate-500">{isAr ? 'أحدث ثغرات NVD (7 أيام)' : 'Recent NVD CVEs (7d)'}</div>
                      <div className="mt-1 text-base font-mono font-bold tabular-nums text-cyan-400">
                        {pulse.summary.recentCvesCount}
                      </div>
                      <div className="text-[10px] font-mono text-slate-500 mt-0.5">+ FIRST EPSS Live</div>
                    </div>

                    <div className="p-3 rounded-xl bg-slate-900/40 border border-slate-800/80">
                      <div className="text-[11px] text-slate-500">{isAr ? 'حوادث السحابة الجارية' : 'Active Cloud Incidents'}</div>
                      <div
                        className={`mt-1 text-base font-mono font-bold tabular-nums ${
                          pulse.summary.activeCloudIncidents > 0 ? 'text-amber-400' : 'text-emerald-400'
                        }`}
                      >
                        {pulse.summary.activeCloudIncidents}
                      </div>
                      <div className="text-[10px] font-mono text-slate-500 mt-0.5">Cloudflare · GitHub · OpenAI</div>
                    </div>
                  </div>

                  {/* Feed Selector Tabs */}
                  <div className="flex flex-wrap items-center gap-1.5">
                    {(
                      [
                        { id: 'kev', ar: `أحدث CISA KEV (${pulse.kevItems.length})`, en: `Newest CISA KEV (${pulse.kevItems.length})` },
                        { id: 'advisories', ar: `تنبيهات CISA (${pulse.advisories.length})`, en: `CISA Advisories (${pulse.advisories.length})` },
                        { id: 'cves', ar: `أحدث CVEs + EPSS (${pulse.recentCves.length})`, en: `Recent CVEs + EPSS (${pulse.recentCves.length})` },
                        { id: 'c2', ar: `خوادم C2 النشطة (${pulse.botnetC2s.length})`, en: `Botnet C2s (${pulse.botnetC2s.length})` },
                        { id: 'cloud', ar: `حالة السحابة الآن (${pulse.cloudStatus.length})`, en: `Cloud Health (${pulse.cloudStatus.length})` },
                      ] as const
                    ).map((t) => (
                      <button
                        key={t.id}
                        type="button"
                        onClick={() => setPulseFeedTab(t.id)}
                        className={`h-7 px-2.5 rounded-lg border text-[11px] font-medium transition-colors cursor-pointer ${
                          pulseFeedTab === t.id
                            ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                            : 'bg-slate-900/60 border-slate-800 text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {isAr ? t.ar : t.en}
                      </button>
                    ))}
                  </div>

                  {/* Feed 1: CISA KEV */}
                  {pulseFeedTab === 'kev' && (
                    <div className="rounded-xl border border-slate-800/90 bg-slate-900/30 divide-y divide-slate-800/70 overflow-hidden">
                      {pulse.kevItems.map((item) => (
                        <div key={item.cveId} className="p-3.5 hover:bg-slate-900/60 transition-colors space-y-1.5">
                          <div className="flex flex-wrap items-start justify-between gap-2">
                            <div className="space-y-0.5 min-w-0">
                              <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                                <span className="font-bold text-rose-400">{item.cveId}</span>
                                <span className="text-slate-300">{item.vendorProject} / {item.product}</span>
                                {item.ransomwareUse.toLowerCase() === 'known' && (
                                  <span className="text-[11px] font-bold text-amber-400">· Ransomware Known</span>
                                )}
                              </div>
                              <div className="text-xs text-slate-200" dir="ltr">
                                {item.vulnerabilityName}
                              </div>
                            </div>

                            <div className="flex items-center gap-1.5 shrink-0">
                              <button
                                type="button"
                                onClick={() => {
                                  setSubTab('auto360');
                                  handleAutoInvestigate(undefined, item.cveId);
                                }}
                                className="h-6.5 px-2 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[10px] font-mono text-cyan-300 cursor-pointer"
                              >
                                360°
                              </button>
                              {onLaunchAiPrompt && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    onLaunchAiPrompt(
                                      isAr
                                        ? `استخدم cve_intel و web_search لتحليل الثغرة النشطة ${item.cveId} (${item.vendorProject} ${item.product}) وتحديد خطوات الحماية الفورية.`
                                        : `Use cve_intel and web_search to analyze active CISA KEV vulnerability ${item.cveId} (${item.vendorProject} ${item.product}) and outline immediate mitigations.`
                                    )
                                  }
                                  className="h-6.5 px-2 rounded-md bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-[10px] text-emerald-300 inline-flex items-center gap-1 cursor-pointer"
                                >
                                  <Bot className="w-3 h-3" />
                                  <span>{isAr ? 'تحليل' : 'AI'}</span>
                                </button>
                              )}
                              {onAddToGraph && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    pushSingleEntityToGraph(`kev_${item.cveId}`, {
                                      id: `kev_${item.cveId}_${Date.now()}`,
                                      label: item.cveId,
                                      type: 'TARGET',
                                      riskLevel: 'HIGH',
                                      notes: `${item.vendorProject} ${item.product} · KEV Added ${item.dateAdded}`,
                                    })
                                  }
                                  className={`h-6.5 px-2 rounded-md border text-[10px] inline-flex items-center gap-1 cursor-pointer ${
                                    pushedIds[`kev_${item.cveId}`]
                                      ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                                      : 'bg-slate-900 border-slate-800 text-slate-300 hover:text-emerald-300'
                                  }`}
                                >
                                  <Network className="w-3 h-3" />
                                </button>
                              )}
                            </div>
                          </div>

                          <div className="text-[11px] font-mono text-slate-500 tabular-nums">
                            Added: {item.dateAdded} · Due: {item.dueDate}
                          </div>
                          <div className="text-[11px] text-slate-400 leading-relaxed" dir="ltr">
                            {item.requiredAction}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Feed 2: CISA Official Advisories */}
                  {pulseFeedTab === 'advisories' && (
                    <div className="rounded-xl border border-slate-800/90 bg-slate-900/30 divide-y divide-slate-800/70 overflow-hidden">
                      {pulse.advisories.map((adv, idx) => (
                        <div key={idx} className="p-3.5 hover:bg-slate-900/60 transition-colors space-y-1.5">
                          <div className="flex flex-wrap items-start justify-between gap-2">
                            <div className="min-w-0 space-y-0.5">
                              <div className="text-xs font-semibold text-slate-100 leading-snug" dir="ltr">
                                {adv.title}
                              </div>
                              <div className="text-[11px] font-mono text-slate-500">
                                {adv.category} · {adv.pubDate}
                              </div>
                            </div>
                            <div className="flex items-center gap-1.5 shrink-0">
                              {onLaunchAiPrompt && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    onLaunchAiPrompt(
                                      isAr
                                        ? `اجلب واقرأ هذا التنبيه الرسمي من CISA عبر fetch_web وقدّم ملخصاً عربياً تنفيذياً للإجراءات المطلوبة: ${adv.link}`
                                        : `Fetch and read this official CISA advisory via fetch_web and summarize key actions: ${adv.link}`
                                    )
                                  }
                                  className="h-6.5 px-2 rounded-md bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-[10px] text-emerald-300 inline-flex items-center gap-1 cursor-pointer"
                                >
                                  <Bot className="w-3 h-3" />
                                  <span>{isAr ? 'تلخيص ذكي' : 'Summarize'}</span>
                                </button>
                              )}
                              {isSafeHttpUrl(adv.link) && (
                                <a
                                  href={adv.link}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="h-6.5 px-2 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[10px] font-mono text-cyan-300 inline-flex items-center gap-1"
                                >
                                  <span>CISA</span>
                                  <ExternalLink className="w-3 h-3" />
                                </a>
                              )}
                            </div>
                          </div>
                          {adv.summary && (
                            <div className="text-[11px] text-slate-400 line-clamp-2" dir="ltr">
                              {adv.summary}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Feed 3: Recent NIST NVD CVEs + EPSS */}
                  {pulseFeedTab === 'cves' && (
                    <div className="rounded-xl border border-slate-800/90 bg-slate-900/30 divide-y divide-slate-800/70 overflow-hidden">
                      {pulse.recentCves.map((cve) => (
                        <div key={cve.cveId} className="p-3.5 hover:bg-slate-900/60 transition-colors space-y-1.5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                              <Bug className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                              <span className="font-bold text-slate-100">{cve.cveId}</span>
                              <span className={`font-bold tabular-nums ${riskColor(cve.cvssSeverity)}`}>
                                CVSS {cve.cvssScore ?? '--'} ({cve.cvssSeverity})
                              </span>
                              {cve.epssProbability !== undefined && (
                                <span className="text-amber-300 tabular-nums">· EPSS {cve.epssProbability}%</span>
                              )}
                            </div>
                            <div className="flex items-center gap-1.5 shrink-0">
                              <button
                                type="button"
                                onClick={() => {
                                  setSubTab('auto360');
                                  handleAutoInvestigate(undefined, cve.cveId);
                                }}
                                className="h-6.5 px-2 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[10px] font-mono text-cyan-300 cursor-pointer"
                              >
                                360°
                              </button>
                              {onLaunchAiPrompt && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    onLaunchAiPrompt(
                                      isAr
                                        ? `استخدم cve_intel لتحليل الثغرة الحديثة ${cve.cveId} وشرح أثرها وخطوات المعالجة.`
                                        : `Use cve_intel to inspect newly published ${cve.cveId} and explain impact & remediation.`
                                    )
                                  }
                                  className="h-6.5 px-2 rounded-md bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-[10px] text-emerald-300 inline-flex items-center gap-1 cursor-pointer"
                                >
                                  <Bot className="w-3 h-3" />
                                  <span>{isAr ? 'تحليل' : 'AI'}</span>
                                </button>
                              )}
                            </div>
                          </div>
                          <div className="text-[11px] text-slate-300 leading-relaxed" dir="ltr">
                            {cve.description}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Feed 4: Live Feodo Botnet C2 IPs */}
                  {pulseFeedTab === 'c2' && (
                    <div className="rounded-xl border border-slate-800/90 bg-slate-900/30 divide-y divide-slate-800/70 overflow-hidden">
                      {pulse.botnetC2s.length === 0 ? (
                        <div className="p-6 text-center text-xs text-slate-500">
                          {isAr ? 'لا توجد خوادم C2 نشطة مدرجة حالياً.' : 'No active botnet C2 hosts listed right now.'}
                        </div>
                      ) : (
                        pulse.botnetC2s.map((c2, idx) => (
                          <div
                            key={`${c2.ip}_${idx}`}
                            className="p-3.5 hover:bg-slate-900/60 transition-colors flex flex-wrap items-center justify-between gap-2"
                          >
                            <div className="space-y-0.5 min-w-0 font-mono">
                              <div className="flex flex-wrap items-center gap-2 text-xs">
                                <Server className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                                <span className="font-bold text-slate-100 tabular-nums" dir="ltr">
                                  {c2.ip}:{c2.port}
                                </span>
                                <span className="text-amber-400">{c2.malware}</span>
                                <span className="text-slate-500">{c2.country}</span>
                              </div>
                              <div className="text-[11px] text-slate-500">
                                {c2.asNumber} {c2.asName} · Last Online: {c2.lastOnline || '--'}
                              </div>
                            </div>

                            <div className="flex items-center gap-1.5 shrink-0">
                              <button
                                type="button"
                                onClick={() => {
                                  setSubTab('auto360');
                                  handleAutoInvestigate(undefined, c2.ip);
                                }}
                                className="h-6.5 px-2 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[10px] font-mono text-cyan-300 cursor-pointer"
                              >
                                360° IP
                              </button>
                              {onAddToGraph && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    pushSingleEntityToGraph(`c2_${c2.ip}`, {
                                      id: `c2_${c2.ip}_${Date.now()}`,
                                      label: c2.ip,
                                      type: 'IP',
                                      riskLevel: 'HIGH',
                                      notes: `Active Botnet C2 (${c2.malware}) Port ${c2.port} · ${c2.asNumber}`,
                                    })
                                  }
                                  className={`h-6.5 px-2 rounded-md border text-[10px] inline-flex items-center gap-1 cursor-pointer ${
                                    pushedIds[`c2_${c2.ip}`]
                                      ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                                      : 'bg-slate-900 border-slate-800 text-slate-300 hover:text-emerald-300'
                                  }`}
                                >
                                  <Network className="w-3 h-3" />
                                </button>
                              )}
                            </div>
                          </div>
                        ))
                      )}
                    </div>
                  )}

                  {/* Feed 5: Global Cloud & Infrastructure Health */}
                  {pulseFeedTab === 'cloud' && (
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                      {pulse.cloudStatus.map((svc) => (
                        <div
                          key={svc.provider}
                          className="p-4 rounded-xl bg-slate-900/40 border border-slate-800/90 space-y-2.5"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <Cloud className="w-4 h-4 text-cyan-400 shrink-0" />
                              <span className="text-sm font-semibold text-slate-100">{svc.provider}</span>
                            </div>
                            {isSafeHttpUrl(svc.url) && (
                              <a
                                href={svc.url}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="text-slate-400 hover:text-cyan-300"
                              >
                                <ExternalLink className="w-3.5 h-3.5" />
                              </a>
                            )}
                          </div>

                          <div className={`text-xs font-mono font-semibold flex items-center gap-1.5 ${cloudIndicatorClass(svc.indicator)}`}>
                            {svc.indicator === 'none' ? (
                              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                            ) : (
                              <FileWarning className="w-3.5 h-3.5 shrink-0" />
                            )}
                            <span>{svc.description}</span>
                          </div>

                          {svc.activeIncidents.length > 0 ? (
                            <div className="space-y-1.5 pt-1 border-t border-slate-800/70">
                              {svc.activeIncidents.map((inc, iIdx) => (
                                <div key={iIdx} className="text-[11px] text-amber-300 font-mono">
                                  · {inc.name} ({inc.status})
                                </div>
                              ))}
                            </div>
                          ) : (
                            <div className="text-[11px] text-slate-500">
                              {isAr ? 'لا توجد أعطال نشطة مرصودة حالياً.' : 'No active incidents reported right now.'}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </>
              )}
            </>
          ) : subTab === 'auto360' ? (
            /* Tab 2: Unified 360° Smart Auto-Pivot Investigator */
            <>
              <form onSubmit={(e) => handleAutoInvestigate(e)} className="flex flex-col sm:flex-row gap-2">
                <div className="relative flex-1">
                  <Search className="w-4 h-4 text-slate-500 absolute top-1/2 -translate-y-1/2 start-3 pointer-events-none" />
                  <input
                    type="text"
                    value={autoInput}
                    onChange={(e) => setAutoInput(e.target.value)}
                    placeholder={
                      isAr
                        ? 'أدخل أي هدف (نطاق، رابط، IP، بريد، CVE، أو محفظة BTC/ETH) للتحقيق الآلي 360° عبر كافة المحركات...'
                        : 'Enter ANY target (Domain, URL, IP, Email, CVE, or BTC/ETH wallet) for unified 360° multi-engine recon...'
                    }
                    dir="ltr"
                    className="w-full h-10 ps-9 pe-3 rounded-xl bg-slate-900/70 border border-slate-800 focus:border-accent-500/60 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-500"
                  />
                </div>
                <button
                  type="submit"
                  disabled={autoLoading || !autoInput.trim()}
                  className="h-10 px-5 rounded-xl bg-accent-500 hover:bg-accent-400 disabled:opacity-40 text-[var(--ui-accent-fg)] font-semibold text-xs inline-flex items-center justify-center gap-2 transition-colors cursor-pointer shrink-0"
                >
                  {autoLoading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Crosshair className="w-3.5 h-3.5" />}
                  <span>{autoLoading ? (isAr ? 'جاري المسح الشامل 360°...' : 'Running 360° Sweep...') : isAr ? 'تحقيق تلقائي 360°' : 'Run 360° Auto-Pivot'}</span>
                </button>
              </form>

              {!autoResult && !autoLoading && (
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
                  <span>{isAr ? 'تجربة فورية لأي نمط:' : 'Try any target type:'}</span>
                  {[
                    { label: 'Domain: github.com', val: 'github.com' },
                    { label: 'IP: 1.1.1.1', val: '1.1.1.1' },
                    { label: 'Email: security@github.com', val: 'security@github.com' },
                    { label: 'CVE-2021-44228', val: 'CVE-2021-44228' },
                    { label: 'BTC Genesis', val: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa' },
                  ].map((ex) => (
                    <button
                      key={ex.val}
                      type="button"
                      onClick={() => handleAutoInvestigate(undefined, ex.val)}
                      className="px-2.5 py-1 rounded-lg bg-slate-900/60 hover:bg-slate-900 border border-slate-800 text-slate-300 hover:text-emerald-300 font-mono transition-colors cursor-pointer"
                    >
                      {ex.label}
                    </button>
                  ))}
                </div>
              )}

              {autoError && (
                <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span>{autoError}</span>
                </div>
              )}

              {autoResult && (
                <div className="space-y-4">
                  {/* Executive Summary Card */}
                  <div className="rounded-xl border border-slate-800/90 bg-slate-900/40 p-4 space-y-3">
                    <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-800/80">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-xs font-bold uppercase text-cyan-400">
                            [{autoResult.targetType}]
                          </span>
                          <span className="font-mono text-sm font-bold text-slate-100 break-all" dir="ltr">
                            {autoResult.target}
                          </span>
                        </div>
                        <div className="text-[11px] font-mono text-slate-400 tabular-nums mt-0.5">
                          {autoResult.enginesRun.length} {isAr ? 'محركات حيّة متوازية' : 'parallel live engines'} ·{' '}
                          {autoResult.durationMs}ms
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        {onAddToGraph && autoResult.graphEntities.nodes.length > 0 && (
                          <button
                            type="button"
                            onClick={() => {
                              onAddToGraph(autoResult.graphEntities.nodes, autoResult.graphEntities.edges);
                              setAutoGraphPushed(true);
                            }}
                            className={`h-7 px-2.5 rounded-lg border text-[11px] inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                              autoGraphPushed
                                ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                                : 'bg-slate-900 border-slate-800 text-slate-300 hover:border-emerald-500/40 hover:text-emerald-300'
                            }`}
                          >
                            <Network className="w-3.5 h-3.5" />
                            <span>
                              {autoGraphPushed
                                ? isAr
                                  ? 'أُرسل المخطط للشبكة'
                                  : 'Pushed to Graph'
                                : isAr
                                ? `إرسال الشبكة (${autoResult.graphEntities.nodes.length})`
                                : `Push Graph (${autoResult.graphEntities.nodes.length})`}
                            </span>
                          </button>
                        )}

                        {onLaunchAiPrompt && (
                          <button
                            type="button"
                            onClick={() =>
                              onLaunchAiPrompt(
                                isAr
                                  ? `لقد أجريت فحصاً تلقائياً 360° للهدف (${autoResult.target}) بدرجة خطورة ${autoResult.riskScore}/100 (${autoResult.riskLevel}). استخدم auto_investigate و web_search لتعميق التحقيق وتقديم تقرير استخباري متكامل مع التوصيات.`
                                  : `I ran a 360° auto-investigation on ${autoResult.target} (Risk ${autoResult.riskScore}/100 - ${autoResult.riskLevel}). Use auto_investigate and web_search to deepen the intelligence assessment and provide actionable recommendations.`
                              )
                            }
                            className="h-7 px-2.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-emerald-300 text-[11px] inline-flex items-center gap-1.5 cursor-pointer"
                          >
                            <Sparkles className="w-3.5 h-3.5" />
                            <span>{isAr ? 'متابعة بالمحلل الذكي' : 'Deepen with AI'}</span>
                          </button>
                        )}

                        <ActionToolbar
                          content={buildAutoExportText(autoResult)}
                          title={`360° Dossier - ${autoResult.target}`}
                          lang={lang}
                          size="sm"
                        />
                      </div>
                    </div>

                    {/* Risk Meter + Active Engines */}
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                      <div className="p-3 rounded-lg bg-slate-950/75 border border-slate-800/80 space-y-1.5">
                        <div className="flex items-center justify-between text-[11px]">
                          <span className="text-slate-400">{isAr ? 'مؤشر الخطورة الموحّد' : 'Unified Risk Score'}</span>
                          <span className={`font-mono font-bold tabular-nums ${riskColor(autoResult.riskLevel)}`}>
                            {autoResult.riskScore} / 100 · {autoResult.riskLevel}
                          </span>
                        </div>
                        <div className="h-1.5 w-full rounded bg-slate-800 overflow-hidden">
                          <div
                            className={`h-full ${
                              autoResult.riskScore >= 80
                                ? 'bg-rose-500'
                                : autoResult.riskScore >= 55
                                ? 'bg-amber-400'
                                : autoResult.riskScore >= 30
                                ? 'bg-cyan-400'
                                : 'bg-emerald-400'
                            }`}
                            style={{ width: `${Math.max(4, autoResult.riskScore)}%` }}
                          />
                        </div>
                      </div>

                      <div className="md:col-span-2 p-3 rounded-lg bg-slate-950/75 border border-slate-800/80 space-y-1">
                        <div className="text-[11px] text-slate-400">
                          {isAr ? 'المحركات الحية المنفّذة بالتوازي:' : 'Parallel Live Engines Executed:'}
                        </div>
                        <div className="font-mono text-[11px] text-emerald-300">
                          {autoResult.enginesRun.join(' · ')}
                        </div>
                      </div>
                    </div>

                    {/* Key Signals */}
                    {(isAr ? autoResult.signalsAr : autoResult.signalsEn).length > 0 && (
                      <div className="p-3 rounded-lg bg-slate-950/75 border border-slate-800/80 space-y-1.5">
                        <div className="flex items-center gap-1.5 text-xs font-semibold text-amber-400">
                          <ShieldAlert className="w-3.5 h-3.5" />
                          <span>{isAr ? 'أبرز الإشارات الاستخبارية المستخلصة' : 'Key Correlated Intelligence Signals'}</span>
                        </div>
                        <ul className="space-y-1 text-xs text-slate-200">
                          {(isAr ? autoResult.signalsAr : autoResult.signalsEn).map((sig, idx) => (
                            <li key={idx} className="leading-relaxed">
                              · {sig}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>

                  {/* Structured Cross-Engine Evidence Cards */}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
                    {Object.entries(autoResult.findings).map(([engineKey, payload]) => (
                      <div
                        key={engineKey}
                        className="rounded-xl border border-slate-800/90 bg-slate-900/35 p-3.5 space-y-2"
                      >
                        <div className="text-emerald-400 font-semibold uppercase tracking-wide text-[11px]">
                          {engineKey}
                        </div>
                        <pre
                          className="p-2.5 rounded-lg bg-slate-950/90 border border-slate-800/70 text-[11px] text-slate-300 overflow-x-auto max-h-64 overflow-y-auto whitespace-pre-wrap break-all"
                          dir="ltr"
                        >
                          {JSON.stringify(payload, null, 2)}
                        </pre>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </>
          ) : (
            /* Tab 3: Interactive Safe Run-Command CLI Toolkit (grep, find, forensics, text, network, system) */
            <>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-[11px] font-mono text-slate-400 tabular-nums">
                  {cliTools
                    ? isAr
                      ? `البيئة: ${cliTools.platform}/${cliTools.arch} · مثبت فعلياً: ${cliTools.installedCount}/${cliTools.totalCatalog} · جاهز للتنفيذ (مع بدائل Node): ${cliTools.usableWithFallbackCount}`
                      : `Host: ${cliTools.platform}/${cliTools.arch} · Installed binaries: ${cliTools.installedCount}/${cliTools.totalCatalog} · Ready (incl. fallbacks): ${cliTools.usableWithFallbackCount}`
                    : isAr
                    ? 'جاري فحص أدوات سطر الأوامر المتاحة...'
                    : 'Probing available CLI binaries...'}
                </div>

                <div className="flex items-center gap-2">
                  {onLaunchAiPrompt && (
                    <button
                      type="button"
                      onClick={() =>
                        onLaunchAiPrompt(
                          isAr
                            ? `استدعِ أداة cli_available_tools ثم استخدم grep_search و run_command للبحث عن "${cliArgsText || 'export'}" وعرض النتائج بدقة.`
                            : `Call cli_available_tools, then use grep_search and run_command to inspect "${cliArgsText || 'export'}" cleanly.`
                        )
                      }
                      className="h-7 px-2.5 rounded-lg bg-accent-500/15 hover:bg-accent-500/25 border border-accent-500/40 text-accent-300 text-[11px] font-medium inline-flex items-center gap-1.5 cursor-pointer"
                    >
                      <Bot className="w-3.5 h-3.5" />
                      <span>{isAr ? 'تشغيل عبر المحلل الذكي' : 'Run via AI Analyst'}</span>
                    </button>
                  )}

                  <button
                    type="button"
                    disabled={cliToolsLoading}
                    onClick={() => loadCliTools(true)}
                    className="h-7 px-2.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-200 text-[11px] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${cliToolsLoading ? 'animate-spin text-accent-400' : ''}`} />
                    <span>{isAr ? 'إعادة فحص الأدوات' : 'Rescan Binaries'}</span>
                  </button>
                </div>
              </div>

              {/* Command Executor Form */}
              <form onSubmit={(e) => handleRunCliCommand(e)} className="rounded-xl border border-slate-800/90 bg-slate-900/40 p-3.5 space-y-2.5">
                <div className="grid grid-cols-1 sm:grid-cols-12 gap-2">
                  <div className="sm:col-span-3">
                    <label className="block text-[10px] font-mono text-slate-500 mb-1">
                      {isAr ? 'الأمر (Command)' : 'Command'}
                    </label>
                    <input
                      type="text"
                      value={cliCommand}
                      onChange={(e) => setCliCommand(e.target.value)}
                      placeholder="grep"
                      dir="ltr"
                      className="w-full h-9 px-3 rounded-lg bg-slate-950/90 border border-slate-800 focus:border-accent-500/60 focus:outline-none text-xs font-mono text-slate-100"
                    />
                  </div>
                  <div className="sm:col-span-7">
                    <label className="block text-[10px] font-mono text-slate-500 mb-1">
                      {isAr ? 'المعاملات (Arguments)' : 'Arguments'}
                    </label>
                    <input
                      type="text"
                      value={cliArgsText}
                      onChange={(e) => setCliArgsText(e.target.value)}
                      placeholder="-rn export src"
                      dir="ltr"
                      className="w-full h-9 px-3 rounded-lg bg-slate-950/90 border border-slate-800 focus:border-accent-500/60 focus:outline-none text-xs font-mono text-slate-100"
                    />
                  </div>
                  <div className="sm:col-span-2 flex items-end">
                    <button
                      type="submit"
                      disabled={cliRunning || !cliCommand.trim()}
                      className="w-full h-9 px-4 rounded-lg bg-accent-500 hover:bg-accent-400 disabled:opacity-40 text-[var(--ui-accent-fg)] font-semibold text-xs inline-flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
                    >
                      {cliRunning ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
                      <span>{cliRunning ? (isAr ? 'تنفيذ...' : 'Running...') : isAr ? 'تشغيل' : 'Execute'}</span>
                    </button>
                  </div>
                </div>

                {/* Optional stdin pipe input */}
                <div>
                  <label className="block text-[10px] font-mono text-slate-500 mb-1">
                    {isAr ? 'إدخال نصي قياسي اختياري (stdin — مثل نص لفلترته بـ grep/awk/jq/base64)' : 'Optional stdin (for grep/awk/jq/base64/sha256sum)'}
                  </label>
                  <textarea
                    rows={2}
                    value={cliStdin}
                    onChange={(e) => setCliStdin(e.target.value)}
                    placeholder={isAr ? 'اتركه فارغاً عند البحث في ملفات مساحة العمل...' : 'Leave empty when scanning workspace files...'}
                    dir="ltr"
                    className="w-full px-3 py-2 rounded-lg bg-slate-950/80 border border-slate-800 focus:border-accent-500/60 focus:outline-none text-[11px] font-mono text-slate-200 placeholder:text-slate-600"
                  />
                </div>

                {/* Quick presets starting with grep */}
                <div className="flex flex-wrap items-center gap-1.5 pt-1 text-[11px]">
                  <span className="text-slate-500">{isAr ? 'أوامر سريعة:' : 'Quick run:'}</span>
                  {[
                    { cmd: 'grep', args: '-rn export src', label: 'grep -rn export src' },
                    { cmd: 'find', args: 'src -maxdepth 2 -type f', label: 'find src' },
                    { cmd: 'sha256sum', args: 'package.json', label: 'sha256sum package.json' },
                    { cmd: 'wc', args: '-l package.json', label: 'wc -l package.json' },
                    { cmd: 'git', args: 'status --short', label: 'git status' },
                    { cmd: 'ss', args: '-tuln', label: 'ss -tuln' },
                    { cmd: 'ps', args: '-eo pid,comm --sort=-pid', label: 'ps' },
                    { cmd: 'uname', args: '-a', label: 'uname -a' },
                  ].map((q) => (
                    <button
                      key={q.label}
                      type="button"
                      onClick={() => handleRunCliCommand(undefined, q.cmd, q.args)}
                      className="px-2 py-0.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-accent-300 font-mono text-[10px] cursor-pointer transition-colors"
                    >
                      {q.label}
                    </button>
                  ))}
                </div>
              </form>

              {cliError && (
                <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span>{cliError}</span>
                </div>
              )}

              {/* Execution Result */}
              {cliResult && (
                <div className="rounded-xl border border-slate-800/90 bg-slate-900/40 p-3.5 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-800/80">
                    <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                      <span className={cliResult.ok ? 'text-emerald-400 font-bold' : 'text-rose-400 font-bold'}>
                        {cliResult.ok ? 'EXIT 0/OK' : `EXIT ${cliResult.exitCode}`}
                      </span>
                      <span className="text-slate-100" dir="ltr">
                        {cliResult.command}
                      </span>
                      <span className="text-[10px] text-slate-400">
                        · {cliResult.mode} · {cliResult.durationMs}ms
                      </span>
                    </div>
                    <ActionToolbar
                      content={`${cliResult.command}\n\n${cliResult.stdout}${cliResult.stderr ? `\n[stderr]\n${cliResult.stderr}` : ''}`}
                      title={`CLI - ${cliResult.binary}`}
                      lang={lang}
                      size="sm"
                    />
                  </div>
                  {cliResult.resolvedPath && (
                    <div className="text-[10px] font-mono text-slate-500" dir="ltr">
                      Binary: {cliResult.resolvedPath}
                    </div>
                  )}
                  {cliResult.note && (
                    <div className="text-[11px] text-amber-300">{cliResult.note}</div>
                  )}
                  <pre
                    className="p-3 rounded-lg bg-slate-950/90 border border-slate-800/80 text-[11px] font-mono text-slate-200 overflow-x-auto max-h-72 overflow-y-auto whitespace-pre-wrap break-all"
                    dir="ltr"
                  >
                    {cliResult.stdout || '(empty stdout)'}
                  </pre>
                  {cliResult.stderr && (
                    <pre
                      className="p-2.5 rounded-lg bg-rose-950/25 border border-rose-500/30 text-[11px] font-mono text-rose-300 overflow-x-auto max-h-36 overflow-y-auto whitespace-pre-wrap break-all"
                      dir="ltr"
                    >
                      {cliResult.stderr}
                    </pre>
                  )}
                </div>
              )}

              {/* Discovered Tools Catalog */}
              {cliTools && (
                <div className="rounded-xl border border-slate-800/90 bg-slate-900/35 p-3.5 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-200">
                      <FolderSearch className="w-3.5 h-3.5 text-accent-400" />
                      <span>
                        {isAr ? 'كتالوج أدوات run_command المكتشفة (أولها grep)' : 'Discovered Run-Command Catalog (grep first)'}
                      </span>
                    </div>

                    <div className="relative w-full sm:w-56">
                      <Search className="w-3.5 h-3.5 text-slate-500 absolute top-1/2 -translate-y-1/2 start-2.5 pointer-events-none" />
                      <input
                        type="text"
                        value={cliSearchFilter}
                        onChange={(e) => setCliSearchFilter(e.target.value)}
                        placeholder={isAr ? 'تصفية الأدوات (مثل grep)...' : 'Filter tools (e.g. grep)...'}
                        className="w-full h-7 ps-8 pe-2.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] text-slate-200 focus:outline-none focus:border-accent-500/60"
                      />
                    </div>
                  </div>

                  {/* Category Filter */}
                  <div className="flex flex-wrap items-center gap-1.5">
                    {(
                      [
                        { id: 'all', ar: 'الكل', en: 'All' },
                        { id: 'search', ar: 'بحث (grep/find)', en: 'Search (grep/find)' },
                        { id: 'files', ar: 'ملفات', en: 'Files' },
                        { id: 'forensics', ar: 'جنائي وهاشات', en: 'Forensics & Hashes' },
                        { id: 'text', ar: 'نصوص وبيانات', en: 'Text & JSON/XML' },
                        { id: 'network', ar: 'شبكة', en: 'Network' },
                        { id: 'system', ar: 'نظام و Git', en: 'System & Git' },
                      ] as const
                    ).map((cat) => (
                      <button
                        key={cat.id}
                        type="button"
                        onClick={() => setCliCategory(cat.id)}
                        className={`h-6.5 px-2.5 rounded-lg border text-[11px] cursor-pointer transition-colors ${
                          cliCategory === cat.id
                            ? 'bg-accent-500/15 border-accent-500/40 text-accent-300 font-medium'
                            : 'bg-slate-950/70 border-slate-800 text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {isAr ? cat.ar : cat.en}
                      </button>
                    ))}
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2">
                    {cliTools.commands
                      .filter((item) => {
                        if (cliCategory !== 'all' && item.category !== cliCategory) return false;
                        const q = cliSearchFilter.trim().toLowerCase();
                        if (!q) return true;
                        return `${item.name} ${item.summaryAr} ${item.summaryEn}`.toLowerCase().includes(q);
                      })
                      .map((item) => {
                        const usable = item.available || Boolean(item.hasNodeFallback);
                        return (
                          <button
                            key={item.name}
                            type="button"
                            disabled={!usable}
                            onClick={() => {
                              setCliCommand(item.name);
                              setCliArgsText(item.exampleArgs.join(' '));
                              setCliError(null);
                            }}
                            className={`text-start p-2.5 rounded-lg border transition-colors ${
                              usable
                                ? cliCommand.trim().toLowerCase() === item.name
                                  ? 'bg-slate-900 border-accent-500/60 cursor-pointer'
                                  : 'bg-slate-950/70 hover:bg-slate-900 border-slate-800 hover:border-accent-500/40 cursor-pointer'
                                : 'bg-slate-950/30 border-slate-800/50 opacity-45 cursor-not-allowed'
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2 font-mono text-xs">
                              <span className="font-bold text-slate-100">{item.name}</span>
                              <span
                                className={`text-[10px] ${
                                  item.available
                                    ? 'text-emerald-400'
                                    : item.hasNodeFallback
                                    ? 'text-cyan-400'
                                    : 'text-slate-500'
                                }`}
                              >
                                {item.available
                                  ? isAr
                                    ? 'مثبت'
                                    : 'Installed'
                                  : item.hasNodeFallback
                                  ? isAr
                                    ? 'بديل مدمج'
                                    : 'Node Fallback'
                                  : isAr
                                  ? 'غير مثبت'
                                  : 'Not Installed'}
                              </span>
                            </div>
                            <div className="text-[11px] text-slate-400 mt-1 line-clamp-2">
                              {isAr ? item.summaryAr : item.summaryEn}
                            </div>
                            {item.exampleArgs.length > 0 && (
                              <div className="text-[10px] font-mono text-slate-500 mt-1 truncate" dir="ltr">
                                {item.name} {item.exampleArgs.join(' ')}
                              </div>
                            )}
                          </button>
                        );
                      })}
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
