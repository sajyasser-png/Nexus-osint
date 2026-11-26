import React, { useMemo, useState } from 'react';
import {
  Radar,
  Search,
  RefreshCw,
  MapPin,
  Server,
  ShieldAlert,
  ShieldCheck,
  Network,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Cpu,
  HardDrive,
  ExternalLink,
  Share2,
  Globe,
  Terminal,
} from 'lucide-react';
import {
  GraphEdge,
  GraphNode,
  InvestigationLogEntry,
  IpIntelResponse,
  ShodanIpIntelResponse,
} from '../types/osint';
import { ActionToolbar } from './ActionToolbar';
import { apiFetch } from '../services/geminiService';

interface IpIntelModuleProps {
  lang: 'ar' | 'en';
  selectedModel?: string;
  onAddToGraph?: (nodes: GraphNode[], edges: GraphEdge[]) => void;
  onScanComplete?: () => void;
  onOpenGraph?: () => void;
  onLogOperation?: (entry: Omit<InvestigationLogEntry, 'id' | 'timestamp'>) => void;
}

interface PreviewNodeItem {
  id: string;
  label: string;
  sublabel: string;
  kind: 'IP' | 'SERVICE' | 'DEVICE' | 'DOMAIN' | 'CVE';
  risky?: boolean;
  details: string;
  x: number;
  y: number;
  color: string;
}

function buildShodanGraphPayload(shodan: ShodanIpIntelResponse): {
  nodes: GraphNode[];
  edges: GraphEdge[];
} {
  const nodes: GraphNode[] = [];
  const edges: GraphEdge[] = [];
  const ipNodeId = `shodan_ip_${shodan.ip}`;

  const ipRisk: 'LOW' | 'MEDIUM' | 'HIGH' =
    shodan.vulns.length > 0
      ? 'HIGH'
      : shodan.exposedRiskPorts.length > 0
      ? 'MEDIUM'
      : 'LOW';

  nodes.push({
    id: ipNodeId,
    label: shodan.ip,
    type: 'IP',
    riskLevel: ipRisk,
    notes: [
      shodan.os ? `OS: ${shodan.os}` : null,
      shodan.asn,
      shodan.org || shodan.isp,
      shodan.tags.length > 0 ? `Tags: ${shodan.tags.join(', ')}` : null,
      `Open Ports: ${shodan.ports.join(', ') || 'None'}`,
    ]
      .filter(Boolean)
      .join(' · '),
  });

  if (shodan.resolvedFromDomain) {
    const srcDomId = `shodan_dom_${shodan.resolvedFromDomain}`;
    nodes.push({
      id: srcDomId,
      label: shodan.resolvedFromDomain,
      type: 'DOMAIN',
      riskLevel: 'LOW',
      notes: 'Resolved origin domain',
    });
    edges.push({
      id: `shodan_e_${srcDomId}_${ipNodeId}`,
      source: srcDomId,
      target: ipNodeId,
      relation: 'Resolves To',
    });
  }

  shodan.portServices.slice(0, 12).forEach((ps) => {
    const portId = `shodan_port_${shodan.ip}_${ps.port}`;
    nodes.push({
      id: portId,
      label: `${ps.port}/${ps.transport} ${ps.service}`,
      type: 'SERVICE',
      riskLevel: ps.risky ? 'MEDIUM' : 'LOW',
      notes: [ps.category, ps.version, ps.httpTitle, ps.bannerSnippet]
        .filter(Boolean)
        .join(' · '),
    });
    edges.push({
      id: `shodan_e_${ipNodeId}_${portId}`,
      source: ipNodeId,
      target: portId,
      relation: `Port ${ps.port}`,
    });
  });

  shodan.parsedTechnologies.slice(0, 8).forEach((tech) => {
    const slug = `${tech.vendor}_${tech.product}_${tech.version || 'x'}`.replace(
      /[^a-zA-Z0-9_-]/g,
      '_',
    );
    const techId = `shodan_tech_${shodan.ip}_${slug}`;
    nodes.push({
      id: techId,
      label: `${tech.vendor} ${tech.product}${tech.version ? ` ${tech.version}` : ''}`.trim(),
      type: 'DEVICE',
      riskLevel: 'LOW',
      notes: `${tech.kind.toUpperCase()} · ${tech.cpe}`,
    });
    edges.push({
      id: `shodan_e_${ipNodeId}_${techId}`,
      source: ipNodeId,
      target: techId,
      relation: tech.kind === 'os' ? 'Runs OS' : tech.kind === 'hardware' ? 'Hardware' : 'Software',
    });
  });

  shodan.hostnames.slice(0, 6).forEach((host) => {
    const hostId = `shodan_host_${host}`;
    nodes.push({
      id: hostId,
      label: host,
      type: 'DOMAIN',
      riskLevel: 'LOW',
      notes: `Shodan Hostname for ${shodan.ip}`,
    });
    edges.push({
      id: `shodan_e_${ipNodeId}_${hostId}`,
      source: ipNodeId,
      target: hostId,
      relation: 'Hostname',
    });
  });

  shodan.vulns.slice(0, 8).forEach((cve) => {
    const cveId = `shodan_cve_${cve}`;
    nodes.push({
      id: cveId,
      label: cve,
      type: 'CVE',
      riskLevel: 'HIGH',
      notes: `Reported on ${shodan.ip} via Shodan`,
    });
    edges.push({
      id: `shodan_e_${ipNodeId}_${cveId}`,
      source: ipNodeId,
      target: cveId,
      relation: 'Vulnerable',
    });
  });

  return { nodes, edges };
}

export const IpIntelModule: React.FC<IpIntelModuleProps> = ({
  lang,
  selectedModel,
  onAddToGraph,
  onScanComplete,
  onOpenGraph,
  onLogOperation,
}) => {
  const isAr = lang === 'ar';
  const [targetInput, setTargetInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<IpIntelResponse | null>(null);
  const [addedToGraph, setAddedToGraph] = useState(false);

  // Shodan Device & Infrastructure Query State
  const [shodanQueryInput, setShodanQueryInput] = useState('');
  const [shodanLoading, setShodanLoading] = useState(false);
  const [shodanError, setShodanError] = useState<string | null>(null);
  const [shodanResult, setShodanResult] = useState<ShodanIpIntelResponse | null>(null);
  const [shodanAddedToGraph, setShodanAddedToGraph] = useState(false);
  const [selectedPreviewId, setSelectedPreviewId] = useState<string | null>(null);

  const runShodanQuery = async (rawTarget: string) => {
    const target = rawTarget.trim();
    if (!target) return;

    setShodanQueryInput(target);
    setShodanLoading(true);
    setShodanError(null);
    setShodanAddedToGraph(false);
    setSelectedPreviewId(null);

    try {
      const resp = await apiFetch('/api/osint/shodan-ip', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.success) {
        throw new Error(
          data.error ||
            (isAr ? 'تعذر جلب بيانات البنية التحتية من Shodan' : 'Shodan infrastructure query failed'),
        );
      }
      const shodanTyped = data as ShodanIpIntelResponse;
      setShodanResult(shodanTyped);
      onLogOperation?.({
        operationType: 'shodan_intel',
        target: shodanTyped.ip || target,
        summaryAr: `Shodan: ${shodanTyped.ports.length} منافذ · ${shodanTyped.vulns.length} ثغرات CVE · ${shodanTyped.org || shodanTyped.asn || 'بنية تحتية'}`,
        summaryEn: `Shodan: ${shodanTyped.ports.length} ports · ${shodanTyped.vulns.length} CVEs · ${shodanTyped.org || shodanTyped.asn || 'Host'}`,
        moduleTab: 'ipintel',
        riskLevel:
          shodanTyped.vulns.length > 0 || shodanTyped.exposedRiskPorts.length > 0 ? 'HIGH' : 'LOW',
        tags: ['Shodan', ...(shodanTyped.vulns.slice(0, 2) || [])],
      });
    } catch (err: any) {
      setShodanError(
        err?.message || (isAr ? 'خطأ أثناء استعلام Shodan' : 'Shodan query error'),
      );
    } finally {
      setShodanLoading(false);
    }
  };

  const handleScan = async (e?: React.FormEvent, preset?: string) => {
    if (e) e.preventDefault();
    const target = (preset ?? targetInput).trim();
    if (!target || loading) return;
    if (preset) setTargetInput(preset);

    setLoading(true);
    setError(null);
    setAddedToGraph(false);

    // Run Shodan infrastructure query in parallel alongside standard IP Threat Intel
    void runShodanQuery(target);

    try {
      const resp = await apiFetch('/api/osint/ip-intel', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target, model: selectedModel }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.success) {
        throw new Error(data.error || (isAr ? 'تعذر فحص عنوان IP' : 'IP lookup failed'));
      }
      const typed = data as IpIntelResponse;
      setResult(typed);
      onScanComplete?.();
      onLogOperation?.({
        operationType: 'ip_intel',
        target: typed.ip || target,
        summaryAr: `المخاطر: ${typed.riskLevel} (${typed.riskScore}/100) · القوائم السوداء: ${typed.listedCount} · ${typed.geo?.country || ''} ${typed.geo?.asn || ''}`,
        summaryEn: `Risk: ${typed.riskLevel} (${typed.riskScore}/100) · DNSBL: ${typed.listedCount} · ${typed.geo?.country || ''} ${typed.geo?.asn || ''}`,
        moduleTab: 'ipintel',
        riskLevel: typed.riskLevel,
        tags: [typed.geo?.asn, typed.geo?.countryCode].filter((x): x is string => Boolean(x)),
      });
    } catch (err: any) {
      setError(err?.message || (isAr ? 'حدث خطأ أثناء الفحص' : 'Lookup error'));
    } finally {
      setLoading(false);
    }
  };

  const handleShodanSubmit = (e?: React.FormEvent, preset?: string) => {
    if (e) e.preventDefault();
    const target = (preset ?? shodanQueryInput).trim() || targetInput.trim();
    if (!target || shodanLoading) return;
    void runShodanQuery(target);
  };

  const handleSendToGraph = () => {
    if (!result || !onAddToGraph) return;
    const ipNodeId = `shodan_ip_${result.ip}`;
    const newNodes: GraphNode[] = [
      {
        id: ipNodeId,
        label: result.ip,
        type: 'IP',
        riskLevel: result.riskLevel,
        notes: [result.geo?.asn, result.geo?.org, result.geo?.country].filter(Boolean).join(' · '),
      },
    ];
    const newEdges: GraphEdge[] = [];

    if (result.resolvedFromDomain) {
      const domId = `shodan_dom_${result.resolvedFromDomain}`;
      newNodes.push({ id: domId, label: result.resolvedFromDomain, type: 'DOMAIN', riskLevel: 'LOW' });
      newEdges.push({ id: `e_${domId}_${ipNodeId}`, source: domId, target: ipNodeId, relation: 'Resolves To' });
    }

    result.reverseDns.slice(0, 3).forEach((ptr) => {
      const ptrId = `shodan_host_${ptr}`;
      newNodes.push({ id: ptrId, label: ptr, type: 'DOMAIN', riskLevel: 'LOW' });
      newEdges.push({ id: `e_${ipNodeId}_${ptrId}`, source: ipNodeId, target: ptrId, relation: 'PTR Reverse' });
    });

    if (shodanResult && shodanResult.ip === result.ip) {
      const shodanPayload = buildShodanGraphPayload(shodanResult);
      const nodeMap = new Map<string, GraphNode>();
      for (const n of [...newNodes, ...shodanPayload.nodes]) {
        const existing = nodeMap.get(n.id);
        if (!existing) {
          nodeMap.set(n.id, n);
        } else {
          const mergedNotes = [existing.notes, n.notes].filter(Boolean).join(' · ');
          const riskOrder = { LOW: 0, MEDIUM: 1, HIGH: 2 } as const;
          const higherRisk =
            (riskOrder[n.riskLevel || 'LOW'] > riskOrder[existing.riskLevel || 'LOW']
              ? n.riskLevel
              : existing.riskLevel) || 'LOW';
          nodeMap.set(n.id, {
            ...existing,
            riskLevel: higherRisk,
            notes: mergedNotes || undefined,
          });
        }
      }
      const edgeMap = new Map<string, GraphEdge>();
      for (const e of [...newEdges, ...shodanPayload.edges]) {
        if (!edgeMap.has(e.id)) edgeMap.set(e.id, e);
      }
      onAddToGraph(Array.from(nodeMap.values()), Array.from(edgeMap.values()));
      setAddedToGraph(true);
      return;
    }

    onAddToGraph(newNodes, newEdges);
    setAddedToGraph(true);
  };

  const handleSendShodanToInteractiveGraph = (navigateToGraph: boolean) => {
    if (!shodanResult || !onAddToGraph) return;
    const payload = buildShodanGraphPayload(shodanResult);
    onAddToGraph(payload.nodes, payload.edges);
    setShodanAddedToGraph(true);
    if (navigateToGraph) {
      onOpenGraph?.();
    }
  };

  // Build radial preview nodes for inline Shodan interactive network card
  const previewLayout = useMemo(() => {
    if (!shodanResult) return { center: null as PreviewNodeItem | null, satellites: [] as PreviewNodeItem[] };
    const cx = 320;
    const cy = 145;
    const center: PreviewNodeItem = {
      id: `p_ip_${shodanResult.ip}`,
      label: shodanResult.ip,
      sublabel: shodanResult.os || shodanResult.org || 'HOST IP',
      kind: 'IP',
      risky: shodanResult.vulns.length > 0 || shodanResult.exposedRiskPorts.length > 0,
      details: [
        shodanResult.asn,
        shodanResult.org || shodanResult.isp,
        shodanResult.os ? `OS: ${shodanResult.os}` : null,
        `Ports: ${shodanResult.ports.join(', ') || '0'}`,
      ]
        .filter(Boolean)
        .join(' · '),
      x: cx,
      y: cy,
      color: shodanResult.vulns.length > 0 ? 'var(--color-rose-500)' : 'var(--color-accent-500)',
    };

    const items: Omit<PreviewNodeItem, 'x' | 'y'>[] = [];
    shodanResult.portServices.slice(0, 6).forEach((ps) => {
      items.push({
        id: `p_port_${ps.port}`,
        label: `:${ps.port} ${ps.service}`,
        sublabel: `${ps.transport.toUpperCase()} · ${ps.category}`,
        kind: 'SERVICE',
        risky: ps.risky,
        details: [ps.version, ps.httpTitle, ps.bannerSnippet].filter(Boolean).join(' · ') || `Port ${ps.port}/${ps.transport}`,
        color: ps.risky ? 'var(--color-amber-500)' : 'var(--color-cyan-500)',
      });
    });
    shodanResult.parsedTechnologies.slice(0, 4).forEach((tech, idx) => {
      items.push({
        id: `p_tech_${idx}`,
        label: `${tech.vendor} ${tech.product}`,
        sublabel: `${tech.kind.toUpperCase()}${tech.version ? ` v${tech.version}` : ''}`,
        kind: 'DEVICE',
        details: tech.cpe,
        color: 'var(--color-violet-500)',
      });
    });
    shodanResult.hostnames.slice(0, 3).forEach((host, idx) => {
      items.push({
        id: `p_host_${idx}`,
        label: host,
        sublabel: 'HOSTNAME',
        kind: 'DOMAIN',
        details: `DNS PTR / Hostname mapped to ${shodanResult.ip}`,
        color: 'var(--color-indigo-500)',
      });
    });
    shodanResult.vulns.slice(0, 4).forEach((cve) => {
      items.push({
        id: `p_cve_${cve}`,
        label: cve,
        sublabel: 'CVE VULNERABILITY',
        kind: 'CVE',
        risky: true,
        details: `Known vulnerability associated with host ${shodanResult.ip}`,
        color: 'var(--color-rose-500)',
      });
    });

    const total = Math.max(1, items.length);
    const satellites: PreviewNodeItem[] = items.map((item, idx) => {
      const angle = (idx / total) * Math.PI * 2 - Math.PI / 2;
      return {
        ...item,
        x: cx + Math.cos(angle) * 215,
        y: cy + Math.sin(angle) * 105,
      };
    });

    return { center, satellites };
  }, [shodanResult]);

  const selectedPreviewNode = useMemo(() => {
    if (!selectedPreviewId) return previewLayout.center;
    if (previewLayout.center?.id === selectedPreviewId) return previewLayout.center;
    return previewLayout.satellites.find((n) => n.id === selectedPreviewId) || previewLayout.center;
  }, [previewLayout, selectedPreviewId]);

  const toolbarSummary = [
    result
      ? [
          `IP Intel: ${result.ip}${result.resolvedFromDomain ? ` (${result.resolvedFromDomain})` : ''}`,
          result.aiSummaryAr || '',
          `ASN/ISP: ${result.geo?.asn || '--'} | ${result.geo?.org || result.geo?.isp || '--'}`,
          `Location: ${[result.geo?.city, result.geo?.country].filter(Boolean).join(', ') || '--'}`,
          `DNSBL Listed: ${result.listedCount}/${result.dnsbl.length} | Risk: ${result.riskScore}/100`,
        ]
          .filter(Boolean)
          .join('\n')
      : '',
    shodanResult
      ? [
          `\n--- Shodan Infrastructure (${shodanResult.ip}) ---`,
          `Ports (${shodanResult.ports.length}): ${shodanResult.ports.join(', ') || 'None'}`,
          `Devices/CPEs (${shodanResult.parsedTechnologies.length}): ${shodanResult.parsedTechnologies
            .map((t) => `${t.vendor} ${t.product}${t.version ? ` ${t.version}` : ''}`)
            .join(', ') || 'None'}`,
          `Hostnames: ${shodanResult.hostnames.join(', ') || 'None'}`,
          `CVEs (${shodanResult.vulns.length}): ${shodanResult.vulns.join(', ') || 'None'}`,
        ].join('\n')
      : '',
  ]
    .filter(Boolean)
    .join('\n');

  return (
    <div className="h-full min-h-0 flex flex-col overflow-hidden bg-slate-950">
      {/* Slim Header */}
      <div className="shrink-0 h-10 px-4 border-b border-slate-800/80 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2 min-w-0 text-xs">
          <Radar className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
          <span className="font-medium text-slate-200 truncate">
            {isAr ? 'استخبارات الـ IP والشبكات' : 'IP & Network Threat Intel'}
          </span>
          <span className="text-slate-700 hidden sm:inline">·</span>
          <span className="text-[11px] text-slate-500 hidden sm:inline truncate">
            GeoIP · ASN · RDAP · DNSBL · Shodan Devices & Infrastructure
          </span>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {shodanResult && onAddToGraph && (
            <button
              type="button"
              onClick={() => handleSendShodanToInteractiveGraph(true)}
              className="h-7 px-2.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-300 text-[11px] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer"
            >
              <Share2 className="w-3 h-3" />
              <span>{isAr ? 'الشبكة التفاعلية' : 'Interactive Graph'}</span>
            </button>
          )}

          {result && onAddToGraph && (
            <button
              type="button"
              onClick={handleSendToGraph}
              className={`h-7 px-2.5 rounded-lg border text-[11px] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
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
      </div>

      {/* Main Content */}
      <div className="flex-1 min-h-0 overflow-y-auto px-4 py-4">
        <div className="max-w-5xl mx-auto space-y-4">
          <form onSubmit={(e) => handleScan(e)} className="flex flex-col sm:flex-row gap-2">
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-slate-500 absolute top-1/2 -translate-y-1/2 start-3 pointer-events-none" />
              <input
                type="text"
                value={targetInput}
                onChange={(e) => setTargetInput(e.target.value)}
                placeholder={
                  isAr
                    ? 'أدخل عنوان IPv4/IPv6 أو نطاق (مثال: 1.1.1.1 أو 8.8.8.8 أو github.com)...'
                    : 'Enter public IP or domain (e.g. 1.1.1.1 or github.com)...'
                }
                dir="ltr"
                className="w-full h-10 ps-9 pe-3 rounded-xl bg-slate-900/70 border border-slate-800 focus:border-accent-500/60 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-500"
              />
            </div>
            <button
              type="submit"
              disabled={loading || !targetInput.trim()}
              className="h-10 px-5 rounded-xl bg-accent-500 hover:bg-accent-400 disabled:opacity-40 text-[var(--ui-accent-fg)] font-semibold text-xs inline-flex items-center justify-center gap-2 whitespace-nowrap shrink-0 transition-colors cursor-pointer"
            >
              {loading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Radar className="w-3.5 h-3.5" />}
              <span>{loading ? (isAr ? 'جاري الفحص...' : 'Inspecting...') : isAr ? 'فحص شامل + Shodan' : 'Full Inspect + Shodan'}</span>
            </button>
          </form>

          {!result && !shodanResult && !loading && !shodanLoading && (
            <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
              <span>{isAr ? 'أمثلة فورية:' : 'Quick probes:'}</span>
              {['1.1.1.1', '8.8.8.8', '140.82.121.3', 'github.com'].map((ip) => (
                <button
                  key={ip}
                  type="button"
                  onClick={() => handleScan(undefined, ip)}
                  className="px-2.5 py-1 rounded-lg bg-slate-900/60 hover:bg-slate-900 border border-slate-800 text-slate-300 hover:text-emerald-300 font-mono transition-colors cursor-pointer"
                >
                  {ip}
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
              {/* Executive Overview Card */}
              <div className="rounded-xl border border-slate-800/90 bg-slate-900/40 p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800/80">
                  <div>
                    <div className="text-sm font-mono font-semibold text-slate-100 tabular-nums" dir="ltr">
                      {result.ip}
                      {result.resolvedFromDomain && (
                        <span className="text-slate-500 font-normal ms-2 text-xs">← {result.resolvedFromDomain}</span>
                      )}
                    </div>
                    <div className="text-[11px] text-slate-400 font-mono mt-0.5">
                      {[result.geo?.asn, result.geo?.org || result.geo?.isp, result.geo?.country]
                        .filter(Boolean)
                        .join(' · ') || 'IPv' + result.ipVersion}
                    </div>
                  </div>
                  <ActionToolbar content={toolbarSummary} title={`IP Intel - ${result.ip}`} lang={lang} size="sm" />
                </div>

                <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                  <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                    <div className="text-[11px] text-slate-500">{isAr ? 'مؤشر الخطورة' : 'Risk Score'}</div>
                    <div
                      className={`mt-1 text-base font-mono font-bold tabular-nums ${
                        result.riskLevel === 'HIGH'
                          ? 'text-rose-400'
                          : result.riskLevel === 'MEDIUM'
                          ? 'text-amber-400'
                          : 'text-emerald-400'
                      }`}
                    >
                      {result.riskScore}/100 ({result.riskLevel})
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                    <div className="text-[11px] text-slate-500">{isAr ? 'قوائم الحظر DNSBL' : 'DNSBL Listings'}</div>
                    <div
                      className={`mt-1 text-base font-mono font-bold tabular-nums ${
                        result.listedCount > 0 ? 'text-rose-400' : 'text-emerald-400'
                      }`}
                    >
                      {result.listedCount} / {result.dnsbl.length}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                    <div className="text-[11px] text-slate-500">{isAr ? 'الموقع الجغرافي' : 'Location'}</div>
                    <div className="mt-1 text-xs font-medium text-slate-100 truncate">
                      {[result.geo?.city, result.geo?.country].filter(Boolean).join(', ') || '--'}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                    <div className="text-[11px] text-slate-500">{isAr ? 'خصائص التخفي' : 'Anonymizer Flags'}</div>
                    <div className="mt-1 text-xs font-mono text-slate-200">
                      {[
                        result.geo?.isTor && 'TOR',
                        result.geo?.isVpn && 'VPN',
                        result.geo?.isProxy && 'PROXY',
                        result.geo?.isHosting && 'HOSTING',
                      ]
                        .filter(Boolean)
                        .join(' · ') || (isAr ? 'نظيف / مباشر' : 'Direct / Clean')}
                    </div>
                  </div>
                </div>

                {result.aiSummaryAr && (
                  <p className="pt-2 border-t border-slate-800/70 text-xs text-slate-300 leading-relaxed">
                    {result.aiSummaryAr}
                  </p>
                )}
              </div>

              {/* Detail Grid */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                {/* Network & RDAP */}
                <div className="rounded-xl border border-slate-800/80 bg-slate-900/35 p-4 space-y-2.5 text-xs">
                  <div className="flex items-center gap-2 font-semibold text-slate-200">
                    <Server className="w-3.5 h-3.5 text-cyan-400" />
                    <span>{isAr ? 'البنية الشبكية و RDAP' : 'Network, PTR & RDAP'}</span>
                  </div>
                  <div className="space-y-1.5 font-mono text-[11px]">
                    <div className="flex justify-between gap-2 py-1 border-b border-slate-800/60">
                      <span className="text-slate-500">ASN</span>
                      <span className="text-slate-200">{result.geo?.asn || '--'}</span>
                    </div>
                    <div className="flex justify-between gap-2 py-1 border-b border-slate-800/60">
                      <span className="text-slate-500">ISP / Org</span>
                      <span className="text-slate-200 truncate">{result.geo?.isp || result.geo?.org || '--'}</span>
                    </div>
                    <div className="flex justify-between gap-2 py-1 border-b border-slate-800/60">
                      <span className="text-slate-500">Network CIDR</span>
                      <span className="text-slate-200 tabular-nums">{result.rdap.networkCidr || '--'}</span>
                    </div>
                    <div className="flex justify-between gap-2 py-1 border-b border-slate-800/60">
                      <span className="text-slate-500">Reverse DNS (PTR)</span>
                      <span className="text-cyan-300 truncate">{result.reverseDns.join(', ') || '--'}</span>
                    </div>
                    <div className="flex justify-between gap-2 py-1 border-b border-slate-800/60">
                      <span className="text-slate-500">Abuse Contact</span>
                      <span className="text-slate-300 truncate">{result.rdap.abuseContact || '--'}</span>
                    </div>
                    {typeof result.geo?.latitude === 'number' && typeof result.geo?.longitude === 'number' && (
                      <div className="flex justify-between gap-2 py-1">
                        <span className="text-slate-500 inline-flex items-center gap-1">
                          <MapPin className="w-3 h-3" /> Coordinates
                        </span>
                        <span className="text-slate-200 tabular-nums">
                          {result.geo.latitude.toFixed(4)}, {result.geo.longitude.toFixed(4)}
                        </span>
                      </div>
                    )}
                  </div>
                </div>

                {/* Live DNSBL Reputation */}
                <div className="rounded-xl border border-slate-800/80 bg-slate-900/35 p-4 space-y-2.5 text-xs">
                  <div className="flex items-center gap-2 font-semibold text-slate-200">
                    {result.listedCount > 0 ? (
                      <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
                    ) : (
                      <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                    )}
                    <span>{isAr ? 'فحص قوائم الحظر والسمعة (DNSBL)' : 'Live DNSBL Blacklist Checks'}</span>
                  </div>

                  {result.dnsbl.length > 0 ? (
                    <div className="space-y-1.5 font-mono text-[11px]">
                      {result.dnsbl.map((item) => (
                        <div
                          key={item.provider}
                          className="flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg bg-slate-950/70 border border-slate-800/70"
                        >
                          <span className="text-slate-200">{item.provider}</span>
                          {item.listed ? (
                            <span className="inline-flex items-center gap-1 text-rose-400">
                              <XCircle className="w-3.5 h-3.5" />
                              <span>
                                {isAr ? 'مدرج' : 'LISTED'} ({item.codes.join(',')})
                              </span>
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-emerald-400">
                              <CheckCircle2 className="w-3.5 h-3.5" />
                              <span>{isAr ? 'نظيف' : 'CLEAN'}</span>
                            </span>
                          )}
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-[11px] text-slate-500">
                      {isAr ? 'فحص DNSBL متاح لعناوين IPv4.' : 'DNSBL checks apply to IPv4 addresses.'}
                    </p>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* ================================================================ */}
          {/* Shodan Device & Infrastructure Query Module                      */}
          {/* ================================================================ */}
          <section className="rounded-xl border border-slate-800 bg-slate-900/45 p-4 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800/80">
              <div className="min-w-0">
                <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                  <Cpu className="w-4 h-4 text-cyan-400 shrink-0" />
                  <span>
                    {isAr
                      ? 'وحدة استعلام Shodan للأجهزة والبنية التحتية'
                      : 'Shodan Device & Infrastructure Query Unit'}
                  </span>
                </div>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  {isAr
                    ? 'استخراج المنافذ المفتوحة والخدمات، تقنيات CPE والأنظمة، النطاقات المرتبطة، والثغرات المعروفة وعرضها في الشبكة التفاعلية.'
                    : 'Extracts open ports, active services, CPE device/OS stacks, hostnames, and CVEs for live interactive network mapping.'}
                </p>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                {shodanResult && onAddToGraph && (
                  <button
                    type="button"
                    onClick={() => handleSendShodanToInteractiveGraph(true)}
                    className={`h-8 px-3 rounded-lg text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                      shodanAddedToGraph
                        ? 'bg-accent-500/20 border border-accent-500/40 text-accent-300'
                        : 'bg-accent-500 hover:bg-accent-400 text-[var(--ui-accent-fg)]'
                    }`}
                  >
                    <Share2 className="w-3.5 h-3.5" />
                    <span>
                      {shodanAddedToGraph
                        ? isAr
                          ? 'فتح في الشبكة التفاعلية'
                          : 'Open Interactive Graph'
                        : isAr
                        ? 'عرض في الشبكة التفاعلية'
                        : 'Display in Interactive Graph'}
                    </span>
                  </button>
                )}
              </div>
            </div>

            {/* Standalone Shodan Query Form */}
            <form onSubmit={(e) => handleShodanSubmit(e)} className="flex flex-col sm:flex-row gap-2">
              <div className="relative flex-1">
                <HardDrive className="w-4 h-4 text-cyan-500/70 absolute top-1/2 -translate-y-1/2 start-3 pointer-events-none" />
                <input
                  type="text"
                  value={shodanQueryInput}
                  onChange={(e) => setShodanQueryInput(e.target.value)}
                  placeholder={
                    isAr
                      ? 'استعلام Shodan مباشر لعنوان IP أو نطاق (مثال: 1.1.1.1 أو 8.8.8.8 أو 45.33.32.156)...'
                      : 'Direct Shodan IP or domain query (e.g. 1.1.1.1, 8.8.8.8, 45.33.32.156)...'
                  }
                  dir="ltr"
                  className="w-full h-9 ps-9 pe-3 rounded-lg bg-slate-950 border border-slate-800 focus:border-cyan-500/60 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-500"
                />
              </div>
              <button
                type="submit"
                disabled={shodanLoading || (!shodanQueryInput.trim() && !targetInput.trim())}
                className="h-9 px-4 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-cyan-300 border border-cyan-500/30 font-semibold text-xs inline-flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer"
              >
                {shodanLoading ? (
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Cpu className="w-3.5 h-3.5" />
                )}
                <span>{shodanLoading ? (isAr ? 'جاري الاستعلام...' : 'Querying...') : isAr ? 'استعلام Shodan' : 'Query Shodan'}</span>
              </button>
            </form>

            {!shodanResult && !shodanLoading && (
              <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
                <span>{isAr ? 'أهداف Shodan سريعة:' : 'Quick Shodan targets:'}</span>
                {['1.1.1.1', '8.8.8.8', '45.33.32.156', '9.9.9.9'].map((probe) => (
                  <button
                    key={probe}
                    type="button"
                    onClick={() => handleShodanSubmit(undefined, probe)}
                    className="px-2.5 py-1 rounded-lg bg-slate-950/70 hover:bg-slate-950 border border-slate-800 text-slate-300 hover:text-cyan-300 font-mono transition-colors cursor-pointer"
                  >
                    {probe}
                  </button>
                ))}
              </div>
            )}

            {shodanError && (
              <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{shodanError}</span>
              </div>
            )}

            {shodanResult && (
              <div className="space-y-4">
                {/* Metadata Summary Row (Unboxed inline metadata with tabular numerals) */}
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    <span className="text-cyan-300 font-semibold tabular-nums" dir="ltr">
                      {shodanResult.ip}
                    </span>
                    <span className="text-slate-700">·</span>
                    <span>
                      {shodanResult.sourceMode === 'internetdb+api'
                        ? 'Shodan API + InternetDB'
                        : 'Shodan InternetDB'}
                    </span>
                    {shodanResult.os && (
                      <>
                        <span className="text-slate-700">·</span>
                        <span className="text-violet-300">OS: {shodanResult.os}</span>
                      </>
                    )}
                    {(shodanResult.org || shodanResult.asn) && (
                      <>
                        <span className="text-slate-700">·</span>
                        <span>{[shodanResult.asn, shodanResult.org].filter(Boolean).join(' ')}</span>
                      </>
                    )}
                    {shodanResult.tags.length > 0 && (
                      <>
                        <span className="text-slate-700">·</span>
                        <span className="text-emerald-300">Tags: {shodanResult.tags.join(', ')}</span>
                      </>
                    )}
                  </div>

                  <a
                    href={shodanResult.hostUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300 whitespace-nowrap shrink-0"
                  >
                    <span>{isAr ? 'ملف المضيف على Shodan' : 'Shodan Host'}</span>
                    <ExternalLink className="w-3 h-3" />
                  </a>
                </div>

                {/* 4-Metric Tabular Breakdown */}
                <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                  <div className="p-2.5 rounded-lg bg-slate-950/75 border border-slate-800/80">
                    <div className="text-[11px] text-slate-500">{isAr ? 'المنافذ المفتوحة' : 'Open Ports'}</div>
                    <div className="mt-1 text-base font-mono font-bold tabular-nums text-cyan-400">
                      {shodanResult.ports.length}
                      {shodanResult.exposedRiskPorts.length > 0 && (
                        <span className="text-[11px] font-normal text-amber-400 ms-1.5">
                          ({shodanResult.exposedRiskPorts.length} {isAr ? 'حساس' : 'sensitive'})
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950/75 border border-slate-800/80">
                    <div className="text-[11px] text-slate-500">
                      {isAr ? 'الأجهزة والبرمجيات (CPE)' : 'Devices & Stack'}
                    </div>
                    <div className="mt-1 text-base font-mono font-bold tabular-nums text-violet-400">
                      {shodanResult.parsedTechnologies.length}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950/75 border border-slate-800/80">
                    <div className="text-[11px] text-slate-500">{isAr ? 'أسماء المضيفين' : 'Hostnames'}</div>
                    <div className="mt-1 text-base font-mono font-bold tabular-nums text-indigo-400">
                      {shodanResult.hostnames.length}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950/75 border border-slate-800/80">
                    <div className="text-[11px] text-slate-500">{isAr ? 'الثغرات المعروفة' : 'Known CVEs'}</div>
                    <div
                      className={`mt-1 text-base font-mono font-bold tabular-nums ${
                        shodanResult.vulns.length > 0 ? 'text-rose-400' : 'text-emerald-400'
                      }`}
                    >
                      {shodanResult.vulns.length}
                    </div>
                  </div>
                </div>

                {/* Embedded Interactive Shodan Topology Map */}
                {previewLayout.center && (
                  <div className="rounded-lg border border-slate-800 bg-slate-950/80 overflow-hidden">
                    <div className="px-3 py-2 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                      <div className="flex items-center gap-1.5 text-slate-300 font-medium">
                        <Network className="w-3.5 h-3.5 text-cyan-400" />
                        <span>
                          {isAr
                            ? 'المخطط التفاعلي للبنية التحتية (انقر على أي عقدة للتفاصيل)'
                            : 'Interactive Infrastructure Preview (click any node to inspect)'}
                        </span>
                      </div>
                      {onAddToGraph && (
                        <button
                          type="button"
                          onClick={() => handleSendShodanToInteractiveGraph(true)}
                          className="text-cyan-400 hover:text-cyan-300 font-medium inline-flex items-center gap-1 whitespace-nowrap shrink-0 cursor-pointer"
                        >
                          <span>{isAr ? 'فتح في الشبكة الكاملة' : 'Open Full Interactive Graph'}</span>
                          <Share2 className="w-3 h-3" />
                        </button>
                      )}
                    </div>

                    <div className="grid grid-cols-1 lg:grid-cols-12">
                      <div className="lg:col-span-8 bg-[radial-gradient(var(--ui-grid-dot)_1px,transparent_1px)] [background-size:20px_20px]" dir="ltr">
                        <svg viewBox="0 0 640 290" className="w-full h-64 select-none">
                          {previewLayout.satellites.map((sat) => {
                            const isSelected = selectedPreviewNode?.id === sat.id;
                            return (
                              <line
                                key={`edge_${sat.id}`}
                                x1={previewLayout.center!.x}
                                y1={previewLayout.center!.y}
                                x2={sat.x}
                                y2={sat.y}
                                stroke={isSelected ? sat.color : 'var(--color-slate-700)'}
                                strokeWidth={isSelected ? 2 : 1.15}
                                strokeDasharray={sat.kind === 'CVE' ? '4 3' : undefined}
                              />
                            );
                          })}

                          {previewLayout.satellites.map((sat) => {
                            const isSelected = selectedPreviewNode?.id === sat.id;
                            const label =
                              sat.label.length > 17 ? `${sat.label.slice(0, 16)}…` : sat.label;
                            return (
                              <g
                                key={sat.id}
                                transform={`translate(${sat.x}, ${sat.y})`}
                                onClick={() => setSelectedPreviewId(sat.id)}
                                style={{ cursor: 'pointer' }}
                              >
                                <rect
                                  x={-62}
                                  y={-15}
                                  width={124}
                                  height={30}
                                  rx={7}
                                  fill="var(--color-slate-900)"
                                  stroke={isSelected ? 'var(--color-slate-200)' : sat.color}
                                  strokeWidth={isSelected ? 1.8 : 1.1}
                                />
                                <circle cx={-50} cy={0} r={3} fill={sat.color} />
                                <text
                                  x={-42}
                                  y={3.5}
                                  fontSize="9.5"
                                  fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                                  fill="var(--color-slate-100)"
                                >
                                  {label}
                                </text>
                              </g>
                            );
                          })}

                          {/* Center IP Node */}
                          <g
                            transform={`translate(${previewLayout.center.x}, ${previewLayout.center.y})`}
                            onClick={() => setSelectedPreviewId(previewLayout.center!.id)}
                            style={{ cursor: 'pointer' }}
                          >
                            <rect
                              x={-72}
                              y={-21}
                              width={144}
                              height={42}
                              rx={10}
                              fill="var(--color-slate-900)"
                              stroke={previewLayout.center.color}
                              strokeWidth={2}
                            />
                            <text
                              x={0}
                              y={-4}
                              textAnchor="middle"
                              fontSize="8.5"
                              fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                              fill="var(--color-accent-300)"
                            >
                              HOST IP
                            </text>
                            <text
                              x={0}
                              y={11}
                              textAnchor="middle"
                              fontSize="11.5"
                              fontWeight="700"
                              fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                              fill="var(--color-slate-100)"
                            >
                              {previewLayout.center.label}
                            </text>
                          </g>
                        </svg>
                      </div>

                      <div className="lg:col-span-4 border-t lg:border-t-0 lg:border-s border-slate-800/80 p-3 flex flex-col justify-between gap-2 text-xs bg-slate-950/60">
                        {selectedPreviewNode ? (
                          <div className="space-y-1.5">
                            <div className="flex items-center justify-between gap-2">
                              <span
                                className="font-mono text-[10px] font-semibold uppercase"
                                style={{ color: selectedPreviewNode.color }}
                              >
                                {selectedPreviewNode.kind}
                              </span>
                              {selectedPreviewNode.risky && (
                                <span className="font-mono text-[10px] text-amber-400">
                                  {isAr ? 'يتطلب تدقيق' : 'ATTENTION'}
                                </span>
                              )}
                            </div>
                            <div className="font-mono font-semibold text-slate-100 break-all" dir="ltr">
                              {selectedPreviewNode.label}
                            </div>
                            <div className="text-[11px] font-mono text-slate-400">
                              {selectedPreviewNode.sublabel}
                            </div>
                            <p className="text-[11px] text-slate-300 leading-relaxed break-words pt-1 border-t border-slate-800/70">
                              {selectedPreviewNode.details}
                            </p>
                          </div>
                        ) : null}

                        <div className="text-[10px] font-mono text-slate-500 flex flex-wrap gap-x-3 gap-y-1 pt-2 border-t border-slate-800/70">
                          <span className="text-emerald-400">● IP</span>
                          <span className="text-cyan-400">● SERVICE</span>
                          <span className="text-violet-400">● DEVICE</span>
                          <span className="text-indigo-400">● DOMAIN</span>
                          <span className="text-rose-400">● CVE</span>
                        </div>
                      </div>
                    </div>
                  </div>
                )}

                {/* Detailed Port Services & Devices Grid */}
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  {/* Open Ports & Services */}
                  <div className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3.5 space-y-2.5 text-xs">
                    <div className="flex items-center justify-between gap-2 font-semibold text-slate-200">
                      <span className="inline-flex items-center gap-1.5">
                        <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                        <span>{isAr ? 'المنافذ والخدمات النشطة' : 'Open Ports & Services'}</span>
                      </span>
                      <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                        {shodanResult.portServices.length}
                      </span>
                    </div>

                    {shodanResult.portServices.length > 0 ? (
                      <div className="divide-y divide-slate-800/70 max-h-64 overflow-y-auto">
                        {shodanResult.portServices.map((ps) => (
                          <div key={`${ps.port}_${ps.transport}`} className="py-2 first:pt-0 last:pb-0 space-y-0.5">
                            <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                              <div className="flex items-center gap-2 min-w-0">
                                <span className="text-cyan-300 font-semibold tabular-nums" dir="ltr">
                                  {ps.port}/{ps.transport}
                                </span>
                                <span className="text-slate-200 truncate">{ps.service}</span>
                                <span className="text-slate-500 text-[10px]">· {ps.category}</span>
                              </div>
                              {ps.risky && (
                                <span className="text-amber-400 text-[10px] font-semibold whitespace-nowrap shrink-0">
                                  EXPOSED RISK
                                </span>
                              )}
                            </div>
                            {(ps.version || ps.httpTitle || ps.bannerSnippet) && (
                              <div className="text-[11px] font-mono text-slate-400 truncate" dir="ltr">
                                {[ps.version, ps.httpTitle, ps.bannerSnippet].filter(Boolean).join(' · ')}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="text-[11px] text-slate-500">
                        {isAr ? 'لم تُرصد منافذ مفتوحة في فهرس Shodan.' : 'No open ports recorded in Shodan index.'}
                      </p>
                    )}
                  </div>

                  {/* Devices, OS, CPE & Vulnerabilities */}
                  <div className="space-y-4">
                    <div className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3.5 space-y-2.5 text-xs">
                      <div className="flex items-center justify-between gap-2 font-semibold text-slate-200">
                        <span className="inline-flex items-center gap-1.5">
                          <Cpu className="w-3.5 h-3.5 text-violet-400" />
                          <span>{isAr ? 'الأجهزة والأنظمة والبرمجيات (CPE)' : 'Devices, OS & Software (CPE)'}</span>
                        </span>
                        <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                          {shodanResult.parsedTechnologies.length}
                        </span>
                      </div>

                      {shodanResult.parsedTechnologies.length > 0 ? (
                        <div className="divide-y divide-slate-800/70 max-h-44 overflow-y-auto font-mono text-[11px]">
                          {shodanResult.parsedTechnologies.map((tech, idx) => (
                            <div key={`${tech.cpe}_${idx}`} className="py-1.5 first:pt-0 last:pb-0">
                              <div className="flex items-center justify-between gap-2">
                                <span className="text-slate-100 font-medium truncate" dir="ltr">
                                  {tech.vendor} {tech.product} {tech.version || ''}
                                </span>
                                <span className="text-violet-300 text-[10px] uppercase shrink-0">
                                  {tech.kind}
                                </span>
                              </div>
                              <div className="text-[10px] text-slate-500 truncate" dir="ltr">
                                {tech.cpe}
                              </div>
                            </div>
                          ))}
                        </div>
                      ) : (
                        <p className="text-[11px] text-slate-500">
                          {isAr ? 'لا توجد بصمات CPE مسجلة لهذا العنوان.' : 'No CPE software/hardware fingerprints indexed.'}
                        </p>
                      )}
                    </div>

                    <div className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3.5 space-y-2.5 text-xs">
                      <div className="flex items-center justify-between gap-2 font-semibold text-slate-200">
                        <span className="inline-flex items-center gap-1.5">
                          <Globe className="w-3.5 h-3.5 text-indigo-400" />
                          <span>{isAr ? 'أسماء المضيفين والثغرات' : 'Hostnames & CVEs'}</span>
                        </span>
                      </div>

                      {shodanResult.hostnames.length > 0 && (
                        <div className="text-[11px] font-mono text-indigo-300 break-all" dir="ltr">
                          {shodanResult.hostnames.join(' · ')}
                        </div>
                      )}

                      {shodanResult.vulns.length > 0 ? (
                        <div className="flex flex-wrap gap-x-3 gap-y-1.5 pt-1 border-t border-slate-800/70 font-mono text-[11px]">
                          {shodanResult.vulns.slice(0, 12).map((cve) => (
                            <a
                              key={cve}
                              href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="text-rose-400 hover:text-rose-300 inline-flex items-center gap-1"
                              dir="ltr"
                            >
                              <ShieldAlert className="w-3 h-3 shrink-0" />
                              <span>{cve}</span>
                            </a>
                          ))}
                        </div>
                      ) : (
                        <p className="text-[11px] text-emerald-400/90 font-mono">
                          {isAr ? 'لا توجد ثغرات CVE مسجلة حالياً في Shodan.' : 'No known CVEs listed in Shodan.'}
                        </p>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
};
