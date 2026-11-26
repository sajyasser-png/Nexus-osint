import React, { useState } from 'react';
import {
  FileCode2,
  Cloud,
  Crosshair,
  PackageCheck,
  Building2,
  Search,
  RefreshCw,
  AlertTriangle,
  ShieldAlert,
  CheckCircle2,
  ExternalLink,
  Copy,
  Check,
  Network,
  Bot,
  KeyRound,
  Lock,
  Globe,
  Server,
  Bug,
  Sparkles,
  History,
  MailCheck,
  ShieldCheck,
  Coins,
  FolderSearch,
} from 'lucide-react';
import {
  JsEndpointMinerResponse,
  CloudTenantReconResponse,
  OriginIpHunterResponse,
  PackageSupplyChainResponse,
  EntityPublicDossierResponse,
  ExposedPathAuditResponse,
  CertTransparencyTimelineResponse,
  EmailAuthDeepAuditResponse,
  BgpPeeringNetworkResponse,
  BlockchainTxInspectResponse,
  GraphEdge,
  GraphNode,
  InvestigationLogEntry,
} from '../types/osint';
import { genai } from '../services/geminiService';

interface PowerOsintLabModuleProps {
  lang: 'ar' | 'en';
  onAddToGraph?: (nodes: GraphNode[], edges: GraphEdge[]) => void;
  onScanComplete?: () => void;
  onLogOperation?: (entry: Omit<InvestigationLogEntry, 'id' | 'timestamp'>) => void;
  onLaunchAiPrompt?: (prompt: string) => void;
}

type PowerLabTab =
  | 'jsminer'
  | 'cloud'
  | 'origin'
  | 'supply'
  | 'dossier'
  | 'exposed'
  | 'ct'
  | 'emailauth'
  | 'bgp'
  | 'tx';

function isSafeHttpUrl(url?: string): boolean {
  return typeof url === 'string' && /^https?:\/\//i.test(url.trim());
}

function getRiskBadgeClass(level?: string): string {
  switch (level) {
    case 'CRITICAL':
      return 'bg-rose-500/15 text-rose-300 border-rose-500/40';
    case 'HIGH':
      return 'bg-orange-500/15 text-orange-300 border-orange-500/40';
    case 'MEDIUM':
      return 'bg-amber-500/15 text-amber-300 border-amber-500/40';
    default:
      return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40';
  }
}

export const PowerOsintLabModule: React.FC<PowerOsintLabModuleProps> = ({
  lang,
  onAddToGraph,
  onScanComplete,
  onLogOperation,
  onLaunchAiPrompt,
}) => {
  const isAr = lang === 'ar';
  const [activeSubTab, setActiveSubTab] = useState<PowerLabTab>('jsminer');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // 1. JS / API / Secrets Miner
  const [jsInput, setJsInput] = useState('');
  const [jsLoading, setJsLoading] = useState(false);
  const [jsError, setJsError] = useState<string | null>(null);
  const [jsResult, setJsResult] = useState<JsEndpointMinerResponse | null>(null);
  const [jsAddedToGraph, setJsAddedToGraph] = useState(false);

  // 2. Cloud Tenant / SPF / Subdomain Takeover
  const [cloudInput, setCloudInput] = useState('');
  const [cloudLoading, setCloudLoading] = useState(false);
  const [cloudError, setCloudError] = useState<string | null>(null);
  const [cloudResult, setCloudResult] = useState<CloudTenantReconResponse | null>(null);
  const [cloudAddedToGraph, setCloudAddedToGraph] = useState(false);

  // 3. Origin IP Hunter
  const [originInput, setOriginInput] = useState('');
  const [originLoading, setOriginLoading] = useState(false);
  const [originError, setOriginError] = useState<string | null>(null);
  const [originResult, setOriginResult] = useState<OriginIpHunterResponse | null>(null);
  const [originAddedToGraph, setOriginAddedToGraph] = useState(false);

  // 4. Package Supply Chain Audit
  const [pkgInput, setPkgInput] = useState('');
  const [pkgEcosystem, setPkgEcosystem] = useState<'auto' | 'npm' | 'PyPI'>('auto');
  const [pkgLoading, setPkgLoading] = useState(false);
  const [pkgError, setPkgError] = useState<string | null>(null);
  const [pkgResult, setPkgResult] = useState<PackageSupplyChainResponse | null>(null);

  // 5. Entity Public Dossier
  const [dossierInput, setDossierInput] = useState('');
  const [dossierLoading, setDossierLoading] = useState(false);
  const [dossierError, setDossierError] = useState<string | null>(null);
  const [dossierResult, setDossierResult] = useState<EntityPublicDossierResponse | null>(null);
  const [dossierAddedToGraph, setDossierAddedToGraph] = useState(false);

  // 6. Exposed Sensitive Paths & Config Audit
  const [expInput, setExpInput] = useState('');
  const [expLoading, setExpLoading] = useState(false);
  const [expError, setExpError] = useState<string | null>(null);
  const [expResult, setExpResult] = useState<ExposedPathAuditResponse | null>(null);

  // 7. Certificate Transparency Timeline
  const [ctInput, setCtInput] = useState('');
  const [ctLoading, setCtLoading] = useState(false);
  const [ctError, setCtError] = useState<string | null>(null);
  const [ctResult, setCtResult] = useState<CertTransparencyTimelineResponse | null>(null);
  const [ctAddedToGraph, setCtAddedToGraph] = useState(false);

  // 8. Deep Email Auth & DNSSEC Audit
  const [emAuthInput, setEmAuthInput] = useState('');
  const [emAuthLoading, setEmAuthLoading] = useState(false);
  const [emAuthError, setEmAuthError] = useState<string | null>(null);
  const [emAuthResult, setEmAuthResult] = useState<EmailAuthDeepAuditResponse | null>(null);

  // 9. BGP & PeeringDB Network Map
  const [bgpInput, setBgpInput] = useState('');
  const [bgpLoading, setBgpLoading] = useState(false);
  const [bgpError, setBgpError] = useState<string | null>(null);
  const [bgpResult, setBgpResult] = useState<BgpPeeringNetworkResponse | null>(null);
  const [bgpAddedToGraph, setBgpAddedToGraph] = useState(false);

  // 10. Blockchain TX & ENS Inspector
  const [txInput, setTxInput] = useState('');
  const [txLoading, setTxLoading] = useState(false);
  const [txError, setTxError] = useState<string | null>(null);
  const [txResult, setTxResult] = useState<BlockchainTxInspectResponse | null>(null);
  const [txAddedToGraph, setTxAddedToGraph] = useState(false);

  const handleCopy = (key: string, value: string) => {
    navigator.clipboard.writeText(value);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  const runJsMiner = async (e?: React.FormEvent, preset?: string) => {
    if (e) e.preventDefault();
    const target = (preset ?? jsInput).trim();
    if (!target || jsLoading) return;
    if (preset) setJsInput(preset);
    setJsLoading(true);
    setJsError(null);
    setJsAddedToGraph(false);
    try {
      const data = await genai.mineJsEndpoints(target);
      setJsResult(data);
      onScanComplete?.();
      onLogOperation?.({
        operationType: 'js_miner',
        target: data.targetUrl || target,
        summaryAr: `تنقيب JS: ${data.scriptsScanned} حزمة · ${data.apiEndpoints.length} مسار API · ${data.potentialSecrets.length} أسرار محتملة`,
        summaryEn: `JS Miner: ${data.scriptsScanned} bundles · ${data.apiEndpoints.length} APIs · ${data.potentialSecrets.length} secrets`,
        moduleTab: 'powerlab',
        riskLevel: data.riskLevel,
        tags: ['JS Miner', ...data.cloudAssets.slice(0, 2).map((c) => c.provider)],
      });
    } catch (err: any) {
      setJsError(err?.message || (isAr ? 'فشل التنقيب' : 'Mining failed'));
    } finally {
      setJsLoading(false);
    }
  };

  const runCloudRecon = async (e?: React.FormEvent, preset?: string) => {
    if (e) e.preventDefault();
    const target = (preset ?? cloudInput).trim();
    if (!target || cloudLoading) return;
    if (preset) setCloudInput(preset);
    setCloudLoading(true);
    setCloudError(null);
    setCloudAddedToGraph(false);
    try {
      const data = await genai.auditCloudTenant(target);
      setCloudResult(data);
      onScanComplete?.();
      const hasHighTakeover = data.takeoverFindings.some((t) => t.severity === 'HIGH');
      const riskLevel = hasHighTakeover
        ? 'HIGH'
        : data.spfAudit.exceedsRfcLimit || data.takeoverFindings.length > 0
        ? 'MEDIUM'
        : 'LOW';
      onLogOperation?.({
        operationType: 'cloud_recon',
        target: data.domain || target,
        summaryAr: `السحابة: ${data.microsoft365.usesMicrosoft365 ? 'M365 نشط' : data.mailProvider} · استعلامات SPF: ${data.spfAudit.totalDnsLookups}/10 · استحواذ محتمل: ${data.takeoverFindings.length}`,
        summaryEn: `Cloud: ${data.microsoft365.usesMicrosoft365 ? 'M365 Active' : data.mailProvider} · SPF lookups: ${data.spfAudit.totalDnsLookups}/10 · Takeover risks: ${data.takeoverFindings.length}`,
        moduleTab: 'powerlab',
        riskLevel,
        tags: [data.mailProvider, ...(data.microsoft365.tenantId ? ['M365 Tenant'] : [])],
      });
    } catch (err: any) {
      setCloudError(err?.message || (isAr ? 'فشل التدقيق السحابي' : 'Cloud recon failed'));
    } finally {
      setCloudLoading(false);
    }
  };

  const runOriginHunter = async (e?: React.FormEvent, preset?: string) => {
    if (e) e.preventDefault();
    const target = (preset ?? originInput).trim();
    if (!target || originLoading) return;
    if (preset) setOriginInput(preset);
    setOriginLoading(true);
    setOriginError(null);
    setOriginAddedToGraph(false);
    try {
      const data = await genai.huntOriginIp(target);
      setOriginResult(data);
      onScanComplete?.();
      const hasHigh = data.candidates.some((c) => c.confidence === 'HIGH');
      onLogOperation?.({
        operationType: 'origin_hunter',
        target: data.domain || target,
        summaryAr: `صيد الخادم الأصلي: ${data.candidateCount} مرشح · WAF/CDN: ${data.detectedWafCdn.join(', ') || 'لا يوجد'}`,
        summaryEn: `Origin Hunter: ${data.candidateCount} candidates · WAF/CDN: ${data.detectedWafCdn.join(', ') || 'None'}`,
        moduleTab: 'powerlab',
        riskLevel: hasHigh ? 'HIGH' : data.candidateCount > 0 ? 'MEDIUM' : 'LOW',
        tags: [...data.detectedWafCdn.slice(0, 2), `${data.candidateCount} IPs`],
      });
    } catch (err: any) {
      setOriginError(err?.message || (isAr ? 'فشل صيد الخادم الأصلي' : 'Origin IP hunt failed'));
    } finally {
      setOriginLoading(false);
    }
  };

  const runPackageAudit = async (e?: React.FormEvent, preset?: string, presetEco?: 'auto' | 'npm' | 'PyPI') => {
    if (e) e.preventDefault();
    const target = (preset ?? pkgInput).trim();
    const eco = presetEco ?? pkgEcosystem;
    if (!target || pkgLoading) return;
    if (preset) setPkgInput(preset);
    if (presetEco) setPkgEcosystem(presetEco);
    setPkgLoading(true);
    setPkgError(null);
    try {
      const data = await genai.auditSupplyChainPackage(target, eco);
      setPkgResult(data);
      onScanComplete?.();
      const maxRisk = data.packages.some((p) => p.riskLevel === 'CRITICAL')
        ? 'CRITICAL'
        : data.packages.some((p) => p.riskLevel === 'HIGH')
        ? 'HIGH'
        : data.packages.some((p) => p.riskLevel === 'MEDIUM')
        ? 'MEDIUM'
        : 'LOW';
      onLogOperation?.({
        operationType: 'package_audit',
        target: target.slice(0, 48),
        summaryAr: `فحص الحزم: ${data.totalAudited} حزمة · حزم مصابة بثغرات: ${data.vulnerablePackagesCount}`,
        summaryEn: `Package Audit: ${data.totalAudited} audited · Vulnerable: ${data.vulnerablePackagesCount}`,
        moduleTab: 'powerlab',
        riskLevel: maxRisk,
        tags: ['OSV.dev', ...data.packages.slice(0, 2).map((p) => p.name)],
      });
    } catch (err: any) {
      setPkgError(err?.message || (isAr ? 'فشل فحص الحزم' : 'Package audit failed'));
    } finally {
      setPkgLoading(false);
    }
  };

  const runEntityDossier = async (e?: React.FormEvent, preset?: string) => {
    if (e) e.preventDefault();
    const target = (preset ?? dossierInput).trim();
    if (!target || dossierLoading) return;
    if (preset) setDossierInput(preset);
    setDossierLoading(true);
    setDossierError(null);
    setDossierAddedToGraph(false);
    try {
      const data = await genai.buildEntityDossier(target);
      setDossierResult(data);
      onScanComplete?.();
      onLogOperation?.({
        operationType: 'entity_dossier',
        target: data.query || target,
        summaryAr: `ملف الكيان: Wikipedia (${data.wikipedia.found ? 'نعم' : 'لا'}) · GitHub (${data.github.found ? data.github.publicRepos || 0 : 0}) · HackerNews (${data.hackerNewsMentions.length})`,
        summaryEn: `Entity Dossier: Wikipedia (${data.wikipedia.found ? 'Yes' : 'No'}) · GitHub (${data.github.found ? data.github.publicRepos || 0 : 0}) · HN (${data.hackerNewsMentions.length})`,
        moduleTab: 'powerlab',
        riskLevel: 'INFO',
        tags: ['Dossier', data.github.login || target].filter(Boolean) as string[],
      });
    } catch (err: any) {
      setDossierError(err?.message || (isAr ? 'فشل تجميع الملف' : 'Dossier failed'));
    } finally {
      setDossierLoading(false);
    }
  };

  const runExposedAudit = async (e?: React.FormEvent, preset?: string) => {
    if (e) e.preventDefault();
    const target = (preset ?? expInput).trim();
    if (!target || expLoading) return;
    if (preset) setExpInput(preset);
    setExpLoading(true);
    setExpError(null);
    try {
      const data = await genai.auditExposedPaths(target);
      setExpResult(data);
      onScanComplete?.();
      onLogOperation?.({
        operationType: 'exposed_audit',
        target: data.targetOrigin || target,
        summaryAr: `فحص المسارات الحساسة: ${data.exposedCount}/${data.probedCount} مكشوف · ${data.criticalCount} حرج`,
        summaryEn: `Exposed Audit: ${data.exposedCount}/${data.probedCount} verified · ${data.criticalCount} critical/high`,
        moduleTab: 'powerlab',
        riskLevel: data.riskLevel,
        tags: ['Exposed Paths', data.riskLevel],
      });
    } catch (err: any) {
      setExpError(err?.message || (isAr ? 'فشل فحص المسارات الحساسة' : 'Exposure audit failed'));
    } finally {
      setExpLoading(false);
    }
  };

  const runCtTimeline = async (e?: React.FormEvent, preset?: string) => {
    if (e) e.preventDefault();
    const target = (preset ?? ctInput).trim();
    if (!target || ctLoading) return;
    if (preset) setCtInput(preset);
    setCtLoading(true);
    setCtError(null);
    setCtAddedToGraph(false);
    try {
      const data = await genai.analyzeCtTimeline(target);
      setCtResult(data);
      onScanComplete?.();
      onLogOperation?.({
        operationType: 'ct_timeline',
        target: data.domain,
        summaryAr: `سجل شهادات CT: ${data.totalCertificatesSampled} شهادة · ${data.uniqueSubdomainsCount} نطاق فرعي · ${data.sensitiveHosts.length} حساس`,
        summaryEn: `CT Timeline: ${data.totalCertificatesSampled} certs · ${data.uniqueSubdomainsCount} subdomains · ${data.sensitiveHosts.length} sensitive`,
        moduleTab: 'powerlab',
        riskLevel: data.sensitiveHosts.length > 0 ? 'MEDIUM' : 'LOW',
        tags: ['CT Logs', data.source],
      });
    } catch (err: any) {
      setCtError(err?.message || (isAr ? 'فشل تحليل شهادات CT' : 'CT timeline failed'));
    } finally {
      setCtLoading(false);
    }
  };

  const runEmailAuthAudit = async (e?: React.FormEvent, preset?: string) => {
    if (e) e.preventDefault();
    const target = (preset ?? emAuthInput).trim();
    if (!target || emAuthLoading) return;
    if (preset) setEmAuthInput(preset);
    setEmAuthLoading(true);
    setEmAuthError(null);
    try {
      const data = await genai.auditEmailAuthDeep(target);
      setEmAuthResult(data);
      onScanComplete?.();
      onLogOperation?.({
        operationType: 'email_auth_audit',
        target: data.domain,
        summaryAr: `تدقيق البريد و DNSSEC: التقييم ${data.grade} (${data.score}/100) · DKIM(${data.dkim.foundSelectors.length})`,
        summaryEn: `Email Auth & DNSSEC: Grade ${data.grade} (${data.score}/100) · DKIM(${data.dkim.foundSelectors.length})`,
        moduleTab: 'powerlab',
        riskLevel: data.score < 50 ? 'HIGH' : data.score < 80 ? 'MEDIUM' : 'LOW',
        tags: ['Email Auth', data.grade, data.dnssec.signed ? 'DNSSEC' : 'No DNSSEC'],
      });
    } catch (err: any) {
      setEmAuthError(err?.message || (isAr ? 'فشل تدقيق أمان البريد' : 'Email auth audit failed'));
    } finally {
      setEmAuthLoading(false);
    }
  };

  const runBgpPeering = async (e?: React.FormEvent, preset?: string) => {
    if (e) e.preventDefault();
    const target = (preset ?? bgpInput).trim();
    if (!target || bgpLoading) return;
    if (preset) setBgpInput(preset);
    setBgpLoading(true);
    setBgpError(null);
    setBgpAddedToGraph(false);
    try {
      const data = await genai.mapBgpPeering(target);
      setBgpResult(data);
      onScanComplete?.();
      onLogOperation?.({
        operationType: 'bgp_peering',
        target: `${data.asn} (${data.holder})`,
        summaryAr: `خريطة BGP: ${data.announcedPrefixesCount} سابقة · ${data.upstreamsAndPeersCount} جار · ${data.peeringDb.ixpCount} نقطة IXP`,
        summaryEn: `BGP Map: ${data.announcedPrefixesCount} prefixes · ${data.upstreamsAndPeersCount} peers · ${data.peeringDb.ixpCount} IXPs`,
        moduleTab: 'powerlab',
        riskLevel: 'INFO',
        tags: ['BGP', data.asn, ...(data.peeringDb.networkType ? [data.peeringDb.networkType] : [])],
      });
    } catch (err: any) {
      setBgpError(err?.message || (isAr ? 'فشل خريطة BGP و PeeringDB' : 'BGP mapping failed'));
    } finally {
      setBgpLoading(false);
    }
  };

  const runBlockchainTx = async (e?: React.FormEvent, preset?: string) => {
    if (e) e.preventDefault();
    const target = (preset ?? txInput).trim();
    if (!target || txLoading) return;
    if (preset) setTxInput(preset);
    setTxLoading(true);
    setTxError(null);
    setTxAddedToGraph(false);
    try {
      const data = await genai.inspectBlockchainTx(target);
      setTxResult(data);
      onScanComplete?.();
      onLogOperation?.({
        operationType: 'blockchain_tx',
        target: data.query,
        summaryAr: `تحليل ${data.network} (${data.mode}): ${data.query.slice(0, 22)}...`,
        summaryEn: `Chain ${data.network} (${data.mode}): ${data.query.slice(0, 22)}...`,
        moduleTab: 'powerlab',
        riskLevel: 'INFO',
        tags: [data.network, data.mode],
      });
    } catch (err: any) {
      setTxError(err?.message || (isAr ? 'فشل فحص المعاملة أو ENS' : 'Blockchain inspection failed'));
    } finally {
      setTxLoading(false);
    }
  };

  const handleAddJsToGraph = () => {
    if (!jsResult || !onAddToGraph) return;
    const ts = Date.now();
    let host = jsResult.targetUrl;
    try {
      host = new URL(jsResult.targetUrl).hostname;
    } catch {}
    const rootId = `js_root_${ts}`;
    const newNodes: GraphNode[] = [
      {
        id: rootId,
        label: host,
        type: 'DOMAIN',
        riskLevel: jsResult.riskLevel === 'CRITICAL' ? 'HIGH' : jsResult.riskLevel,
        notes: `${jsResult.scriptsScanned} JS · ${jsResult.apiEndpoints.length} APIs`,
      },
    ];
    const newEdges: GraphEdge[] = [];
    if (jsResult.resolvedIp) {
      const ipId = `js_ip_${ts}`;
      newNodes.push({ id: ipId, label: jsResult.resolvedIp, type: 'IP', riskLevel: 'LOW' });
      newEdges.push({ id: `e_js_ip_${ts}`, source: rootId, target: ipId, relation: 'RESOLVES_TO' });
    }
    jsResult.cloudAssets.slice(0, 6).forEach((asset, idx) => {
      const aId = `js_cloud_${idx}_${ts}`;
      newNodes.push({
        id: aId,
        label: `${asset.provider}: ${asset.url.replace(/^https?:\/\//i, '').slice(0, 32)}`,
        type: 'LINK',
        riskLevel: 'MEDIUM',
      });
      newEdges.push({ id: `e_js_c_${idx}_${ts}`, source: rootId, target: aId, relation: 'CLOUD_ASSET' });
    });
    jsResult.externalDomains.slice(0, 6).forEach((dom, idx) => {
      const dId = `js_ext_${idx}_${ts}`;
      newNodes.push({ id: dId, label: dom, type: 'DOMAIN', riskLevel: 'LOW' });
      newEdges.push({ id: `e_js_d_${idx}_${ts}`, source: rootId, target: dId, relation: 'CALLS_3P' });
    });
    onAddToGraph(newNodes, newEdges);
    setJsAddedToGraph(true);
  };

  const handleAddCloudToGraph = () => {
    if (!cloudResult || !onAddToGraph) return;
    const ts = Date.now();
    const rootId = `cld_root_${ts}`;
    const newNodes: GraphNode[] = [
      {
        id: rootId,
        label: cloudResult.domain,
        type: 'DOMAIN',
        riskLevel: cloudResult.takeoverFindings.length > 0 ? 'HIGH' : 'LOW',
        notes: cloudResult.mailProvider,
      },
    ];
    const newEdges: GraphEdge[] = [];
    if (cloudResult.microsoft365.tenantId) {
      const tId = `cld_m365_${ts}`;
      newNodes.push({
        id: tId,
        label: `M365 Tenant (${cloudResult.microsoft365.tenantId.slice(0, 12)}...)`,
        type: 'SERVICE',
        riskLevel: 'LOW',
      });
      newEdges.push({ id: `e_cld_m365_${ts}`, source: rootId, target: tId, relation: 'ENTRA_TENANT' });
    }
    cloudResult.spfAudit.authorizedVendors.slice(0, 6).forEach((vendor, idx) => {
      const vId = `cld_spf_${idx}_${ts}`;
      newNodes.push({ id: vId, label: vendor, type: 'DOMAIN', riskLevel: 'LOW' });
      newEdges.push({ id: `e_cld_spf_${idx}_${ts}`, source: rootId, target: vId, relation: 'SPF_INCLUDE' });
    });
    cloudResult.takeoverFindings.slice(0, 6).forEach((tk, idx) => {
      const tkId = `cld_tk_${idx}_${ts}`;
      newNodes.push({
        id: tkId,
        label: tk.subdomain,
        type: 'DOMAIN',
        riskLevel: tk.severity === 'HIGH' ? 'HIGH' : 'MEDIUM',
        notes: `CNAME -> ${tk.cname}`,
      });
      newEdges.push({ id: `e_cld_tk_${idx}_${ts}`, source: rootId, target: tkId, relation: 'TAKEOVER_RISK' });
    });
    onAddToGraph(newNodes, newEdges);
    setCloudAddedToGraph(true);
  };

  const handleAddOriginToGraph = () => {
    if (!originResult || !onAddToGraph) return;
    const ts = Date.now();
    const rootId = `orig_root_${ts}`;
    const newNodes: GraphNode[] = [
      {
        id: rootId,
        label: originResult.domain,
        type: 'DOMAIN',
        riskLevel: originResult.candidates.some((c) => c.confidence === 'HIGH') ? 'HIGH' : 'LOW',
      },
    ];
    const newEdges: GraphEdge[] = [];
    originResult.edgeIps.slice(0, 3).forEach((ip, idx) => {
      const eId = `orig_edge_${idx}_${ts}`;
      newNodes.push({ id: eId, label: `${ip} (Edge)`, type: 'IP', riskLevel: 'LOW' });
      newEdges.push({ id: `e_orig_edge_${idx}_${ts}`, source: rootId, target: eId, relation: 'CDN_EDGE' });
    });
    originResult.candidates.slice(0, 6).forEach((c, idx) => {
      const cId = `orig_cand_${idx}_${ts}`;
      newNodes.push({
        id: cId,
        label: c.ip,
        type: 'IP',
        riskLevel: c.confidence === 'HIGH' ? 'HIGH' : 'MEDIUM',
        notes: `${c.source} · ${c.org || ''}`,
      });
      newEdges.push({ id: `e_orig_cand_${idx}_${ts}`, source: rootId, target: cId, relation: 'CANDIDATE_ORIGIN' });
    });
    onAddToGraph(newNodes, newEdges);
    setOriginAddedToGraph(true);
  };

  const handleAddDossierToGraph = () => {
    if (!dossierResult || !onAddToGraph) return;
    const ts = Date.now();
    const rootId = `dos_root_${ts}`;
    const newNodes: GraphNode[] = [
      {
        id: rootId,
        label: dossierResult.wikipedia.title || dossierResult.github.name || dossierResult.query,
        type: 'TARGET',
        riskLevel: 'LOW',
      },
    ];
    const newEdges: GraphEdge[] = [];
    if (dossierResult.domainRdap?.domain) {
      const dId = `dos_dom_${ts}`;
      newNodes.push({
        id: dId,
        label: dossierResult.domainRdap.domain,
        type: 'DOMAIN',
        riskLevel: 'LOW',
        notes: dossierResult.domainRdap.registrar,
      });
      newEdges.push({ id: `e_dos_dom_${ts}`, source: rootId, target: dId, relation: 'PRIMARY_DOMAIN' });
    }
    if (dossierResult.github.found && dossierResult.github.login) {
      const gId = `dos_gh_${ts}`;
      newNodes.push({
        id: gId,
        label: `github/${dossierResult.github.login}`,
        type: 'HANDLE',
        riskLevel: 'LOW',
      });
      newEdges.push({ id: `e_dos_gh_${ts}`, source: rootId, target: gId, relation: 'GITHUB_ORG' });
    }
    onAddToGraph(newNodes, newEdges);
    setDossierAddedToGraph(true);
  };

  const handleAddCtToGraph = () => {
    if (!ctResult || !onAddToGraph) return;
    const ts = Date.now();
    const rootId = `ct_root_${ts}`;
    const newNodes: GraphNode[] = [
      { id: rootId, label: ctResult.domain, type: 'DOMAIN', riskLevel: ctResult.sensitiveHosts.length > 0 ? 'MEDIUM' : 'LOW' },
    ];
    const newEdges: GraphEdge[] = [];
    ctResult.sensitiveHosts.slice(0, 8).forEach((s, idx) => {
      const id = `ct_sub_${idx}_${ts}`;
      newNodes.push({ id, label: s.hostname, type: 'DOMAIN', riskLevel: 'MEDIUM', notes: s.tag });
      newEdges.push({ id: `e_ct_${idx}_${ts}`, source: rootId, target: id, relation: `CT_${s.tag.toUpperCase()}` });
    });
    onAddToGraph(newNodes, newEdges);
    setCtAddedToGraph(true);
  };

  const handleAddBgpToGraph = () => {
    if (!bgpResult || !onAddToGraph) return;
    const ts = Date.now();
    const rootId = `bgp_asn_${ts}`;
    const newNodes: GraphNode[] = [
      { id: rootId, label: `${bgpResult.asn} (${bgpResult.holder.slice(0, 24)})`, type: 'SERVICE', riskLevel: 'LOW' },
    ];
    const newEdges: GraphEdge[] = [];
    if (bgpResult.resolvedIp) {
      const ipId = `bgp_ip_${ts}`;
      newNodes.push({ id: ipId, label: bgpResult.resolvedIp, type: 'IP', riskLevel: 'LOW' });
      newEdges.push({ id: `e_bgp_ip_${ts}`, source: ipId, target: rootId, relation: 'ANNOUNCED_BY' });
    }
    bgpResult.neighbours.slice(0, 6).forEach((n, idx) => {
      const nId = `bgp_peer_${idx}_${ts}`;
      newNodes.push({ id: nId, label: n.asn, type: 'SERVICE', riskLevel: 'LOW', notes: n.type });
      newEdges.push({ id: `e_bgp_p_${idx}_${ts}`, source: rootId, target: nId, relation: `BGP_${n.type.toUpperCase()}` });
    });
    onAddToGraph(newNodes, newEdges);
    setBgpAddedToGraph(true);
  };

  const handleAddTxToGraph = () => {
    if (!txResult || !onAddToGraph) return;
    const ts = Date.now();
    const newNodes: GraphNode[] = [];
    const newEdges: GraphEdge[] = [];
    if (txResult.ethTx) {
      const fromId = `tx_from_${ts}`;
      const toId = `tx_to_${ts}`;
      newNodes.push({ id: fromId, label: txResult.ethTx.from.slice(0, 14) + '...', type: 'WALLET', riskLevel: 'LOW', notes: txResult.ethTx.from });
      if (txResult.ethTx.to) {
        newNodes.push({ id: toId, label: txResult.ethTx.to.slice(0, 14) + '...', type: 'WALLET', riskLevel: 'LOW', notes: txResult.ethTx.to });
        newEdges.push({ id: `e_eth_${ts}`, source: fromId, target: toId, relation: `${txResult.ethTx.valueEth} ETH` });
      }
    } else if (txResult.ensProfile?.address) {
      const ensId = `ens_dom_${ts}`;
      const addrId = `ens_addr_${ts}`;
      newNodes.push({ id: ensId, label: txResult.ensProfile.name, type: 'DOMAIN', riskLevel: 'LOW' });
      newNodes.push({ id: addrId, label: txResult.ensProfile.address, type: 'WALLET', riskLevel: 'LOW' });
      newEdges.push({ id: `e_ens_${ts}`, source: ensId, target: addrId, relation: 'ENS_RESOLVES_TO' });
    } else if (txResult.btcTx) {
      const txId = `btc_tx_${ts}`;
      newNodes.push({ id: txId, label: `TX ${txResult.btcTx.txid.slice(0, 12)}...`, type: 'TARGET', riskLevel: 'LOW' });
      txResult.btcTx.outputs.slice(0, 5).forEach((o, idx) => {
        const oId = `btc_out_${idx}_${ts}`;
        newNodes.push({ id: oId, label: o.address.slice(0, 14) + '...', type: 'WALLET', riskLevel: 'LOW', notes: `${o.valueBtc} BTC` });
        newEdges.push({ id: `e_btc_${idx}_${ts}`, source: txId, target: oId, relation: `${o.valueBtc} BTC` });
      });
    }
    if (newNodes.length > 0) {
      onAddToGraph(newNodes, newEdges);
      setTxAddedToGraph(true);
    }
  };

  const TABS: Array<{ id: PowerLabTab; labelAr: string; labelEn: string; icon: React.FC<{ className?: string }> }> = [
    { id: 'jsminer', labelAr: 'منقّب JS والأسرار', labelEn: 'JS & Secrets Miner', icon: FileCode2 },
    { id: 'exposed', labelAr: 'كشف المسارات الحساسة', labelEn: 'Exposed Paths Audit', icon: FolderSearch },
    { id: 'ct', labelAr: 'شهادات CT التاريخية', labelEn: 'CT Timeline & Hosts', icon: History },
    { id: 'emailauth', labelAr: 'أمان البريد و DNSSEC', labelEn: 'DKIM · MTA-STS · DNSSEC', icon: MailCheck },
    { id: 'cloud', labelAr: 'السحابة و SPF والاستحواذ', labelEn: 'Cloud, SPF & Takeover', icon: Cloud },
    { id: 'origin', labelAr: 'صيد الخادم الأصلي', labelEn: 'Origin-IP Hunter', icon: Crosshair },
    { id: 'bgp', labelAr: 'خريطة BGP و IXPs', labelEn: 'BGP & PeeringDB', icon: Network },
    { id: 'supply', labelAr: 'سلسلة التوريد (npm/PyPI)', labelEn: 'Supply Chain Audit', icon: PackageCheck },
    { id: 'tx', labelAr: 'معاملات البلوكتشين و ENS', labelEn: 'BTC/ETH TX & ENS', icon: Coins },
    { id: 'dossier', labelAr: 'ملف الكيان المفتوح', labelEn: 'Entity Public Dossier', icon: Building2 },
  ];

  return (
    <div dir={isAr ? 'rtl' : 'ltr'} className="h-full overflow-y-auto p-4 sm:p-6 space-y-5 bg-slate-950">
      {/* Header & Sub-Tab Switcher */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800/80">
        <div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2">
            <Sparkles className="w-5 h-5 text-accent-400" />
            <span>{isAr ? 'مختبر التحري المتقدم (Power Recon Lab)' : 'Power Recon & Investigation Lab'}</span>
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            {isAr
              ? '10 محركات تحري فورية مجانية بالكامل: تنقيب JS والأسرار، كشف الملفات الحساسة، الخط الزمني لشهادات CT، تدقيق DKIM/MTA-STS/DNSSEC، السحابة و Takeover، صيد الخادم الأصلي، خريطة BGP/PeeringDB، سلسلة التوريد، معاملات البلوكتشين و ENS، وملف الكيان.'
              : '10 live zero-key OSINT engines: JS/secrets mining, exposed path probing, CT certificate timelines, deep DKIM/MTA-STS/DNSSEC auditing, cloud takeover, origin-IP hunting, BGP/PeeringDB topology, OSV supply-chain auditing, BTC/ETH TX & ENS tracing, and public dossiers.'}
          </p>
        </div>
      </div>

      {/* Horizontal Tool Selector Tabs */}
      <div className="flex items-center gap-1.5 overflow-x-auto pb-1">
        {TABS.map((tab) => {
          const Icon = tab.icon;
          const active = activeSubTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveSubTab(tab.id)}
              className={`h-9 px-3 rounded-lg border text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                active
                  ? 'bg-accent-500/15 border-accent-500/50 text-accent-300'
                  : 'bg-slate-900/70 border-slate-800 text-slate-400 hover:text-slate-100 hover:border-slate-700'
              }`}
            >
              <Icon className="w-3.5 h-3.5 shrink-0" />
              <span>{isAr ? tab.labelAr : tab.labelEn}</span>
            </button>
          );
        })}
      </div>

      {/* ============================================================
          TAB 1: JS, API & SECRETS MINER
      ============================================================ */}
      {activeSubTab === 'jsminer' && (
        <div className="space-y-4">
          <form onSubmit={(e) => runJsMiner(e)} className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-3">
            <div className="flex flex-col sm:flex-row gap-2">
              <div className="relative flex-1">
                <FileCode2 className="w-4 h-4 text-slate-500 absolute top-1/2 -translate-y-1/2 start-3" />
                <input
                  type="text"
                  dir="ltr"
                  value={jsInput}
                  onChange={(e) => setJsInput(e.target.value)}
                  placeholder="https://example.com"
                  className="w-full h-10 ps-9 pe-3 rounded-lg bg-slate-950 border border-slate-800 focus:border-accent-500 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-600"
                />
              </div>
              <button
                type="submit"
                disabled={jsLoading || !jsInput.trim()}
                className="h-10 px-4 rounded-lg bg-accent-500 hover:bg-accent-400 disabled:opacity-50 text-[var(--ui-accent-fg)] text-xs font-semibold inline-flex items-center justify-center gap-2 cursor-pointer shrink-0"
              >
                {jsLoading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Search className="w-3.5 h-3.5" />}
                <span>{isAr ? 'تنقيب JS والأسرار' : 'Mine JS & APIs'}</span>
              </button>
            </div>

            <div className="flex items-center flex-wrap gap-1.5 text-[11px]">
              <span className="text-slate-500">{isAr ? 'تجربة سريعة:' : 'Quick test:'}</span>
              {['https://github.com', 'https://news.ycombinator.com', 'https://example.com'].map((sample) => (
                <button
                  key={sample}
                  type="button"
                  onClick={() => runJsMiner(undefined, sample)}
                  className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 hover:border-accent-500/40 text-slate-300 font-mono text-[10px] cursor-pointer"
                >
                  {sample}
                </button>
              ))}
            </div>
          </form>

          {jsError && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{jsError}</span>
            </div>
          )}

          {jsResult && (
            <div className="space-y-4">
              {/* Summary strip */}
              <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5">
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">{isAr ? 'حزم JS مفحوصة' : 'JS Bundles'}</div>
                  <div className="text-lg font-bold font-mono text-slate-100 mt-0.5">{jsResult.scriptsScanned}</div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">{isAr ? 'مسارات API / GraphQL' : 'API / GraphQL'}</div>
                  <div className="text-lg font-bold font-mono text-cyan-300 mt-0.5">
                    {jsResult.apiEndpoints.length + jsResult.graphqlEndpoints.length}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">{isAr ? 'أصول السحابة' : 'Cloud Assets'}</div>
                  <div className="text-lg font-bold font-mono text-amber-300 mt-0.5">{jsResult.cloudAssets.length}</div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">{isAr ? 'أسرار / خرائط كود' : 'Secrets / Maps'}</div>
                  <div className="text-lg font-bold font-mono text-rose-300 mt-0.5">
                    {jsResult.potentialSecrets.length} / {jsResult.exposedSourceMaps.length}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3 flex flex-col justify-between">
                  <div className="text-[11px] text-slate-400">{isAr ? 'مستوى الخطر' : 'Risk Score'}</div>
                  <div className="flex items-center gap-2 mt-0.5">
                    <span className={`px-2 py-0.5 rounded border text-[11px] font-mono font-bold ${getRiskBadgeClass(jsResult.riskLevel)}`}>
                      {jsResult.riskLevel} ({jsResult.riskScore})
                    </span>
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {onAddToGraph && (
                  <button
                    type="button"
                    onClick={handleAddJsToGraph}
                    className="h-8 px-3 rounded-lg border border-slate-800 bg-slate-900 hover:border-accent-500/40 text-xs text-slate-200 inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Network className="w-3.5 h-3.5 text-accent-400" />
                    <span>{jsAddedToGraph ? (isAr ? 'تمت الإضافة للشبكة' : 'Added to Graph') : (isAr ? 'إضافة الأصول للشبكة' : 'Add to Graph')}</span>
                  </button>
                )}
                {onLaunchAiPrompt && (
                  <button
                    type="button"
                    onClick={() =>
                      onLaunchAiPrompt(
                        isAr
                          ? `استخدم js_endpoint_miner لفحص ${jsResult.targetUrl} وتقييم مسارات الـ API والأصول السحابية وأي تسريبات أو Source Maps مكشوفة مع التوصيات الدفاعية.`
                          : `Use js_endpoint_miner on ${jsResult.targetUrl} to evaluate discovered API routes, cloud storage links, and any exposed source maps or secrets with remediation guidance.`
                      )
                    }
                    className="h-8 px-3 rounded-lg border border-emerald-500/35 bg-emerald-500/10 hover:bg-emerald-500/20 text-xs text-emerald-300 inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Bot className="w-3.5 h-3.5" />
                    <span>{isAr ? 'تحليل أعمق بالمحلل الذكي' : 'Deep Dive in AI Analyst'}</span>
                  </button>
                )}
              </div>

              {/* Potential Secrets */}
              {jsResult.potentialSecrets.length > 0 && (
                <div className="rounded-xl border border-rose-500/35 bg-rose-500/5 p-4 space-y-2">
                  <h3 className="text-xs font-semibold text-rose-300 flex items-center gap-1.5">
                    <KeyRound className="w-4 h-4" />
                    <span>{isAr ? 'مفاتيح أو توكنات محتملة مكشوفة (مقنّعة للأمان)' : 'Potential Exposed Client-Side Secrets (Masked)'}</span>
                  </h3>
                  <div className="space-y-1.5">
                    {jsResult.potentialSecrets.map((s, idx) => (
                      <div key={idx} className="rounded-lg border border-rose-500/25 bg-slate-950/80 px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
                        <div className="flex items-center gap-2 min-w-0">
                          <span className={`px-1.5 py-0.5 rounded border text-[10px] font-mono ${getRiskBadgeClass(s.severity)}`}>
                            {s.severity}
                          </span>
                          <span className="font-semibold text-slate-100">{s.kind}</span>
                          <code className="font-mono text-rose-300 bg-rose-950/50 px-1.5 py-0.5 rounded" dir="ltr">
                            {s.maskedPreview}
                          </code>
                        </div>
                        <span className="text-[10px] font-mono text-slate-400 truncate max-w-xs" dir="ltr">
                          {s.sourceUrl}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Exposed Source Maps */}
              {jsResult.exposedSourceMaps.length > 0 && (
                <div className="rounded-xl border border-orange-500/35 bg-orange-500/5 p-4 space-y-2">
                  <h3 className="text-xs font-semibold text-orange-300 flex items-center gap-1.5">
                    <ShieldAlert className="w-4 h-4" />
                    <span>{isAr ? 'خرائط الشيفرة المصدرية المكشوفة (.js.map)' : 'Verified Exposed Source Maps (.js.map)'}</span>
                  </h3>
                  <div className="space-y-1">
                    {jsResult.exposedSourceMaps.map((m) => (
                      <div key={m} className="flex items-center justify-between gap-2 text-xs font-mono bg-slate-950/70 px-2.5 py-1.5 rounded border border-slate-800">
                        <span className="truncate text-orange-200" dir="ltr">{m}</span>
                        {isSafeHttpUrl(m) && (
                          <a href={m} target="_blank" rel="noopener noreferrer" className="text-slate-400 hover:text-accent-400 shrink-0">
                            <ExternalLink className="w-3.5 h-3.5" />
                          </a>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Detailed Columns */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                {/* API & GraphQL Routes */}
                <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 space-y-2.5">
                  <div className="flex items-center justify-between">
                    <h3 className="text-xs font-semibold text-slate-200">
                      {isAr ? `مسارات API و GraphQL المستخرجة (${jsResult.apiEndpoints.length + jsResult.graphqlEndpoints.length})` : `Extracted API & GraphQL Routes (${jsResult.apiEndpoints.length + jsResult.graphqlEndpoints.length})`}
                    </h3>
                    {jsResult.apiEndpoints.length > 0 && (
                      <button
                        type="button"
                        onClick={() => handleCopy('js_apis', [...jsResult.graphqlEndpoints, ...jsResult.apiEndpoints].join('\n'))}
                        className="text-[11px] text-slate-400 hover:text-accent-400 inline-flex items-center gap-1 cursor-pointer"
                      >
                        {copiedKey === 'js_apis' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                        <span>{isAr ? 'نسخ الكل' : 'Copy All'}</span>
                      </button>
                    )}
                  </div>
                  <div className="max-h-64 overflow-y-auto space-y-1 font-mono text-[11px]" dir="ltr">
                    {jsResult.graphqlEndpoints.map((g) => (
                      <div key={g} className="px-2.5 py-1 rounded bg-purple-500/10 border border-purple-500/25 text-purple-200 truncate">
                        [GraphQL] {g}
                      </div>
                    ))}
                    {jsResult.apiEndpoints.length === 0 && jsResult.graphqlEndpoints.length === 0 ? (
                      <div className="text-slate-500 py-4 text-center">{isAr ? 'لا توجد مسارات API واضحة في الحزم المفحوصة.' : 'No explicit API routes found in scanned bundles.'}</div>
                    ) : (
                      jsResult.apiEndpoints.map((ep) => (
                        <div key={ep} className="px-2.5 py-1 rounded bg-slate-950/70 border border-slate-800/80 text-cyan-200 truncate">
                          {ep}
                        </div>
                      ))
                    )}
                  </div>
                </div>

                {/* Cloud Assets, Webhooks & External Domains */}
                <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 space-y-3">
                  <div>
                    <h3 className="text-xs font-semibold text-slate-200 mb-2">
                      {isAr ? `أصول التخزين السحابي والويب هوك (${jsResult.cloudAssets.length + jsResult.webhooksAndIntegrations.length})` : `Cloud Storage & Webhooks (${jsResult.cloudAssets.length + jsResult.webhooksAndIntegrations.length})`}
                    </h3>
                    <div className="max-h-36 overflow-y-auto space-y-1 text-[11px] font-mono" dir="ltr">
                      {jsResult.cloudAssets.map((c, idx) => (
                        <div key={idx} className="px-2.5 py-1 rounded bg-amber-500/10 border border-amber-500/25 text-amber-200 flex items-center justify-between gap-2">
                          <span className="truncate">[{c.provider}] {c.url}</span>
                          {isSafeHttpUrl(c.url) && (
                            <a href={c.url} target="_blank" rel="noopener noreferrer" className="text-amber-300 hover:text-white shrink-0">
                              <ExternalLink className="w-3 h-3" />
                            </a>
                          )}
                        </div>
                      ))}
                      {jsResult.webhooksAndIntegrations.map((w) => (
                        <div key={w} className="px-2.5 py-1 rounded bg-rose-500/10 border border-rose-500/25 text-rose-200 truncate">
                          [Webhook] {w}
                        </div>
                      ))}
                      {jsResult.cloudAssets.length === 0 && jsResult.webhooksAndIntegrations.length === 0 && (
                        <div className="text-slate-500 py-2">{isAr ? 'لم يُرصد S3/Firebase/Webhook مكشوف.' : 'No cloud buckets or webhooks detected.'}</div>
                      )}
                    </div>
                  </div>

                  <div>
                    <h3 className="text-xs font-semibold text-slate-200 mb-1.5">
                      {isAr ? `النطاقات الخارجية المستدعاة (${jsResult.externalDomains.length})` : `External Third-Party Domains (${jsResult.externalDomains.length})`}
                    </h3>
                    <div className="flex flex-wrap gap-1.5 max-h-28 overflow-y-auto" dir="ltr">
                      {jsResult.externalDomains.map((d) => (
                        <span key={d} className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-[10px] font-mono text-slate-300">
                          {d}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* ============================================================
          TAB 2: CLOUD TENANT, SPF TREE & SUBDOMAIN TAKEOVER
      ============================================================ */}
      {activeSubTab === 'cloud' && (
        <div className="space-y-4">
          <form onSubmit={(e) => runCloudRecon(e)} className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-3">
            <div className="flex flex-col sm:flex-row gap-2">
              <div className="relative flex-1">
                <Cloud className="w-4 h-4 text-slate-500 absolute top-1/2 -translate-y-1/2 start-3" />
                <input
                  type="text"
                  dir="ltr"
                  value={cloudInput}
                  onChange={(e) => setCloudInput(e.target.value)}
                  placeholder="example.com"
                  className="w-full h-10 ps-9 pe-3 rounded-lg bg-slate-950 border border-slate-800 focus:border-accent-500 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-600"
                />
              </div>
              <button
                type="submit"
                disabled={cloudLoading || !cloudInput.trim()}
                className="h-10 px-4 rounded-lg bg-accent-500 hover:bg-accent-400 disabled:opacity-50 text-[var(--ui-accent-fg)] text-xs font-semibold inline-flex items-center justify-center gap-2 cursor-pointer shrink-0"
              >
                {cloudLoading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Search className="w-3.5 h-3.5" />}
                <span>{isAr ? 'تدقيق السحابة و SPF' : 'Audit Cloud & SPF'}</span>
              </button>
            </div>
            <div className="flex items-center flex-wrap gap-1.5 text-[11px]">
              <span className="text-slate-500">{isAr ? 'أمثلة:' : 'Samples:'}</span>
              {['microsoft.com', 'github.com', 'cloudflare.com'].map((sample) => (
                <button
                  key={sample}
                  type="button"
                  onClick={() => runCloudRecon(undefined, sample)}
                  className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 hover:border-accent-500/40 text-slate-300 font-mono text-[10px] cursor-pointer"
                >
                  {sample}
                </button>
              ))}
            </div>
          </form>

          {cloudError && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{cloudError}</span>
            </div>
          )}

          {cloudResult && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                {/* Microsoft 365 / Entra Card */}
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-2">
                  <div className="text-xs font-semibold text-slate-200 flex items-center justify-between">
                    <span>Microsoft 365 / Entra ID</span>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-mono border ${
                        cloudResult.microsoft365.usesMicrosoft365
                          ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35'
                          : 'bg-slate-800 text-slate-400 border-slate-700'
                      }`}
                    >
                      {cloudResult.microsoft365.usesMicrosoft365 ? 'ACTIVE' : 'NOT DETECTED'}
                    </span>
                  </div>
                  {cloudResult.microsoft365.usesMicrosoft365 ? (
                    <div className="space-y-1.5 text-[11px]">
                      {cloudResult.microsoft365.tenantId && (
                        <div className="flex items-center justify-between gap-2 bg-slate-950/70 px-2.5 py-1.5 rounded border border-slate-800">
                          <span className="text-slate-400">Tenant ID</span>
                          <button
                            type="button"
                            onClick={() => handleCopy('tenant_id', cloudResult.microsoft365.tenantId || '')}
                            className="font-mono text-cyan-300 hover:underline truncate max-w-[180px] cursor-pointer"
                            dir="ltr"
                          >
                            {copiedKey === 'tenant_id' ? 'Copied!' : cloudResult.microsoft365.tenantId}
                          </button>
                        </div>
                      )}
                      {cloudResult.microsoft365.federationBrandName && (
                        <div className="flex items-center justify-between gap-2 text-slate-300">
                          <span className="text-slate-500">{isAr ? 'العلامة:' : 'Brand:'}</span>
                          <span>{cloudResult.microsoft365.federationBrandName}</span>
                        </div>
                      )}
                      {cloudResult.microsoft365.nameSpaceType && (
                        <div className="flex items-center justify-between gap-2 text-slate-300">
                          <span className="text-slate-500">Namespace:</span>
                          <span className="font-mono">{cloudResult.microsoft365.nameSpaceType}</span>
                        </div>
                      )}
                    </div>
                  ) : (
                    <p className="text-[11px] text-slate-500">
                      {isAr ? 'النطاق لا يستخدم استضافة مصادقة Microsoft Entra ID.' : 'No Microsoft Entra / O365 federation detected.'}
                    </p>
                  )}
                </div>

                {/* Mail & SaaS Attribution */}
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-2">
                  <div className="text-xs font-semibold text-slate-200">
                    {isAr ? 'مزود البريد وإثباتات SaaS' : 'Mail & SaaS TXT Footprint'}
                  </div>
                  <div className="text-xs text-accent-300 font-medium">{cloudResult.mailProvider}</div>
                  <div className="flex flex-wrap gap-1 pt-1">
                    {cloudResult.saasVerifications.length === 0 ? (
                      <span className="text-[11px] text-slate-500">{isAr ? 'لا توجد رموز TXT عامة مرصودة.' : 'No public SaaS TXT verification records.'}</span>
                    ) : (
                      cloudResult.saasVerifications.map((v, idx) => (
                        <span
                          key={idx}
                          title={v.rawToken}
                          className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-[10px] font-mono text-slate-300"
                        >
                          {v.vendor}
                        </span>
                      ))
                    )}
                  </div>
                </div>

                {/* SPF RFC 7208 Counter */}
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-2">
                  <div className="text-xs font-semibold text-slate-200 flex items-center justify-between">
                    <span>{isAr ? 'تدقيق SPF (حد 10 استعلامات)' : 'SPF Audit (RFC 7208)'}</span>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-mono border ${
                        cloudResult.spfAudit.exceedsRfcLimit
                          ? 'bg-rose-500/15 text-rose-300 border-rose-500/40'
                          : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                      }`}
                    >
                      {cloudResult.spfAudit.totalDnsLookups} / 10
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400">
                    {isAr ? 'سياسة الكل:' : 'All Qualifier:'}{' '}
                    <span className="font-mono text-slate-200">{cloudResult.spfAudit.allQualifier || 'None'}</span>
                  </div>
                  {cloudResult.spfAudit.warnings.length > 0 && (
                    <div className="text-[11px] text-amber-300 space-y-0.5">
                      {cloudResult.spfAudit.warnings.map((w, i) => (
                        <div key={i}>• {w}</div>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {onAddToGraph && (
                  <button
                    type="button"
                    onClick={handleAddCloudToGraph}
                    className="h-8 px-3 rounded-lg border border-slate-800 bg-slate-900 hover:border-accent-500/40 text-xs text-slate-200 inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Network className="w-3.5 h-3.5 text-accent-400" />
                    <span>{cloudAddedToGraph ? (isAr ? 'تمت الإضافة للشبكة' : 'Added to Graph') : (isAr ? 'إضافة الأصول للشبكة' : 'Add to Graph')}</span>
                  </button>
                )}
                {onLaunchAiPrompt && (
                  <button
                    type="button"
                    onClick={() =>
                      onLaunchAiPrompt(
                        isAr
                          ? `استخدم cloud_tenant_recon لتدقيق النطاق ${cloudResult.domain} وتلخيص المخاطر السحابية وسلسلة SPF واحتمالية الاستحواذ على النطاقات الفرعية.`
                          : `Use cloud_tenant_recon on ${cloudResult.domain} to summarize M365/SaaS attribution, SPF lookup limits, and any dangling subdomain takeover findings.`
                      )
                    }
                    className="h-8 px-3 rounded-lg border border-emerald-500/35 bg-emerald-500/10 hover:bg-emerald-500/20 text-xs text-emerald-300 inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Bot className="w-3.5 h-3.5" />
                    <span>{isAr ? 'تحليل أعمق بالمحلل الذكي' : 'Deep Dive in AI Analyst'}</span>
                  </button>
                )}
              </div>

              {/* Subdomain Takeover Results */}
              <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 space-y-2.5">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-semibold text-slate-200">
                    {isAr
                      ? `فحص الاستحواذ على النطاقات الفرعية (فُحص ${cloudResult.checkedSubdomainsCount} نطاقاً فرعياً شائعاً)`
                      : `Dangling CNAME & Subdomain Takeover Check (${cloudResult.checkedSubdomainsCount} checked)`}
                  </h3>
                </div>
                {cloudResult.takeoverFindings.length === 0 ? (
                  <div className="text-xs text-emerald-300 flex items-center gap-2 py-2">
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    <span>
                      {isAr
                        ? 'لم يتم رصد سجلات CNAME معلّقة قابلة للاستحواذ ضمن النطاقات الفرعية الشائعة المفحوصة.'
                        : 'No dangling CNAME takeover indicators detected across tested common subdomains.'}
                    </span>
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    {cloudResult.takeoverFindings.map((tk, idx) => (
                      <div key={idx} className="rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
                        <div className="flex items-center gap-2 min-w-0">
                          <span className={`px-1.5 py-0.5 rounded border text-[10px] font-mono ${getRiskBadgeClass(tk.severity)}`}>
                            {tk.severity}
                          </span>
                          <span className="font-mono text-slate-100" dir="ltr">{tk.subdomain}</span>
                          <span className="text-slate-500">→</span>
                          <span className="font-mono text-cyan-300 truncate" dir="ltr">{tk.cname}</span>
                        </div>
                        <div className="text-[11px] font-mono text-slate-400">
                          {tk.provider} {tk.danglingNxdomain ? '· NXDOMAIN' : ''} {tk.claimableBodyMatch ? '· CLAIMABLE' : ''}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* SPF Include Tree */}
              {cloudResult.spfAudit.includeTree.length > 0 && (
                <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 space-y-2">
                  <h3 className="text-xs font-semibold text-slate-200">
                    {isAr ? 'شجرة تفويض البريد (SPF Include Tree)' : 'Recursive SPF Include Tree'}
                  </h3>
                  <div className="space-y-1 font-mono text-[11px]" dir="ltr">
                    {cloudResult.spfAudit.includeTree.map((node, i) => (
                      <div
                        key={i}
                        style={{ paddingLeft: `${Math.min(node.depth, 4) * 14 + 10}px` }}
                        className="py-1.5 pe-2.5 rounded bg-slate-950/70 border border-slate-800/80 flex items-center justify-between gap-2"
                      >
                        <span className="text-slate-200 truncate">
                          {node.depth > 0 ? '↳ ' : ''}{node.domain}
                        </span>
                        <span className="text-slate-500 shrink-0">{node.lookups} lookups</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* ============================================================
          TAB 3: ORIGIN-IP HUNTER (BEHIND CDN / WAF)
      ============================================================ */}
      {activeSubTab === 'origin' && (
        <div className="space-y-4">
          <form onSubmit={(e) => runOriginHunter(e)} className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-3">
            <div className="flex flex-col sm:flex-row gap-2">
              <div className="relative flex-1">
                <Crosshair className="w-4 h-4 text-slate-500 absolute top-1/2 -translate-y-1/2 start-3" />
                <input
                  type="text"
                  dir="ltr"
                  value={originInput}
                  onChange={(e) => setOriginInput(e.target.value)}
                  placeholder="example.com"
                  className="w-full h-10 ps-9 pe-3 rounded-lg bg-slate-950 border border-slate-800 focus:border-accent-500 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-600"
                />
              </div>
              <button
                type="submit"
                disabled={originLoading || !originInput.trim()}
                className="h-10 px-4 rounded-lg bg-accent-500 hover:bg-accent-400 disabled:opacity-50 text-[var(--ui-accent-fg)] text-xs font-semibold inline-flex items-center justify-center gap-2 cursor-pointer shrink-0"
              >
                {originLoading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Crosshair className="w-3.5 h-3.5" />}
                <span>{isAr ? 'صيد الخادم الأصلي' : 'Hunt Origin IP'}</span>
              </button>
            </div>
            <div className="flex items-center flex-wrap gap-1.5 text-[11px]">
              <span className="text-slate-500">{isAr ? 'أمثلة:' : 'Samples:'}</span>
              {['cloudflare.com', 'discord.com', 'github.com'].map((sample) => (
                <button
                  key={sample}
                  type="button"
                  onClick={() => runOriginHunter(undefined, sample)}
                  className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 hover:border-accent-500/40 text-slate-300 font-mono text-[10px] cursor-pointer"
                >
                  {sample}
                </button>
              ))}
            </div>
          </form>

          {originError && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{originError}</span>
            </div>
          )}

          {originResult && (
            <div className="space-y-4">
              <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-xs font-semibold text-slate-100 flex items-center gap-2">
                    <Server className="w-4 h-4 text-accent-400" />
                    <span>{isAr ? originResult.conclusionAr : originResult.conclusionEn}</span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    {originResult.detectedWafCdn.map((cdn) => (
                      <span key={cdn} className="px-2 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/35 text-cyan-300 text-[10px] font-mono">
                        {cdn}
                      </span>
                    ))}
                  </div>
                </div>
                <div className="text-[11px] font-mono text-slate-400 flex flex-wrap gap-x-4 gap-y-1" dir="ltr">
                  <span>Edge IPs: {originResult.edgeIps.join(', ') || 'None'}</span>
                  {originResult.edgeTitle && <span>Edge Title: "{originResult.edgeTitle}"</span>}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {onAddToGraph && (
                  <button
                    type="button"
                    onClick={handleAddOriginToGraph}
                    className="h-8 px-3 rounded-lg border border-slate-800 bg-slate-900 hover:border-accent-500/40 text-xs text-slate-200 inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Network className="w-3.5 h-3.5 text-accent-400" />
                    <span>{originAddedToGraph ? (isAr ? 'تمت الإضافة للشبكة' : 'Added to Graph') : (isAr ? 'إضافة للشبكة' : 'Add to Graph')}</span>
                  </button>
                )}
              </div>

              {originResult.candidates.length > 0 && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {originResult.candidates.map((c) => (
                    <div key={c.ip} className="rounded-xl border border-slate-800 bg-slate-900/40 p-3.5 space-y-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-sm font-bold text-slate-100" dir="ltr">{c.ip}</span>
                        <span
                          className={`px-2 py-0.5 rounded border text-[10px] font-mono font-semibold ${
                            c.confidence === 'HIGH'
                              ? 'bg-rose-500/15 text-rose-300 border-rose-500/40'
                              : c.confidence === 'MEDIUM'
                              ? 'bg-amber-500/15 text-amber-300 border-amber-500/40'
                              : 'bg-slate-800 text-slate-300 border-slate-700'
                          }`}
                        >
                          {c.confidence}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-400 space-y-0.5">
                        <div><span className="text-slate-500">{isAr ? 'المصدر:' : 'Source:'}</span> <span className="font-mono text-cyan-300">{c.source}</span></div>
                        {c.org && <div><span className="text-slate-500">{isAr ? 'المالك:' : 'Org:'}</span> {c.org} ({c.asn} · {c.country})</div>}
                        {c.httpTitle && (
                          <div className="truncate">
                            <span className="text-slate-500">HTTP ({c.httpStatus}):</span> {c.httpTitle}
                            {c.matchesEdgeTitle && (
                              <span className="ms-1.5 text-rose-300 font-semibold">
                                [{isAr ? 'تطابق عنوان الصفحة!' : 'Title Match!'}]
                              </span>
                            )}
                          </div>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* ============================================================
          TAB 4: PACKAGE SUPPLY CHAIN & OSV CVE AUDITOR
      ============================================================ */}
      {activeSubTab === 'supply' && (
        <div className="space-y-4">
          <form onSubmit={(e) => runPackageAudit(e)} className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-300">
                {isAr
                  ? 'أدخل اسم حزمة أو الصق محتوى package.json / requirements.txt (حتى 10 حزم دفعة واحدة):'
                  : 'Enter package name or paste package.json / requirements.txt (up to 10 packages):'}
              </span>
              <div className="inline-flex items-center gap-1 bg-slate-950 border border-slate-800 rounded-lg p-0.5">
                {(['auto', 'npm', 'PyPI'] as const).map((eco) => (
                  <button
                    key={eco}
                    type="button"
                    onClick={() => setPkgEcosystem(eco)}
                    className={`h-6 px-2.5 rounded-md text-[11px] font-mono cursor-pointer transition-colors ${
                      pkgEcosystem === eco ? 'bg-accent-500/20 text-accent-300 font-semibold' : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {eco}
                  </button>
                ))}
              </div>
            </div>

            <textarea
              dir="ltr"
              rows={3}
              value={pkgInput}
              onChange={(e) => setPkgInput(e.target.value)}
              placeholder={'npm:lodash@4.17.20\npypi:requests==2.25.0\nOR paste package.json / requirements.txt'}
              className="w-full p-3 rounded-lg bg-slate-950 border border-slate-800 focus:border-accent-500 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-600"
            />

            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center flex-wrap gap-1.5 text-[11px]">
                <span className="text-slate-500">{isAr ? 'أمثلة:' : 'Samples:'}</span>
                <button
                  type="button"
                  onClick={() => runPackageAudit(undefined, 'npm:lodash@4.17.20', 'npm')}
                  className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 hover:border-accent-500/40 text-slate-300 font-mono text-[10px] cursor-pointer"
                >
                  lodash@4.17.20
                </button>
                <button
                  type="button"
                  onClick={() => runPackageAudit(undefined, 'pypi:urllib3==1.26.4', 'PyPI')}
                  className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 hover:border-accent-500/40 text-slate-300 font-mono text-[10px] cursor-pointer"
                >
                  urllib3==1.26.4
                </button>
                <button
                  type="button"
                  onClick={() => runPackageAudit(undefined, 'express\naxios\njsonwebtoken', 'npm')}
                  className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 hover:border-accent-500/40 text-slate-300 font-mono text-[10px] cursor-pointer"
                >
                  express + axios + jwt
                </button>
              </div>

              <button
                type="submit"
                disabled={pkgLoading || !pkgInput.trim()}
                className="h-9 px-4 rounded-lg bg-accent-500 hover:bg-accent-400 disabled:opacity-50 text-[var(--ui-accent-fg)] text-xs font-semibold inline-flex items-center gap-2 cursor-pointer"
              >
                {pkgLoading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Bug className="w-3.5 h-3.5" />}
                <span>{isAr ? 'فحص الثغرات وسلسلة التوريد' : 'Audit Supply Chain'}</span>
              </button>
            </div>
          </form>

          {pkgError && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{pkgError}</span>
            </div>
          )}

          {pkgResult && (
            <div className="space-y-3">
              <div className="text-xs text-slate-400 flex items-center justify-between">
                <span>
                  {isAr
                    ? `تم فحص ${pkgResult.totalAudited} حزمة · حزم تحتوي على ثغرات OSV: ${pkgResult.vulnerablePackagesCount}`
                    : `Audited ${pkgResult.totalAudited} package(s) · Vulnerable in OSV.dev: ${pkgResult.vulnerablePackagesCount}`}
                </span>
                <span className="font-mono text-[11px]">{pkgResult.durationMs}ms</span>
              </div>

              <div className="space-y-3">
                {pkgResult.packages.map((pkg, idx) => (
                  <div key={`${pkg.ecosystem}_${pkg.name}_${idx}`} className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-[10px] font-mono text-cyan-300">
                          {pkg.ecosystem}
                        </span>
                        <span className="font-mono text-sm font-bold text-slate-100" dir="ltr">
                          {pkg.name}
                          {pkg.versionQueried ? `@${pkg.versionQueried}` : ''}
                        </span>
                        {pkg.latestVersion && (
                          <span className="text-[11px] font-mono text-slate-400" dir="ltr">
                            (latest: {pkg.latestVersion})
                          </span>
                        )}
                      </div>
                      <span className={`px-2 py-0.5 rounded border text-[10px] font-mono font-bold ${getRiskBadgeClass(pkg.riskLevel)}`}>
                        {pkg.riskLevel}
                      </span>
                    </div>

                    {pkg.description && <p className="text-xs text-slate-400">{pkg.description}</p>}

                    {pkg.riskSignals.length > 0 && (
                      <div className="flex flex-wrap gap-1.5">
                        {pkg.riskSignals.map((sig, i) => (
                          <span key={i} className="px-2 py-0.5 rounded bg-amber-500/10 border border-amber-500/30 text-amber-200 text-[11px]">
                            {sig}
                          </span>
                        ))}
                      </div>
                    )}

                    {pkg.vulnerabilities.length > 0 && (
                      <div className="space-y-1.5 pt-1">
                        <div className="text-[11px] font-semibold text-rose-300">
                          {isAr ? `الثغرات المعروفة (${pkg.vulnerabilities.length}):` : `Known OSV Advisories (${pkg.vulnerabilities.length}):`}
                        </div>
                        {pkg.vulnerabilities.map((v) => (
                          <div key={v.id} className="rounded-lg border border-rose-500/25 bg-slate-950/70 px-3 py-2 text-xs space-y-1">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono font-bold text-rose-300" dir="ltr">{v.id}</span>
                              {v.fixedIn && (
                                <span className="text-[10px] font-mono text-emerald-300" dir="ltr">
                                  Fixed in: {v.fixedIn}
                                </span>
                              )}
                            </div>
                            <div className="text-slate-300 text-[11px]">{v.summary}</div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* ============================================================
          TAB 5: ENTITY PUBLIC DOSSIER
      ============================================================ */}
      {activeSubTab === 'dossier' && (
        <div className="space-y-4">
          <form onSubmit={(e) => runEntityDossier(e)} className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-3">
            <div className="flex flex-col sm:flex-row gap-2">
              <div className="relative flex-1">
                <Building2 className="w-4 h-4 text-slate-500 absolute top-1/2 -translate-y-1/2 start-3" />
                <input
                  type="text"
                  value={dossierInput}
                  onChange={(e) => setDossierInput(e.target.value)}
                  placeholder={isAr ? 'اسم شركة أو مشروع أو نطاق (مثال: cloudflare أو openai.com)' : 'Company, project, or domain (e.g., cloudflare, openai.com)'}
                  className="w-full h-10 ps-9 pe-3 rounded-lg bg-slate-950 border border-slate-800 focus:border-accent-500 focus:outline-none text-xs text-slate-100 placeholder:text-slate-600"
                />
              </div>
              <button
                type="submit"
                disabled={dossierLoading || !dossierInput.trim()}
                className="h-10 px-4 rounded-lg bg-accent-500 hover:bg-accent-400 disabled:opacity-50 text-[var(--ui-accent-fg)] text-xs font-semibold inline-flex items-center justify-center gap-2 cursor-pointer shrink-0"
              >
                {dossierLoading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Search className="w-3.5 h-3.5" />}
                <span>{isAr ? 'تجميع الملف الاستخباري' : 'Build Dossier'}</span>
              </button>
            </div>
            <div className="flex items-center flex-wrap gap-1.5 text-[11px]">
              <span className="text-slate-500">{isAr ? 'أمثلة:' : 'Samples:'}</span>
              {['Cloudflare', 'OpenAI', 'Signal'].map((sample) => (
                <button
                  key={sample}
                  type="button"
                  onClick={() => runEntityDossier(undefined, sample)}
                  className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 hover:border-accent-500/40 text-slate-300 text-[11px] cursor-pointer"
                >
                  {sample}
                </button>
              ))}
            </div>
          </form>

          {dossierError && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{dossierError}</span>
            </div>
          )}

          {dossierResult && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2">
                {onAddToGraph && (
                  <button
                    type="button"
                    onClick={handleAddDossierToGraph}
                    className="h-8 px-3 rounded-lg border border-slate-800 bg-slate-900 hover:border-accent-500/40 text-xs text-slate-200 inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Network className="w-3.5 h-3.5 text-accent-400" />
                    <span>{dossierAddedToGraph ? (isAr ? 'تمت الإضافة للشبكة' : 'Added to Graph') : (isAr ? 'إضافة للشبكة' : 'Add to Graph')}</span>
                  </button>
                )}
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                {/* Wikipedia Profile */}
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                      <Globe className="w-4 h-4 text-accent-400" />
                      <span>{isAr ? 'المعرفة الموسوعية (Wikipedia)' : 'Encyclopedic Summary (Wikipedia)'}</span>
                    </h3>
                    {dossierResult.wikipedia.found && isSafeHttpUrl(dossierResult.wikipedia.articleUrl) && (
                      <a
                        href={dossierResult.wikipedia.articleUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-[11px] text-accent-400 hover:underline inline-flex items-center gap-1"
                      >
                        <span>{isAr ? 'فتح المقال' : 'Article'}</span>
                        <ExternalLink className="w-3 h-3" />
                      </a>
                    )}
                  </div>
                  {dossierResult.wikipedia.found ? (
                    <div className="space-y-1.5">
                      <div className="text-sm font-bold text-slate-100">{dossierResult.wikipedia.title}</div>
                      {dossierResult.wikipedia.description && (
                        <div className="text-[11px] text-cyan-300">{dossierResult.wikipedia.description}</div>
                      )}
                      <p className="text-xs text-slate-300 leading-relaxed">{dossierResult.wikipedia.extract}</p>
                    </div>
                  ) : (
                    <div className="text-xs text-slate-500">{isAr ? 'لا توجد صفحة ويكيبيديا مطابقة مباشرة.' : 'No direct Wikipedia article found.'}</div>
                  )}

                  {dossierResult.domainRdap && (
                    <div className="pt-2 border-t border-slate-800/80 text-[11px] text-slate-400 flex flex-wrap gap-3">
                      <span>RDAP: <strong className="text-slate-200">{dossierResult.domainRdap.domain}</strong></span>
                      {dossierResult.domainRdap.registrar && <span>Registrar: {dossierResult.domainRdap.registrar}</span>}
                      {typeof dossierResult.domainRdap.domainAgeDays === 'number' && (
                        <span>{isAr ? `العمر: ${dossierResult.domainRdap.domainAgeDays} يوماً` : `Age: ${dossierResult.domainRdap.domainAgeDays}d`}</span>
                      )}
                    </div>
                  )}
                </div>

                {/* GitHub Organization */}
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                      <Lock className="w-4 h-4 text-cyan-400" />
                      <span>{isAr ? 'البصمة البرمجية (GitHub)' : 'Open-Source Footprint (GitHub)'}</span>
                    </h3>
                    {dossierResult.github.found && isSafeHttpUrl(dossierResult.github.profileUrl) && (
                      <a
                        href={dossierResult.github.profileUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-[11px] text-cyan-300 hover:underline inline-flex items-center gap-1"
                      >
                        <span>@{dossierResult.github.login}</span>
                        <ExternalLink className="w-3 h-3" />
                      </a>
                    )}
                  </div>
                  {dossierResult.github.found ? (
                    <div className="space-y-2">
                      <div className="text-xs text-slate-300 flex flex-wrap gap-3">
                        <span>{isAr ? 'المستودعات:' : 'Repos:'} <strong className="font-mono text-slate-100">{dossierResult.github.publicRepos}</strong></span>
                        {dossierResult.github.location && <span>{dossierResult.github.location}</span>}
                        {dossierResult.github.verifiedDomain && <span className="font-mono text-emerald-300">{dossierResult.github.verifiedDomain}</span>}
                      </div>
                      <div className="space-y-1">
                        {dossierResult.github.topRepositories.map((r) => (
                          <div key={r.fullName} className="rounded bg-slate-950/70 border border-slate-800/80 px-2.5 py-1.5 flex items-center justify-between gap-2 text-xs">
                            <div className="min-w-0">
                              {isSafeHttpUrl(r.url) ? (
                                <a href={r.url} target="_blank" rel="noopener noreferrer" className="font-mono text-cyan-300 hover:underline truncate block" dir="ltr">
                                  {r.fullName}
                                </a>
                              ) : (
                                <span className="font-mono text-slate-200 truncate block">{r.fullName}</span>
                              )}
                              {r.description && <div className="text-[10px] text-slate-400 truncate">{r.description}</div>}
                            </div>
                            <span className="text-[10px] font-mono text-amber-300 shrink-0">★ {r.stars}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  ) : (
                    <div className="text-xs text-slate-500">{isAr ? 'لم يتم العثور على منظمة أو حساب GitHub مطابق.' : 'No matching GitHub org or account found.'}</div>
                  )}
                </div>
              </div>

              {/* Hacker News Community Discussions */}
              <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 space-y-2">
                <h3 className="text-xs font-semibold text-slate-200">
                  {isAr ? `الإشارات التقنية والأمنية في Hacker News (${dossierResult.hackerNewsMentions.length})` : `Hacker News Technical Mentions (${dossierResult.hackerNewsMentions.length})`}
                </h3>
                {dossierResult.hackerNewsMentions.length === 0 ? (
                  <div className="text-xs text-slate-500">{isAr ? 'لا توجد نقاشات حديثة مسجلة.' : 'No recent mentions indexed.'}</div>
                ) : (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                    {dossierResult.hackerNewsMentions.map((hn, i) => (
                      <div key={i} className="rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs space-y-1">
                        {isSafeHttpUrl(hn.url) ? (
                          <a href={hn.url} target="_blank" rel="noopener noreferrer" className="text-slate-100 hover:text-accent-400 font-medium line-clamp-1 block">
                            {hn.title}
                          </a>
                        ) : (
                          <div className="text-slate-100 font-medium line-clamp-1">{hn.title}</div>
                        )}
                        <div className="text-[10px] font-mono text-slate-400 flex items-center gap-3">
                          <span>▲ {hn.points}</span>
                          <span>💬 {hn.commentsCount}</span>
                          <span>@{hn.author}</span>
                          <span>{hn.createdAt?.slice(0, 10)}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* ============================================================
          TAB 6: EXPOSED SENSITIVE PATHS & CONFIG AUDIT
      ============================================================ */}
      {activeSubTab === 'exposed' && (
        <div className="space-y-4">
          <form onSubmit={(e) => runExposedAudit(e)} className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-3">
            <div className="flex flex-col sm:flex-row gap-2">
              <div className="relative flex-1">
                <FolderSearch className="w-4 h-4 text-slate-500 absolute top-1/2 -translate-y-1/2 start-3" />
                <input
                  type="text"
                  dir="ltr"
                  value={expInput}
                  onChange={(e) => setExpInput(e.target.value)}
                  placeholder="https://example.com"
                  className="w-full h-10 ps-9 pe-3 rounded-lg bg-slate-950 border border-slate-800 focus:border-accent-500 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-600"
                />
              </div>
              <button
                type="submit"
                disabled={expLoading || !expInput.trim()}
                className="h-10 px-4 rounded-lg bg-accent-500 hover:bg-accent-400 disabled:opacity-50 text-[var(--ui-accent-fg)] text-xs font-semibold inline-flex items-center justify-center gap-2 cursor-pointer shrink-0"
              >
                {expLoading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Search className="w-3.5 h-3.5" />}
                <span>{isAr ? 'فحص المسارات الحساسة' : 'Probe Sensitive Paths'}</span>
              </button>
            </div>
            <div className="flex items-center flex-wrap gap-1.5 text-[11px]">
              <span className="text-slate-500">{isAr ? 'أمثلة:' : 'Samples:'}</span>
              {['https://github.com', 'https://cloudflare.com', 'https://wordpress.org'].map((sample) => (
                <button
                  key={sample}
                  type="button"
                  onClick={() => runExposedAudit(undefined, sample)}
                  className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 hover:border-accent-500/40 text-slate-300 font-mono text-[11px] cursor-pointer"
                >
                  {sample}
                </button>
              ))}
            </div>
          </form>

          {expError && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{expError}</span>
            </div>
          )}

          {expResult && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">{isAr ? 'المسارات المفحوصة' : 'Paths Probed'}</div>
                  <div className="text-lg font-bold font-mono text-slate-100 mt-0.5">{expResult.probedCount}</div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">{isAr ? 'مكشوف فعلياً' : 'Verified Exposed'}</div>
                  <div className="text-lg font-bold font-mono text-amber-300 mt-0.5">{expResult.exposedCount}</div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">{isAr ? 'خطورة عالية/حرجة' : 'Critical / High'}</div>
                  <div className="text-lg font-bold font-mono text-rose-400 mt-0.5">{expResult.criticalCount}</div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">{isAr ? 'تقييم المخاطر' : 'Risk Score'}</div>
                  <div className="mt-1">
                    <span className={`px-2 py-0.5 rounded border text-xs font-mono font-bold ${getRiskBadgeClass(expResult.riskLevel)}`}>
                      {expResult.riskLevel} ({expResult.riskScore}/100)
                    </span>
                  </div>
                </div>
              </div>

              <div className="space-y-2">
                {expResult.findings.map((item) => (
                  <div
                    key={item.path}
                    className={`rounded-xl border p-3 text-xs space-y-1.5 ${
                      item.verifiedExposure
                        ? 'border-amber-500/35 bg-amber-500/5'
                        : 'border-slate-800/80 bg-slate-900/30 opacity-75'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        {item.verifiedExposure ? (
                          <CheckCircle2 className="w-4 h-4 text-amber-400 shrink-0" />
                        ) : (
                          <span className="w-2 h-2 rounded-full bg-slate-600 shrink-0" />
                        )}
                        <span className="font-mono font-bold text-slate-100" dir="ltr">{item.path}</span>
                        <span className="text-slate-400">{isAr ? item.titleAr : item.titleEn}</span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-950 border border-slate-800 text-slate-300">
                          HTTP {item.status || 'ERR'}
                        </span>
                        <span className={`px-2 py-0.5 rounded border text-[10px] font-mono ${getRiskBadgeClass(item.verifiedExposure ? item.severity : 'LOW')}`}>
                          {item.verifiedExposure ? item.severity : isAr ? 'محمي / غير مكشوف' : 'SAFE'}
                        </span>
                      </div>
                    </div>
                    {item.verifiedExposure && item.evidenceSnippet && (
                      <pre className="mt-1 p-2 rounded bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto whitespace-pre-wrap" dir="ltr">
                        {item.evidenceSnippet}
                      </pre>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* ============================================================
          TAB 7: CERTIFICATE TRANSPARENCY TIMELINE
      ============================================================ */}
      {activeSubTab === 'ct' && (
        <div className="space-y-4">
          <form onSubmit={(e) => runCtTimeline(e)} className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-3">
            <div className="flex flex-col sm:flex-row gap-2">
              <div className="relative flex-1">
                <History className="w-4 h-4 text-slate-500 absolute top-1/2 -translate-y-1/2 start-3" />
                <input
                  type="text"
                  dir="ltr"
                  value={ctInput}
                  onChange={(e) => setCtInput(e.target.value)}
                  placeholder="example.com"
                  className="w-full h-10 ps-9 pe-3 rounded-lg bg-slate-950 border border-slate-800 focus:border-accent-500 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-600"
                />
              </div>
              <button
                type="submit"
                disabled={ctLoading || !ctInput.trim()}
                className="h-10 px-4 rounded-lg bg-accent-500 hover:bg-accent-400 disabled:opacity-50 text-[var(--ui-accent-fg)] text-xs font-semibold inline-flex items-center justify-center gap-2 cursor-pointer shrink-0"
              >
                {ctLoading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Search className="w-3.5 h-3.5" />}
                <span>{isAr ? 'تحليل أرشيف الشهادات' : 'Analyze CT Logs'}</span>
              </button>
            </div>
            <div className="flex items-center flex-wrap gap-1.5 text-[11px]">
              <span className="text-slate-500">{isAr ? 'أمثلة:' : 'Samples:'}</span>
              {['github.com', 'cloudflare.com', 'stripe.com'].map((sample) => (
                <button
                  key={sample}
                  type="button"
                  onClick={() => runCtTimeline(undefined, sample)}
                  className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 hover:border-accent-500/40 text-slate-300 font-mono text-[11px] cursor-pointer"
                >
                  {sample}
                </button>
              ))}
            </div>
          </form>

          {ctError && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{ctError}</span>
            </div>
          )}

          {ctResult && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs text-slate-400">
                  {isAr ? 'المصدر:' : 'Source:'} <span className="font-mono text-cyan-300">{ctResult.source}</span> · {ctResult.earliestCertDate || '—'} → {ctResult.latestCertDate || '—'}
                </div>
                {onAddToGraph && (
                  <button
                    type="button"
                    onClick={handleAddCtToGraph}
                    className="h-8 px-3 rounded-lg border border-slate-800 bg-slate-900 hover:border-accent-500/40 text-xs text-slate-200 inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Network className="w-3.5 h-3.5 text-accent-400" />
                    <span>{ctAddedToGraph ? (isAr ? 'تمت الإضافة للشبكة' : 'Added to Graph') : (isAr ? 'إضافة للشبكة' : 'Add to Graph')}</span>
                  </button>
                )}
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">{isAr ? 'الشهادات المفحوصة' : 'Certs Sampled'}</div>
                  <div className="text-lg font-bold font-mono text-slate-100 mt-0.5">{ctResult.totalCertificatesSampled}</div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">{isAr ? 'النطاقات الفرعية' : 'Unique Subdomains'}</div>
                  <div className="text-lg font-bold font-mono text-cyan-300 mt-0.5">{ctResult.uniqueSubdomainsCount}</div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">{isAr ? 'شهادات Wildcard' : 'Wildcard Certs'}</div>
                  <div className="text-lg font-bold font-mono text-slate-100 mt-0.5">{ctResult.wildcardCount}</div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">{isAr ? 'نطاقات حساسة مرصودة' : 'Sensitive Hosts'}</div>
                  <div className="text-lg font-bold font-mono text-amber-300 mt-0.5">{ctResult.sensitiveHosts.length}</div>
                </div>
              </div>

              {ctResult.sensitiveHosts.length > 0 && (
                <div className="rounded-xl border border-amber-500/30 bg-amber-500/5 p-4 space-y-2">
                  <h3 className="text-xs font-semibold text-amber-300">
                    {isAr ? 'النطاقات الفرعية عالية القيمة (Admin / Dev / Staging / VPN)' : 'High-Signal Sensitive Subdomains'}
                  </h3>
                  <div className="flex flex-wrap gap-1.5">
                    {ctResult.sensitiveHosts.map((s) => (
                      <span key={s.hostname} className="px-2 py-1 rounded bg-slate-950 border border-amber-500/30 text-[11px] font-mono text-slate-200" dir="ltr">
                        <span className="text-amber-300 me-1.5">[{s.tag}]</span>
                        {s.hostname}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 space-y-2">
                  <h3 className="text-xs font-semibold text-slate-200">{isAr ? 'جهات الإصدار (CAs)' : 'Certificate Authorities'}</h3>
                  <div className="space-y-1.5">
                    {ctResult.issuers.map((ca) => (
                      <div key={ca.name} className="flex items-center justify-between text-xs bg-slate-950/70 border border-slate-800/80 rounded px-2.5 py-1.5">
                        <span className="text-slate-200 truncate">{ca.name}</span>
                        <span className="font-mono text-accent-400 font-bold">{ca.count}</span>
                      </div>
                    ))}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 space-y-2">
                  <h3 className="text-xs font-semibold text-slate-200">{isAr ? 'الخط الزمني السنوي للإصدار' : 'Annual Issuance Timeline'}</h3>
                  <div className="flex flex-wrap gap-2">
                    {ctResult.yearlyIssuance.map((y) => (
                      <div key={y.year} className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-800 text-xs font-mono">
                        <span className="text-slate-400">{y.year}: </span>
                        <span className="text-cyan-300 font-bold">{y.count}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* ============================================================
          TAB 8: DEEP EMAIL AUTH, DKIM, MTA-STS, BIMI, CAA & DNSSEC
      ============================================================ */}
      {activeSubTab === 'emailauth' && (
        <div className="space-y-4">
          <form onSubmit={(e) => runEmailAuthAudit(e)} className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-3">
            <div className="flex flex-col sm:flex-row gap-2">
              <div className="relative flex-1">
                <MailCheck className="w-4 h-4 text-slate-500 absolute top-1/2 -translate-y-1/2 start-3" />
                <input
                  type="text"
                  dir="ltr"
                  value={emAuthInput}
                  onChange={(e) => setEmAuthInput(e.target.value)}
                  placeholder="google.com"
                  className="w-full h-10 ps-9 pe-3 rounded-lg bg-slate-950 border border-slate-800 focus:border-accent-500 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-600"
                />
              </div>
              <button
                type="submit"
                disabled={emAuthLoading || !emAuthInput.trim()}
                className="h-10 px-4 rounded-lg bg-accent-500 hover:bg-accent-400 disabled:opacity-50 text-[var(--ui-accent-fg)] text-xs font-semibold inline-flex items-center justify-center gap-2 cursor-pointer shrink-0"
              >
                {emAuthLoading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <ShieldCheck className="w-3.5 h-3.5" />}
                <span>{isAr ? 'تدقيق البريد و DNSSEC' : 'Audit Email & DNSSEC'}</span>
              </button>
            </div>
            <div className="flex items-center flex-wrap gap-1.5 text-[11px]">
              <span className="text-slate-500">{isAr ? 'أمثلة:' : 'Samples:'}</span>
              {['google.com', 'cloudflare.com', 'github.com'].map((sample) => (
                <button
                  key={sample}
                  type="button"
                  onClick={() => runEmailAuthAudit(undefined, sample)}
                  className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 hover:border-accent-500/40 text-slate-300 font-mono text-[11px] cursor-pointer"
                >
                  {sample}
                </button>
              ))}
            </div>
          </form>

          {emAuthError && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{emAuthError}</span>
            </div>
          )}

          {emAuthResult && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">{isAr ? 'الدرجة الإجمالية' : 'Posture Grade'}</div>
                  <div className="text-xl font-black font-mono text-accent-400 mt-0.5">{emAuthResult.grade} ({emAuthResult.score})</div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">DMARC</div>
                  <div className="text-sm font-bold font-mono text-slate-100 mt-1">{emAuthResult.dmarc.policy || 'MISSING'}</div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">DKIM ({emAuthResult.dkim.probedSelectorsCount})</div>
                  <div className="text-sm font-bold font-mono text-cyan-300 mt-1">{emAuthResult.dkim.foundSelectors.length} {isAr ? 'محددات' : 'found'}</div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">MTA-STS</div>
                  <div className="text-sm font-bold font-mono text-slate-100 mt-1">{emAuthResult.mtaSts.mode || (emAuthResult.mtaSts.dnsPresent ? 'DNS ONLY' : 'MISSING')}</div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">DNSSEC</div>
                  <div className={`text-sm font-bold font-mono mt-1 ${emAuthResult.dnssec.signed ? 'text-emerald-300' : 'text-amber-300'}`}>
                    {emAuthResult.dnssec.signed ? `SIGNED (${emAuthResult.dnssec.dsCount} DS)` : 'UNSIGNED'}
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 space-y-2 text-xs">
                  <h3 className="font-semibold text-slate-200">{isAr ? 'محددات DKIM المكتشفة' : 'Discovered DKIM Selectors'}</h3>
                  {emAuthResult.dkim.foundSelectors.length === 0 ? (
                    <div className="text-slate-500">{isAr ? 'لم يتم رصد محددات DKIM قياسية.' : 'No standard DKIM selectors resolved.'}</div>
                  ) : (
                    emAuthResult.dkim.foundSelectors.map((sel) => (
                      <div key={sel.selector} className="rounded bg-slate-950 border border-slate-800 p-2 font-mono text-[11px]" dir="ltr">
                        <span className="text-emerald-300 font-bold">{sel.selector}._domainkey</span>
                        <span className="text-slate-500 mx-1.5">[{sel.recordType}]</span>
                        <div className="text-slate-400 truncate mt-0.5">{sel.preview}</div>
                      </div>
                    ))
                  )}
                </div>

                <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 space-y-2 text-xs">
                  <h3 className="font-semibold text-slate-200">BIMI · TLS-RPT · CAA</h3>
                  <div className="space-y-1.5 font-mono text-[11px]" dir="ltr">
                    <div className="p-2 rounded bg-slate-950 border border-slate-800">
                      <span className="text-cyan-300">BIMI: </span>
                      <span className="text-slate-300">{emAuthResult.bimi.present ? emAuthResult.bimi.record : 'Not configured'}</span>
                    </div>
                    <div className="p-2 rounded bg-slate-950 border border-slate-800">
                      <span className="text-cyan-300">TLS-RPT: </span>
                      <span className="text-slate-300">{emAuthResult.tlsRpt.present ? emAuthResult.tlsRpt.record : 'Not configured'}</span>
                    </div>
                    <div className="p-2 rounded bg-slate-950 border border-slate-800">
                      <span className="text-cyan-300">CAA ({emAuthResult.caa.records.length}): </span>
                      <span className="text-slate-300">
                        {emAuthResult.caa.records.length > 0
                          ? emAuthResult.caa.records.map((c) => `${c.tag}=${c.value}`).join(' · ')
                          : 'Unrestricted'}
                      </span>
                    </div>
                  </div>
                </div>
              </div>

              {(isAr ? emAuthResult.recommendationsAr : emAuthResult.recommendationsEn).length > 0 && (
                <div className="rounded-xl border border-amber-500/30 bg-amber-500/5 p-4 space-y-1.5">
                  <h3 className="text-xs font-semibold text-amber-300">{isAr ? 'التوصيات الأمنية' : 'Recommendations'}</h3>
                  <ul className="list-disc list-inside text-xs text-slate-200 space-y-1">
                    {(isAr ? emAuthResult.recommendationsAr : emAuthResult.recommendationsEn).map((r, i) => (
                      <li key={i}>{r}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* ============================================================
          TAB 9: BGP & PEERINGDB TOPOLOGY MAPPER
      ============================================================ */}
      {activeSubTab === 'bgp' && (
        <div className="space-y-4">
          <form onSubmit={(e) => runBgpPeering(e)} className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-3">
            <div className="flex flex-col sm:flex-row gap-2">
              <div className="relative flex-1">
                <Network className="w-4 h-4 text-slate-500 absolute top-1/2 -translate-y-1/2 start-3" />
                <input
                  type="text"
                  dir="ltr"
                  value={bgpInput}
                  onChange={(e) => setBgpInput(e.target.value)}
                  placeholder="AS13335, 1.1.1.1, or example.com"
                  className="w-full h-10 ps-9 pe-3 rounded-lg bg-slate-950 border border-slate-800 focus:border-accent-500 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-600"
                />
              </div>
              <button
                type="submit"
                disabled={bgpLoading || !bgpInput.trim()}
                className="h-10 px-4 rounded-lg bg-accent-500 hover:bg-accent-400 disabled:opacity-50 text-[var(--ui-accent-fg)] text-xs font-semibold inline-flex items-center justify-center gap-2 cursor-pointer shrink-0"
              >
                {bgpLoading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Server className="w-3.5 h-3.5" />}
                <span>{isAr ? 'رسم خريطة BGP و PeeringDB' : 'Map BGP & PeeringDB'}</span>
              </button>
            </div>
            <div className="flex items-center flex-wrap gap-1.5 text-[11px]">
              <span className="text-slate-500">{isAr ? 'أمثلة:' : 'Samples:'}</span>
              {['AS13335', 'AS15169', '1.1.1.1'].map((sample) => (
                <button
                  key={sample}
                  type="button"
                  onClick={() => runBgpPeering(undefined, sample)}
                  className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 hover:border-accent-500/40 text-slate-300 font-mono text-[11px] cursor-pointer"
                >
                  {sample}
                </button>
              ))}
            </div>
          </form>

          {bgpError && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{bgpError}</span>
            </div>
          )}

          {bgpResult && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs text-slate-300">
                  <strong className="font-mono text-accent-400">{bgpResult.asn}</strong> · {bgpResult.holder}
                  {bgpResult.peeringDb.networkType && (
                    <span className="ms-2 px-2 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 text-[10px]">
                      {bgpResult.peeringDb.networkType}
                    </span>
                  )}
                </div>
                {onAddToGraph && (
                  <button
                    type="button"
                    onClick={handleAddBgpToGraph}
                    className="h-8 px-3 rounded-lg border border-slate-800 bg-slate-900 hover:border-accent-500/40 text-xs text-slate-200 inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Network className="w-3.5 h-3.5 text-accent-400" />
                    <span>{bgpAddedToGraph ? (isAr ? 'تمت الإضافة للشبكة' : 'Added to Graph') : (isAr ? 'إضافة للشبكة' : 'Add to Graph')}</span>
                  </button>
                )}
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">{isAr ? 'السوابق المعلنة' : 'Announced Prefixes'}</div>
                  <div className="text-lg font-bold font-mono text-slate-100 mt-0.5">{bgpResult.announcedPrefixesCount}</div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">{isAr ? 'جيران BGP' : 'BGP Neighbors'}</div>
                  <div className="text-lg font-bold font-mono text-cyan-300 mt-0.5">{bgpResult.upstreamsAndPeersCount}</div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">{isAr ? 'نقاط التبادل IXPs' : 'Connected IXPs'}</div>
                  <div className="text-lg font-bold font-mono text-emerald-300 mt-0.5">{bgpResult.peeringDb.ixpCount}</div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                  <div className="text-[11px] text-slate-400">{isAr ? 'مراكز التواجد' : 'Peering Facilities'}</div>
                  <div className="text-lg font-bold font-mono text-slate-100 mt-0.5">{bgpResult.peeringDb.facilitiesCount}</div>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 space-y-2 text-xs">
                  <h3 className="font-semibold text-slate-200">{isAr ? 'نقاط تبادل الإنترنت (PeeringDB IXPs)' : 'Internet Exchange Points (IXPs)'}</h3>
                  {bgpResult.peeringDb.ixps.length === 0 ? (
                    <div className="text-slate-500">{isAr ? 'لا توجد عضويات IXP معلنة في PeeringDB.' : 'No IXP memberships listed.'}</div>
                  ) : (
                    <div className="space-y-1 max-h-56 overflow-y-auto">
                      {bgpResult.peeringDb.ixps.map((ix, i) => (
                        <div key={i} className="flex items-center justify-between bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 font-mono text-[11px]" dir="ltr">
                          <span className="text-slate-200 truncate">{ix.name}</span>
                          {ix.speedMbps && <span className="text-emerald-300 shrink-0">{(ix.speedMbps / 1000).toFixed(0)} Gbps</span>}
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 space-y-2 text-xs">
                  <h3 className="font-semibold text-slate-200">{isAr ? 'نطاقات IPv4 المعلنة وجهات الإساءة' : 'Announced IPv4 Prefixes & Abuse'}</h3>
                  {bgpResult.abuseContacts.length > 0 && (
                    <div className="text-[11px] font-mono text-amber-300" dir="ltr">
                      Abuse: {bgpResult.abuseContacts.join(', ')}
                    </div>
                  )}
                  <div className="flex flex-wrap gap-1.5 max-h-48 overflow-y-auto" dir="ltr">
                    {bgpResult.ipv4Prefixes.map((p) => (
                      <span key={p} className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-300">
                        {p}
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* ============================================================
          TAB 10: BLOCKCHAIN TX & ENS (.ETH) INSPECTOR
      ============================================================ */}
      {activeSubTab === 'tx' && (
        <div className="space-y-4">
          <form onSubmit={(e) => runBlockchainTx(e)} className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-3">
            <div className="flex flex-col sm:flex-row gap-2">
              <div className="relative flex-1">
                <Coins className="w-4 h-4 text-slate-500 absolute top-1/2 -translate-y-1/2 start-3" />
                <input
                  type="text"
                  dir="ltr"
                  value={txInput}
                  onChange={(e) => setTxInput(e.target.value)}
                  placeholder="vitalik.eth, 64-hex BTC TXID, or 0x64-hex ETH TX"
                  className="w-full h-10 ps-9 pe-3 rounded-lg bg-slate-950 border border-slate-800 focus:border-accent-500 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-600"
                />
              </div>
              <button
                type="submit"
                disabled={txLoading || !txInput.trim()}
                className="h-10 px-4 rounded-lg bg-accent-500 hover:bg-accent-400 disabled:opacity-50 text-[var(--ui-accent-fg)] text-xs font-semibold inline-flex items-center justify-center gap-2 cursor-pointer shrink-0"
              >
                {txLoading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Search className="w-3.5 h-3.5" />}
                <span>{isAr ? 'تحليل المعاملة / ENS' : 'Inspect On-Chain'}</span>
              </button>
            </div>
            <div className="flex items-center flex-wrap gap-1.5 text-[11px]">
              <span className="text-slate-500">{isAr ? 'أمثلة:' : 'Samples:'}</span>
              <button
                type="button"
                onClick={() => runBlockchainTx(undefined, 'vitalik.eth')}
                className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 hover:border-accent-500/40 text-slate-300 font-mono text-[11px] cursor-pointer"
              >
                vitalik.eth (ENS)
              </button>
              <button
                type="button"
                onClick={() =>
                  runBlockchainTx(undefined, 'f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16')
                }
                className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 hover:border-accent-500/40 text-slate-300 font-mono text-[11px] cursor-pointer"
              >
                Historic BTC TX
              </button>
            </div>
          </form>

          {txError && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{txError}</span>
            </div>
          )}

          {txResult && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs font-mono text-cyan-300">
                  {txResult.network} · {txResult.mode}
                </div>
                <div className="flex items-center gap-2">
                  {onAddToGraph && (
                    <button
                      type="button"
                      onClick={handleAddTxToGraph}
                      className="h-8 px-3 rounded-lg border border-slate-800 bg-slate-900 hover:border-accent-500/40 text-xs text-slate-200 inline-flex items-center gap-1.5 cursor-pointer"
                    >
                      <Network className="w-3.5 h-3.5 text-accent-400" />
                      <span>{txAddedToGraph ? (isAr ? 'تمت الإضافة للشبكة' : 'Added to Graph') : (isAr ? 'إضافة للشبكة' : 'Add to Graph')}</span>
                    </button>
                  )}
                  {isSafeHttpUrl(txResult.explorerUrl) && (
                    <a
                      href={txResult.explorerUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="h-8 px-3 rounded-lg border border-slate-800 bg-slate-900 hover:border-accent-500/40 text-xs text-accent-400 inline-flex items-center gap-1.5"
                    >
                      <span>{isAr ? 'فتح في المستكشف' : 'Explorer'}</span>
                      <ExternalLink className="w-3.5 h-3.5" />
                    </a>
                  )}
                </div>
              </div>

              {txResult.ensProfile && (
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-2 text-xs">
                  <div className="text-sm font-bold text-slate-100 font-mono">{txResult.ensProfile.name}</div>
                  <div className="font-mono text-cyan-300 break-all" dir="ltr">
                    Address: {txResult.ensProfile.address || 'Unresolved'}
                  </div>
                  <div className="flex flex-wrap gap-4 text-slate-300 font-mono">
                    {txResult.ensProfile.balanceEth !== undefined && <span>Balance: {txResult.ensProfile.balanceEth} ETH</span>}
                    {txResult.ensProfile.txCount !== undefined && <span>Transactions: {txResult.ensProfile.txCount}</span>}
                    {txResult.ensProfile.isContract !== undefined && (
                      <span>Type: {txResult.ensProfile.isContract ? 'Smart Contract' : 'EOA Wallet'}</span>
                    )}
                  </div>
                </div>
              )}

              {txResult.btcTx && (
                <div className="space-y-3">
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                    <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                      <div className="text-[11px] text-slate-400">{isAr ? 'الحالة' : 'Status'}</div>
                      <div className="text-sm font-bold font-mono text-emerald-300 mt-0.5">
                        {txResult.btcTx.confirmed ? `CONFIRMED (#${txResult.btcTx.blockHeight})` : 'MEMPOOL'}
                      </div>
                    </div>
                    <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                      <div className="text-[11px] text-slate-400">{isAr ? 'إجمالي المخرجات' : 'Total Output'}</div>
                      <div className="text-sm font-bold font-mono text-slate-100 mt-0.5">{txResult.btcTx.totalOutputBtc} BTC</div>
                    </div>
                    <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                      <div className="text-[11px] text-slate-400">{isAr ? 'الرسوم' : 'Fee'}</div>
                      <div className="text-sm font-bold font-mono text-amber-300 mt-0.5">{txResult.btcTx.feeSats} sats</div>
                    </div>
                    <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                      <div className="text-[11px] text-slate-400">{isAr ? 'المدخلات / المخرجات' : 'In / Out'}</div>
                      <div className="text-sm font-bold font-mono text-cyan-300 mt-0.5">
                        {txResult.btcTx.inputsCount} → {txResult.btcTx.outputsCount}
                      </div>
                    </div>
                  </div>
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 text-xs">
                    <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-3 space-y-1.5">
                      <div className="font-semibold text-slate-200">{isAr ? 'المدخلات (Inputs)' : 'Inputs'}</div>
                      {txResult.btcTx.inputs.map((inp, idx) => (
                        <div key={idx} className="flex justify-between font-mono text-[11px] bg-slate-950 border border-slate-800 rounded px-2 py-1" dir="ltr">
                          <span className="truncate text-slate-300">{inp.address}</span>
                          <span className="text-cyan-300 shrink-0 ms-2">{inp.valueBtc} BTC</span>
                        </div>
                      ))}
                    </div>
                    <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-3 space-y-1.5">
                      <div className="font-semibold text-slate-200">{isAr ? 'المخرجات (Outputs)' : 'Outputs'}</div>
                      {txResult.btcTx.outputs.map((out, idx) => (
                        <div key={idx} className="flex justify-between font-mono text-[11px] bg-slate-950 border border-slate-800 rounded px-2 py-1" dir="ltr">
                          <span className="truncate text-slate-300">{out.address}</span>
                          <span className="text-emerald-300 shrink-0 ms-2">{out.valueBtc} BTC</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}

              {txResult.ethTx && (
                <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-2 text-xs font-mono" dir="ltr">
                  <div className="flex flex-wrap gap-4">
                    <span className="text-emerald-300 font-bold">Status: {txResult.ethTx.status}</span>
                    {txResult.ethTx.blockNumber && <span>Block: #{txResult.ethTx.blockNumber}</span>}
                    <span>Value: {txResult.ethTx.valueEth} ETH</span>
                    {txResult.ethTx.feeEth !== undefined && <span>Fee: {txResult.ethTx.feeEth} ETH</span>}
                  </div>
                  <div className="text-slate-300 break-all">From: {txResult.ethTx.from}</div>
                  <div className="text-slate-300 break-all">To: {txResult.ethTx.to || 'Contract Creation'}</div>
                  {txResult.ethTx.methodName && <div className="text-cyan-300">Method: {txResult.ethTx.methodName}</div>}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
