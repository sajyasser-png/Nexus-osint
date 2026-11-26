import React, { useState, useRef, useEffect, useMemo, useCallback } from 'react';
import {
  Bot,
  Send,
  Square,
  User,
  Sparkles,
  RefreshCw,
  Globe,
  ExternalLink,
  Clock,
  RotateCcw,
  Brain,
  Terminal,
  BookOpen,
  Search,
  CheckCircle2,
  XCircle,
  ChevronDown,
  ChevronUp,
  ChevronLeft,
  ChevronRight,
  SlidersHorizontal,
  ShieldCheck,
  Wand2,
  PenLine,
  X,
  Power,
  Paperclip,
  FileText,
  Image as ImageIcon,
  Film,
  Music,
  FileArchive,
  Network,
  Mail,
  EyeOff,
  Eye,
  AlertTriangle,
  HardDrive,
  Laptop,
  ShieldAlert,
  Check,
  Ban,
  Zap,
  Radar,
  ClipboardCheck,
  Link2,
  Users,
  Fingerprint,
  History,
  Trash2,
  Plus,
  MessageSquare,
  Play,
  FileCode2,
  Cloud,
  PackageCheck,
} from 'lucide-react';
import {
  genai,
  AgentToolId,
  AgentThinkingLevel,
  GroundingData,
} from '../services/geminiService';
import type {
  UploadedArtifactManifest,
  LocalPermissionRequest,
  LocalRuntimeStatus,
  InvestigationLogEntry,
  ChatSessionRecord,
  ChatMessageRecord,
  LastWorkspaceActivity,
} from '../types/osint';
import {
  OSINT_PROMPT_CATALOG,
  PROMPT_CATEGORIES,
  PromptCategoryId,
  detectInputIntents,
} from '../services/osintPromptEngine';
import { ActionToolbar } from './ActionToolbar';
import { ConfirmDialogModal } from './ConfirmDialogModal';

interface ToolExecutionTrace {
  id: string;
  name: string;
  args: Record<string, any>;
  status: 'running' | 'done' | 'error';
  summary?: string;
  output?: Record<string, any>;
  durationMs?: number;
}

interface MessagePermissionItem extends LocalPermissionRequest {
  status: 'pending' | 'approved' | 'denied' | 'timeout' | 'cancelled';
  busyDecision?: 'approve' | 'deny';
  resolutionReason?: string;
}

interface Message {
  id: string;
  role: 'user' | 'model';
  content: string;
  attachments?: UploadedArtifactManifest[];
  thought?: string;
  tools?: ToolExecutionTrace[];
  permissionRequests?: MessagePermissionItem[];
  grounding?: GroundingData;
  usedModel?: string;
  protocol?: string;
  mode?: string;
  fallbackReason?: string;
  timestamp?: string;
  isStreaming?: boolean;
  wasInterrupted?: boolean;
}

interface AiAnalystChatModuleProps {
  lang: 'ar' | 'en';
  selectedModel?: string;
  keySource?: 'custom' | 'environment' | 'none';
  defaultThinkingLevel?: AgentThinkingLevel;
  onOpenModelSelector?: () => void;
  initialPrompt?: string | null;
  onConsumeInitialPrompt?: () => void;
  isPureChatMode?: boolean;
  onTogglePureChatMode?: () => void;
  localStatus?: LocalRuntimeStatus | null;
  onOpenLocalhostModal?: () => void;
  onRefreshLocalStatus?: () => void;
  onLogOperation?: (entry: Omit<InvestigationLogEntry, 'id' | 'timestamp'>) => void;
  chatSessions?: ChatSessionRecord[];
  activeChatId?: string | null;
  onUpdateChatSessions?: React.Dispatch<React.SetStateAction<ChatSessionRecord[]>>;
  onSelectChatSession?: (chatId: string | null) => void;
  draftInput?: string;
  onChangeDraftInput?: (value: string) => void;
  onDeleteChatSession?: (chatId: string) => void;
  onClearAllChats?: () => void;
  onActivityUpdate?: (activity: LastWorkspaceActivity) => void;
}

const ALL_TOOLS: Array<{
  id: AgentToolId;
  labelAr: string;
  labelEn: string;
  icon: React.FC<{ className?: string }>;
}> = [
  { id: 'thought', labelAr: 'تفكير', labelEn: 'Thought', icon: Brain },
  { id: 'search', labelAr: 'بحث Google', labelEn: 'Search', icon: Search },
  { id: 'fetch', labelAr: 'جلب الويب', labelEn: 'Fetch Web', icon: Globe },
  { id: 'read', labelAr: 'قراءة', labelEn: 'Read', icon: BookOpen },
  { id: 'shell', labelAr: 'Shell & DNS', labelEn: 'Shell & DNS', icon: Terminal },
  { id: 'reflect', labelAr: 'مراجعة ذاتية', labelEn: 'Reflect', icon: ShieldCheck },
  { id: 'local', labelAr: 'صلاحيات الجهاز', labelEn: 'Local Device', icon: HardDrive },
];

const ALL_TOOL_IDS: AgentToolId[] = ALL_TOOLS.map((t) => t.id);

interface QuickActionTemplate {
  id: string;
  labelAr: string;
  labelEn: string;
  descAr: string;
  descEn: string;
  badge: string;
  requiresTarget: boolean;
  targetPlaceholderAr: string;
  targetPlaceholderEn: string;
  defaultSample: string;
  icon: React.FC<{ className?: string }>;
  buildPromptAr: (target: string) => string;
  buildPromptEn: (target: string) => string;
}

const QUICK_ACTIONS_TEMPLATES: QuickActionTemplate[] = [
  {
    id: 'qa_scan_domain',
    labelAr: 'فحص نطاق شامل',
    labelEn: 'Scan Domain',
    descAr: 'DNS + SSL/TLS + RDAP + النطاقات الفرعية',
    descEn: 'DNS + SSL/TLS + RDAP + CT Subdomains',
    badge: 'DNS · SSL',
    requiresTarget: true,
    targetPlaceholderAr: 'example.com',
    targetPlaceholderEn: 'example.com',
    defaultSample: 'example.com',
    icon: Globe,
    buildPromptAr: (t) =>
      `قم بفحص النطاق ${t} باستخدام الأدوات المتاحة (dns_intel و ssl_inspect و rdap_lookup و subdomain_enum)، ثم قدّم ملخصاً أمنياً منظماً يوضح البنية التحتية والمخاطر والتوصيات.`,
    buildPromptEn: (t) =>
      `Run a comprehensive domain scan on ${t} using dns_intel, ssl_inspect, rdap_lookup, and subdomain_enum, then provide a structured security summary with risks and recommendations.`,
  },
  {
    id: 'qa_check_ip',
    labelAr: 'فحص سمعة عنوان IP',
    labelEn: 'Check IP Reputation',
    descAr: 'ASN/BGP + GeoIP + DNSBL + ThreatFox & Tor',
    descEn: 'ASN/BGP + GeoIP + DNSBL + ThreatFox & Tor',
    badge: 'IP · Threat',
    requiresTarget: true,
    targetPlaceholderAr: '1.1.1.1',
    targetPlaceholderEn: '1.1.1.1',
    defaultSample: '1.1.1.1',
    icon: Radar,
    buildPromptAr: (t) =>
      `افحص سمعة عنوان الـ IP التالي: ${t} باستخدام أدوات ip_intel و asn_bgp_intel و threat_feed_ioc للتحقق من الشبكة المنسوب لها (ASN) وقوائم الحظر DNSBL ومؤشرات ThreatFox و Feodo و Tor Exit Nodes.`,
    buildPromptEn: (t) =>
      `Check the reputation of IP ${t} using ip_intel, asn_bgp_intel, and threat_feed_ioc to verify ASN/GeoIP ownership, DNSBL blacklists, and ThreatFox/Feodo/Tor threat feeds.`,
  },
  {
    id: 'qa_format_evidence',
    labelAr: 'تنسيق تقرير أدلة رسمي',
    labelEn: 'Format Evidence Report',
    descAr: 'تحويل نتائج الجلسة لتقرير استخباري منسق مع IOCs',
    descEn: 'Structure session findings into a formal evidence brief',
    badge: 'Report',
    requiresTarget: false,
    targetPlaceholderAr: 'عنوان القضية أو الهدف (اختياري)',
    targetPlaceholderEn: 'Case or target title (optional)',
    defaultSample: '',
    icon: ClipboardCheck,
    buildPromptAr: (t) =>
      `قم بتنسيق كافة نتائج التحقيق والأدلة والمؤشرات المستخلصة في هذه الجلسة${t ? ` بخصوص (${t})` : ''} ضمن **تقرير أدلة استخباري رسمي (Formal Evidence Report)** يحتوي على:\n1. الملخص التنفيذي وتقييم مستوى الخطورة.\n2. جدول المؤشرات والأصول المكتشفة (IPs / النطاقات / الروابط / الهاشات / الحسابات).\n3. التسلسل الزمني والحقائق المُتحقَّق منها.\n4. التوصيات العملية وإجراءات الاحتواء أو المتابعة.`,
    buildPromptEn: (t) =>
      `Format all investigation findings and verified artifacts from this session${t ? ` regarding (${t})` : ''} into a **Formal OSINT Evidence Report** structured into:\n1. Executive Summary & Overall Risk Assessment.\n2. Indicators & Assets Table (IPs, Domains, URLs, Hashes, Handles).\n3. Verified Evidence Findings & Attribution.\n4. Actionable Containment & Follow-Up Recommendations.`,
  },
  {
    id: 'qa_trace_url',
    labelAr: 'فحص رابط مشبوه والترويسات',
    labelEn: 'Trace Suspicious URL',
    descAr: 'ترويسات الأمان + WAF + بصمة Shodan Favicon',
    descEn: 'Security headers + WAF + Shodan Favicon hash',
    badge: 'URL · WAF',
    requiresTarget: true,
    targetPlaceholderAr: 'https://example.com',
    targetPlaceholderEn: 'https://example.com',
    defaultSample: 'https://example.com',
    icon: Link2,
    buildPromptAr: (t) =>
      `افحص الرابط التالي: ${t} عبر أدوات fetch_web و security_headers_audit و surface_fingerprint لتقييم ترويسات الأمان و WAF وبصمة Favicon ومؤشرات التصيّد أو التحويلات الخفية.`,
    buildPromptEn: (t) =>
      `Inspect the URL ${t} using fetch_web, security_headers_audit, and surface_fingerprint to audit HTTP security headers, WAF/CDN, Favicon hash, and phishing/redirect indicators.`,
  },
  {
    id: 'qa_ioc_correlate',
    labelAr: 'استخراج وفحص المؤشرات (IOC)',
    labelEn: 'Extract & Correlate IOCs',
    descAr: 'تحليل السجلات + فك JWT/Base64 + ThreatFox',
    descEn: 'Parse logs + decode JWT/Base64 + ThreatFox',
    badge: 'IOC · Triage',
    requiresTarget: true,
    targetPlaceholderAr: 'ألصق النص أو السجل أو الهاش هنا...',
    targetPlaceholderEn: 'Paste IOC, hash, or log snippet...',
    defaultSample: '<paste IOC or hash here>',
    icon: Fingerprint,
    buildPromptAr: (t) =>
      `استخدم ioc_extract لاستخراج كافة المؤشرات وفك ترميز أي Base64/JWT من البيانات التالية، ثم افحص المؤشرات والهاشات المستخرجة عبر threat_feed_ioc و hash_malware_lookup:\n${t}`,
    buildPromptEn: (t) =>
      `Use ioc_extract to parse all IOCs and decode any Base64/JWT from the input below, then correlate extracted indicators and hashes via threat_feed_ioc and hash_malware_lookup:\n${t}`,
  },
  {
    id: 'qa_email_osint',
    labelAr: 'تحري بريد إلكتروني',
    labelEn: 'Investigate Email OSINT',
    descAr: 'MX + SPF/DMARC + بريد مؤقت + Gravatar',
    descEn: 'MX + SPF/DMARC + Disposable check + Gravatar',
    badge: 'Email · DNS',
    requiresTarget: true,
    targetPlaceholderAr: 'user@example.com',
    targetPlaceholderEn: 'user@example.com',
    defaultSample: 'user@example.com',
    icon: Mail,
    buildPromptAr: (t) =>
      `استخدم email_osint و dns_intel لفحص البريد الإلكتروني ${t} والتحقق من سجلات MX و SPF/DMARC وكشف البريد المؤقت وبصمة Gravatar وعمر النطاق.`,
    buildPromptEn: (t) =>
      `Use email_osint and dns_intel to investigate ${t}, checking MX records, SPF/DMARC enforcement, disposable-domain risk, domain age, and Gravatar linkage.`,
  },
  {
    id: 'qa_account_recon',
    labelAr: 'تتبع حساب رقمي (SOCMINT)',
    labelEn: 'Trace Account Footprint',
    descAr: 'فحص المنصات + مستودعات GitHub',
    descEn: 'Cross-platform handle recon + GitHub',
    badge: 'SOCMINT',
    requiresTarget: true,
    targetPlaceholderAr: '@username',
    targetPlaceholderEn: '@username',
    defaultSample: 'username',
    icon: Users,
    buildPromptAr: (t) =>
      `استخدم username_recon و code_repo_osint لتتبع المعرّف ${t} عبر المنصات الرقمية ومستودعات الكود وبناء ملخص للبصمة الرقمية والروابط المكتشفة.`,
    buildPromptEn: (t) =>
      `Use username_recon and code_repo_osint to correlate handle ${t} across public platforms and repositories, summarizing digital footprint and linked profiles.`,
  },
  {
    id: 'qa_cve_assess',
    labelAr: 'تقييم ثغرة CVE',
    labelEn: 'Assess CVE Vulnerability',
    descAr: 'CVSS + EPSS + قائمة CISA KEV المستغلّة',
    descEn: 'CVSS + EPSS probability + CISA KEV status',
    badge: 'CVE · KEV',
    requiresTarget: true,
    targetPlaceholderAr: 'CVE-2024-3094',
    targetPlaceholderEn: 'CVE-2024-3094',
    defaultSample: 'CVE-2024-3094',
    icon: ShieldAlert,
    buildPromptAr: (t) =>
      `استخدم cve_intel لتحليل ${t} وتحديد درجة الخطورة CVSS واحتمالية الاستغلال EPSS وحالتها في قائمة CISA KEV مع إجراءات المعالجة الموصى بها.`,
    buildPromptEn: (t) =>
      `Use cve_intel to assess ${t}, reporting CVSS severity, FIRST EPSS exploit probability, CISA KEV active exploitation status, and remediation steps.`,
  },
  {
    id: 'qa_js_miner',
    labelAr: 'تنقيب JS و API والأسرار',
    labelEn: 'Mine JS, APIs & Secrets',
    descAr: 'مسارات API/GraphQL + S3/Firebase + .js.map + توكنات',
    descEn: 'API/GraphQL routes + S3/Firebase + .js.map + secrets',
    badge: 'JS · Secrets',
    requiresTarget: true,
    targetPlaceholderAr: 'https://example.com',
    targetPlaceholderEn: 'https://example.com',
    defaultSample: 'https://github.com',
    icon: FileCode2,
    buildPromptAr: (t) =>
      `استخدم js_endpoint_miner لفحص ${t} واستخراج مسارات API/GraphQL وأصول السحابة وخرائط .js.map المكشوفة وأي مفاتيح أو أسرار مسربة في الشيفرة الأمامية.`,
    buildPromptEn: (t) =>
      `Use js_endpoint_miner on ${t} to extract API/GraphQL endpoints, cloud buckets, exposed .js.map source maps, and potential leaked client-side secrets.`,
  },
  {
    id: 'qa_cloud_takeover',
    labelAr: 'تدقيق السحابة و SPF والاستحواذ',
    labelEn: 'Cloud, SPF & Takeover Audit',
    descAr: 'M365 Tenant ID + حد SPF (10) + Dangling CNAME',
    descEn: 'M365 Tenant ID + RFC 7208 SPF + Dangling CNAME',
    badge: 'Cloud · SPF',
    requiresTarget: true,
    targetPlaceholderAr: 'example.com',
    targetPlaceholderEn: 'example.com',
    defaultSample: 'microsoft.com',
    icon: Cloud,
    buildPromptAr: (t) =>
      `استخدم cloud_tenant_recon و origin_ip_hunter لفحص النطاق ${t}: كشف مستأجر Microsoft 365 وتدقيق شجرة SPF وفحص الاستحواذ على النطاقات الفرعية والبحث عن الخادم الأصلي.`,
    buildPromptEn: (t) =>
      `Use cloud_tenant_recon and origin_ip_hunter on ${t} to audit M365 tenant federation, recursive SPF lookup count, dangling CNAME takeovers, and candidate origin IPs.`,
  },
  {
    id: 'qa_supply_chain',
    labelAr: 'فحص سلسلة التوريد (npm/PyPI)',
    labelEn: 'Audit Package Supply Chain',
    descAr: 'ثغرات OSV.dev + سكربتات التثبيت الخطرة',
    descEn: 'OSV.dev CVEs + install script & deprecation risks',
    badge: 'OSV · Pkg',
    requiresTarget: true,
    targetPlaceholderAr: 'npm:lodash@4.17.20 أو package.json',
    targetPlaceholderEn: 'npm:lodash@4.17.20 or package.json',
    defaultSample: 'npm:lodash@4.17.20',
    icon: PackageCheck,
    buildPromptAr: (t) =>
      `استخدم package_supply_chain لفحص الحزم التالية عبر OSV.dev و npm/PyPI وتحديد الثغرات والنسخ المُرقَّعة ومخاطر سكربتات التثبيت:\n${t}`,
    buildPromptEn: (t) =>
      `Use package_supply_chain to audit the following packages against OSV.dev and npm/PyPI for known CVEs, fixed versions, and lifecycle script risks:\n${t}`,
  },
  {
    id: 'qa_exposed_audit',
    labelAr: 'كشف الملفات الحساسة ولوحات الإدارة',
    labelEn: 'Probe Exposed Configs & Paths',
    descAr: '.env + .git/HEAD + OpenAPI + wp-json + Actuator',
    descEn: '.env + .git/HEAD + Swagger + wp-json + Actuator',
    badge: 'Exposure',
    requiresTarget: true,
    targetPlaceholderAr: 'https://example.com',
    targetPlaceholderEn: 'https://example.com',
    defaultSample: 'https://example.com',
    icon: ShieldAlert,
    buildPromptAr: (t) =>
      `استخدم أداة exposed_env_audit لفحص ${t} والكشف الموثّق عن أي ملفات أو مسارات حساسة مكشوفة (.env, .git/HEAD, swagger.json, wp-json, actuator) مع تصفية صفحات الخطأ الوهمية.`,
    buildPromptEn: (t) =>
      `Use exposed_env_audit on ${t} to probe for verified exposed configs (.env, .git/HEAD, OpenAPI/Swagger, wp-json, Actuator) with soft-404 filtering.`,
  },
  {
    id: 'qa_email_auth_deep',
    labelAr: 'تدقيق أمان البريد و DNSSEC',
    labelEn: 'Deep Email Auth & DNSSEC',
    descAr: 'SPF + DMARC + 12 DKIM + MTA-STS + BIMI + CAA + DNSSEC',
    descEn: 'SPF + DMARC + 12 DKIM + MTA-STS + BIMI + CAA + DNSSEC',
    badge: 'DKIM · DNSSEC',
    requiresTarget: true,
    targetPlaceholderAr: 'example.com',
    targetPlaceholderEn: 'example.com',
    defaultSample: 'google.com',
    icon: Mail,
    buildPromptAr: (t) =>
      `استخدم email_auth_deep_audit لفحص النطاق ${t} وتقييم SPF و DMARC و 12 محدد DKIM و MTA-STS و TLS-RPT و BIMI و CAA و DNSSEC مع التوصيات.`,
    buildPromptEn: (t) =>
      `Use email_auth_deep_audit on ${t} to score SPF, DMARC, 12 DKIM selectors, MTA-STS, TLS-RPT, BIMI, CAA, and DNSSEC signing.`,
  },
  {
    id: 'qa_ct_timeline',
    labelAr: 'الخط الزمني لشهادات CT',
    labelEn: 'CT Log Timeline & Subdomains',
    descAr: 'crt.sh/CertSpotter + جهات الإصدار + staging/vpn',
    descEn: 'crt.sh/CertSpotter + CAs + dev/staging/admin hosts',
    badge: 'CT · Certs',
    requiresTarget: true,
    targetPlaceholderAr: 'example.com',
    targetPlaceholderEn: 'example.com',
    defaultSample: 'github.com',
    icon: History,
    buildPromptAr: (t) =>
      `استخدم cert_transparency_timeline لفحص ${t} واستخراج الخط الزمني للشهادات والجهات المصدرة ورصد النطاقات الفرعية الحساسة (staging/admin/vpn/dev).`,
    buildPromptEn: (t) =>
      `Use cert_transparency_timeline on ${t} to inspect historical certificate issuance, CA distribution, wildcards, and sensitive dev/staging/admin subdomains.`,
  },
  {
    id: 'qa_bgp_peering',
    labelAr: 'خريطة الشبكة BGP و PeeringDB',
    labelEn: 'BGP & PeeringDB Topology',
    descAr: 'RIPEstat Prefixes + الجيران + نقاط التبادل IXPs',
    descEn: 'RIPEstat Prefixes + BGP Peers + Connected IXPs',
    badge: 'BGP · IXP',
    requiresTarget: true,
    targetPlaceholderAr: 'AS13335 أو 1.1.1.1 أو example.com',
    targetPlaceholderEn: 'AS13335, IP, or domain',
    defaultSample: 'AS13335',
    icon: Network,
    buildPromptAr: (t) =>
      `استخدم bgp_peering_network_map لتحليل الشبكة ${t} واستخراج السوابق المعلنة IPv4/IPv6 والأقران ومعلومات PeeringDB ونقاط التبادل IXPs.`,
    buildPromptEn: (t) =>
      `Use bgp_peering_network_map on ${t} to map announced IPv4/IPv6 prefixes, BGP neighbors, abuse contacts, PeeringDB policy, and IXP memberships.`,
  },
  {
    id: 'qa_blockchain_tx',
    labelAr: 'محلل معاملات BTC/ETH و ENS',
    labelEn: 'Blockchain TX & ENS Inspector',
    descAr: 'فحص معاملة BTC/ETH حية أو حل نطاق .eth',
    descEn: 'Live BTC/ETH transaction trace or .eth ENS resolution',
    badge: 'TX · ENS',
    requiresTarget: true,
    targetPlaceholderAr: 'vitalik.eth أو TXID أو 0xTX',
    targetPlaceholderEn: 'vitalik.eth, BTC TXID, or 0x ETH TX',
    defaultSample: 'vitalik.eth',
    icon: Zap,
    buildPromptAr: (t) =>
      `استخدم blockchain_tx_explorer لفحص ${t} واستخراج تفاصيل المعاملة الحية (المدخلات والمخرجات والرسوم والحالة) أو حل عنوان ENS والرصيد.`,
    buildPromptEn: (t) =>
      `Use blockchain_tx_explorer to inspect ${t} for live BTC/ETH transaction flows and fees or resolved ENS address and balance.`,
  },
];

function extractTargetHintFromText(text: string): string {
  const trimmed = text.trim();
  if (!trimmed) return '';
  const cveMatch = trimmed.match(/\bCVE-\d{4}-\d{4,}\b/i);
  if (cveMatch) return cveMatch[0].toUpperCase();
  const urlMatch = trimmed.match(/https?:\/\/[^\s"'<>]+/i);
  if (urlMatch) return urlMatch[0];
  const emailMatch = trimmed.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
  if (emailMatch) return emailMatch[0];
  const ipMatch = trimmed.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
  if (ipMatch) return ipMatch[0];
  const domainMatch = trimmed.match(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b/i);
  if (domainMatch) return domainMatch[0];
  if (trimmed.length <= 48 && !trimmed.includes(' ')) return trimmed;
  return '';
}

function isSafeHttpUrl(url: string): boolean {
  return typeof url === 'string' && (url.startsWith('http://') || url.startsWith('https://'));
}

function formatArtifactBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function getArtifactCategoryIcon(category: UploadedArtifactManifest['category']) {
  switch (category) {
    case 'image':
      return ImageIcon;
    case 'video':
      return Film;
    case 'audio':
      return Music;
    case 'packet':
      return Network;
    case 'email':
      return Mail;
    case 'archive_binary':
      return FileArchive;
    default:
      return FileText;
  }
}

export const AiAnalystChatModule: React.FC<AiAnalystChatModuleProps> = ({
  lang,
  selectedModel = 'gemini-4-hydrogen',
  keySource = 'environment',
  defaultThinkingLevel = 'LOW',
  onOpenModelSelector,
  initialPrompt,
  onConsumeInitialPrompt,
  isPureChatMode,
  onTogglePureChatMode,
  localStatus,
  onOpenLocalhostModal,
  onRefreshLocalStatus,
  onLogOperation,
  chatSessions: chatSessionsProp,
  activeChatId: activeChatIdProp,
  onUpdateChatSessions,
  onSelectChatSession,
  draftInput,
  onChangeDraftInput,
  onDeleteChatSession,
  onClearAllChats,
  onActivityUpdate,
}) => {
  const isAr = lang === 'ar';

  const [internalSessions, setInternalSessions] = useState<ChatSessionRecord[]>([]);
  const [internalActiveChatId, setInternalActiveChatId] = useState<string | null>(null);
  const [internalInput, setInternalInput] = useState('');

  const sessions = chatSessionsProp ?? internalSessions;
  const currentChatId = activeChatIdProp !== undefined ? activeChatIdProp : internalActiveChatId;
  const setSessions = onUpdateChatSessions ?? setInternalSessions;
  const setCurrentChatId = onSelectChatSession ?? setInternalActiveChatId;

  const input = draftInput !== undefined ? draftInput : internalInput;
  const setInput = useCallback(
    (valOrFn: string | ((prev: string) => string)) => {
      const next = typeof valOrFn === 'function' ? valOrFn(input) : valOrFn;
      if (onChangeDraftInput) {
        onChangeDraftInput(next);
      } else {
        setInternalInput(next);
      }
    },
    [input, onChangeDraftInput]
  );

  const [messages, setMessages] = useState<Message[]>(() => {
    if (activeChatIdProp && chatSessionsProp) {
      const found = chatSessionsProp.find((s) => s.id === activeChatIdProp);
      if (found) return found.messages as Message[];
    }
    return [];
  });
  const [isStreaming, setIsStreaming] = useState(false);

  // Chat history drawer & confirmation dialogs
  const [showHistoryDrawer, setShowHistoryDrawer] = useState(false);
  const [historySearch, setHistorySearch] = useState('');
  const [confirmAction, setConfirmAction] = useState<{
    kind: 'clear_current' | 'delete_session' | 'clear_all';
    chatId?: string;
    title?: string;
  } | null>(null);

  // Universal file/media/packet upload states
  const [pendingAttachments, setPendingAttachments] = useState<UploadedArtifactManifest[]>([]);
  const [isUploading, setIsUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  // Local fallback pure chat state if parent doesn't supply controlled prop
  const [internalPureChat, setInternalPureChat] = useState(false);
  const pureChat = isPureChatMode ?? internalPureChat;
  const handleTogglePureChat = () => {
    if (onTogglePureChatMode) {
      onTogglePureChatMode();
    } else {
      setInternalPureChat((v) => !v);
    }
    setShowToolsBar(false);
    setShowPromptLibrary(false);
    setShowHistoryDrawer(false);
  };

  // All remote tools enabled by default; 'local' activates automatically when running on verified localhost
  const [enabledTools, setEnabledTools] = useState<AgentToolId[]>([
    'thought',
    'search',
    'fetch',
    'read',
    'shell',
    'reflect',
  ]);
  const userToggledLocalRef = useRef(false);
  const [thinkingLevel, setThinkingLevel] = useState<AgentThinkingLevel>(defaultThinkingLevel);
  const [showToolsBar, setShowToolsBar] = useState(false);
  const [showPromptLibrary, setShowPromptLibrary] = useState(false);
  const [promptCategory, setPromptCategory] = useState<PromptCategoryId>('all');
  const [promptSearch, setPromptSearch] = useState('');
  const [showQuickActions, setShowQuickActions] = useState(false);
  const [quickActionTarget, setQuickActionTarget] = useState('');
  const [expandedTraces, setExpandedTraces] = useState<Record<string, boolean>>({});
  const [expandedToolOutput, setExpandedToolOutput] = useState<Record<string, boolean>>({});

  const chatEndRef = useRef<HTMLDivElement>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const quickActionsRef = useRef<HTMLDivElement>(null);
  const abortRef = useRef<AbortController | null>(null);
  const lastConsumedPromptRef = useRef<string | null>(null);
  const messagesRef = useRef<Message[]>(messages);
  const currentChatIdRef = useRef<string | null>(currentChatId);
  const skipSessionPullRef = useRef(false);
  const lastSyncedKeyRef = useRef<string>('');
  const lastSessionFlushAtRef = useRef<number>(0);

  // Horizontal scrolling for slim context strip
  const stripScrollRef = useRef<HTMLDivElement>(null);
  const [stripHasOverflow, setStripHasOverflow] = useState(false);

  const checkStripOverflow = useCallback(() => {
    const el = stripScrollRef.current;
    if (!el) return;
    setStripHasOverflow(el.scrollWidth - el.clientWidth > 6);
  }, []);

  useEffect(() => {
    checkStripOverflow();
    window.addEventListener('resize', checkStripOverflow);
    const el = stripScrollRef.current;
    const ro = typeof ResizeObserver !== 'undefined' && el ? new ResizeObserver(checkStripOverflow) : null;
    if (ro && el) ro.observe(el);
    return () => {
      window.removeEventListener('resize', checkStripOverflow);
      ro?.disconnect();
    };
  }, [checkStripOverflow, lang, pureChat, messages.length, sessions.length, enabledTools.length, selectedModel]);

  const handleStripWheel = (e: React.WheelEvent<HTMLDivElement>) => {
    const el = stripScrollRef.current;
    if (!el || el.scrollWidth <= el.clientWidth) return;
    if (Math.abs(e.deltaY) > Math.abs(e.deltaX) && e.deltaY !== 0) {
      el.scrollLeft += e.deltaY;
    }
  };

  const scrollStripBy = (direction: 'left' | 'right') => {
    const el = stripScrollRef.current;
    if (!el) return;
    el.scrollBy({ left: direction === 'left' ? -180 : 180, behavior: 'smooth' });
  };

  useEffect(() => {
    messagesRef.current = messages;
  }, [messages]);

  useEffect(() => {
    currentChatIdRef.current = currentChatId;
  }, [currentChatId]);

  // Synchronize messages when activeChatId changes or server snapshot hydrates sessions externally
  useEffect(() => {
    if (isStreaming) return;
    if (skipSessionPullRef.current) {
      skipSessionPullRef.current = false;
      return;
    }
    const found = currentChatId ? sessions.find((s) => s.id === currentChatId) : undefined;
    const syncKey = found
      ? `${found.id}:${found.updatedAt}:${found.messages.length}:${found.wasInterrupted ? 1 : 0}`
      : `none:${currentChatId || 'null'}:${sessions.length}`;
    if (syncKey !== lastSyncedKeyRef.current) {
      lastSyncedKeyRef.current = syncKey;
      const loaded = found ? (found.messages as Message[]) : [];
      messagesRef.current = loaded;
      setMessages(loaded);
    }
  }, [currentChatId, sessions, isStreaming]);

  const persistMessagesToSession = useCallback(
    (
      targetChatId: string,
      nextMessages: Message[],
      opts?: { titleHint?: string; model?: string; wasInterrupted?: boolean; force?: boolean }
    ) => {
      const now = Date.now();
      if (!opts?.force && now - lastSessionFlushAtRef.current < 450) {
        return;
      }
      lastSessionFlushAtRef.current = now;
      skipSessionPullRef.current = true;

      const serializedMessages: ChatMessageRecord[] = nextMessages.map((m) => ({
        id: m.id,
        role: m.role,
        content: m.content,
        attachments: m.attachments,
        thought: m.thought,
        tools: m.tools,
        grounding: m.grounding,
        usedModel: m.usedModel,
        protocol: m.protocol,
        mode: m.mode,
        fallbackReason: m.fallbackReason,
        timestamp: m.timestamp,
        isStreaming: m.isStreaming,
        wasInterrupted: m.wasInterrupted,
      }));

      const firstUserMsg = serializedMessages.find((m) => m.role === 'user')?.content || '';
      const rawTitle = (opts?.titleHint || firstUserMsg || (isAr ? 'محادثة تحليلية' : 'OSINT Session')).trim();
      const computedTitle = rawTitle.length > 64 ? `${rawTitle.slice(0, 61)}...` : rawTitle;
      const updatedIso = new Date().toISOString();

      setSessions((prev) => {
        const existingIdx = prev.findIndex((s) => s.id === targetChatId);
        if (existingIdx >= 0) {
          const existing = prev[existingIdx];
          const updatedSession: ChatSessionRecord = {
            ...existing,
            title: existing.title || computedTitle,
            updatedAt: updatedIso,
            model: opts?.model || existing.model || selectedModel,
            messages: serializedMessages,
            wasInterrupted:
              opts?.wasInterrupted !== undefined
                ? opts.wasInterrupted
                : serializedMessages.some((m) => Boolean(m.wasInterrupted)),
          };
          const rest = prev.filter((_, idx) => idx !== existingIdx);
          return [updatedSession, ...rest];
        }
        const created: ChatSessionRecord = {
          id: targetChatId,
          title: computedTitle,
          createdAt: updatedIso,
          updatedAt: updatedIso,
          model: opts?.model || selectedModel,
          messages: serializedMessages,
          wasInterrupted: Boolean(opts?.wasInterrupted),
        };
        return [created, ...prev];
      });
    },
    [isAr, selectedModel, setSessions]
  );

  useEffect(() => {
    if (!showQuickActions) return;
    const handleOutside = (e: MouseEvent) => {
      const target = e.target as HTMLElement | null;
      if (target?.closest?.('[data-quick-actions-trigger="true"]')) return;
      if (quickActionsRef.current && !quickActionsRef.current.contains(target)) {
        setShowQuickActions(false);
      }
    };
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setShowQuickActions(false);
      }
    };
    document.addEventListener('mousedown', handleOutside);
    window.addEventListener('keydown', handleEsc);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      window.removeEventListener('keydown', handleEsc);
    };
  }, [showQuickActions]);

  const toggleQuickActionsMenu = () => {
    setShowQuickActions((prev) => {
      const next = !prev;
      if (next) {
        const hint = extractTargetHintFromText(input);
        if (hint && !quickActionTarget.trim()) {
          setQuickActionTarget(hint);
        }
      }
      return next;
    });
  };

  const applyQuickActionTemplate = (tpl: QuickActionTemplate, mode: 'auto' | 'prefill') => {
    const resolvedTarget =
      quickActionTarget.trim() || extractTargetHintFromText(input);

    if (mode === 'prefill') {
      const targetVal = resolvedTarget || tpl.defaultSample;
      const promptText = isAr ? tpl.buildPromptAr(targetVal) : tpl.buildPromptEn(targetVal);
      setShowQuickActions(false);
      setInput(promptText);
      setTimeout(() => textareaRef.current?.focus(), 30);
      return;
    }

    // Immediate 1-click run when target is provided or action doesn't require a target
    if (!tpl.requiresTarget || resolvedTarget) {
      const promptText = isAr ? tpl.buildPromptAr(resolvedTarget) : tpl.buildPromptEn(resolvedTarget);
      setShowQuickActions(false);
      if (quickActionTarget.trim()) {
        setQuickActionTarget('');
      }
      void sendMessage(promptText);
      return;
    }

    // No target typed yet for a target-requiring template: insert ready template & focus composer
    const promptText = isAr ? tpl.buildPromptAr(tpl.defaultSample) : tpl.buildPromptEn(tpl.defaultSample);
    setShowQuickActions(false);
    setInput(promptText);
    setTimeout(() => {
      const el = textareaRef.current;
      if (!el) return;
      el.focus();
      const idx = promptText.indexOf(tpl.defaultSample);
      if (idx >= 0) {
        el.setSelectionRange(idx, idx + tpl.defaultSample.length);
      }
    }, 30);
  };

  useEffect(() => {
    genai.configure();
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (!localStatus) return;
    if (localStatus.isLocalhost) {
      if (!userToggledLocalRef.current) {
        setEnabledTools((prev) => (prev.includes('local') ? prev : [...prev, 'local']));
      }
    } else {
      setEnabledTools((prev) => prev.filter((id) => id !== 'local'));
    }
  }, [localStatus]);

  useEffect(() => {
    chatEndRef.current?.scrollIntoView({ behavior: isStreaming ? 'auto' : 'smooth' });
  }, [messages, isStreaming]);

  useEffect(() => {
    const el = textareaRef.current;
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = `${Math.min(el.scrollHeight, 144)}px`;
  }, [input]);

  const isLocalhostActive = Boolean(localStatus?.isLocalhost);

  const toggleTool = (id: AgentToolId) => {
    if (id === 'local') {
      if (!isLocalhostActive) {
        onOpenLocalhostModal?.();
        return;
      }
      userToggledLocalRef.current = true;
    }
    setEnabledTools((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const getAvailableToolIds = (): AgentToolId[] =>
    isLocalhostActive ? [...ALL_TOOL_IDS] : ALL_TOOL_IDS.filter((id) => id !== 'local');

  const toggleAllTools = () => {
    userToggledLocalRef.current = true;
    setEnabledTools((prev) => (prev.length > 0 ? [] : getAvailableToolIds()));
  };

  const isAllDisabled = enabledTools.length === 0;
  const isSearchOnlyMode = enabledTools.length === 1 && enabledTools[0] === 'search';

  const handleStopStream = () => {
    abortRef.current?.abort();
    abortRef.current = null;
    setIsStreaming(false);
    const next = messagesRef.current.map((m) => (m.isStreaming ? { ...m, isStreaming: false } : m));
    messagesRef.current = next;
    setMessages(next);
    if (currentChatIdRef.current) {
      persistMessagesToSession(currentChatIdRef.current, next, { force: true });
    }
    onActivityUpdate?.({
      tab: 'analyst',
      actionAr: 'تم إيقاف البث وحفظ المحادثة',
      actionEn: 'Stream stopped & conversation saved',
      inProgress: false,
      updatedAt: new Date().toISOString(),
    });
  };

  const handleStartNewChat = () => {
    if (isStreaming) {
      handleStopStream();
    }
    lastSyncedKeyRef.current = 'new_chat';
    messagesRef.current = [];
    setMessages([]);
    setInput('');
    setPendingAttachments([]);
    setCurrentChatId(null);
    setShowHistoryDrawer(false);
  };

  const handleSelectSession = (chatId: string) => {
    if (isStreaming) {
      handleStopStream();
    }
    const target = sessions.find((s) => s.id === chatId);
    if (!target) return;
    lastSyncedKeyRef.current = `${target.id}:${target.updatedAt}:${target.messages.length}:${target.wasInterrupted ? 1 : 0}`;
    messagesRef.current = target.messages as Message[];
    setMessages(target.messages as Message[]);
    setCurrentChatId(target.id);
    setShowHistoryDrawer(false);
  };

  const handleDismissInterrupted = (msgId: string) => {
    const next = messagesRef.current.map((m) =>
      m.id === msgId ? { ...m, wasInterrupted: false } : m
    );
    messagesRef.current = next;
    setMessages(next);
    if (currentChatIdRef.current) {
      persistMessagesToSession(currentChatIdRef.current, next, {
        wasInterrupted: false,
        force: true,
      });
    }
  };

  const handleResumeInterrupted = (interruptedMsg: Message) => {
    const idx = messagesRef.current.findIndex((m) => m.id === interruptedMsg.id);
    let lastUserPrompt = '';
    for (let i = idx - 1; i >= 0; i--) {
      if (messagesRef.current[i]?.role === 'user') {
        lastUserPrompt = messagesRef.current[i].content;
        break;
      }
    }
    handleDismissInterrupted(interruptedMsg.id);
    const partialTail = (interruptedMsg.content || '').slice(-220).trim();
    const resumePrompt = isAr
      ? `تم استئناف الجلسة بعد انقطاع غير متوقع للخادم. أكمل الإجابة والتحليل من حيث توقف الرد السابق${
          lastUserPrompt ? ` بخصوص: "${lastUserPrompt.slice(0, 120)}"` : ''
        }${partialTail ? `\nآخر ما ورد قبل الانقطاع:\n"...${partialTail}"` : ''}`
      : `Resuming session after an unexpected server interruption. Continue the previous analysis cleanly from where it stopped${
          lastUserPrompt ? ` regarding: "${lastUserPrompt.slice(0, 120)}"` : ''
        }${partialTail ? `\nLast partial snippet before interruption:\n"...${partialTail}"` : ''}`;
    void sendMessage(resumePrompt);
  };

  const handleFilesSelected = async (fileList: FileList | File[]) => {
    const files = Array.from(fileList);
    if (files.length === 0) return;

    setUploadError(null);
    setIsUploading(true);
    try {
      const uploaded: UploadedArtifactManifest[] = [];
      for (const file of files) {
        if (file.size > 26 * 1024 * 1024) {
          throw new Error(
            isAr
              ? `حجم الملف "${file.name}" يتجاوز الحد الأقصى (26 MB).`
              : `File "${file.name}" exceeds 26 MB limit.`
          );
        }
        const manifest = await genai.uploadArtifact(file);
        uploaded.push(manifest);
      }
      setPendingAttachments((prev) => [...prev, ...uploaded]);
    } catch (err: any) {
      setUploadError(
        err?.message || (isAr ? 'فشل رفع الملف المرفق.' : 'Failed to upload attachment.')
      );
    } finally {
      setIsUploading(false);
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
      textareaRef.current?.focus();
    }
  };

  const removePendingAttachment = (artifactId: string) => {
    setPendingAttachments((prev) => prev.filter((a) => a.artifactId !== artifactId));
  };

  const sendMessage = async (textToSend?: string) => {
    const rawUserMsg = (textToSend ?? input).trim();
    const attachmentsSnapshot = [...pendingAttachments];
    if ((!rawUserMsg && attachmentsSnapshot.length === 0) || isStreaming || isUploading) return;

    const effectivePrompt =
      rawUserMsg ||
      (isAr
        ? 'قم بإجراء تحليل جنائي واستخباري شامل للملفات والحزم المرفقة باستدعاء inspect_uploaded_artifact وأي أدوات مساعدة مناسبة (فحص الهاشات، استخراج IOCs، تدقيق EXIF/GPS أو الترويسات/الحزم) ثم قدّم تقريراً مفصلاً.'
        : 'Perform a comprehensive forensic and OSINT analysis on the attached files/packets by invoking inspect_uploaded_artifact and appropriate follow-up tools (hash lookup, IOC extraction, EXIF/GPS, header/packet inspection).');

    // Ensure an active persistent chat session ID exists
    let targetChatId = currentChatIdRef.current;
    if (!targetChatId) {
      targetChatId = `chat_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
      currentChatIdRef.current = targetChatId;
      setCurrentChatId(targetChatId);
    }

    setInput('');
    setPendingAttachments([]);
    setUploadError(null);
    if (textareaRef.current) {
      textareaRef.current.style.height = 'auto';
    }

    const historySnapshot = messagesRef.current
      .filter((m) => m.content.trim().length > 0)
      .slice(-8)
      .map((m) => ({ role: m.role, content: m.content }));

    const userMsgObj: Message = {
      id: `user_${Date.now()}`,
      role: 'user',
      content: rawUserMsg || (isAr ? 'تحليل تلقائي شامل للمرفقات' : 'Auto forensic analysis of attachments'),
      attachments: attachmentsSnapshot.length > 0 ? attachmentsSnapshot : undefined,
      timestamp: new Date().toISOString(),
    };

    const assistantId = `model_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
    const placeholderAssistant: Message = {
      id: assistantId,
      role: 'model',
      content: '',
      thought: '',
      tools: [],
      usedModel: selectedModel,
      isStreaming: true,
    };

    const initialNext = [
      ...messagesRef.current.map((m) => (m.wasInterrupted ? { ...m, wasInterrupted: false } : m)),
      userMsgObj,
      placeholderAssistant,
    ];
    messagesRef.current = initialNext;
    setMessages(initialNext);
    setIsStreaming(true);

    persistMessagesToSession(targetChatId, initialNext, {
      titleHint: userMsgObj.content,
      model: selectedModel,
      wasInterrupted: false,
      force: true,
    });

    onActivityUpdate?.({
      tab: 'analyst',
      actionAr: 'جاري التحليل مع المحلل الذكي',
      actionEn: 'Streaming AI Analyst investigation',
      target: effectivePrompt.slice(0, 90),
      inProgress: true,
      updatedAt: new Date().toISOString(),
    });

    const controller = new AbortController();
    abortRef.current = controller;

    const patchAssistant = (updater: (msg: Message) => Message, forceSync = false) => {
      const updated = messagesRef.current.map((m) => (m.id === assistantId ? updater(m) : m));
      messagesRef.current = updated;
      setMessages(updated);
      persistMessagesToSession(targetChatId!, updated, {
        force: forceSync,
      });
    };

    try {
      await genai.streamChatMessage(
        {
          message: effectivePrompt,
          history: historySnapshot,
          model: selectedModel,
          enabledTools,
          thinkingLevel,
          attachments: attachmentsSnapshot,
          chatSessionId: targetChatId,
          userMessageId: userMsgObj.id,
          assistantMessageId: assistantId,
          signal: controller.signal,
        },
        {
          onMeta: (meta) => {
            patchAssistant(
              (m) => ({
                ...m,
                usedModel: meta.usedModel,
                protocol: meta.protocol,
                mode: meta.mode,
                fallbackReason: meta.fallbackApplied ? meta.fallbackReason : undefined,
                timestamp: meta.timestamp,
              }),
              true
            );
          },
          onThought: (delta) => {
            patchAssistant((m) => ({
              ...m,
              thought: (m.thought || '') + delta,
            }));
          },
          onText: (delta) => {
            patchAssistant((m) => ({
              ...m,
              content: m.content + delta,
            }));
          },
          onToolStart: (tool) => {
            patchAssistant(
              (m) => ({
                ...m,
                tools: [
                  ...(m.tools || []),
                  {
                    id: tool.id,
                    name: tool.name,
                    args: tool.args,
                    status: 'running',
                  },
                ],
              }),
              true
            );
          },
          onToolResult: (result) => {
            patchAssistant(
              (m) => ({
                ...m,
                tools: (m.tools || []).map((t) =>
                  t.id === result.id
                    ? {
                        ...t,
                        status: result.ok ? 'done' : 'error',
                        summary: result.summary,
                        output: result.output,
                        durationMs: result.durationMs,
                      }
                    : t
                ),
              }),
              true
            );
          },
          onPermissionRequest: (req) => {
            patchAssistant((m) => {
              const existing = m.permissionRequests || [];
              if (existing.some((item) => item.permissionId === req.permissionId)) {
                return m;
              }
              return {
                ...m,
                permissionRequests: [
                  ...existing,
                  {
                    ...req,
                    status: 'pending',
                  },
                ],
              };
            }, true);
          },
          onPermissionResolved: (resolved) => {
            patchAssistant(
              (m) => ({
                ...m,
                permissionRequests: (m.permissionRequests || []).map((item) =>
                  item.permissionId === resolved.permissionId
                    ? {
                        ...item,
                        status: resolved.decision,
                        busyDecision: undefined,
                        resolutionReason: resolved.reason,
                      }
                    : item
                ),
              }),
              true
            );
            onRefreshLocalStatus?.();
          },
          onGrounding: (grounding) => {
            patchAssistant(
              (m) => ({
                ...m,
                grounding,
              }),
              true
            );
          },
          onError: (errMessage) => {
            patchAssistant(
              (m) => ({
                ...m,
                content: m.content ? `${m.content}\n\n[${errMessage}]` : errMessage,
                isStreaming: false,
              }),
              true
            );
          },
          onDone: (done) => {
            patchAssistant(
              (m) => ({
                ...m,
                usedModel: done.usedModel || m.usedModel,
                protocol: done.protocol || m.protocol,
                mode: done.mode || m.mode,
                fallbackReason: done.fallbackApplied ? done.fallbackReason || m.fallbackReason : m.fallbackReason,
                grounding:
                  done.grounding && (done.grounding.sources.length > 0 || done.grounding.searchQueries.length > 0)
                    ? done.grounding
                    : m.grounding,
                timestamp: done.timestamp || m.timestamp,
                isStreaming: false,
                wasInterrupted: false,
              }),
              true
            );
            onActivityUpdate?.({
              tab: 'analyst',
              actionAr: 'اكتملت محادثة المحلل الذكي',
              actionEn: 'Completed AI Analyst response',
              target: effectivePrompt.slice(0, 90),
              inProgress: false,
              updatedAt: new Date().toISOString(),
            });
            onLogOperation?.({
              operationType: 'ai_analyst',
              target: effectivePrompt.slice(0, 110),
              summaryAr: `استعلام عبر ${done.usedModel || selectedModel}${attachmentsSnapshot.length > 0 ? ` · ${attachmentsSnapshot.length} مرفقات` : ''}`,
              summaryEn: `AI Query via ${done.usedModel || selectedModel}${attachmentsSnapshot.length > 0 ? ` · ${attachmentsSnapshot.length} attachments` : ''}`,
              moduleTab: 'analyst',
              riskLevel: 'INFO',
              tags: ['AI', done.usedModel || selectedModel],
            });
          },
        }
      );
    } catch (err: any) {
      if (err?.name !== 'AbortError') {
        patchAssistant(
          (m) => ({
            ...m,
            content:
              m.content ||
              (isAr
                ? `تعذر البث عبر النموذج (${selectedModel}): ${err?.message || 'خطأ في الاتصال'}`
                : `Stream error on (${selectedModel}): ${err?.message || 'Connection error'}`),
            isStreaming: false,
            wasInterrupted: Boolean(m.content || m.thought || (m.tools && m.tools.length > 0)),
          }),
          true
        );
      }
    } finally {
      abortRef.current = null;
      setIsStreaming(false);
      patchAssistant((m) => (m.isStreaming ? { ...m, isStreaming: false } : m), true);
    }
  };

  useEffect(() => {
    if (!initialPrompt || !initialPrompt.trim() || isStreaming) return;
    if (lastConsumedPromptRef.current === initialPrompt) return;
    lastConsumedPromptRef.current = initialPrompt;
    onConsumeInitialPrompt?.();
    sendMessage(initialPrompt);
  }, [initialPrompt, isStreaming]);

  const handleSubmit = (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    sendMessage();
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      sendMessage();
    }
  };

  const handleRespondPermission = async (
    messageId: string,
    permissionId: string,
    decision: 'approve' | 'deny'
  ) => {
    setMessages((prev) =>
      prev.map((m) =>
        m.id === messageId
          ? {
              ...m,
              permissionRequests: (m.permissionRequests || []).map((p) =>
                p.permissionId === permissionId ? { ...p, busyDecision: decision } : p
              ),
            }
          : m
      )
    );

    try {
      await genai.respondLocalPermission(permissionId, decision);
      setMessages((prev) =>
        prev.map((m) =>
          m.id === messageId
            ? {
                ...m,
                permissionRequests: (m.permissionRequests || []).map((p) =>
                  p.permissionId === permissionId && p.status === 'pending'
                    ? {
                        ...p,
                        status: decision === 'approve' ? 'approved' : 'denied',
                        busyDecision: undefined,
                      }
                    : p
                ),
              }
            : m
        )
      );
      onRefreshLocalStatus?.();
    } catch (err: any) {
      setMessages((prev) =>
        prev.map((m) =>
          m.id === messageId
            ? {
                ...m,
                permissionRequests: (m.permissionRequests || []).map((p) =>
                  p.permissionId === permissionId
                    ? {
                        ...p,
                        busyDecision: undefined,
                        resolutionReason: err?.message,
                      }
                    : p
                ),
              }
            : m
        )
      );
    }
  };

  const getToolLabel = (toolName: string) => {
    switch (toolName) {
      case 'web_search':
        return isAr ? 'بحث الويب الحي' : 'Live Web Search';
      case 'fetch_web':
        return isAr ? 'جلب صفحة ويب' : 'Fetch Web';
      case 'read_resource':
        return isAr ? 'قراءة وتحليل' : 'Read Resource';
      case 'shell_exec':
        return isAr ? 'تنفيذ أمر سطر أوامر' : 'Run Shell Command';
      case 'run_command':
        return isAr ? 'تنفيذ أمر CLI (Run Command)' : 'Run CLI Command';
      case 'grep_search':
        return isAr ? 'بحث أنماط Grep' : 'Grep Search';
      case 'find_files':
        return isAr ? 'استكشاف الملفات Find' : 'Find Files';
      case 'cli_available_tools':
        return isAr ? 'جرد أدوات سطر الأوامر المتاحة' : 'CLI Tools Inventory';
      case 'dns_intel':
        return isAr ? 'استعلام DNS' : 'DNS Lookup';
      case 'ssl_inspect':
        return isAr ? 'فحص شهادة SSL/TLS' : 'SSL/TLS Inspect';
      case 'rdap_lookup':
        return isAr ? 'استعلام RDAP/WHOIS' : 'RDAP Lookup';
      case 'subdomain_enum':
        return isAr ? 'اكتشاف النطاقات الفرعية' : 'Subdomain Enum';
      case 'ip_intel':
        return isAr ? 'استخبارات الـ IP و DNSBL' : 'IP & DNSBL Intel';
      case 'email_osint':
        return isAr ? 'تحري البريد الإلكتروني' : 'Email OSINT';
      case 'ioc_extract':
        return isAr ? 'استخراج مؤشرات IOC' : 'IOC Extractor';
      case 'typosquat_scan':
        return isAr ? 'صيد النطاقات المنتحلة' : 'Typosquat Hunter';
      case 'wayback_history':
        return isAr ? 'أرشيف Wayback الزمني' : 'Wayback Archive';
      case 'cve_intel':
        return isAr ? 'استخبارات الثغرات CVE/EPSS/KEV' : 'CVE · EPSS · KEV';
      case 'surface_fingerprint':
        return isAr ? 'بصمة Shodan Favicon والسطح' : 'Surface Fingerprint';
      case 'crypto_intel':
        return isAr ? 'تحري محافظ البلوكتشين' : 'Crypto Wallet Forensics';
      case 'auto_investigate':
        return isAr ? 'تحقيق تلقائي 360°' : '360° Auto-Pivot';
      case 'live_threat_pulse':
        return isAr ? 'رادار التهديدات اللحظي' : 'Live Threat Pulse';
      case 'inspect_uploaded_artifact':
        return isAr ? 'تحليل جنائي للمرفق' : 'Artifact Forensics';
      case 'asn_bgp_intel':
        return isAr ? 'استخبارات ASN و BGP' : 'ASN & BGP Intel';
      case 'threat_feed_ioc':
        return isAr ? 'قواعد ThreatFox/Feodo/Tor' : 'Threat Feeds (IOC)';
      case 'code_repo_osint':
        return isAr ? 'استخبارات GitHub والمطورين' : 'Code & Repo OSINT';
      case 'username_recon':
        return isAr ? 'تحري المعرّف عبر المنصات' : 'Username Recon';
      case 'security_headers_audit':
        return isAr ? 'تدقيق الترويسات و TLS' : 'Security Headers Audit';
      case 'hash_malware_lookup':
        return isAr ? 'فحص هاش البرمجيات الخبيثة' : 'Malware Hash Lookup';
      case 'whois_reverse_pivot':
        return isAr ? 'الربط العكسي SAN/PTR' : 'Reverse SAN/PTR Pivot';
      case 'js_endpoint_miner':
        return isAr ? 'منقّب JS و API والأسرار' : 'JS, API & Secrets Miner';
      case 'cloud_tenant_recon':
        return isAr ? 'تدقيق السحابة و SPF والاستحواذ' : 'Cloud, SPF & Takeover';
      case 'origin_ip_hunter':
        return isAr ? 'صيد الخادم الأصلي خلف CDN' : 'Origin-IP Hunter';
      case 'package_supply_chain':
        return isAr ? 'تدقيق سلسلة التوريد (OSV.dev)' : 'Supply Chain (OSV.dev)';
      case 'entity_public_dossier':
        return isAr ? 'ملف الكيان المفتوح' : 'Entity Public Dossier';
      case 'exposed_env_audit':
        return isAr ? 'كشف المسارات والملفات الحساسة' : 'Exposed Config & Path Audit';
      case 'cert_transparency_timeline':
        return isAr ? 'الخط الزمني لشهادات CT' : 'Cert Transparency Timeline';
      case 'email_auth_deep_audit':
        return isAr ? 'تدقيق DKIM و MTA-STS و DNSSEC' : 'Deep Email Auth & DNSSEC';
      case 'bgp_peering_network_map':
        return isAr ? 'خريطة BGP و PeeringDB' : 'BGP & PeeringDB Topology';
      case 'blockchain_tx_explorer':
        return isAr ? 'محلل معاملات البلوكتشين و ENS' : 'Blockchain TX & ENS Inspector';
      case 'local_device_info':
        return isAr ? 'معلومات الجهاز المحلي' : 'Local Device Info';
      case 'local_fs_list_read':
        return isAr ? 'قراءة/استعراض ملفات الجهاز' : 'Local FS Read';
      case 'local_fs_write_edit':
        return isAr ? 'كتابة/تعديل ملف على الجهاز' : 'Local File Edit/Write';
      case 'local_fs_manage':
        return isAr ? 'إدارة ملفات ومجلدات الجهاز' : 'Local FS Manage';
      case 'local_command_exec':
        return isAr ? 'أمر محلي على الجهاز' : 'Local Command Exec';
      case 'reflect_and_verify':
        return isAr ? 'مراجعة وتحقق ذاتي' : 'Reflection';
      case 'thought_plan':
        return isAr ? 'تخطيط تحليلي' : 'Thought Plan';
      default:
        return toolName;
    }
  };

  const visiblePrompts = useMemo(() => {
    const q = promptSearch.trim().toLowerCase();
    return OSINT_PROMPT_CATALOG.filter((p) => {
      if (promptCategory !== 'all' && p.category !== promptCategory) return false;
      if (!q) return true;
      const haystack = `${p.labelAr} ${p.labelEn} ${p.toolsHint} ${p.keywords.join(' ')}`.toLowerCase();
      return haystack.includes(q);
    });
  }, [promptCategory, promptSearch]);

  const liveIntent = useMemo(() => detectInputIntents(input), [input]);

  const handlePrefillPrompt = (text: string) => {
    setInput(text);
    setShowPromptLibrary(false);
    setTimeout(() => {
      textareaRef.current?.focus();
    }, 30);
  };

  const renderPromptCatalogBrowser = (_compactMode: boolean) => (
    <div className="w-full space-y-2.5">
      {/* Menu Header with Hide Button */}
      <div className="flex items-center justify-between gap-2 pb-1.5 border-b border-slate-800/70">
        <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
          <Wand2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
          <span>{isAr ? 'قائمة المقترحات والأنماط الجاهزة' : 'Suggestions & Prompt Catalog'}</span>
          <span className="font-mono text-[10px] text-slate-400 tabular-nums">
            ({OSINT_PROMPT_CATALOG.length})
          </span>
        </div>
        <button
          type="button"
          onClick={() => setShowPromptLibrary(false)}
          className="h-6.5 px-2 rounded-md border border-slate-800 bg-slate-900/80 hover:border-slate-700 text-[11px] text-slate-400 hover:text-slate-100 inline-flex items-center gap-1 transition-colors cursor-pointer shrink-0"
        >
          <ChevronUp className="w-3 h-3" />
          <span>{isAr ? 'إخفاء القائمة' : 'Hide'}</span>
        </button>
      </div>

      {/* Compact Search Bar */}
      <div className="relative max-w-md mx-auto">
        <Search className="w-3.5 h-3.5 text-slate-500 absolute top-1/2 -translate-y-1/2 start-2.5 pointer-events-none" />
        <input
          type="text"
          value={promptSearch}
          onChange={(e) => setPromptSearch(e.target.value)}
          placeholder={
            isAr
              ? `ابحث في ${OSINT_PROMPT_CATALOG.length} نمطاً واقتراحاً (نطاق، CVE، محفظة، Dorks، Shodan)...`
              : `Search ${OSINT_PROMPT_CATALOG.length} OSINT patterns (domain, CVE, wallet, Dorks, Shodan)...`
          }
          className="w-full h-8 ps-8 pe-7 rounded-lg bg-slate-900/70 border border-slate-800 focus:border-emerald-500/50 focus:outline-none text-xs text-slate-200 placeholder:text-slate-500"
        />
        {promptSearch && (
          <button
            type="button"
            onClick={() => setPromptSearch('')}
            className="absolute top-1/2 -translate-y-1/2 end-2 text-slate-500 hover:text-slate-200 cursor-pointer"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        )}
      </div>

      {/* Category Filter Tabs */}
      <div className="flex items-center justify-center gap-1 flex-wrap">
        {PROMPT_CATEGORIES.map((tab) => {
          const count =
            tab.id === 'all'
              ? OSINT_PROMPT_CATALOG.length
              : OSINT_PROMPT_CATALOG.filter((p) => p.category === tab.id).length;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setPromptCategory(tab.id)}
              className={`h-6.5 px-2 rounded-md text-[11px] font-medium border transition-colors cursor-pointer inline-flex items-center gap-1 ${
                promptCategory === tab.id
                  ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                  : 'bg-slate-900/60 border-slate-800/80 text-slate-400 hover:text-slate-200'
              }`}
            >
              <span>{isAr ? tab.ar : tab.en}</span>
              <span className="font-mono text-[10px] opacity-70 tabular-nums">{count}</span>
            </button>
          );
        })}
      </div>

      {/* Prompts Grid */}
      {visiblePrompts.length === 0 ? (
        <div className="py-4 text-center text-xs text-slate-500">
          {isAr ? 'لا توجد اقتراحات مطابقة لبحثك.' : 'No prompt patterns match your search.'}
        </div>
      ) : (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-1.5 w-full">
          {visiblePrompts.map((p) => {
            const buildEffectivePrompt = () => {
              const base = isAr ? p.promptAr : p.promptEn;
              if (p.category !== 'live') return base;
              const nowIso = new Date().toISOString();
              const todayDate = nowIso.slice(0, 10);
              const utcTime = nowIso.slice(11, 16) + ' UTC';
              return isAr
                ? `${base} (توقيت الطلب اللحظي: ${todayDate} · ${utcTime})`
                : `${base} (Live request timestamp: ${todayDate} · ${utcTime})`;
            };

            return (
              <div
                key={p.id}
                className="group flex items-stretch rounded-lg bg-slate-900/50 hover:bg-slate-900 border border-slate-800/80 hover:border-emerald-500/35 transition-colors overflow-hidden"
              >
                <button
                  type="button"
                  onClick={() => {
                    setShowPromptLibrary(false);
                    sendMessage(buildEffectivePrompt());
                  }}
                  className="flex-1 min-w-0 text-start px-3 py-2 cursor-pointer"
                >
                  <div className="text-xs text-slate-200 group-hover:text-emerald-300 transition-colors leading-snug">
                    {isAr ? p.labelAr : p.labelEn}
                  </div>
                  <div className="mt-0.5 text-[10px] font-mono text-slate-500 truncate" dir="ltr">
                    {p.toolsHint}
                  </div>
                </button>
                <button
                  type="button"
                  onClick={() => handlePrefillPrompt(buildEffectivePrompt())}
                  title={isAr ? 'تعديل قبل الإرسال' : 'Edit in composer before sending'}
                  className="px-2.5 flex items-center justify-center text-slate-500 hover:text-cyan-300 hover:bg-slate-800/70 border-s border-slate-800/70 transition-colors cursor-pointer shrink-0"
                >
                  <PenLine className="w-3 h-3" />
                </button>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );

  const attachmentActions = useMemo(() => {
    if (pendingAttachments.length === 0) return [];
    const hasMedia = pendingAttachments.some((a) => a.category === 'image' || a.category === 'video');
    const hasPacket = pendingAttachments.some((a) => a.category === 'packet');
    const hasEmail = pendingAttachments.some((a) => a.category === 'email');
    const acts: Array<{ id: string; badge: string; label: string; prompt: string }> = [
      {
        id: 'att_forensic_all',
        badge: isAr ? 'تحليل شامل' : 'Full Triage',
        label: isAr ? 'تحليل جنائي تلقائي + IOCs + فحص الهاشات' : 'Auto forensics + IOCs + Hash lookup',
        prompt: isAr
          ? 'استخدم inspect_uploaded_artifact لفحص كافة المرفقات (Magic Bytes, Entropy, IOCs, الأسرار)، ثم استدعِ hash_malware_lookup و threat_feed_ioc لأي مؤشر أو هاش مستخرج.'
          : 'Run inspect_uploaded_artifact on all attachments (Magic Bytes, Entropy, IOCs, Secrets), then correlate any hashes/IOCs via hash_malware_lookup & threat_feed_ioc.',
      },
    ];
    if (hasMedia) {
      acts.push({
        id: 'att_media_geoint',
        badge: 'EXIF · GEOINT',
        label: isAr ? 'استخراج EXIF/GPS والتحليل البصري للمرفق' : 'Extract EXIF/GPS & Visual GEOINT inspection',
        prompt: isAr
          ? 'استدعِ inspect_uploaded_artifact لاستخراج بيانات EXIF و GPS الكاملة للصورة/الفيديو، وادمجها مع التحليل البصري المباشر للكشف عن الموقع والزمان وأي تلاعب.'
          : 'Use inspect_uploaded_artifact to extract full EXIF & GPS metadata, and combine with visual GEOINT analysis for location, clues, and tampering signs.',
      });
    }
    if (hasPacket) {
      acts.push({
        id: 'att_packet_net',
        badge: 'PCAP · HAR',
        label: isAr ? 'فحص الحزم والاتصالات وعناوين IP' : 'Inspect packets, HTTP hosts & external IPs',
        prompt: isAr
          ? 'استخدم inspect_uploaded_artifact لتحليل ملف الحزم/HAR واستخراج عناوين IP والـ HTTP Hosts والروابط والتوكنات، ثم افحص الخوادم المريبة عبر ip_intel و threat_feed_ioc.'
          : 'Use inspect_uploaded_artifact to dissect the packet/HAR capture, extract IPs/hosts/tokens, and inspect suspicious external hosts via ip_intel & threat_feed_ioc.',
      });
    }
    if (hasEmail) {
      acts.push({
        id: 'att_email_spoof',
        badge: 'EML · Phishing',
        label: isAr ? 'فحص انتحال البريد وقفزات Received والروابط' : 'Audit email spoofing, hops & links',
        prompt: isAr
          ? 'استخدم inspect_uploaded_artifact لقراءة ملف البريد .eml وتحليل الترويسات (SPF/DKIM/DMARC/Return-Path) وقفزات Received والروابط والمرفقات الخطرة، ثم افحص نطاق المرسل عبر dns_intel.'
          : 'Use inspect_uploaded_artifact to dissect the .eml file (SPF/DKIM/DMARC, Received hops, URLs, dangerous attachments), then inspect the sender domain via dns_intel.',
      });
    }
    return acts;
  }, [pendingAttachments, isAr]);

  return (
    <div
      className="h-full min-h-0 flex flex-col overflow-hidden bg-slate-950 relative"
      onDragOver={(e) => {
        e.preventDefault();
        if (!isDragging) setIsDragging(true);
      }}
      onDragLeave={(e) => {
        if (e.currentTarget.contains(e.relatedTarget as Node)) return;
        setIsDragging(false);
      }}
      onDrop={(e) => {
        e.preventDefault();
        setIsDragging(false);
        if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
          void handleFilesSelected(e.dataTransfer.files);
        }
      }}
    >
      {/* Drag-and-Drop Universal Overlay */}
      {isDragging && (
        <div className="absolute inset-0 z-40 bg-slate-950/90 border-2 border-dashed border-emerald-500/70 flex flex-col items-center justify-center gap-2 pointer-events-none">
          <Paperclip className="w-8 h-8 text-emerald-400" />
          <div className="text-sm font-semibold text-emerald-300">
            {isAr ? 'أفلت أي ملف أو صورة أو فيديو أو حزمة للتحليل الفوري' : 'Drop any file, media, PCAP, HAR, or archive to analyze'}
          </div>
          <div className="text-xs text-slate-400">
            {isAr ? 'حتى 26 ميجابايت · تحليل جنائي + بصري تلقائي' : 'Up to 26 MB · Automatic forensic & multimodal analysis'}
          </div>
        </div>
      )}

      {/* Unobtrusive Floating Restore Button when in Pure Distraction-Free Chat Mode */}
      {pureChat && (
        <button
          type="button"
          onClick={handleTogglePureChat}
          className="fixed top-3 end-3 z-50 h-8 px-2.5 rounded-lg bg-slate-900/90 hover:bg-slate-800 border border-slate-700/80 text-[11px] text-slate-300 hover:text-emerald-300 inline-flex items-center gap-1.5 backdrop-blur-md shadow-lg transition-colors cursor-pointer"
          title={isAr ? 'إظهار القوائم والشريط' : 'Restore full workspace UI'}
        >
          <Eye className="w-3.5 h-3.5 text-emerald-400" />
          <span>{isAr ? 'إظهار الواجهة' : 'Restore UI'}</span>
        </button>
      )}

      {/* Slim Scrollable Context Strip (Hidden in Pure Distraction-Free Mode) */}
      {!pureChat && (
        <div className="shrink-0 h-10 border-b border-slate-800/80 flex items-center bg-slate-950 relative">
          {stripHasOverflow && (
            <button
              type="button"
              onClick={() => scrollStripBy('left')}
              aria-label={isAr ? 'تمرير لليسار' : 'Scroll left'}
              className="h-full w-6 shrink-0 flex items-center justify-center bg-slate-950 border-e border-slate-800/70 text-slate-400 hover:text-accent-400 hover:bg-slate-900 transition-colors cursor-pointer z-10"
            >
              <ChevronLeft className="w-3.5 h-3.5" />
            </button>
          )}

          <div
            ref={stripScrollRef}
            onWheel={handleStripWheel}
            className="flex-1 min-w-0 h-full px-3 sm:px-4 flex items-center justify-between gap-2 overflow-x-auto overflow-y-hidden flex-nowrap scroll-smooth"
          >
            <div className="flex items-center gap-2 shrink-0 whitespace-nowrap text-xs text-slate-400">
              <button
                type="button"
                onClick={() => setShowHistoryDrawer((v) => !v)}
                className={`h-7 px-2 rounded-lg border text-[11px] inline-flex items-center gap-1.5 transition-colors cursor-pointer shrink-0 ${
                  showHistoryDrawer
                    ? 'bg-accent-500/15 border-accent-500/45 text-accent-400'
                    : 'bg-slate-900/70 border-slate-800 text-slate-300 hover:text-accent-400 hover:border-accent-500/35'
                }`}
                title={isAr ? 'سجل المحادثات المحفوظة' : 'Chat Conversations History'}
              >
                <History className="w-3.5 h-3.5 text-accent-400 shrink-0" />
                <span>{isAr ? 'سجل المحادثات' : 'History'}</span>
                <span className="font-mono text-[10px] tabular-nums opacity-80">
                  ({sessions.length})
                </span>
              </button>

              <Bot className="w-3.5 h-3.5 text-emerald-400 shrink-0 hidden sm:inline" />
              <span className="font-medium text-slate-200 whitespace-nowrap hidden md:inline">
                {isAr ? 'المحلل الذكي' : 'AI Recon Analyst'}
              </span>
              <span className="text-slate-700 hidden lg:inline">·</span>
              <span className="text-[11px] font-mono text-emerald-400/90 hidden lg:inline tabular-nums whitespace-nowrap">
                {isAllDisabled
                  ? isAr
                    ? 'وضع مباشر (0 أدوات)'
                    : 'Direct mode (0 tools)'
                  : isSearchOnlyMode
                  ? isAr
                    ? 'بحث Google والويب فقط'
                    : 'Search only'
                  : isAr
                  ? `${enabledTools.length} أدوات مفعّلة`
                  : `${enabledTools.length} tools active`}
              </span>
            </div>

            <div className="flex items-center gap-1.5 shrink-0 whitespace-nowrap">
              <button
                type="button"
                data-quick-actions-trigger="true"
                onClick={toggleQuickActionsMenu}
                className={`h-7 px-2 rounded-lg border text-[11px] inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                  showQuickActions
                    ? 'bg-accent-500/15 border-accent-500/45 text-accent-400'
                    : 'bg-slate-900/70 border-slate-800 text-slate-300 hover:text-accent-400 hover:border-accent-500/35'
                }`}
                title={isAr ? 'قائمة الإجراءات السريعة (قوالب OSINT)' : 'Quick Actions (OSINT templates)'}
              >
                <Zap className="w-3 h-3 text-accent-400 shrink-0" />
                <span>{isAr ? 'إجراءات سريعة' : 'Quick Actions'}</span>
              </button>

              <button
                type="button"
                onClick={() => setShowPromptLibrary((v) => !v)}
                className={`h-7 px-2 rounded-lg border text-[11px] inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                  showPromptLibrary
                    ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                    : 'bg-slate-900/70 border-slate-800 text-slate-300 hover:text-slate-100'
                }`}
                title={
                  showPromptLibrary
                    ? isAr
                      ? 'إخفاء قائمة المقترحات'
                      : 'Hide suggestions menu'
                    : isAr
                    ? 'إبراز قائمة المقترحات والأنماط'
                    : 'Show suggestions menu'
                }
              >
                <Wand2 className="w-3 h-3 shrink-0" />
                <span>
                  {showPromptLibrary
                    ? isAr
                      ? 'إخفاء المقترحات'
                      : 'Hide Suggestions'
                    : isAr
                    ? 'المقترحات'
                    : 'Suggestions'}
                </span>
                <span className="font-mono text-[10px] tabular-nums text-slate-400">
                  {OSINT_PROMPT_CATALOG.length}
                </span>
                {showPromptLibrary ? (
                  <ChevronUp className="w-3 h-3 shrink-0 opacity-80" />
                ) : (
                  <ChevronDown className="w-3 h-3 shrink-0 opacity-80" />
                )}
              </button>

              {/* Master 1-Click Enable / Disable All Tools & Thought Button */}
              <button
                type="button"
                onClick={toggleAllTools}
                className={`h-7 px-2 rounded-lg border text-[11px] inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                  isAllDisabled
                    ? 'bg-amber-500/10 border-amber-500/35 text-amber-300 hover:bg-amber-500/20'
                    : 'bg-emerald-500/10 border-emerald-500/35 text-emerald-300 hover:bg-rose-500/10 hover:border-rose-500/35 hover:text-rose-300'
                }`}
                title={
                  isAllDisabled
                    ? isAr
                      ? 'تفعيل Thought وكافة الأدوات'
                      : 'Enable Thought & all tools'
                    : isAr
                    ? 'تعطيل Thought وكافة الأدوات فوراً (وضع النموذج المباشر)'
                    : 'Disable Thought & all tools immediately (Direct model mode)'
                }
              >
                <Power className="w-3 h-3 shrink-0" />
                <span>
                  {isAllDisabled
                    ? isAr
                      ? 'تفعيل الأدوات'
                      : 'Enable Tools'
                    : isAr
                    ? 'تعطيل الأدوات'
                    : 'Disable Tools'}
                </span>
              </button>

              <button
                type="button"
                onClick={() => setShowToolsBar((v) => !v)}
                className={`h-7 px-2 rounded-lg border text-[11px] inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                  showToolsBar
                    ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                    : 'bg-slate-900/70 border-slate-800 text-slate-300 hover:text-slate-100'
                }`}
                title={isAr ? 'إعدادات الأدوات والتفكير' : 'Tools & Thinking Settings'}
              >
                <SlidersHorizontal className="w-3 h-3 shrink-0" />
                <span>{isAr ? 'الأدوات' : 'Tools'}</span>
                <span className="font-mono text-[10px] tabular-nums text-slate-400">{enabledTools.length}</span>
              </button>

              {onOpenLocalhostModal && (
                <button
                  type="button"
                  onClick={onOpenLocalhostModal}
                  className={`h-7 px-2 rounded-lg border text-[11px] inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                    isLocalhostActive
                      ? 'bg-emerald-500/10 border-emerald-500/35 text-emerald-300 hover:bg-emerald-500/20'
                      : 'bg-slate-900/70 border-slate-800 text-slate-300 hover:border-amber-500/40 hover:text-amber-300'
                  }`}
                  title={
                    isLocalhostActive
                      ? isAr
                        ? 'وضع Localhost نشط: كل تعديل أو مهمة على الجهاز تطلب تصريحاً صريحاً'
                        : 'Localhost active: every local task requires explicit approval'
                      : isAr
                      ? 'التشغيل المحلي (Localhost) وصلاحيات الجهاز'
                      : 'Localhost runtime & device permissions'
                  }
                >
                  <Laptop className="w-3 h-3 shrink-0" />
                  <span className="font-mono text-[10px]">
                    {isLocalhostActive ? 'LOCAL' : 'CLOUD'}
                  </span>
                </button>
              )}

              {onOpenModelSelector ? (
                <button
                  type="button"
                  onClick={onOpenModelSelector}
                  className="h-7 px-2 sm:px-2.5 rounded-lg border border-slate-800 bg-slate-900/70 hover:border-emerald-500/40 hover:text-emerald-300 text-slate-300 text-[11px] font-mono inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                  title={
                    isAr
                      ? `تغيير نموذج المحرك (${keySource === 'custom' ? 'مفتاح مخصص' : 'المفتاح المدمج'})`
                      : `Switch Engine Model (${keySource === 'custom' ? 'Custom Key' : 'Built-in Key'})`
                  }
                >
                  <Sparkles className="w-3 h-3 text-emerald-400 shrink-0" />
                  <span className="max-w-[140px] truncate">{selectedModel}</span>
                  <span
                    className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                      keySource === 'custom' ? 'bg-emerald-400' : 'bg-cyan-400/80'
                    }`}
                  />
                </button>
              ) : (
                <span className="text-[11px] font-mono text-slate-400 shrink-0">{selectedModel}</span>
              )}

              {/* 1-Click Pure Distraction-Free Chat Focus Button */}
              <button
                type="button"
                onClick={handleTogglePureChat}
                className="h-7 px-2 rounded-lg border border-slate-800 bg-slate-900/70 hover:border-cyan-500/40 hover:text-cyan-300 text-slate-300 text-[11px] inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                title={
                  isAr
                    ? 'إخفاء كل شيء (إبقاء الردود وشريط الكتابة فقط)'
                    : 'Distraction-free mode (responses + composer only)'
                }
              >
                <EyeOff className="w-3 h-3 shrink-0" />
                <span>{isAr ? 'محادثة صافية' : 'Pure Chat'}</span>
              </button>

              {messages.length > 0 && (
                <>
                  <button
                    type="button"
                    onClick={handleStartNewChat}
                    className="h-7 px-2 rounded-lg border border-slate-800 bg-slate-900/70 hover:border-accent-500/45 text-slate-200 hover:text-accent-400 text-[11px] inline-flex items-center gap-1 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                    title={isAr ? 'بدء محادثة جديدة مع حفظ الحالية في السجل' : 'Start new chat (keeps current in history)'}
                  >
                    <Plus className="w-3 h-3 shrink-0" />
                    <span>{isAr ? 'محادثة جديدة' : 'New Chat'}</span>
                  </button>

                  <button
                    type="button"
                    onClick={() =>
                      setConfirmAction({
                        kind: 'clear_current',
                        chatId: currentChatId || undefined,
                      })
                    }
                    className="h-7 px-2 rounded-lg border border-rose-500/25 bg-rose-500/10 hover:bg-rose-500/20 text-rose-300 text-[11px] inline-flex items-center gap-1 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                    title={isAr ? 'مسح هذه المحادثة' : 'Delete current chat'}
                  >
                    <Trash2 className="w-3 h-3 shrink-0" />
                    <span>{isAr ? 'مسح المحادثة' : 'Clear'}</span>
                  </button>
                </>
              )}
            </div>
          </div>

          {stripHasOverflow && (
            <button
              type="button"
              onClick={() => scrollStripBy('right')}
              aria-label={isAr ? 'تمرير لليمين' : 'Scroll right'}
              className="h-full w-6 shrink-0 flex items-center justify-center bg-slate-950 border-s border-slate-800/70 text-slate-400 hover:text-accent-400 hover:bg-slate-900 transition-colors cursor-pointer z-10"
            >
              <ChevronRight className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      )}

      {/* Collapsible Chat Conversations History Drawer */}
      {!pureChat && showHistoryDrawer && (
        <div
          dir={isAr ? 'rtl' : 'ltr'}
          className="shrink-0 max-h-[52vh] border-b border-slate-800/90 bg-slate-950/95 flex flex-col overflow-hidden"
        >
          <div className="px-3 sm:px-4 py-2.5 border-b border-slate-800/80 bg-slate-900/50 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <MessageSquare className="w-4 h-4 text-accent-400 shrink-0" />
              <span className="text-xs font-semibold text-slate-100">
                {isAr ? `سجل المحادثات (${sessions.length})` : `Chat Conversations (${sessions.length})`}
              </span>
            </div>

            <div className="flex items-center gap-1.5 shrink-0">
              <button
                type="button"
                onClick={handleStartNewChat}
                className="h-7 px-2.5 rounded-lg bg-accent-500 hover:bg-accent-400 text-[var(--ui-accent-fg)] text-[11px] font-semibold inline-flex items-center gap-1 cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>{isAr ? 'محادثة جديدة' : 'New Chat'}</span>
              </button>

              {sessions.length > 0 && (
                <button
                  type="button"
                  onClick={() => setConfirmAction({ kind: 'clear_all' })}
                  className="h-7 px-2.5 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-rose-300 text-[11px] font-medium inline-flex items-center gap-1 cursor-pointer"
                >
                  <Trash2 className="w-3 h-3" />
                  <span>{isAr ? 'مسح جميع المحادثات' : 'Clear All'}</span>
                </button>
              )}

              <button
                type="button"
                onClick={() => setShowHistoryDrawer(false)}
                aria-label={isAr ? 'إغلاق السجل' : 'Close history'}
                className="h-7 w-7 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 flex items-center justify-center cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          <div className="p-3 sm:px-4 space-y-2.5 overflow-y-auto">
            {sessions.length > 0 && (
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute top-1/2 -translate-y-1/2 start-2.5 pointer-events-none" />
                <input
                  type="text"
                  value={historySearch}
                  onChange={(e) => setHistorySearch(e.target.value)}
                  placeholder={isAr ? 'ابحث في عناوين ومحتوى المحادثات...' : 'Search conversations...'}
                  className="w-full h-8 ps-8 pe-7 rounded-lg bg-slate-900 border border-slate-800 focus:border-accent-500 focus:outline-none text-xs text-slate-100 placeholder:text-slate-500"
                />
                {historySearch && (
                  <button
                    type="button"
                    onClick={() => setHistorySearch('')}
                    className="absolute top-1/2 -translate-y-1/2 end-2 text-slate-400 hover:text-slate-100 cursor-pointer"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            )}

            {sessions.length === 0 ? (
              <div className="py-5 text-center text-xs text-slate-500 border border-dashed border-slate-800 rounded-lg">
                {isAr
                  ? 'لا توجد محادثات محفوظة بعد — ستُحفظ أي محادثة تبدأها تلقائياً على الخادم.'
                  : 'No saved conversations yet — every chat you start is automatically persisted.'}
              </div>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                {sessions
                  .filter((s) => {
                    const q = historySearch.trim().toLowerCase();
                    if (!q) return true;
                    const text = `${s.title} ${s.messages.map((m) => m.content).join(' ')}`.toLowerCase();
                    return text.includes(q);
                  })
                  .map((s) => {
                    const isSelected = s.id === currentChatId;
                    const formattedDate = (() => {
                      try {
                        const d = new Date(s.updatedAt);
                        return `${d.toLocaleDateString(isAr ? 'ar-SA' : 'en-US')} · ${d.toLocaleTimeString([], {
                          hour: '2-digit',
                          minute: '2-digit',
                        })}`;
                      } catch {
                        return s.updatedAt;
                      }
                    })();
                    return (
                      <div
                        key={s.id}
                        className={`rounded-lg border p-2.5 flex items-start justify-between gap-2 transition-colors ${
                          isSelected
                            ? 'bg-accent-500/10 border-accent-500/50'
                            : 'bg-slate-900/60 border-slate-800/80 hover:border-slate-700'
                        }`}
                      >
                        <button
                          type="button"
                          onClick={() => handleSelectSession(s.id)}
                          className="flex-1 min-w-0 text-start space-y-1 cursor-pointer"
                        >
                          <div className="flex items-center gap-1.5">
                            <span className="text-xs font-semibold text-slate-100 truncate">
                              {s.title}
                            </span>
                            {s.wasInterrupted && (
                              <span className="px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/35 text-amber-300 text-[9px] font-mono shrink-0">
                                {isAr ? 'متوقف' : 'Interrupted'}
                              </span>
                            )}
                          </div>
                          <div className="text-[10px] font-mono text-slate-400 flex items-center gap-1.5 truncate">
                            <span>{s.messages.length} {isAr ? 'رسائل' : 'msgs'}</span>
                            <span>·</span>
                            <span className="truncate">{formattedDate}</span>
                          </div>
                        </button>

                        <button
                          type="button"
                          onClick={() =>
                            setConfirmAction({
                              kind: 'delete_session',
                              chatId: s.id,
                              title: s.title,
                            })
                          }
                          title={isAr ? 'حذف هذه المحادثة' : 'Delete conversation'}
                          className="h-7 w-7 rounded-md bg-slate-950/80 hover:bg-rose-500/15 border border-slate-800 hover:border-rose-500/35 text-slate-400 hover:text-rose-400 flex items-center justify-center shrink-0 cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    );
                  })}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Collapsible Compact Tools & Thinking Config Strip */}
      {!pureChat && showToolsBar && (
        <div className="shrink-0 px-4 py-2 border-b border-slate-800/80 bg-slate-900/40 flex flex-wrap items-center justify-between gap-2 text-[11px]">
          <div className="flex flex-wrap items-center gap-1.5">
            {/* Quick Mode Presets */}
            <div className="inline-flex items-center gap-1 bg-slate-950 border border-slate-800 rounded-md p-0.5 me-1">
              <button
                type="button"
                onClick={() => {
                  userToggledLocalRef.current = true;
                  setEnabledTools(getAvailableToolIds());
                }}
                className={`h-5 px-2 rounded text-[10px] font-medium transition-colors cursor-pointer ${
                  enabledTools.length === getAvailableToolIds().length
                    ? 'bg-emerald-500/20 text-emerald-300'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {isAr
                  ? `الكل (${getAvailableToolIds().length})`
                  : `All (${getAvailableToolIds().length})`}
              </button>
              <button
                type="button"
                onClick={() => setEnabledTools(['search'])}
                className={`h-5 px-2 rounded text-[10px] font-medium transition-colors cursor-pointer ${
                  isSearchOnlyMode
                    ? 'bg-cyan-500/20 text-cyan-300'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {isAr ? 'بحث Google والويب فقط' : 'Search Only'}
              </button>
              <button
                type="button"
                onClick={() => setEnabledTools([])}
                className={`h-5 px-2 rounded text-[10px] font-medium transition-colors cursor-pointer ${
                  isAllDisabled
                    ? 'bg-amber-500/20 text-amber-300'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {isAr ? 'تعطيل الكل (0)' : 'Disable All (0)'}
              </button>
            </div>

            {ALL_TOOLS.map((tool) => {
              const Icon = tool.icon;
              const active = enabledTools.includes(tool.id);
              return (
                <button
                  key={tool.id}
                  type="button"
                  onClick={() => toggleTool(tool.id)}
                  className={`h-6 px-2 rounded-md border inline-flex items-center gap-1 transition-colors cursor-pointer ${
                    active
                      ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                      : 'bg-slate-950 border-slate-800 text-slate-500 hover:text-slate-300'
                  }`}
                >
                  <Icon className="w-3 h-3" />
                  <span>{isAr ? tool.labelAr : tool.labelEn}</span>
                </button>
              );
            })}
          </div>

          {enabledTools.includes('thought') && (
            <div className="inline-flex items-center gap-1 bg-slate-950 border border-slate-800 rounded-md p-0.5">
              <span className="px-1.5 text-[10px] text-slate-500 font-mono">
                {isAr ? 'عمق التفكير:' : 'Thinking:'}
              </span>
              {(['LOW', 'MEDIUM', 'HIGH', 'XHIGH'] as AgentThinkingLevel[]).map((lvl) => (
                <button
                  key={lvl}
                  type="button"
                  onClick={() => setThinkingLevel(lvl)}
                  className={`h-5 px-2 rounded text-[10px] font-mono transition-colors cursor-pointer ${
                    thinkingLevel === lvl
                      ? 'bg-slate-800 text-emerald-300 font-semibold'
                      : 'text-slate-500 hover:text-slate-300'
                  }`}
                >
                  {lvl}
                </button>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Collapsible Mid-Conversation Pattern & Prompt Library Drawer */}
      {!pureChat && showPromptLibrary && messages.length > 0 && (
        <div className="shrink-0 max-h-[46vh] overflow-y-auto px-3 sm:px-4 py-3 border-b border-slate-800/80 bg-slate-950/95">
          {renderPromptCatalogBrowser(true)}
        </div>
      )}

      {/* Scrollable Conversation Viewport - Full Edge-to-Edge Width */}
      <div className="flex-1 min-h-0 overflow-y-auto px-2 sm:px-3 py-3 sm:py-4">
        <div className="w-full min-h-full flex flex-col">
          {messages.length === 0 ? (
            pureChat ? (
              <div className="my-auto text-center py-8 text-xs text-slate-500">
                {isAr
                  ? 'وضع المحادثة الصافية نشط — اكتب طلبك أو أرفق أي ملف للتحليل.'
                  : 'Pure chat mode active — type a prompt or attach any file to begin.'}
              </div>
            ) : (
              <div className="my-auto flex flex-col items-center text-center py-6 sm:py-10 space-y-4">
                <div className="flex flex-col items-center">
                  <div className="w-11 h-11 rounded-xl bg-emerald-500/10 border border-emerald-500/25 flex items-center justify-center text-emerald-400 mb-3">
                    <Bot className="w-5 h-5" />
                  </div>
                  <h2 className="text-base font-semibold text-slate-100">
                    {isAr ? 'مساحة التحليل الاستخباري بالبث اللحظي' : 'Live Streaming OSINT Agent'}
                  </h2>
                  <p className="text-xs text-slate-400 mt-1.5 max-w-lg leading-relaxed">
                    {isAr
                      ? 'اكتب أي هدف أو الصق سجلاً أو ارفع ملفاً للتحليل الفوري، أو افتح قائمة المقترحات والإجراءات السريعة عند الحاجة.'
                      : 'Enter any target, paste a log, or attach a file for instant analysis, or expand the suggestions menu and quick actions on demand.'}
                  </p>
                </div>

                {/* Clean Landing Toggle Buttons to Keep Main UI Noise-Free */}
                <div className="flex flex-wrap items-center justify-center gap-2">
                  <button
                    type="button"
                    onClick={() => setShowPromptLibrary((v) => !v)}
                    aria-expanded={showPromptLibrary}
                    className={`h-8 px-3.5 rounded-lg border text-xs font-medium inline-flex items-center gap-2 transition-colors cursor-pointer ${
                      showPromptLibrary
                        ? 'bg-emerald-500/15 border-emerald-500/45 text-emerald-300'
                        : 'bg-slate-900/80 border-slate-800 hover:border-emerald-500/40 text-slate-200 hover:text-emerald-300'
                    }`}
                  >
                    <Wand2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                    <span>
                      {showPromptLibrary
                        ? isAr
                          ? 'إخفاء المقترحات'
                          : 'Hide Suggestions'
                        : isAr
                        ? 'إبراز المقترحات'
                        : 'Show Suggestions'}
                    </span>
                    <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-950/80 text-slate-400 tabular-nums">
                      {OSINT_PROMPT_CATALOG.length}
                    </span>
                    {showPromptLibrary ? (
                      <ChevronUp className="w-3.5 h-3.5 shrink-0" />
                    ) : (
                      <ChevronDown className="w-3.5 h-3.5 shrink-0" />
                    )}
                  </button>

                  <button
                    type="button"
                    data-quick-actions-trigger="true"
                    onClick={toggleQuickActionsMenu}
                    className={`h-8 px-3.5 rounded-lg border text-xs font-medium inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                      showQuickActions
                        ? 'bg-accent-500/15 border-accent-500/45 text-accent-300'
                        : 'bg-slate-900/80 border-slate-800 hover:border-accent-500/40 text-slate-300 hover:text-accent-300'
                    }`}
                  >
                    <Zap className="w-3.5 h-3.5 text-accent-400 shrink-0" />
                    <span>{isAr ? 'إجراءات سريعة' : 'Quick Actions'}</span>
                  </button>
                </div>

                {/* Collapsible Suggestions Menu (Hidden by default) */}
                {showPromptLibrary && (
                  <div className="w-full max-w-5xl mx-auto rounded-xl border border-slate-800/90 bg-slate-900/40 p-3.5 text-start shadow-lg max-h-[52vh] overflow-y-auto">
                    {renderPromptCatalogBrowser(false)}
                  </div>
                )}
              </div>
            )
          ) : (
            <div className="space-y-4 pb-2">
              {messages.map((m) => {
                const hasTrace = Boolean((m.thought && m.thought.trim()) || (m.tools && m.tools.length > 0));
                const isTraceOpen = expandedTraces[m.id] ?? Boolean(m.isStreaming && hasTrace);
                const runningTool = m.tools?.find((t) => t.status === 'running');

                return (
                  <div
                    key={m.id}
                    className={`flex items-start gap-2 w-full ${
                      m.role === 'user' ? 'justify-end' : 'justify-start'
                    }`}
                  >
                    {m.role === 'model' && (
                      <div className="hidden sm:flex w-7 h-7 rounded-lg bg-emerald-500/10 border border-emerald-500/25 items-center justify-center text-emerald-400 shrink-0 mt-0.5">
                        <Bot className="w-3.5 h-3.5" />
                      </div>
                    )}

                    <div
                      className={`rounded-xl px-3 sm:px-4 py-2.5 text-xs md:text-[13px] leading-relaxed ${
                        m.role === 'user'
                          ? 'max-w-[94%] sm:max-w-[85%] bg-emerald-500/15 border border-emerald-500/30 text-slate-100 whitespace-pre-wrap break-words'
                          : 'flex-1 min-w-0 w-full bg-slate-900/55 border border-slate-800/80 text-slate-200'
                      }`}
                    >
                      {/* Collapsible Live Thought & Tools Execution Panel */}
                      {m.role === 'model' && hasTrace && (
                        <div className="mb-2.5 rounded-lg border border-slate-800/90 bg-slate-950/70 overflow-hidden">
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedTraces((prev) => ({ ...prev, [m.id]: !isTraceOpen }))
                            }
                            className="w-full px-2.5 py-1.5 flex items-center justify-between gap-2 text-[11px] text-slate-400 hover:text-slate-200 transition-colors cursor-pointer"
                          >
                            <div className="flex items-center gap-1.5 min-w-0">
                              {m.isStreaming && (!m.content || runningTool) ? (
                                <RefreshCw className="w-3 h-3 animate-spin text-emerald-400 shrink-0" />
                              ) : (
                                <Brain className="w-3 h-3 text-emerald-400 shrink-0" />
                              )}
                              <span className="font-medium truncate">
                                {runningTool
                                  ? `${isAr ? 'جاري تشغيل:' : 'Running:'} ${getToolLabel(runningTool.name)}`
                                  : m.isStreaming && !m.content
                                  ? isAr
                                    ? 'جاري التفكير والاستدلال اللحظي...'
                                    : 'Thinking in real time...'
                                  : isAr
                                  ? `التفكير والأدوات (${m.tools?.length || 0})`
                                  : `Thoughts & Tools (${m.tools?.length || 0})`}
                              </span>
                            </div>
                            {isTraceOpen ? (
                              <ChevronUp className="w-3.5 h-3.5 shrink-0" />
                            ) : (
                              <ChevronDown className="w-3.5 h-3.5 shrink-0" />
                            )}
                          </button>

                          {isTraceOpen && (
                            <div className="px-2.5 pb-2.5 pt-1 border-t border-slate-800/70 space-y-2">
                              {m.thought && m.thought.trim().length > 0 && (
                                <div className="text-[11px] text-slate-400 leading-relaxed whitespace-pre-wrap font-mono bg-slate-900/50 rounded-md p-2 max-h-40 overflow-y-auto">
                                  {m.thought}
                                </div>
                              )}

                              {m.tools && m.tools.length > 0 && (
                                <div className="space-y-1.5">
                                  {m.tools.map((tool) => {
                                    const showOut = Boolean(expandedToolOutput[tool.id]);
                                    return (
                                      <div
                                        key={tool.id}
                                        className="rounded-md border border-slate-800/80 bg-slate-900/50 px-2.5 py-1.5 text-[11px]"
                                      >
                                        <div className="flex items-center justify-between gap-2">
                                          <div className="flex items-center gap-1.5 min-w-0">
                                            {tool.status === 'running' ? (
                                              <RefreshCw className="w-3 h-3 animate-spin text-amber-400 shrink-0" />
                                            ) : tool.status === 'done' ? (
                                              <CheckCircle2 className="w-3 h-3 text-emerald-400 shrink-0" />
                                            ) : (
                                              <XCircle className="w-3 h-3 text-rose-400 shrink-0" />
                                            )}
                                            <span className="font-semibold text-slate-200 shrink-0">
                                              {getToolLabel(tool.name)}
                                            </span>
                                            {tool.summary && (
                                              <span className="text-slate-400 font-mono truncate">
                                                {tool.summary}
                                              </span>
                                            )}
                                          </div>

                                          <div className="flex items-center gap-1.5 shrink-0">
                                            {typeof tool.durationMs === 'number' && (
                                              <span className="text-[10px] font-mono text-slate-500 tabular-nums">
                                                {tool.durationMs}ms
                                              </span>
                                            )}
                                            {tool.output && (
                                              <button
                                                type="button"
                                                onClick={() =>
                                                  setExpandedToolOutput((prev) => ({
                                                    ...prev,
                                                    [tool.id]: !showOut,
                                                  }))
                                                }
                                                className="text-[10px] text-cyan-400 hover:underline cursor-pointer"
                                              >
                                                {showOut ? (isAr ? 'إخفاء' : 'Hide') : (isAr ? 'التفاصيل' : 'Details')}
                                              </button>
                                            )}
                                          </div>
                                        </div>

                                        {showOut && tool.output && (
                                          <pre className="mt-1.5 p-2 rounded bg-slate-950 border border-slate-800 text-[10px] text-slate-300 font-mono overflow-x-auto max-h-40 overflow-y-auto whitespace-pre-wrap break-all">
                                            {JSON.stringify(tool.output, null, 2)}
                                          </pre>
                                        )}
                                      </div>
                                    );
                                  })}
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      )}

                      {m.role === 'model' && m.fallbackReason && (
                        <div className="mb-2 px-2.5 py-1.5 rounded-lg bg-amber-500/10 border border-amber-500/25 text-[11px] text-amber-200/90 leading-snug">
                          {m.fallbackReason}
                        </div>
                      )}

                      {/* Uploaded Attachment Summary inside User Message */}
                      {m.role === 'user' && m.attachments && m.attachments.length > 0 && (
                        <div className="mb-2 flex flex-wrap gap-1.5">
                          {m.attachments.map((att) => {
                            const Icon = getArtifactCategoryIcon(att.category);
                            return (
                              <div
                                key={att.artifactId}
                                className="inline-flex items-center gap-1.5 px-2 py-1 rounded-md bg-slate-950/70 border border-emerald-500/30 text-[11px] font-mono text-emerald-200"
                              >
                                <Icon className="w-3 h-3 text-emerald-400 shrink-0" />
                                <span className="max-w-[180px] truncate">{att.filename}</span>
                                <span className="text-[10px] text-slate-400">
                                  {formatArtifactBytes(att.sizeBytes)}
                                </span>
                              </div>
                            );
                          })}
                        </div>
                      )}

                      {/* Interactive Per-Task Local Device Permission Request Cards */}
                      {m.role === 'model' && m.permissionRequests && m.permissionRequests.length > 0 && (
                        <div className="mb-3 space-y-2">
                          {m.permissionRequests.map((perm) => {
                            const isPending = perm.status === 'pending';
                            const isApproved = perm.status === 'approved';
                            const isHighRisk = perm.riskLevel === 'HIGH';
                            return (
                              <div
                                key={perm.permissionId}
                                className={`rounded-xl border p-3 space-y-2.5 text-xs ${
                                  isPending
                                    ? isHighRisk
                                      ? 'border-rose-500/50 bg-rose-950/20'
                                      : perm.isModification
                                      ? 'border-amber-500/50 bg-amber-950/15'
                                      : 'border-cyan-500/45 bg-cyan-950/15'
                                    : isApproved
                                    ? 'border-emerald-500/35 bg-emerald-500/5'
                                    : 'border-slate-700/80 bg-slate-950/70'
                                }`}
                              >
                                <div className="flex items-start justify-between gap-2 flex-wrap">
                                  <div className="flex items-center gap-2 min-w-0">
                                    <ShieldAlert
                                      className={`w-4 h-4 shrink-0 ${
                                        isPending
                                          ? isHighRisk
                                            ? 'text-rose-400'
                                            : perm.isModification
                                            ? 'text-amber-400'
                                            : 'text-cyan-400'
                                          : isApproved
                                          ? 'text-emerald-400'
                                          : 'text-slate-400'
                                      }`}
                                    />
                                    <div className="min-w-0">
                                      <div className="font-semibold text-slate-100">
                                        {isAr ? perm.titleAr : perm.titleEn}
                                      </div>
                                      <div className="text-[11px] text-slate-400">
                                        {perm.isModification
                                          ? isAr
                                            ? 'يتطلب موافقة صريحة: تعديل/تنفيذ فعلي على جهازك المحلي'
                                            : 'Explicit approval required: modifies files or runs on your device'
                                          : isAr
                                          ? 'طلب إذن قراءة/فحص محلي من جهازك'
                                          : 'Local device read/inspection permission request'}
                                      </div>
                                    </div>
                                  </div>

                                  <div className="flex items-center gap-2 font-mono text-[10px] shrink-0">
                                    <span
                                      className={
                                        perm.riskLevel === 'HIGH'
                                          ? 'text-rose-400 font-semibold'
                                          : perm.riskLevel === 'MEDIUM'
                                          ? 'text-amber-300 font-semibold'
                                          : 'text-cyan-300'
                                      }
                                    >
                                      RISK: {perm.riskLevel}
                                    </span>
                                    <span className="text-slate-600">·</span>
                                    <span className="text-slate-400">{perm.actionType}</span>
                                  </div>
                                </div>

                                {(perm.targetPath || perm.commandPreview || perm.cwd) && (
                                  <div
                                    className="rounded-lg border border-slate-800 bg-slate-950/90 px-2.5 py-2 space-y-1 font-mono text-[11px]"
                                    dir="ltr"
                                  >
                                    {perm.targetPath && (
                                      <div className="text-slate-200 break-all">
                                        <span className="text-slate-500">PATH: </span>
                                        {perm.targetPath}
                                      </div>
                                    )}
                                    {perm.commandPreview && (
                                      <div className="text-amber-300 break-all">
                                        <span className="text-slate-500">CMD: </span>
                                        {perm.commandPreview}
                                      </div>
                                    )}
                                    {perm.cwd && (
                                      <div className="text-slate-400 break-all">
                                        <span className="text-slate-500">CWD: </span>
                                        {perm.cwd}
                                      </div>
                                    )}
                                  </div>
                                )}

                                {perm.outsideDefaultWorkspace && (
                                  <div className="text-[11px] text-amber-300 flex items-center gap-1.5">
                                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                                    <span>
                                      {isAr
                                        ? 'تنبيه: هذا المسار خارج مجلد العمل الافتراضي (ضمن المجلدات المصرحة إضافياً).'
                                        : 'Notice: Target is outside default workspace (inside an extra allowed root).'}
                                    </span>
                                  </div>
                                )}

                                {perm.reason && (
                                  <div className="text-[11px] text-slate-300">
                                    <span className="text-slate-500">
                                      {isAr ? 'السبب: ' : 'Reason: '}
                                    </span>
                                    {perm.reason}
                                  </div>
                                )}

                                {perm.diffPreview && (
                                  <pre
                                    className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-[10px] font-mono text-slate-300 overflow-x-auto max-h-48 overflow-y-auto whitespace-pre"
                                    dir="ltr"
                                  >
                                    {perm.diffPreview}
                                  </pre>
                                )}

                                {isPending ? (
                                  <div className="flex items-center gap-2 pt-0.5 flex-wrap">
                                    <button
                                      type="button"
                                      disabled={Boolean(perm.busyDecision)}
                                      onClick={() =>
                                        handleRespondPermission(m.id, perm.permissionId, 'approve')
                                      }
                                      className="h-8 px-3 rounded-lg bg-accent-500 hover:bg-accent-400 text-[var(--ui-accent-fg)] font-semibold text-xs inline-flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50"
                                    >
                                      {perm.busyDecision === 'approve' ? (
                                        <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                                      ) : (
                                        <Check className="w-3.5 h-3.5" />
                                      )}
                                      <span>
                                        {isAr ? 'تصريح وتنفيذ هذه المهمة' : 'Approve & Execute Task'}
                                      </span>
                                    </button>
                                    <button
                                      type="button"
                                      disabled={Boolean(perm.busyDecision)}
                                      onClick={() =>
                                        handleRespondPermission(m.id, perm.permissionId, 'deny')
                                      }
                                      className="h-8 px-3 rounded-lg border border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 text-rose-300 font-medium text-xs inline-flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50"
                                    >
                                      {perm.busyDecision === 'deny' ? (
                                        <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                                      ) : (
                                        <Ban className="w-3.5 h-3.5" />
                                      )}
                                      <span>{isAr ? 'رفض المهمة' : 'Deny Task'}</span>
                                    </button>
                                  </div>
                                ) : (
                                  <div className="flex items-center gap-1.5 text-[11px] font-mono">
                                    {isApproved ? (
                                      <>
                                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                                        <span className="text-emerald-300">
                                          {isAr ? 'تم التصريح للمهمة وتنفيذها على الجهاز' : 'Approved & Executed Locally'}
                                        </span>
                                      </>
                                    ) : (
                                      <>
                                        <XCircle className="w-3.5 h-3.5 text-rose-400" />
                                        <span className="text-rose-300">
                                          {perm.status === 'timeout'
                                            ? isAr
                                              ? 'انتهت مهلة التصريح ولم يُنفّذ أي تعديل'
                                              : 'Timed out — no device changes made'
                                            : isAr
                                            ? 'رُفضت المهمة — لم يتم المساس بالجهاز'
                                            : 'Denied — no device changes made'}
                                        </span>
                                      </>
                                    )}
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}

                      {/* Live Streamed Answer Text */}
                      <div className="whitespace-pre-wrap break-words">
                        {m.content}
                        {m.role === 'model' && m.isStreaming && !m.content && !hasTrace && (
                          <span className="inline-flex items-center gap-1.5 text-emerald-400 text-xs font-mono">
                            <RefreshCw className="w-3 h-3 animate-spin" />
                            <span>{isAr ? 'جاري التوليد اللحظي...' : 'Streaming...'}</span>
                          </span>
                        )}
                      </div>

                      {/* Interrupted / Crash Snapshot Resume Banner */}
                      {m.role === 'model' && m.wasInterrupted && !m.isStreaming && (
                        <div className="mt-3 p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/35 flex flex-wrap items-center justify-between gap-2 text-xs">
                          <div className="flex items-center gap-2 min-w-0 text-amber-300">
                            <AlertTriangle className="w-4 h-4 shrink-0 text-amber-400" />
                            <span className="leading-snug">
                              {isAr
                                ? 'توقفت هذه الاستجابة فجأة أثناء التشغيل — تم حفظ آخر لقطة على الخادم ويمكنك مواصلتها الآن.'
                                : 'This response was interrupted mid-stream — the latest snapshot was preserved and can be resumed.'}
                            </span>
                          </div>
                          <div className="flex items-center gap-1.5 shrink-0">
                            <button
                              type="button"
                              disabled={isStreaming}
                              onClick={() => handleResumeInterrupted(m)}
                              className="h-7 px-2.5 rounded-md bg-amber-500 hover:bg-amber-400 text-slate-950 font-semibold text-[11px] inline-flex items-center gap-1 cursor-pointer disabled:opacity-40"
                            >
                              <Play className="w-3 h-3 fill-current" />
                              <span>{isAr ? 'مواصلة الاستجابة' : 'Resume Reply'}</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => handleDismissInterrupted(m.id)}
                              className="h-7 px-2 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 text-[11px] cursor-pointer"
                            >
                              {isAr ? 'تجاهل' : 'Dismiss'}
                            </button>
                          </div>
                        </div>
                      )}

                      {/* Grounding Citations */}
                      {m.role === 'model' && m.grounding?.sources && m.grounding.sources.length > 0 && (
                        <div className="mt-3 pt-2.5 border-t border-slate-800/80 space-y-1.5">
                          <div className="flex items-center gap-1.5 text-emerald-400 font-mono text-[10px]">
                            <Globe className="w-3 h-3 shrink-0" />
                            <span>{isAr ? 'مصادر Google الحية:' : 'Live Google Sources:'}</span>
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {m.grounding.sources
                              .filter((src) => isSafeHttpUrl(src.url))
                              .map((src, sIdx) => (
                                <a
                                  key={sIdx}
                                  href={src.url}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="inline-flex items-center gap-1 h-6 px-2 bg-slate-950 hover:bg-slate-900 text-cyan-300 border border-slate-800 hover:border-cyan-500/40 rounded-md text-[10px] transition-colors max-w-[220px] truncate font-mono"
                                  title={src.title}
                                >
                                  <ExternalLink className="w-2.5 h-2.5 shrink-0 text-cyan-400" />
                                  <span className="truncate">{src.title}</span>
                                </a>
                              ))}
                          </div>
                        </div>
                      )}

                      {/* Footer Actions & Metadata */}
                      {m.role === 'model' && !m.isStreaming && m.content.trim().length > 0 && (
                        <div className="mt-2.5 pt-2 border-t border-slate-800/60 flex items-center justify-between gap-2 flex-wrap">
                          <ActionToolbar
                            content={m.content}
                            title={isAr ? 'استجابة المحلل الذكي' : 'AI Analyst Response'}
                            lang={lang}
                            size="sm"
                          />

                          <div className="flex items-center gap-2 text-[10px] text-slate-500 font-mono tabular-nums">
                            {m.usedModel && <span className="text-slate-400">{m.usedModel}</span>}
                            {m.protocol && (
                              <>
                                <span>·</span>
                                <span className="text-emerald-400/80">{m.protocol}</span>
                              </>
                            )}
                            {m.timestamp && (
                              <>
                                <span>·</span>
                                <span className="inline-flex items-center gap-1">
                                  <Clock className="w-3 h-3" />
                                  {new Date(m.timestamp).toLocaleTimeString([], {
                                    hour: '2-digit',
                                    minute: '2-digit',
                                  })}
                                </span>
                              </>
                            )}
                          </div>
                        </div>
                      )}
                    </div>

                    {m.role === 'user' && (
                      <div className="w-7 h-7 rounded-lg bg-slate-900 border border-slate-800 flex items-center justify-center text-slate-400 shrink-0 mt-0.5">
                        <User className="w-3.5 h-3.5" />
                      </div>
                    )}
                  </div>
                );
              })}
              <div ref={chatEndRef} />
            </div>
          )}
        </div>
      </div>

      {/* Anchored Full-Width Writing Bar with Universal Upload & Live Pattern Intent Engine */}
      <div className="shrink-0 border-t border-slate-800/80 bg-slate-950 px-2 sm:px-3 pt-2 pb-[max(0.75rem,env(safe-area-inset-bottom))]">
        <form onSubmit={handleSubmit} className="w-full space-y-2">
          {/* Hidden Universal File Input (accepts any file, image, video, audio, packet, archive, binary) */}
          <input
            ref={fileInputRef}
            type="file"
            multiple
            className="hidden"
            onChange={(e) => {
              if (e.target.files) void handleFilesSelected(e.target.files);
            }}
          />

          {/* Upload Error Notice */}
          {uploadError && (
            <div className="flex items-center justify-between gap-2 rounded-lg border border-rose-500/35 bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-300">
              <div className="flex items-center gap-1.5 min-w-0">
                <AlertTriangle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                <span className="truncate">{uploadError}</span>
              </div>
              <button
                type="button"
                onClick={() => setUploadError(null)}
                className="text-rose-300 hover:text-slate-100 cursor-pointer shrink-0"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          )}

          {/* Pending Uploaded Attachments Strip + Auto-Analysis Actions */}
          {pendingAttachments.length > 0 && (
            <div className="rounded-lg border border-cyan-500/30 bg-slate-900/75 px-2.5 py-2 space-y-2">
              <div className="flex flex-wrap items-center gap-1.5">
                {pendingAttachments.map((att) => {
                  const Icon = getArtifactCategoryIcon(att.category);
                  return (
                    <div
                      key={att.artifactId}
                      className="inline-flex items-center gap-1.5 h-7 px-2 rounded-md bg-slate-950 border border-slate-800 text-[11px] text-slate-200 max-w-full"
                    >
                      <Icon className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                      <span className="font-medium truncate max-w-[160px]">{att.filename}</span>
                      <span className="font-mono text-[10px] text-slate-400 shrink-0">
                        {att.magicType} · {formatArtifactBytes(att.sizeBytes)}
                      </span>
                      <span className="font-mono text-[10px] text-emerald-400/80 hidden sm:inline shrink-0">
                        {att.sha256.slice(0, 8)}
                      </span>
                      <button
                        type="button"
                        onClick={() => removePendingAttachment(att.artifactId)}
                        className="text-slate-500 hover:text-rose-400 cursor-pointer shrink-0 ms-0.5"
                        title={isAr ? 'إزالة المرفق' : 'Remove attachment'}
                      >
                        <X className="w-3 h-3" />
                      </button>
                    </div>
                  );
                })}
              </div>

              {!isStreaming && attachmentActions.length > 0 && (
                <div className="flex items-center gap-1.5 overflow-x-auto pb-0.5">
                  {attachmentActions.map((act) => (
                    <button
                      key={act.id}
                      type="button"
                      onClick={() => sendMessage(act.prompt)}
                      className="shrink-0 h-6.5 px-2 rounded-md bg-slate-950/90 hover:bg-cyan-500/15 border border-slate-800 hover:border-cyan-500/45 text-[11px] text-slate-200 hover:text-cyan-300 inline-flex items-center gap-1.5 transition-colors cursor-pointer"
                    >
                      <span className="font-mono text-[10px] text-cyan-400">{act.badge}</span>
                      <span className="text-slate-700">|</span>
                      <span className="whitespace-nowrap">{act.label}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Smart Live Pattern & Intent Detection Strip */}
          {!isStreaming && liveIntent.actions.length > 0 && (
            <div className="rounded-lg border border-emerald-500/25 bg-slate-900/65 px-2.5 py-2 space-y-1.5">
              <div className="flex items-center justify-between gap-2 text-[11px]">
                <div className="flex items-center gap-1.5 min-w-0 text-emerald-400">
                  <Wand2 className="w-3 h-3 shrink-0" />
                  <span className="font-medium shrink-0">
                    {isAr ? 'تم فهم النمط والنية:' : 'Detected pattern & intent:'}
                  </span>
                  <span className="font-mono text-slate-300 truncate">
                    {(isAr ? liveIntent.detectedTypesAr : liveIntent.detectedTypesEn).join(' · ')}
                  </span>
                </div>
              </div>
              <div className="flex items-center gap-1.5 overflow-x-auto pb-0.5">
                {liveIntent.actions.map((act) => (
                  <button
                    key={act.id}
                    type="button"
                    onClick={() => sendMessage(isAr ? act.promptAr : act.promptEn)}
                    className="shrink-0 h-7 px-2.5 rounded-md bg-slate-950/90 hover:bg-emerald-500/15 border border-slate-800 hover:border-emerald-500/45 text-[11px] text-slate-200 hover:text-emerald-300 inline-flex items-center gap-1.5 transition-colors cursor-pointer"
                  >
                    <span className="font-mono text-[10px] text-emerald-400">{isAr ? act.badgeAr : act.badgeEn}</span>
                    <span className="text-slate-700">|</span>
                    <span className="whitespace-nowrap">{isAr ? act.labelAr : act.labelEn}</span>
                  </button>
                ))}
              </div>
            </div>
          )}

          <div ref={quickActionsRef} className="relative">
            {/* Quick Actions Popover Menu */}
            {showQuickActions && (
              <div
                role="menu"
                aria-label={isAr ? 'قائمة الإجراءات السريعة' : 'Quick Actions Menu'}
                dir={isAr ? 'rtl' : 'ltr'}
                className="absolute bottom-full mb-2 start-0 end-0 sm:end-auto sm:w-[560px] max-w-full z-40 rounded-xl bg-slate-900 border border-slate-800 shadow-2xl overflow-hidden"
              >
                <div className="px-3 py-2.5 border-b border-slate-800 bg-slate-950/70 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <Zap className="w-3.5 h-3.5 text-accent-400 shrink-0" />
                    <span className="text-xs font-semibold text-slate-100">
                      {isAr ? 'قائمة الإجراءات السريعة (OSINT)' : 'Quick Actions Menu'}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setShowQuickActions(false)}
                    className="h-6 w-6 rounded-md text-slate-400 hover:text-slate-100 hover:bg-slate-800 flex items-center justify-center cursor-pointer"
                    aria-label={isAr ? 'إغلاق' : 'Close'}
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>

                {/* Optional Target Input for 1-Click Execution */}
                <div className="px-3 py-2 border-b border-slate-800/80 bg-slate-950/40 flex items-center gap-2">
                  <Search className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                  <input
                    type="text"
                    value={quickActionTarget}
                    onChange={(e) => setQuickActionTarget(e.target.value)}
                    placeholder={
                      isAr
                        ? 'أدخل هدفاً (نطاق، IP، رابط، بريد، CVE) للتنفيذ بضغطة واحدة أو اتركه فارغاً لتعبئة القالب...'
                        : 'Enter target (domain, IP, URL, email, CVE) to run in 1 click, or leave empty to fill template...'
                    }
                    className="flex-1 min-w-0 bg-transparent text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none font-mono"
                  />
                  {quickActionTarget && (
                    <button
                      type="button"
                      onClick={() => setQuickActionTarget('')}
                      className="text-slate-500 hover:text-slate-200 cursor-pointer shrink-0"
                    >
                      <X className="w-3 h-3" />
                    </button>
                  )}
                </div>

                {/* Templates Grid */}
                <div className="p-2.5 max-h-[300px] overflow-y-auto grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                  {QUICK_ACTIONS_TEMPLATES.map((tpl) => {
                    const Icon = tpl.icon;
                    const hasResolvedTarget = Boolean(
                      quickActionTarget.trim() || extractTargetHintFromText(input)
                    );
                    const runsImmediately = !tpl.requiresTarget || hasResolvedTarget;
                    return (
                      <div
                        key={tpl.id}
                        className="group flex items-stretch rounded-lg bg-slate-950/75 hover:bg-slate-950 border border-slate-800/90 hover:border-accent-500/45 transition-colors overflow-hidden"
                      >
                        <button
                          type="button"
                          disabled={isStreaming}
                          onClick={() => applyQuickActionTemplate(tpl, 'auto')}
                          className="flex-1 min-w-0 px-2.5 py-2 text-start flex items-start gap-2 cursor-pointer disabled:opacity-45"
                        >
                          <div className="w-7 h-7 rounded-md bg-accent-500/10 border border-accent-500/25 text-accent-400 flex items-center justify-center shrink-0 mt-0.5">
                            <Icon className="w-3.5 h-3.5" />
                          </div>
                          <div className="min-w-0 flex-1 space-y-0.5">
                            <div className="flex items-center justify-between gap-1.5">
                              <span className="text-xs font-semibold text-slate-100 group-hover:text-accent-400 truncate">
                                {isAr ? tpl.labelAr : tpl.labelEn}
                              </span>
                              <span className="text-[9px] font-mono text-slate-400 bg-slate-900 border border-slate-800 px-1.5 py-0.5 rounded shrink-0">
                                {runsImmediately
                                  ? isAr
                                    ? 'تشغيل'
                                    : 'Run'
                                  : tpl.badge}
                              </span>
                            </div>
                            <p className="text-[10px] text-slate-400 truncate">
                              {isAr ? tpl.descAr : tpl.descEn}
                            </p>
                          </div>
                        </button>

                        <button
                          type="button"
                          onClick={() => applyQuickActionTemplate(tpl, 'prefill')}
                          title={isAr ? 'تعبئة القالب للتعديل قبل الإرسال' : 'Insert template into composer'}
                          className="px-2 flex items-center justify-center text-slate-500 hover:text-cyan-300 hover:bg-slate-800/70 border-s border-slate-800/70 transition-colors cursor-pointer shrink-0"
                        >
                          <PenLine className="w-3 h-3" />
                        </button>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            <div className="flex items-end gap-2 bg-slate-900/70 border border-slate-800 focus-within:border-accent-500/50 rounded-xl px-2.5 py-2 transition-colors">
              <button
                type="button"
                onClick={toggleQuickActionsMenu}
                disabled={isStreaming}
                className={`h-8 px-2 rounded-lg border inline-flex items-center gap-1 transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed shrink-0 text-[11px] font-medium ${
                  showQuickActions
                    ? 'bg-accent-500/20 border-accent-500/50 text-accent-300'
                    : 'bg-slate-950/80 hover:bg-slate-800 border-slate-800 text-slate-300 hover:text-accent-400'
                }`}
                title={isAr ? 'قائمة الإجراءات السريعة (قوالب OSINT)' : 'Quick Actions Menu (OSINT Templates)'}
              >
                <Zap className="w-3.5 h-3.5 text-accent-400 shrink-0" />
                <span className="hidden sm:inline">{isAr ? 'إجراءات سريعة' : 'Quick Actions'}</span>
              </button>

              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                disabled={isUploading || isStreaming}
                className="h-8 w-8 rounded-lg bg-slate-950/80 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-cyan-300 flex items-center justify-center transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed shrink-0"
                title={
                  isAr
                    ? 'رفع أي ملف أو صورة أو فيديو أو حزمة (PCAP/HAR/EML/ZIP/PDF...) للتحليل التلقائي'
                    : 'Attach any file, image, video, PCAP, HAR, EML, PDF, or binary for auto analysis'
                }
              >
                {isUploading ? (
                  <RefreshCw className="w-3.5 h-3.5 animate-spin text-cyan-400" />
                ) : (
                  <Paperclip className="w-3.5 h-3.5" />
                )}
              </button>

              <textarea
                ref={textareaRef}
                rows={1}
                value={input}
                onChange={(e) => setInput(e.target.value)}
                onKeyDown={handleKeyDown}
                placeholder={
                  pendingAttachments.length > 0
                    ? isAr
                      ? 'اكتب ما تريد فحصه في المرفقات أو اضغط إرسال للتحليل الجنائي الشامل...'
                      : 'Describe what to analyze in the attachments, or press Send for full forensics...'
                    : isAr
                    ? 'اكتب سؤالك، أو اختر من الإجراءات السريعة، أو ارفع ملفاً...'
                    : 'Ask a question, pick a Quick Action, or attach a file...'
                }
                className="flex-1 min-w-0 bg-transparent resize-none text-sm text-slate-100 placeholder-slate-500 focus:outline-none leading-6 max-h-32 sm:max-h-36 py-0.5"
              />
              {isStreaming ? (
                <button
                  type="button"
                  onClick={handleStopStream}
                  className="h-8 w-8 rounded-lg bg-rose-500 hover:bg-rose-400 text-white flex items-center justify-center transition-colors cursor-pointer shrink-0"
                  title={isAr ? 'إيقاف البث' : 'Stop streaming'}
                >
                  <Square className="w-3.5 h-3.5 fill-current" />
                </button>
              ) : (
                <button
                  type="submit"
                  disabled={(!input.trim() && pendingAttachments.length === 0) || isUploading}
                  className="h-8 w-8 rounded-lg bg-accent-500 hover:bg-accent-400 text-[var(--ui-accent-fg)] flex items-center justify-center transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed shrink-0"
                  title={isAr ? 'إرسال' : 'Send'}
                >
                  <Send className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          </div>
        </form>
      </div>

      <ConfirmDialogModal
        isOpen={confirmAction !== null}
        title={
          confirmAction?.kind === 'clear_all'
            ? isAr
              ? 'تأكيد مسح جميع المحادثات'
              : 'Confirm Clear All Conversations'
            : isAr
            ? 'تأكيد مسح المحادثة'
            : 'Confirm Delete Conversation'
        }
        message={
          confirmAction?.kind === 'clear_all'
            ? isAr
              ? `هل أنت متأكد من حذف جميع المحادثات المحفوظة (${sessions.length} محادثة) من السجل والخادم؟ لا يمكن التراجع عن هذا الإجراء.`
              : `Are you sure you want to permanently delete all ${sessions.length} saved conversations? This cannot be undone.`
            : confirmAction?.kind === 'delete_session'
            ? isAr
              ? `هل أنت متأكد من حذف المحادثة "${confirmAction.title || ''}" نهائياً؟`
              : `Are you sure you want to permanently delete conversation "${confirmAction.title || ''}"?`
            : isAr
            ? 'هل أنت متأكد من مسح هذه المحادثة الحالية بالكامل من السجل؟'
            : 'Are you sure you want to permanently clear the current conversation from history?'
        }
        confirmLabel={
          confirmAction?.kind === 'clear_all'
            ? isAr
              ? 'نعم، مسح جميع المحادثات'
              : 'Yes, Clear All Chats'
            : isAr
            ? 'نعم، مسح المحادثة'
            : 'Yes, Clear Chat'
        }
        cancelLabel={isAr ? 'إلغاء' : 'Cancel'}
        tone="danger"
        lang={lang}
        onConfirm={() => {
          const action = confirmAction;
          setConfirmAction(null);
          if (!action) return;
          if (action.kind === 'clear_all') {
            handleStopStream();
            lastSyncedKeyRef.current = 'cleared_all';
            messagesRef.current = [];
            setMessages([]);
            setCurrentChatId(null);
            if (onClearAllChats) {
              onClearAllChats();
            } else {
              setSessions([]);
            }
          } else if (action.kind === 'delete_session' && action.chatId) {
            const deletingCurrent = action.chatId === currentChatIdRef.current;
            if (deletingCurrent) {
              handleStopStream();
              lastSyncedKeyRef.current = 'deleted_current';
              messagesRef.current = [];
              setMessages([]);
              setCurrentChatId(null);
            }
            if (onDeleteChatSession) {
              onDeleteChatSession(action.chatId);
            } else {
              setSessions((prev) => prev.filter((s) => s.id !== action.chatId));
            }
          } else if (action.kind === 'clear_current') {
            const targetId = action.chatId || currentChatIdRef.current;
            handleStopStream();
            lastSyncedKeyRef.current = 'cleared_current';
            messagesRef.current = [];
            setMessages([]);
            setCurrentChatId(null);
            if (targetId) {
              if (onDeleteChatSession) {
                onDeleteChatSession(targetId);
              } else {
                setSessions((prev) => prev.filter((s) => s.id !== targetId));
              }
            }
          }
        }}
        onCancel={() => setConfirmAction(null)}
      />
    </div>
  );
};
