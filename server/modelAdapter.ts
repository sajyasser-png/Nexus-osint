import { GoogleGenAI, ThinkingLevel } from '@google/genai';
import { AgentToolId, buildFunctionDeclarations, executeAgentTool } from './osintTools';
import type { LocalExecutionBridge } from './localAgent';
import {
  getActiveGeminiApiKey,
  getKeyCacheFingerprint,
  registerKeyEvictionListener,
} from './keyContext';
import { getArtifactInlineDataPart, UploadedArtifactManifest } from './artifactForensics';
import { discoverAvailableCommands } from './cliToolkit';

export type ApiVersionId = 'default' | 'v1beta' | 'v1alpha' | 'v1';

export type ExecutionProtocol =
  | 'native-stream'
  | 'react-stream'
  | 'interactions-stream'
  | 'non-stream-bridge'
  | 'embedding-inspect';

export interface StreamEmitter {
  send: (event: string, payload: Record<string, any>) => void;
  isClosed: () => boolean;
}

export interface RunUniversalAgentParams {
  requestedModel: string;
  message: string;
  history: Array<{ role: string; content: string }>;
  toolSet: Set<AgentToolId>;
  thinkingLevel: ThinkingLevel;
  systemInstruction: string;
  timestampISO: string;
  attachments?: UploadedArtifactManifest[];
  localBridge?: LocalExecutionBridge;
  emitter: StreamEmitter;
}

export interface RunUniversalAgentResult {
  usedModel: string;
  requestedModel: string;
  protocol: ExecutionProtocol;
  apiVersion: ApiVersionId;
  mode: string;
  fallbackApplied: boolean;
  fallbackReason?: string;
  grounding: {
    isGrounded: boolean;
    searchQueries: string[];
    sources: Array<{ title: string; url: string }>;
  };
}

// Key-scoped & tool-profile-scoped protocol optimizer cache
// NEVER excludes or blacklists any model — every model is always attempted!
type ToolProfile = 'plain' | 'search-only' | 'agent';

const modelProtocolHint = new Map<string, { protocol: ExecutionProtocol; apiVersion: ApiVersionId; foldSystem?: boolean }>();
const MAX_PROTOCOL_HINTS = 192;

const RECOVERY_MODELS = ['gemini-4-hydrogen', 'gemini-3.5-flash', 'gemini-3.1-flash-lite'];

// Multi-API-Version, key-scoped client pool (server-side only)
const clientPool = new Map<string, GoogleGenAI>();
const MAX_CLIENT_POOL_SIZE = 48;

registerKeyEvictionListener((fingerprint) => {
  for (const key of Array.from(clientPool.keys())) {
    if (key.endsWith(`:${fingerprint}`)) {
      clientPool.delete(key);
    }
  }
  for (const key of Array.from(modelProtocolHint.keys())) {
    if (key.startsWith(`${fingerprint}:`)) {
      modelProtocolHint.delete(key);
    }
  }
});

function getToolProfile(toolSet: Set<AgentToolId>): ToolProfile {
  if (toolSet.size === 0) return 'plain';
  if (toolSet.size === 1 && toolSet.has('search')) return 'search-only';
  return 'agent';
}

function getProtocolHintKey(modelId: string, toolProfile: ToolProfile): string {
  return `${getKeyCacheFingerprint(getActiveGeminiApiKey())}:${modelId}:${toolProfile}`;
}

function setProtocolHint(
  modelId: string,
  toolProfile: ToolProfile,
  hint: { protocol: ExecutionProtocol; apiVersion: ApiVersionId; foldSystem?: boolean }
) {
  const key = getProtocolHintKey(modelId, toolProfile);
  if (modelProtocolHint.size >= MAX_PROTOCOL_HINTS && !modelProtocolHint.has(key)) {
    const oldest = modelProtocolHint.keys().next().value;
    if (oldest) modelProtocolHint.delete(oldest);
  }
  modelProtocolHint.set(key, hint);
}

export function createProbeGenAiClient(apiKey: string, apiVersion: ApiVersionId = 'default'): GoogleGenAI {
  const opts: Record<string, any> = {
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  };
  if (apiVersion !== 'default') {
    opts.apiVersion = apiVersion;
  }
  return new GoogleGenAI(opts);
}

export function getGenAiClient(apiVersion: ApiVersionId = 'default'): GoogleGenAI {
  const activeKey = getActiveGeminiApiKey();
  const fingerprint = getKeyCacheFingerprint(activeKey);
  const poolKey = `${apiVersion}:${fingerprint}`;

  const existing = clientPool.get(poolKey);
  if (existing) return existing;

  if (clientPool.size >= MAX_CLIENT_POOL_SIZE) {
    const oldestKey = clientPool.keys().next().value;
    if (oldestKey) clientPool.delete(oldestKey);
  }

  const client = createProbeGenAiClient(activeKey, apiVersion);
  clientPool.set(poolKey, client);
  return client;
}

export function getErrorStatus(err: any): number | undefined {
  return typeof err?.status === 'number'
    ? err.status
    : typeof err?.code === 'number'
    ? err.code
    : undefined;
}

export function isQuotaOrRateLimitError(err: any): boolean {
  const status = getErrorStatus(err);
  const msg = String(err?.message || '');
  return (
    status === 429 ||
    msg.includes('429') ||
    msg.includes('RESOURCE_EXHAUSTED') ||
    msg.toLowerCase().includes('quota') ||
    msg.toLowerCase().includes('rate limit')
  );
}

export function isAuthError(err: any): boolean {
  const status = getErrorStatus(err);
  const msg = String(err?.message || '');
  return (
    status === 401 ||
    status === 403 ||
    msg.includes('PERMISSION_DENIED') ||
    msg.includes('API_KEY_INVALID')
  );
}

export function isNotFoundError(err: any): boolean {
  const status = getErrorStatus(err);
  const msg = String(err?.message || '');
  return status === 404 || msg.includes('NOT_FOUND') || msg.includes('is not found');
}

export function isTransientServerError(err: any): boolean {
  const status = getErrorStatus(err);
  const msg = String(err?.message || '').toLowerCase();
  return (
    status === 503 ||
    status === 500 ||
    msg.includes('503') ||
    msg.includes('unavailable') ||
    msg.includes('high demand') ||
    msg.includes('overloaded') ||
    msg.includes('internal error')
  );
}

async function sleepMs(ms: number) {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

function isDeveloperInstructionUnsupported(err: any): boolean {
  const msg = String(err?.message || '').toLowerCase();
  return (
    msg.includes('developer instruction is not enabled') ||
    msg.includes('system instruction') ||
    msg.includes('system_instruction')
  );
}

function isManagedAgentModel(modelId: string): boolean {
  const lower = modelId.toLowerCase();
  return lower.startsWith('antigravity-') || lower.startsWith('deep-research-');
}

function isOmniModel(modelId: string): boolean {
  return modelId.toLowerCase().includes('omni');
}

function isEmbeddingModel(modelId: string): boolean {
  return modelId.toLowerCase().includes('embedding');
}

function isGemmaModel(modelId: string): boolean {
  return modelId.toLowerCase().startsWith('gemma-');
}

function isRoboticsModel(modelId: string): boolean {
  return modelId.toLowerCase().includes('robotics');
}

function isMediaOrNonTextToolModel(modelId: string): boolean {
  const lower = modelId.toLowerCase();
  return (
    lower.includes('-image') ||
    lower.includes('nano-banana') ||
    lower.includes('transcribe') ||
    lower.includes('-tts')
  );
}

function supportsNativeGoogleSearch(modelId: string): boolean {
  const lower = modelId.toLowerCase();
  if (isGemmaModel(lower) || isMediaOrNonTextToolModel(lower) || isEmbeddingModel(lower)) {
    return false;
  }
  return (
    lower.startsWith('gemini-2.5') ||
    lower.startsWith('gemini-3') ||
    lower.startsWith('gemini-4') ||
    isRoboticsModel(lower)
  );
}

function supportsHybridGoogleSearchAndFn(modelId: string): boolean {
  const lower = modelId.toLowerCase();
  if (isMediaOrNonTextToolModel(lower) || isGemmaModel(lower) || isEmbeddingModel(lower)) {
    return false;
  }
  return lower.startsWith('gemini-4-') || lower.startsWith('gemini-3');
}

function isSlowReasoningModel(modelId: string): boolean {
  const lower = modelId.toLowerCase();
  return (
    isGemmaModel(lower) ||
    isRoboticsModel(lower) ||
    lower.includes('pro') ||
    lower.includes('carbon') ||
    lower.includes('neon') ||
    lower.includes('argon')
  );
}

function isSpecializedNonToolModel(modelId: string): boolean {
  return isMediaOrNonTextToolModel(modelId) || isGemmaModel(modelId) || isRoboticsModel(modelId);
}

export function resolveThinkingLevelForModel(modelId: string, requestedLevel: ThinkingLevel): ThinkingLevel {
  const lower = modelId.toLowerCase();
  if (requestedLevel === ThinkingLevel.XHIGH) {
    // Only gemini-4-neon and gemini-4-hydrogen natively accept XHIGH; clamp others safely to HIGH
    return lower === 'gemini-4-neon' || lower === 'gemini-4-hydrogen'
      ? ThinkingLevel.XHIGH
      : ThinkingLevel.HIGH;
  }
  if (requestedLevel === ThinkingLevel.MINIMAL && lower.startsWith('gemini-4-')) {
    return ThinkingLevel.LOW;
  }
  return requestedLevel;
}

function sanitizeConfigForModel(model: string, config?: Record<string, any>): Record<string, any> | undefined {
  const cleaned = config ? { ...config } : {};
  if (model.startsWith('gemini-4-')) {
    delete cleaned.temperature;
    delete cleaned.topP;
    delete cleaned.topK;
    delete cleaned.candidateCount;
    if (cleaned.thinkingConfig?.thinkingBudget !== undefined) {
      delete cleaned.thinkingConfig.thinkingBudget;
    }
    if (!cleaned.thinkingConfig) {
      cleaned.thinkingConfig = { thinkingLevel: ThinkingLevel.LOW };
    } else if (cleaned.thinkingConfig.thinkingLevel) {
      cleaned.thinkingConfig = {
        ...cleaned.thinkingConfig,
        thinkingLevel: resolveThinkingLevelForModel(model, cleaned.thinkingConfig.thinkingLevel),
      };
    }
  }
  return Object.keys(cleaned).length > 0 ? cleaned : undefined;
}

function applyThinkingConfig(
  cfg: Record<string, any>,
  modelId: string,
  includeThoughts: boolean,
  requestedLevel: ThinkingLevel,
  stripThinkingConfig: boolean
): void {
  if (stripThinkingConfig) {
    delete cfg.thinkingConfig;
    return;
  }

  const lower = modelId.toLowerCase();
  if (isGemmaModel(lower) || isMediaOrNonTextToolModel(lower)) {
    return;
  }

  if (includeThoughts) {
    if (lower.startsWith('gemini-4-') || lower.startsWith('gemini-3')) {
      cfg.thinkingConfig = {
        includeThoughts: true,
        thinkingLevel: resolveThinkingLevelForModel(modelId, requestedLevel),
      };
    } else {
      cfg.thinkingConfig = {
        includeThoughts: true,
      };
    }
    return;
  }

  // Thinking disabled explicitly by user:
  if (lower.startsWith('gemini-4-')) {
    cfg.thinkingConfig = { thinkingLevel: ThinkingLevel.LOW };
  } else if (lower === 'gemini-3.1-flash-lite') {
    cfg.thinkingConfig = { thinkingLevel: ThinkingLevel.MINIMAL };
  } else if (
    (lower.startsWith('gemini-2.5-flash') || isRoboticsModel(lower)) &&
    !lower.includes('pro')
  ) {
    // Gemini 2.5 Flash / Flash-Lite / Robotics ER support thinkingBudget: 0 to disable thinking cleanly
    cfg.thinkingConfig = { thinkingBudget: 0 };
  }
}

/**
 * Builds the concise Universal ReAct Tool-Protocol instruction block
 * so ANY model (even without native function calling) can invoke all 7 OSINT tools + thoughts.
 */
function buildReactProtocolPrompt(
  baseSystemInstruction: string,
  toolSet: Set<AgentToolId>,
  attachments?: UploadedArtifactManifest[],
  isLocalhost = false
): string {
  const toolSpecs: string[] = [];
  const hasAttachments = Boolean(attachments && attachments.length > 0);

  if (hasAttachments || toolSet.has('read') || toolSet.has('fetch') || toolSet.has('shell')) {
    toolSpecs.push(
      `- inspect_uploaded_artifact: {"artifactId":"art_...","focus":"auto"} -> تحليل جنائي لأي ملف مرفق (صورة EXIF/GPS، حزم شبكة PCAP/HAR، بريد EML، ملفات تنفيذية ZIP/PE/ELF، فيديوهات/صوت/PDF، وسجلات مع MD5/SHA256 والإنتروبيا والأسرار والـ IOCs)`
    );
  }
  if (toolSet.has('shell')) {
    const discoveredNames = discoverAvailableCommands(false).availableNames.join(', ');
    toolSpecs.push(
      `- dns_intel: {"domain":"example.com"} -> استعلام سجلات DNS الحقيقية (A, AAAA, MX, TXT, NS, CNAME)`,
      `- ssl_inspect: {"host":"example.com"} -> فحص شهادة SSL/TLS الحية (المُصدر، SANs، الانتهاء، التشفير)`,
      `- rdap_lookup: {"target":"example.com أو IP"} -> استعلام RDAP/WHOIS (المسجّل، عمر النطاق، النطاق الشبكي)`,
      `- subdomain_enum: {"domain":"example.com"} -> استكشاف النطاقات الفرعية عبر سجلات الشفافية crt.sh`,
      `- ip_intel: {"target":"IP أو نطاق"} -> استخبارات IP (الموقع الجغرافي، ASN، VPN/Tor، PTR، قوائم الحظر DNSBL)`,
      `- asn_bgp_intel: {"target":"AS13335 أو IP أو نطاق"} -> استعلام مسارات BGP و RIPEstat والسوابق المعلنة وجهات الإساءة`,
      `- whois_reverse_pivot: {"domain":"example.com"} -> ربط البنية التحتية والنطاقات الشقيقة من شهادات TLS SAN و DNS`,
      `- grep_search: {"pattern":"نص أو regex","path":"src","ignoreCase":true,"regex":true} -> بحث فوري داخل ملفات المشروع أو المرفقات عبر grep`,
      `- find_files: {"directory":"src","namePattern":"*.ts","maxDepth":3} -> البحث عن الملفات والمجلدات داخل مساحة العمل (find)`,
      `- cli_available_tools: {"refresh":false} -> عرض جميع أدوات run_command المتاحة والمثبتة في النظام حالياً`,
      `- run_command: {"command":"grep|find|ls|stat|file|strings|head|tail|cat|sed|awk|sort|uniq|wc|base64|sha256sum|curl|whois|ping|openssl|ss|ps|free|df|git|...","args":["..."],"stdin":"اختياري","artifactId":"اختياري"} -> تشغيل أدوات سطر الأوامر الآمنة للقراءة فقط (الأدوات المتوفرة الآن: ${discoveredNames})`,
      `- shell_exec: {"command":"...","args":["..."]} -> واجهة بديلة لتنفيذ أوامر run_command الآمنة`
    );
  }
  if (toolSet.has('fetch') || toolSet.has('shell')) {
    toolSpecs.push(
      `- security_headers_audit: {"url":"https://example.com"} -> تقييم ترويسات الأمان (A+ إلى F) وكشف التقنيات و TLS`
    );
  }
  if (toolSet.has('fetch')) {
    toolSpecs.push(
      `- fetch_web: {"url":"https://example.com"} -> جلب صفحة ويب حقيقية وفحص الترويسات وعنوان IP`
    );
  }
  if (toolSet.has('read')) {
    toolSpecs.push(
      `- read_resource: {"target":"URL أو مسار أو نص","mode":"auto"} -> قراءة عميقة واستخراج مؤشرات IOC`,
      `- email_osint: {"email":"user@example.com"} -> تحري البريد الإلكتروني (المزود، بريد مؤقت، SPF/DMARC، Gravatar)`,
      `- ioc_extract: {"text":"نص أو سجل خام"} -> استخراج وتفكيك IOCs وهاشات وCVEs ومحافظ وJWT وBase64`,
      `- cve_intel: {"query":"CVE-2024-3094"} -> استخبارات الثغرات الحية من NIST NVD وMITRE وFIRST EPSS وكتالوج CISA KEV`,
      `- crypto_intel: {"address":"bc1... أو 0x..."} -> تحري محافظ Bitcoin وEthereum الحية (الرصيد، المعاملات، نوع العنوان/العقد الذكي)`
    );
  }
  if (toolSet.has('read') || toolSet.has('shell')) {
    toolSpecs.push(
      `- hash_malware_lookup: {"hash":"MD5/SHA1/SHA256"} -> فحص بصمات الملفات عبر CIRCL Hashlookup و ThreatFox و Team Cymru MHR`
    );
  }
  if (toolSet.has('read') || toolSet.has('search')) {
    toolSpecs.push(
      `- code_repo_osint: {"target":"owner/repo أو اسم مستخدم GitHub"} -> استخبارات مستودعات GitHub وإيميلات المطورين والتنبيهات`,
      `- username_recon: {"username":"handle"} -> فحص وجود اسم مستخدم حياً عبر 18 منصة رئيسية`,
      `- threat_feed_ioc: {"indicator":"IP أو نطاق أو هاش"} -> فحص ThreatFox و Feodo Botnet C2 و Tor Exit List حياً`
    );
  }
  if (toolSet.has('search')) {
    toolSpecs.push(
      `- web_search: {"query":"كلمات البحث"} -> بحث حي عبر الويب وإرجاع نتائج وروابط حقيقية`
    );
  }
  if (toolSet.has('shell')) {
    toolSpecs.push(
      `- typosquat_scan: {"domain":"example.com"} -> صيد النطاقات الشبيهة والمنتحلة (Lookalike/Typosquatting) وفحص سجلات A/MX الحية`,
      `- wayback_history: {"domain":"example.com"} -> فحص الأرشيف الزمني Wayback Machine واكتشاف المسارات الحساسة المؤرشفة`,
      `- surface_fingerprint: {"url":"https://example.com"} -> بصمة سطح الهجوم: Shodan Favicon Hash ومعرّفات المالك (GA/GTM/AdSense) وWAF وrobots.txt`,
      `- auto_investigate: {"target":"نطاق/IP/رابط/بريد/CVE/محفظة"} -> تحقيق 360° تلقائي متعدد المحركات مع درجة خطورة موحّدة`
    );
  }
  if (toolSet.has('fetch') || toolSet.has('read')) {
    toolSpecs.push(
      `- js_endpoint_miner: {"url":"https://example.com"} -> استخراج نقاط API المخفية وملفات JS وحاويات السحابة وSource Maps والأسرار المكشوفة`,
      `- package_supply_chain: {"target":"express أو pypi:requests","ecosystem":"auto"} -> تدقيق سلسلة التوريد والحزم البرمجية وثغرات OSV.dev وسكربتات التثبيت`
    );
  }
  if (toolSet.has('shell') || toolSet.has('fetch')) {
    toolSpecs.push(
      `- cloud_tenant_recon: {"domain":"example.com"} -> كشف مستأجر Microsoft 365/Entra وسلاسل SPF (حد 10) وثغرات Subdomain Takeover`,
      `- origin_ip_hunter: {"domain":"example.com"} -> صيد عنوان الخادم الأصلي خلف Cloudflare/WAF ومقارنة تطابق HTTP`,
      `- exposed_env_audit: {"url":"https://example.com"} -> فحص المسارات والملفات الحساسة المكشوفة (.env, .git/HEAD, swagger/openapi, wp-json, actuator)`
    );
  }
  if (toolSet.has('shell') || toolSet.has('read')) {
    toolSpecs.push(
      `- cert_transparency_timeline: {"domain":"example.com"} -> الخط الزمني لشهادات CT وكشف النطاقات الفرعية الحساسة (staging/admin/vpn) وجهات الإصدار`,
      `- email_auth_deep_audit: {"domain":"example.com"} -> تدقيق عميق لأمان البريد: SPF و DMARC و 12 محدد DKIM و MTA-STS و TLS-RPT و BIMI و CAA و DNSSEC`
    );
  }
  if (toolSet.has('shell')) {
    toolSpecs.push(
      `- bgp_peering_network_map: {"target":"AS13335 أو IP أو نطاق"} -> خريطة BGP و PeeringDB: السوابق، الأقران، ونقاط التبادل IXPs`
    );
  }
  if (toolSet.has('read')) {
    toolSpecs.push(
      `- blockchain_tx_explorer: {"query":"BTC_TXID أو 0xETH_TX أو vitalik.eth"} -> فحص معاملات Bitcoin و Ethereum الحية وحل أسماء ENS`
    );
  }
  if (toolSet.has('read') || toolSet.has('search')) {
    toolSpecs.push(
      `- live_threat_pulse: {"refresh":false} -> رادار التهديدات اللحظي: أحدث إضافات CISA KEV وتنبيهات CISA وأحدث CVEs وخوادم Botnet C2 وحالة السحابة الآن`,
      `- entity_public_dossier: {"query":"اسم مؤسسة أو نطاق"} -> تجميع ملف استخباري مفتوح من Wikipedia و GitHub و Hacker News و RDAP`
    );
  }
  if (toolSet.has('reflect')) {
    toolSpecs.push(
      `- reflect_and_verify: {"findingsSummary":"ملخص","critique":"نقد وتحقق","confidenceScore":90,"needsMoreChecks":false} -> مراجعة ذاتية والتحقق من الدقة`
    );
  }
  if (toolSet.has('thought')) {
    toolSpecs.push(
      `- thought_plan: {"step":"خطوة التفكير","nextAction":"الإجراء التالي"} -> تسجيل خطوة تخطيط استخباري`
    );
  }

  if (isLocalhost && toolSet.has('local')) {
    toolSpecs.push(
      `- local_device_info: {"reason":"السبب"} -> فحص مواصفات الجهاز المحلي والشبكة (يتطلب إذن المستخدم لكل مهمة)`,
      `- local_fs_list_read: {"targetPath":".","action":"list|read","reason":"السبب"} -> استعراض أو قراءة ملف محلي على الجهاز (يتطلب إذن المستخدم)`,
      `- local_fs_write_edit: {"targetPath":"report.txt","mode":"create_or_overwrite|append|replace_text","content":"...","reason":"السبب"} -> إنشاء أو تعديل ملف فعلياً على الجهاز (يعرض المعاينة ويطلب تصريح المستخدم قبل الكتابة)`,
      `- local_fs_manage: {"action":"mkdir|rename|delete","targetPath":"...","reason":"السبب"} -> إنشاء مجلد أو نقل أو حذف ملف محلي (يتطلب تصريحاً عالي الخطورة)`,
      `- local_command_exec: {"command":"...","args":["..."],"cwd":".","reason":"السبب"} -> تنفيذ أمر محلي على الجهاز (يتطلب تصريحاً صريحاً لكل مهمة)`
    );
  }

  const thoughtRule = toolSet.has('thought')
    ? `1. اكتب خطوات تفكيرك التحليلية باختصار داخل الوسم <thought>...</thought> قبل الإجابة أو استدعاء أي أداة.\n`
    : '';

  if (toolSpecs.length === 0) {
    return thoughtRule ? `${baseSystemInstruction}\n\n${thoughtRule}`.trim() : baseSystemInstruction.trim();
  }

  return `${baseSystemInstruction}

بروتوكول تنفيذ الأدوات الموحّد (Universal ReAct Tool Protocol):
${thoughtRule}2. لتشغيل أي أداة حقيقية على الخادم، أخرج وسم الأداة التالي بصيغة JSON صالحة ثم توقف عن الكتابة حتى تصلك النتيجة:
<tool_call>{"name":"TOOL_NAME","args":{...}}</tool_call>
3. يمكنك استدعاء أداة واحدة أو أكثر في نفس الخطوة بوسوم <tool_call> متتالية.
4. الأدوات المتاحة فعلياً الآن:
${toolSpecs.join('\n')}
5. لا تختلق أبداً نتائج الأدوات ولا تكتب وسم <tool_result> بنفسك؛ الخادم ينفّذ الأداة ويعيد لك البيانات الحقيقية.
6. بعد استلام نتائج الأدوات، قدّم تحليلك النهائي الواضح للمستخدم مباشرة دون وسوم <tool_call>.`;
}

interface ParsedToolCall {
  name: string;
  args: Record<string, any>;
}

function parseToolCallJson(raw: string): ParsedToolCall | null {
  const cleaned = raw
    .replace(/^```(?:json)?\s*/i, '')
    .replace(/\s*```$/i, '')
    .trim();
  if (!cleaned) return null;

  const tryParse = (str: string): ParsedToolCall | null => {
    try {
      const parsed = JSON.parse(str);
      if (parsed && typeof parsed.name === 'string' && parsed.name.trim()) {
        const rawArgs = parsed.args ?? parsed.arguments ?? parsed.parameters ?? {};
        return {
          name: parsed.name.trim(),
          args: typeof rawArgs === 'object' && rawArgs !== null ? rawArgs : {},
        };
      }
    } catch {
      // ignore
    }
    return null;
  };

  const direct = tryParse(cleaned);
  if (direct) return direct;

  const firstBrace = cleaned.indexOf('{');
  const lastBrace = cleaned.lastIndexOf('}');
  if (firstBrace !== -1 && lastBrace > firstBrace) {
    const slice = cleaned.slice(firstBrace, lastBrace + 1);
    const extracted = tryParse(slice);
    if (extracted) return extracted;
    // Lenient trailing-comma cleanup
    const noTrailingComma = slice.replace(/,\s*([}\]])/g, '$1');
    return tryParse(noTrailingComma);
  }

  return null;
}

/**
 * Real-time streaming parser for <thought>...</thought> and <tool_call>...</tool_call>.
 * Guarantees partial XML tags never leak into visible text output.
 */
class ReActStreamParser {
  private state: 'text' | 'thought' | 'tool_call' = 'text';
  private buffer = '';
  public readonly toolCalls: ParsedToolCall[] = [];
  public emittedText = '';
  public emittedThought = '';

  constructor(
    private readonly onText: (delta: string) => void,
    private readonly onThought: (delta: string) => void
  ) {}

  private holdBackLength(possibleTags: string[]): number {
    const maxLen = Math.max(...possibleTags.map((t) => t.length)) - 1;
    const tail = this.buffer.slice(-maxLen);
    const ltIdx = tail.lastIndexOf('<');
    if (ltIdx === -1) return 0;
    const candidate = tail.slice(ltIdx).toLowerCase();
    for (const tag of possibleTags) {
      if (tag.startsWith(candidate)) {
        return candidate.length;
      }
    }
    return 0;
  }

  public push(chunk: string): void {
    if (!chunk) return;
    this.buffer += chunk;

    let guard = 0;
    while (this.buffer.length > 0 && guard < 100) {
      guard++;
      const lower = this.buffer.toLowerCase();

      if (this.state === 'text') {
        const thoughtIdx = lower.indexOf('<thought>');
        const toolIdx = lower.indexOf('<tool_call>');

        let nextIdx = -1;
        let nextState: 'thought' | 'tool_call' | null = null;
        let tagLen = 0;

        if (thoughtIdx !== -1 && (toolIdx === -1 || thoughtIdx < toolIdx)) {
          nextIdx = thoughtIdx;
          nextState = 'thought';
          tagLen = '<thought>'.length;
        } else if (toolIdx !== -1) {
          nextIdx = toolIdx;
          nextState = 'tool_call';
          tagLen = '<tool_call>'.length;
        }

        if (nextIdx !== -1 && nextState) {
          if (nextIdx > 0) {
            const textPart = this.buffer.slice(0, nextIdx);
            this.emittedText += textPart;
            this.onText(textPart);
          }
          this.buffer = this.buffer.slice(nextIdx + tagLen);
          this.state = nextState;
          continue;
        }

        const hold = this.holdBackLength(['<thought>', '<tool_call>']);
        const safeLen = this.buffer.length - hold;
        if (safeLen > 0) {
          const textPart = this.buffer.slice(0, safeLen);
          this.emittedText += textPart;
          this.onText(textPart);
          this.buffer = this.buffer.slice(safeLen);
        }
        break;
      }

      if (this.state === 'thought') {
        const closeIdx = lower.indexOf('</thought>');
        if (closeIdx !== -1) {
          if (closeIdx > 0) {
            const thoughtPart = this.buffer.slice(0, closeIdx);
            this.emittedThought += thoughtPart;
            this.onThought(thoughtPart);
          }
          this.buffer = this.buffer.slice(closeIdx + '</thought>'.length);
          this.state = 'text';
          continue;
        }

        const hold = this.holdBackLength(['</thought>']);
        const safeLen = this.buffer.length - hold;
        if (safeLen > 0) {
          const thoughtPart = this.buffer.slice(0, safeLen);
          this.emittedThought += thoughtPart;
          this.onThought(thoughtPart);
          this.buffer = this.buffer.slice(safeLen);
        }
        break;
      }

      if (this.state === 'tool_call') {
        const closeIdx = lower.indexOf('</tool_call>');
        if (closeIdx !== -1) {
          const rawJson = this.buffer.slice(0, closeIdx).trim();
          const parsed = parseToolCallJson(rawJson);
          if (parsed) {
            this.toolCalls.push(parsed);
          }
          this.buffer = this.buffer.slice(closeIdx + '</tool_call>'.length);
          this.state = 'text';
          continue;
        }
        // Keep buffering until closing tag arrives
        break;
      }
    }
  }

  public flush(): void {
    if (!this.buffer) return;
    if (this.state === 'text') {
      this.emittedText += this.buffer;
      this.onText(this.buffer);
    } else if (this.state === 'thought') {
      this.emittedThought += this.buffer;
      this.onThought(this.buffer);
    } else if (this.state === 'tool_call') {
      const parsed = parseToolCallJson(this.buffer);
      if (parsed) {
        this.toolCalls.push(parsed);
      }
    }
    this.buffer = '';
  }
}

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(label)), timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Pulls the first chunk with a timeout so stalled streams are detected cleanly
 * before emitting any meta/text, then yields the first chunk + all remaining chunks.
 */
async function openVerifiedAsyncStream<T>(
  streamPromise: Promise<AsyncIterable<T>>,
  initTimeoutMs: number,
  firstChunkTimeoutMs: number
): Promise<AsyncIterable<T>> {
  const iterable = await withTimeout(streamPromise, initTimeoutMs, 'STREAM_INIT_TIMEOUT');
  const iterator = iterable[Symbol.asyncIterator]();
  const first = await withTimeout(iterator.next(), firstChunkTimeoutMs, 'STREAM_FIRST_CHUNK_TIMEOUT');

  return {
    [Symbol.asyncIterator]() {
      let yieldedFirst = false;
      return {
        async next() {
          if (!yieldedFirst) {
            yieldedFirst = true;
            return first;
          }
          return iterator.next();
        },
        async return(val?: any) {
          if (typeof iterator.return === 'function') {
            return iterator.return(val);
          }
          return { done: true, value: undefined as any };
        },
      };
    },
  };
}

function resolveAttachmentInlineParts(attachments?: UploadedArtifactManifest[]): Array<{ inlineData: { mimeType: string; data: string } }> {
  if (!Array.isArray(attachments) || attachments.length === 0) return [];
  const out: Array<{ inlineData: { mimeType: string; data: string } }> = [];
  for (const att of attachments.slice(0, 4)) {
    const part = getArtifactInlineDataPart(att.artifactId);
    if (part) out.push(part);
  }
  return out;
}

function isMultimodalRejectedError(err: any): boolean {
  const msg = String(err?.message || '').toLowerCase();
  return (
    msg.includes('mime') ||
    msg.includes('multimodal') ||
    msg.includes('modality') ||
    msg.includes('inline_data') ||
    msg.includes('inlinedata') ||
    msg.includes('unsupported file') ||
    msg.includes('image input') ||
    msg.includes('video') ||
    msg.includes('audio')
  );
}

function buildBaseContents(
  history: Array<{ role: string; content: string }>,
  message: string,
  foldedSystem?: string,
  inlineParts?: Array<{ inlineData: { mimeType: string; data: string } }>
) {
  const contents: any[] = [];
  if (Array.isArray(history)) {
    for (const h of history.slice(-8)) {
      if (h && typeof h.content === 'string' && h.content.trim()) {
        contents.push({
          role: h.role === 'user' ? 'user' : 'model',
          parts: [{ text: h.content }],
        });
      }
    }
  }
  const userText = foldedSystem
    ? `[تعليمات النظام والبروتوكول]\n${foldedSystem}\n\n[طلب المستخدم]\n${message.trim()}`
    : message.trim();
  const userParts: any[] = [{ text: userText }];
  if (inlineParts && inlineParts.length > 0) {
    userParts.push(...inlineParts);
  }
  contents.push({ role: 'user', parts: userParts });
  return contents;
}

/**
 * Executes a single model using Protocol A: Gemini Interactions API Streaming
 * Supports Managed Agents (antigravity-*, deep-research-*), Omni models, and standard Gemini models.
 */
async function runInteractionsStreamProtocol(
  modelId: string,
  params: RunUniversalAgentParams,
  apiVersion: ApiVersionId,
  groundingSourcesMap: Map<string, { title: string; url: string }>,
  searchQueriesSet: Set<string>,
  metaPayloadBase: Record<string, any>
): Promise<{ ok: true } | { ok: false; error: any; emittedAny: boolean }> {
  const client = getGenAiClient(apiVersion);
  const isAgent = isManagedAgentModel(modelId);
  let emittedAny = false;

  const historyText = params.history
    .slice(-6)
    .map((h) => `${h.role === 'user' ? 'المستخدم' : 'المحلل'}: ${h.content}`)
    .join('\n');
  const fullInput = historyText
    ? `${historyText}\n\nالمستخدم: ${params.message.trim()}`
    : params.message.trim();

  const createPayload: Record<string, any> = isAgent
    ? {
        agent: modelId,
        input: `${params.systemInstruction}\n\n${fullInput}`,
        stream: true,
        ...(modelId.toLowerCase().startsWith('antigravity') ? { environment: 'remote' } : {}),
      }
    : {
        model: modelId,
        input: fullInput,
        system_instruction: buildReactProtocolPrompt(
          params.systemInstruction,
          params.toolSet,
          params.attachments,
          Boolean(params.localBridge?.isLocalhost)
        ),
        stream: true,
      };

  try {
    const streamPromise = (client as any).interactions.create(createPayload);
    const verifiedStream = await openVerifiedAsyncStream<any>(streamPromise, 12000, 15000);

    params.emitter.send('meta', {
      ...metaPayloadBase,
      usedModel: modelId,
      protocol: 'interactions-stream',
      apiVersion,
      mode: isAgent ? 'managed-agent-stream' : 'interactions-stream',
      includeThoughts: params.toolSet.has('thought'),
    });

    const parser = new ReActStreamParser(
      (delta) => {
        if (delta) {
          emittedAny = true;
          params.emitter.send('text', { delta });
        }
      },
      (delta) => {
        if (delta) {
          emittedAny = true;
          params.emitter.send('thought', { delta });
        }
      }
    );

    const activeToolSteps = new Map<string, string>();

    for await (const event of verifiedStream) {
      if (params.emitter.isClosed()) break;

      if (event?.event_type === 'step.start' && event?.step) {
        const st = event.step;
        if (st.type && st.type !== 'model_output' && st.type !== 'thought' && st.type !== 'user_input') {
          const stepId = st.id || `int_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
          activeToolSteps.set(stepId, st.type);
          params.emitter.send('tool_start', {
            id: stepId,
            name: st.name || st.type,
            args: st.arguments || st.query ? { query: st.query } : {},
          });
        }
      } else if (event?.event_type === 'step.delta' && event?.delta) {
        const d = event.delta;
        if (d.type === 'text' && typeof d.text === 'string' && d.text.length > 0) {
          if (isAgent) {
            emittedAny = true;
            params.emitter.send('text', { delta: d.text });
          } else {
            parser.push(d.text);
          }
        } else if (d.type === 'thought_summary' || d.type === 'thought') {
          const tText =
            typeof d.text === 'string'
              ? d.text
              : typeof d.content?.text === 'string'
              ? d.content.text
              : '';
          if (tText) {
            emittedAny = true;
            params.emitter.send('thought', { delta: tText });
          }
        }
      } else if (event?.event_type === 'step.stop' && event?.step) {
        const st = event.step;
        if (st.type === 'google_search_result' && Array.isArray(st.results)) {
          for (const r of st.results) {
            const uri = r?.url || r?.uri;
            if (typeof uri === 'string' && (uri.startsWith('http://') || uri.startsWith('https://'))) {
              groundingSourcesMap.set(uri, { title: r.title || uri, url: uri });
            }
          }
          if (groundingSourcesMap.size > 0) {
            params.emitter.send('grounding', {
              isGrounded: true,
              searchQueries: Array.from(searchQueriesSet),
              sources: Array.from(groundingSourcesMap.values()),
            });
          }
        }
        if (st.id && activeToolSteps.has(st.id)) {
          params.emitter.send('tool_result', {
            id: st.id,
            name: st.name || st.type,
            ok: true,
            summary: typeof st.result === 'string' ? st.result.slice(0, 120) : 'اكتملت الخطوة',
            output: typeof st.result === 'object' ? st.result : { result: st.result },
            durationMs: 0,
          });
        }
      } else if (event?.event_type === 'interaction.completed' && event?.interaction?.steps) {
        // Fallback text extraction if completed without streaming text deltas
        if (!emittedAny) {
          for (const st of event.interaction.steps) {
            if (st.type === 'thought' && Array.isArray(st.summary)) {
              const thoughtText = st.summary.map((c: any) => c?.text || '').join('');
              if (thoughtText) {
                emittedAny = true;
                params.emitter.send('thought', { delta: thoughtText });
              }
            }
            if (st.type === 'model_output' && Array.isArray(st.content)) {
              for (const c of st.content) {
                if (c?.type === 'text' && c.text) {
                  emittedAny = true;
                  params.emitter.send('text', { delta: c.text });
                }
              }
            }
          }
        }
      }
    }

    if (!isAgent) {
      parser.flush();
    }

    return { ok: true };
  } catch (err: any) {
    return { ok: false, error: err, emittedAny };
  }
}

/**
 * Executes a single model using Protocol B: Native generateContentStream with FunctionDeclarations & Thoughts.
 */
async function runNativeStreamProtocol(
  modelId: string,
  params: RunUniversalAgentParams,
  apiVersion: ApiVersionId,
  foldSystemInitial: boolean,
  groundingSourcesMap: Map<string, { title: string; url: string }>,
  searchQueriesSet: Set<string>,
  metaPayloadBase: Record<string, any>
): Promise<{ ok: true; mode: string; foldSystem: boolean } | { ok: false; error: any; emittedAny: boolean }> {
  const client = getGenAiClient(apiVersion);
  const hasAttachments = Boolean(params.attachments && params.attachments.length > 0);
  const fnDeclarations = buildFunctionDeclarations(params.toolSet, {
    hasAttachments,
    isLocalhost: Boolean(params.localBridge?.isLocalhost),
  });
  let inlineParts = resolveAttachmentInlineParts(params.attachments);

  let foldSystem = foldSystemInitial || isGemmaModel(modelId);
  let contents = buildBaseContents(
    params.history,
    params.message,
    foldSystem ? params.systemInstruction : undefined,
    inlineParts
  );

  const hasSearch = params.toolSet.has('search');
  const onlySearchEnabled =
    hasSearch &&
    !params.toolSet.has('shell') &&
    !params.toolSet.has('fetch') &&
    !params.toolSet.has('read') &&
    !params.toolSet.has('reflect');

  const allowNativeGoogleSearch = supportsNativeGoogleSearch(modelId);
  const supportsHybrid = supportsHybridGoogleSearchAndFn(modelId);
  type NativeMode = 'google-search' | 'hybrid-search-fn' | 'functions-only' | 'plain';

  const modesToTry: NativeMode[] = [];
  if (params.toolSet.size === 0 || fnDeclarations.length === 0) {
    modesToTry.push('plain');
  } else if (onlySearchEnabled && !hasAttachments) {
    if (allowNativeGoogleSearch) {
      modesToTry.push('google-search');
    }
    modesToTry.push('functions-only');
  } else {
    // Multi-tool OSINT mode (or attachments present): functions-only has full live web_search + artifact + OSINT tools
    modesToTry.push('functions-only');
    if (supportsHybrid && hasSearch) {
      modesToTry.push('hybrid-search-fn');
    }
  }

  const buildCfg = (
    mode: NativeMode,
    includeThoughts: boolean,
    useSystemField: boolean,
    stripThinkingConfig: boolean
  ) => {
    const cfg: Record<string, any> = {};
    if (useSystemField && params.systemInstruction) {
      cfg.systemInstruction = params.systemInstruction;
    }

    applyThinkingConfig(
      cfg,
      modelId,
      includeThoughts && params.toolSet.has('thought'),
      params.thinkingLevel,
      stripThinkingConfig
    );

    if (mode === 'google-search') {
      cfg.tools = [{ googleSearch: {} }];
    } else if (mode === 'hybrid-search-fn') {
      cfg.tools = [{ googleSearch: {} }, { functionDeclarations: fnDeclarations }];
      cfg.toolConfig = { includeServerSideToolInvocations: true };
    } else if (mode === 'functions-only') {
      cfg.tools = [{ functionDeclarations: fnDeclarations }];
    }

    return sanitizeConfigForModel(modelId, cfg) || cfg;
  };

  let lockedMode: NativeMode = modesToTry[0] || 'plain';
  let lockedThoughts = params.toolSet.has('thought');
  let lockedStripThinking = false;
  let emittedAny = false;
  let metaSent = false;
  const MAX_STEPS = 6;

  const isSlowModel = isSlowReasoningModel(modelId);

  for (let step = 0; step < MAX_STEPS; step++) {
    if (params.emitter.isClosed()) break;

    let streamResult: AsyncIterable<any> | null = null;
    let lastErr: any = null;

    const stepModes = step === 0 ? modesToTry : [lockedMode];
    const thoughtVariants: Array<{ includeThoughts: boolean; stripThinking: boolean }> =
      step === 0
        ? lockedThoughts
          ? [
              { includeThoughts: true, stripThinking: false },
              { includeThoughts: false, stripThinking: false },
              { includeThoughts: false, stripThinking: true },
            ]
          : [
              { includeThoughts: false, stripThinking: false },
              { includeThoughts: false, stripThinking: true },
            ]
        : [{ includeThoughts: lockedThoughts, stripThinking: lockedStripThinking }];

    attemptLoop: for (const mode of stepModes) {
      for (const tVar of thoughtVariants) {
        const maxTransientAttempts = step === 0 ? 2 : 3;
        for (let tAttempt = 1; tAttempt <= maxTransientAttempts; tAttempt++) {
          try {
            const cfg = buildCfg(mode, tVar.includeThoughts, !foldSystem, tVar.stripThinking);
            const initMs = step === 0 ? (isSlowModel || mode === 'google-search' ? 14000 : 8000) : 12000;
            const firstChunkMs = step === 0 ? (isSlowModel || mode === 'google-search' ? 24000 : 11000) : 16000;

            streamResult = await openVerifiedAsyncStream(
              client.models.generateContentStream({
                model: modelId,
                contents,
                config: cfg,
              }),
              initMs,
              firstChunkMs
            );
            lockedMode = mode;
            lockedThoughts = tVar.includeThoughts;
            lockedStripThinking = tVar.stripThinking;
            break attemptLoop;
          } catch (err: any) {
            lastErr = err;
            const msgLower = String(err?.message || '').toLowerCase();

            // System/developer instruction unsupported (e.g. Gemma) -> fold into user prompt cleanly
            if (!foldSystem && isDeveloperInstructionUnsupported(err) && step === 0) {
              foldSystem = true;
              contents = buildBaseContents(params.history, params.message, params.systemInstruction, inlineParts);
              tAttempt = 0;
              continue;
            }

            // Text-only model rejecting multimodal inlineData -> strip inlineData & rely on artifact forensics tool
            if (inlineParts.length > 0 && isMultimodalRejectedError(err) && step === 0) {
              inlineParts = [];
              contents = buildBaseContents(
                params.history,
                params.message,
                foldSystem ? params.systemInstruction : undefined,
                []
              );
              tAttempt = 0;
              continue;
            }

            if (isTransientServerError(err) && tAttempt < maxTransientAttempts && !params.emitter.isClosed()) {
              await sleepMs(650 * tAttempt);
              continue;
            }

            if (isAuthError(err) || isNotFoundError(err)) {
              return { ok: false, error: err, emittedAny };
            }

            // If googleSearch hits 429 or unsupported while we still have functions-only (web_search), try next mode!
            if (isQuotaOrRateLimitError(err)) {
              if ((mode === 'google-search' || mode === 'hybrid-search-fn') && stepModes.includes('functions-only')) {
                break;
              }
              return { ok: false, error: err, emittedAny };
            }

            if (msgLower.includes('stream_init_timeout') || msgLower.includes('stream_first_chunk_timeout')) {
              return { ok: false, error: err, emittedAny };
            }

            // If thinkingConfig / thinkingBudget / thinkingLevel caused 400, try next thoughtVariant (which strips it)
            if (msgLower.includes('think') || msgLower.includes('budget') || msgLower.includes('level')) {
              break;
            }

            // If google-search / hybrid-search-fn failed (e.g. unsupported on model), try next mode in stepModes!
            if (mode === 'google-search' || mode === 'hybrid-search-fn') {
              break;
            }

            // If native function calling isn't supported by this model, promote immediately to ReAct stream
            if (
              mode === 'functions-only' &&
              (msgLower.includes('function') || msgLower.includes('tool') || msgLower.includes('not supported'))
            ) {
              break attemptLoop;
            }

            break attemptLoop;
          }
        }
      }
    }

    if (!streamResult) {
      return { ok: false, error: lastErr || new Error('Native stream failed'), emittedAny };
    }

    if (!metaSent) {
      metaSent = true;
      params.emitter.send('meta', {
        ...metaPayloadBase,
        usedModel: modelId,
        protocol: 'native-stream',
        apiVersion,
        mode: lockedMode,
        includeThoughts: lockedThoughts && params.toolSet.has('thought'),
      });
    }

    const turnModelParts: any[] = [];
    const pushTurnPart = (part: any) => {
      const isPlainText =
        typeof part?.text === 'string' &&
        !part.thought &&
        !part.functionCall &&
        !part.thoughtSignature &&
        Object.keys(part).length === 1;
      const prev = turnModelParts[turnModelParts.length - 1];
      const prevIsPlainText =
        prev &&
        typeof prev.text === 'string' &&
        !prev.thought &&
        !prev.functionCall &&
        !prev.thoughtSignature &&
        Object.keys(prev).length === 1;
      if (isPlainText && prevIsPlainText) {
        prev.text += part.text;
      } else {
        turnModelParts.push(part);
      }
    };

    const turnFunctionCalls: Array<{ id?: string; name: string; args: Record<string, any> }> = [];

    try {
      for await (const chunk of streamResult) {
        if (params.emitter.isClosed()) break;

        const candidate = chunk?.candidates?.[0];
        const parts = candidate?.content?.parts;

        if (Array.isArray(parts)) {
          for (const part of parts) {
            if (!part) continue;
            pushTurnPart(part);

            const isThoughtPart = Boolean((part as any).thought);
            if (typeof part.text === 'string' && part.text.length > 0) {
              if (isThoughtPart) {
                if (params.toolSet.has('thought')) {
                  emittedAny = true;
                  params.emitter.send('thought', { delta: part.text });
                }
              } else {
                emittedAny = true;
                params.emitter.send('text', { delta: part.text });
              }
            }

            if (part.functionCall && part.functionCall.name) {
              turnFunctionCalls.push({
                id: part.functionCall.id,
                name: part.functionCall.name,
                args: (part.functionCall.args || {}) as Record<string, any>,
              });
            }
          }
        } else if (typeof chunk?.text === 'string' && chunk.text.length > 0) {
          emittedAny = true;
          turnModelParts.push({ text: chunk.text });
          params.emitter.send('text', { delta: chunk.text });
        }

        const gMeta = candidate?.groundingMetadata;
        if (gMeta) {
          let changed = false;
          if (Array.isArray(gMeta.webSearchQueries)) {
            for (const q of gMeta.webSearchQueries) {
              if (typeof q === 'string' && q.trim() && !searchQueriesSet.has(q)) {
                searchQueriesSet.add(q);
                changed = true;
              }
            }
          }
          if (Array.isArray(gMeta.groundingChunks)) {
            for (const gc of gMeta.groundingChunks) {
              const uri = gc?.web?.uri;
              if (typeof uri === 'string' && (uri.startsWith('http://') || uri.startsWith('https://'))) {
                if (!groundingSourcesMap.has(uri)) {
                  groundingSourcesMap.set(uri, { title: gc.web.title || uri, url: uri });
                  changed = true;
                }
              }
            }
          }
          if (changed) {
            params.emitter.send('grounding', {
              isGrounded: true,
              searchQueries: Array.from(searchQueriesSet),
              sources: Array.from(groundingSourcesMap.values()),
            });
          }
        }
      }
    } catch (streamErr: any) {
      return { ok: false, error: streamErr, emittedAny };
    }

    if (turnFunctionCalls.length === 0 || params.emitter.isClosed()) {
      break;
    }

    if (turnModelParts.length > 0) {
      contents.push({ role: 'model', parts: turnModelParts });
    }

    const preparedCalls = turnFunctionCalls.map((call) => ({
      call,
      callId: call.id || `tool_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    }));

    for (const item of preparedCalls) {
      params.emitter.send('tool_start', { id: item.callId, name: item.call.name, args: item.call.args });
    }

    const functionResponseParts = await Promise.all(
      preparedCalls.map(async ({ call, callId }) => {
        const toolOutcome = await executeAgentTool(call.name, call.args, params.localBridge);

        if (!params.emitter.isClosed()) {
          if (call.name === 'web_search' && toolOutcome.ok && Array.isArray(toolOutcome.data?.results)) {
            if (typeof toolOutcome.data.query === 'string') {
              searchQueriesSet.add(toolOutcome.data.query);
            }
            for (const item of toolOutcome.data.results) {
              if (typeof item?.url === 'string' && (item.url.startsWith('http://') || item.url.startsWith('https://'))) {
                if (!groundingSourcesMap.has(item.url)) {
                  groundingSourcesMap.set(item.url, { title: item.title || item.url, url: item.url });
                }
              }
            }
            params.emitter.send('grounding', {
              isGrounded: true,
              searchQueries: Array.from(searchQueriesSet),
              sources: Array.from(groundingSourcesMap.values()),
            });
          }

          params.emitter.send('tool_result', {
            id: callId,
            name: call.name,
            ok: toolOutcome.ok,
            summary: toolOutcome.summary,
            output: toolOutcome.data,
            durationMs: toolOutcome.durationMs,
          });
        }

        return {
          functionResponse: {
            ...(call.id ? { id: call.id } : {}),
            name: call.name,
            response: toolOutcome.ok
              ? { result: toolOutcome.data }
              : { error: toolOutcome.summary, details: toolOutcome.data },
          },
        };
      })
    );

    if (functionResponseParts.length > 0) {
      contents.push({ role: 'user', parts: functionResponseParts });
    }
  }

  return { ok: true, mode: lockedMode, foldSystem };
}

/**
 * Executes ANY model using Protocol C (Universal ReAct Streaming) OR Protocol D (Non-Stream Bridge).
 * Works on 100% of models that support plain text generation (Gemini 4, Gemma 4, Image, Preview, Robotics, etc.)
 * while delivering full live thoughts + all 7 OSINT tools!
 */
async function runUniversalReactProtocol(
  modelId: string,
  params: RunUniversalAgentParams,
  apiVersion: ApiVersionId,
  modeType: 'react-stream' | 'non-stream-bridge',
  foldSystemInitial: boolean,
  groundingSourcesMap: Map<string, { title: string; url: string }>,
  searchQueriesSet: Set<string>,
  metaPayloadBase: Record<string, any>
): Promise<{ ok: true; foldSystem: boolean } | { ok: false; error: any; emittedAny: boolean }> {
  const client = getGenAiClient(apiVersion);
  const reactSystemPrompt = buildReactProtocolPrompt(
    params.systemInstruction,
    params.toolSet,
    params.attachments,
    Boolean(params.localBridge?.isLocalhost)
  );
  let inlineParts = resolveAttachmentInlineParts(params.attachments);

  let foldSystem = foldSystemInitial || isGemmaModel(modelId);
  let contents = buildBaseContents(
    params.history,
    params.message,
    foldSystem ? reactSystemPrompt : undefined,
    inlineParts
  );
  let emittedAny = false;
  let metaSent = false;
  const MAX_STEPS = 5;
  const isSlowModel = isSlowReasoningModel(modelId);

  const buildPlainConfig = (useSystemField: boolean, stripThinking = false) => {
    const cfg: Record<string, any> = {};
    if (useSystemField && reactSystemPrompt) {
      cfg.systemInstruction = reactSystemPrompt;
    }
    applyThinkingConfig(cfg, modelId, false, params.thinkingLevel, stripThinking);
    return sanitizeConfigForModel(modelId, cfg);
  };

  for (let step = 0; step < MAX_STEPS; step++) {
    if (params.emitter.isClosed()) break;

    let rawModelOutput = '';
    const parser = new ReActStreamParser(
      (delta) => {
        if (delta) {
          emittedAny = true;
          params.emitter.send('text', { delta });
        }
      },
      (delta) => {
        if (delta && params.toolSet.has('thought')) {
          emittedAny = true;
          params.emitter.send('thought', { delta });
        }
      }
    );

    try {
      if (modeType === 'react-stream') {
        let verifiedStream: AsyncIterable<any> | null = null;
        const maxTransientAttempts = step === 0 ? 2 : 3;
        const initMs = step === 0 ? (isSlowModel ? 14000 : 8500) : 12000;
        const firstChunkMs = step === 0 ? (isSlowModel ? 24000 : 12000) : 16000;
        let stripThinking = false;

        for (let tAttempt = 1; tAttempt <= maxTransientAttempts; tAttempt++) {
          try {
            verifiedStream = await openVerifiedAsyncStream(
              client.models.generateContentStream({
                model: modelId,
                contents,
                config: buildPlainConfig(!foldSystem, stripThinking),
              }),
              initMs,
              firstChunkMs
            );
            break;
          } catch (firstErr: any) {
            const firstMsg = String(firstErr?.message || '').toLowerCase();
            if (isTransientServerError(firstErr) && tAttempt < maxTransientAttempts && !params.emitter.isClosed()) {
              await sleepMs(650 * tAttempt);
              continue;
            }
            // If model rejects systemInstruction (e.g. Gemma), fold into user turn & retry immediately!
            if (!foldSystem && isDeveloperInstructionUnsupported(firstErr) && step === 0) {
              foldSystem = true;
              contents = buildBaseContents(params.history, params.message, reactSystemPrompt, inlineParts);
              verifiedStream = await openVerifiedAsyncStream(
                client.models.generateContentStream({
                  model: modelId,
                  contents,
                  config: buildPlainConfig(false, stripThinking),
                }),
                initMs,
                firstChunkMs
              );
              break;
            }
            if (inlineParts.length > 0 && isMultimodalRejectedError(firstErr) && step === 0) {
              inlineParts = [];
              contents = buildBaseContents(
                params.history,
                params.message,
                foldSystem ? reactSystemPrompt : undefined,
                []
              );
              verifiedStream = await openVerifiedAsyncStream(
                client.models.generateContentStream({
                  model: modelId,
                  contents,
                  config: buildPlainConfig(!foldSystem, stripThinking),
                }),
                initMs,
                firstChunkMs
              );
              break;
            }
            if (!stripThinking && (firstMsg.includes('think') || firstMsg.includes('budget') || firstMsg.includes('level'))) {
              stripThinking = true;
              verifiedStream = await openVerifiedAsyncStream(
                client.models.generateContentStream({
                  model: modelId,
                  contents,
                  config: buildPlainConfig(!foldSystem, true),
                }),
                initMs,
                firstChunkMs
              );
              break;
            }
            throw firstErr;
          }
        }
        if (!verifiedStream) {
          throw new Error('REACT_STREAM_UNAVAILABLE');
        }

        if (!metaSent) {
          metaSent = true;
          params.emitter.send('meta', {
            ...metaPayloadBase,
            usedModel: modelId,
            protocol: 'react-stream',
            apiVersion,
            mode: params.toolSet.size === 0 ? 'direct-plain-stream' : 'react-tools-stream',
            includeThoughts: params.toolSet.has('thought'),
          });
        }

        for await (const chunk of verifiedStream) {
          if (params.emitter.isClosed()) break;
          const candidate = chunk?.candidates?.[0];
          const parts = candidate?.content?.parts;
          if (Array.isArray(parts)) {
            for (const part of parts) {
              if (!part) continue;
              if (typeof part.text === 'string' && part.text.length > 0) {
                if ((part as any).thought) {
                  if (params.toolSet.has('thought')) {
                    emittedAny = true;
                    params.emitter.send('thought', { delta: part.text });
                  }
                } else {
                  rawModelOutput += part.text;
                  parser.push(part.text);
                }
              }
            }
          } else if (typeof chunk?.text === 'string' && chunk.text.length > 0) {
            rawModelOutput += chunk.text;
            parser.push(chunk.text);
          }
        }
        parser.flush();
      } else {
        // Protocol D: Non-Streaming Bridge (for models that support generateContent but reject streaming)
        const bridgeTimeoutMs = isSlowModel ? 35000 : 20000;
        let response: any;
        try {
          response = await withTimeout(
            client.models.generateContent({
              model: modelId,
              contents,
              config: buildPlainConfig(!foldSystem),
            }),
            bridgeTimeoutMs,
            'GENERATE_TIMEOUT'
          );
        } catch (firstErr: any) {
          const firstMsg = String(firstErr?.message || '').toLowerCase();
          if (!foldSystem && isDeveloperInstructionUnsupported(firstErr) && step === 0) {
            foldSystem = true;
            contents = buildBaseContents(params.history, params.message, reactSystemPrompt, inlineParts);
            response = await withTimeout(
              client.models.generateContent({
                model: modelId,
                contents,
                config: buildPlainConfig(false),
              }),
              bridgeTimeoutMs,
              'GENERATE_TIMEOUT'
            );
          } else if (inlineParts.length > 0 && isMultimodalRejectedError(firstErr) && step === 0) {
            inlineParts = [];
            contents = buildBaseContents(
              params.history,
              params.message,
              foldSystem ? reactSystemPrompt : undefined,
              []
            );
            response = await withTimeout(
              client.models.generateContent({
                model: modelId,
                contents,
                config: buildPlainConfig(!foldSystem),
              }),
              bridgeTimeoutMs,
              'GENERATE_TIMEOUT'
            );
          } else if (firstMsg.includes('think') || firstMsg.includes('budget') || firstMsg.includes('level')) {
            response = await withTimeout(
              client.models.generateContent({
                model: modelId,
                contents,
                config: buildPlainConfig(!foldSystem, true),
              }),
              bridgeTimeoutMs,
              'GENERATE_TIMEOUT'
            );
          } else {
            throw firstErr;
          }
        }

        if (!metaSent) {
          metaSent = true;
          params.emitter.send('meta', {
            ...metaPayloadBase,
            usedModel: modelId,
            protocol: 'non-stream-bridge',
            apiVersion,
            mode: params.toolSet.size === 0 ? 'direct-non-stream-bridge' : 'react-non-stream-bridge',
            includeThoughts: params.toolSet.has('thought'),
          });
        }

        const parts = response?.candidates?.[0]?.content?.parts;
        if (Array.isArray(parts)) {
          for (const part of parts) {
            if (!part) continue;
            if (typeof part.text === 'string' && part.text.length > 0) {
              if ((part as any).thought) {
                if (params.toolSet.has('thought')) {
                  emittedAny = true;
                  params.emitter.send('thought', { delta: part.text });
                }
              } else {
                rawModelOutput += part.text;
                parser.push(part.text);
              }
            }
          }
        } else if (typeof response?.text === 'string' && response.text.length > 0) {
          rawModelOutput += response.text;
          parser.push(response.text);
        }
        parser.flush();
      }
    } catch (err: any) {
      return { ok: false, error: err, emittedAny };
    }

    if (parser.toolCalls.length === 0 || params.emitter.isClosed()) {
      break;
    }

    // Record assistant turn and execute real server-side OSINT tools
    contents.push({
      role: 'model',
      parts: [{ text: rawModelOutput }],
    });

    const preparedReactCalls = parser.toolCalls.map((call) => ({
      call,
      callId: `react_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    }));

    for (const item of preparedReactCalls) {
      params.emitter.send('tool_start', {
        id: item.callId,
        name: item.call.name,
        args: item.call.args,
      });
    }

    const toolResultBlocks = await Promise.all(
      preparedReactCalls.map(async ({ call, callId }) => {
        const toolOutcome = await executeAgentTool(call.name, call.args, params.localBridge);

        if (!params.emitter.isClosed()) {
          if (call.name === 'web_search' && toolOutcome.ok && Array.isArray(toolOutcome.data?.results)) {
            if (typeof toolOutcome.data.query === 'string') {
              searchQueriesSet.add(toolOutcome.data.query);
            }
            for (const item of toolOutcome.data.results) {
              if (typeof item?.url === 'string' && (item.url.startsWith('http://') || item.url.startsWith('https://'))) {
                if (!groundingSourcesMap.has(item.url)) {
                  groundingSourcesMap.set(item.url, { title: item.title || item.url, url: item.url });
                }
              }
            }
            params.emitter.send('grounding', {
              isGrounded: true,
              searchQueries: Array.from(searchQueriesSet),
              sources: Array.from(groundingSourcesMap.values()),
            });
          }

          params.emitter.send('tool_result', {
            id: callId,
            name: call.name,
            ok: toolOutcome.ok,
            summary: toolOutcome.summary,
            output: toolOutcome.data,
            durationMs: toolOutcome.durationMs,
          });
        }

        const serialized = JSON.stringify(
          toolOutcome.ok ? toolOutcome.data : { error: toolOutcome.summary, details: toolOutcome.data }
        ).slice(0, 6000);

        return `<tool_result name="${call.name}" ok="${toolOutcome.ok}">${serialized}</tool_result>`;
      })
    );

    if (toolResultBlocks.length > 0) {
      contents.push({
        role: 'user',
        parts: [
          {
            text: `${toolResultBlocks.join('\n')}\n\nبناءً على نتائج الأدوات الحقيقية أعلاه، أكمل التحليل أو قدّم إجابتك النهائية بوضوح.`,
          },
        ],
      });
    }
  }

  return { ok: true, foldSystem };
}

/**
 * Executes Embedding models directly via embedContent so even embedding models
 * produce genuine vector diagnostics instead of failing with 404/400.
 */
async function runEmbeddingInspectProtocol(
  modelId: string,
  params: RunUniversalAgentParams,
  metaPayloadBase: Record<string, any>
): Promise<{ ok: true } | { ok: false; error: any }> {
  try {
    const client = getGenAiClient('default');
    const embedRes: any = await withTimeout(
      client.models.embedContent({
        model: modelId,
        contents: params.message.trim(),
      }),
      12000,
      'EMBED_TIMEOUT'
    );

    const values: number[] =
      embedRes?.embeddings?.[0]?.values || embedRes?.embedding?.values || [];
    const dims = values.length;
    const norm = Math.sqrt(values.reduce((acc, v) => acc + v * v, 0));
    const sample = values.slice(0, 8).map((v) => Number(v.toFixed(5)));

    params.emitter.send('meta', {
      ...metaPayloadBase,
      usedModel: modelId,
      protocol: 'embedding-inspect',
      apiVersion: 'default',
      mode: 'embedding-vector',
      includeThoughts: false,
    });

    const summary = `تم تشغيل نموذج التضمين (${modelId}) بنجاح وحساب المتجه الدلالي الفعلي لنصك:\n\n- **الأبعاد (Dimensions):** ${dims}\n- **معيار المتجه (L2 Norm):** ${norm.toFixed(4)}\n- **عينة أول 8 قيم:** [${sample.join(', ')}]\n\nملاحظة: هذا النموذج متخصص في تحويل النصوص إلى متجهات رقمية (Embeddings) وليس للمحادثة التوليدية. لإجراء محادثة استخبارية كاملة اختر أي نموذج توليدي مثل \`gemini-4-hydrogen\` أو \`gemini-3.1-flash-lite\` أو \`gemma-4-31b-it\`.`;

    params.emitter.send('text', { delta: summary });
    return { ok: true };
  } catch (err: any) {
    return { ok: false, error: err };
  }
}

/**
 * Attempts ALL viable protocols & API versions on ONE specific model before ever considering recovery.
 */
async function executeModelWithAllProtocols(
  modelId: string,
  params: RunUniversalAgentParams,
  groundingSourcesMap: Map<string, { title: string; url: string }>,
  searchQueriesSet: Set<string>,
  fallbackApplied: boolean,
  fallbackReason?: string
): Promise<
  | { ok: true; protocol: ExecutionProtocol; apiVersion: ApiVersionId; mode: string }
  | { ok: false; lastError: any; emittedAny: boolean }
> {
  const metaPayloadBase = {
    requestedModel: params.requestedModel,
    fallbackApplied,
    fallbackReason,
    enabledTools: Array.from(params.toolSet),
    timestamp: params.timestampISO,
  };

  // 1. Embedding models -> real embedContent diagnostics
  if (isEmbeddingModel(modelId)) {
    const res = await runEmbeddingInspectProtocol(modelId, params, metaPayloadBase);
    if (res.ok) {
      return { ok: true, protocol: 'embedding-inspect', apiVersion: 'default', mode: 'embedding-vector' };
    }
    return { ok: false, lastError: res.error, emittedAny: false };
  }

  // 2. Managed Agents & Omni models -> Interactions API first
  const toolProfile = getToolProfile(params.toolSet);

  if (isManagedAgentModel(modelId) || isOmniModel(modelId)) {
    for (const apiVer of ['default', 'v1beta', 'v1alpha'] as ApiVersionId[]) {
      const res = await runInteractionsStreamProtocol(
        modelId,
        params,
        apiVer,
        groundingSourcesMap,
        searchQueriesSet,
        metaPayloadBase
      );
      if (res.ok) {
        setProtocolHint(modelId, toolProfile, { protocol: 'interactions-stream', apiVersion: apiVer });
        return {
          ok: true,
          protocol: 'interactions-stream',
          apiVersion: apiVer,
          mode: isManagedAgentModel(modelId) ? 'managed-agent-stream' : 'interactions-stream',
        };
      }
      if (res.emittedAny) {
        return { ok: false, lastError: res.error, emittedAny: true };
      }
      if (isAuthError(res.error) || isQuotaOrRateLimitError(res.error)) {
        return { ok: false, lastError: res.error, emittedAny: false };
      }
      if (!isNotFoundError(res.error)) {
        break;
      }
    }
  }

  // 3. Build ordered protocol plan for this exact model & toolProfile (NEVER excluding any model)
  const hint = modelProtocolHint.get(getProtocolHintKey(modelId, toolProfile));
  const protocolOrder: ExecutionProtocol[] = [];

  if (hint) {
    protocolOrder.push(hint.protocol);
  }

  if (toolProfile === 'plain') {
    // Zero-tool / zero-thought Direct Mode: native plain stream first -> clean non-stream bridge -> interactions
    if (isMediaOrNonTextToolModel(modelId)) {
      protocolOrder.push('non-stream-bridge', 'native-stream');
    } else {
      protocolOrder.push('native-stream', 'non-stream-bridge', 'interactions-stream');
    }
  } else if (isSpecializedNonToolModel(modelId)) {
    // Gemma, Robotics, Image, Transcribe:
    // If Search-Only on Robotics (supports Google Search), try native-stream first then ReAct web_search!
    if (toolProfile === 'search-only' && supportsNativeGoogleSearch(modelId)) {
      protocolOrder.push('native-stream', 'react-stream', 'non-stream-bridge');
    } else {
      protocolOrder.push('react-stream', 'non-stream-bridge', 'native-stream');
    }
  } else {
    // Standard Gemini models: Native Streaming -> Universal ReAct Streaming -> Interactions -> Non-Stream Bridge
    protocolOrder.push('native-stream', 'react-stream', 'interactions-stream', 'non-stream-bridge');
  }

  const uniqueProtocols = Array.from(new Set(protocolOrder));
  // Prioritize v1beta FIRST because @google/genai 3.x defaults to v1 while preview models, Gemma, thinkingConfig, and tools live on v1beta!
  const apiVersionsToTry: ApiVersionId[] = hint
    ? Array.from(new Set([hint.apiVersion, 'v1beta', 'default', 'v1alpha', 'v1']))
    : ['v1beta', 'default', 'v1alpha', 'v1'];

  let lastError: any = null;
  let workingApiVersion: ApiVersionId | null = null;

  for (const protocol of uniqueProtocols) {
    const versionsForProtocol: ApiVersionId[] = workingApiVersion ? [workingApiVersion] : apiVersionsToTry;

    for (const apiVer of versionsForProtocol) {
      if (params.emitter.isClosed()) {
        return { ok: false, lastError: new Error('Client closed'), emittedAny: true };
      }

      if (protocol === 'native-stream') {
        const res = await runNativeStreamProtocol(
          modelId,
          params,
          apiVer,
          Boolean(hint?.foldSystem),
          groundingSourcesMap,
          searchQueriesSet,
          metaPayloadBase
        );
        if (res.ok) {
          setProtocolHint(modelId, toolProfile, {
            protocol: 'native-stream',
            apiVersion: apiVer,
            foldSystem: res.foldSystem,
          });
          return { ok: true, protocol: 'native-stream', apiVersion: apiVer, mode: res.mode };
        }
        lastError = res.error;
        if (res.emittedAny || isAuthError(res.error) || isQuotaOrRateLimitError(res.error)) {
          return { ok: false, lastError: res.error, emittedAny: res.emittedAny };
        }
        if (isNotFoundError(res.error)) {
          // Try next API version (v1beta -> default -> v1alpha -> v1) on the EXACT SAME MODEL!
          continue;
        }
        // Found on this API version, but native tools/stream stalled or unsupported -> try next protocol on same API version!
        workingApiVersion = apiVer;
        break;
      }

      if (protocol === 'react-stream' || protocol === 'non-stream-bridge') {
        const res = await runUniversalReactProtocol(
          modelId,
          params,
          apiVer,
          protocol,
          Boolean(hint?.foldSystem),
          groundingSourcesMap,
          searchQueriesSet,
          metaPayloadBase
        );
        if (res.ok) {
          setProtocolHint(modelId, toolProfile, {
            protocol,
            apiVersion: apiVer,
            foldSystem: res.foldSystem,
          });
          return {
            ok: true,
            protocol,
            apiVersion: apiVer,
            mode:
              toolProfile === 'plain'
                ? protocol === 'react-stream'
                  ? 'direct-plain-stream'
                  : 'direct-non-stream-bridge'
                : protocol === 'react-stream'
                ? 'react-tools-stream'
                : 'react-non-stream-bridge',
          };
        }
        lastError = res.error;
        if (res.emittedAny || isAuthError(res.error) || isQuotaOrRateLimitError(res.error)) {
          return { ok: false, lastError: res.error, emittedAny: res.emittedAny };
        }
        if (isNotFoundError(res.error)) {
          continue;
        }
        workingApiVersion = apiVer;
        break;
      }

      if (protocol === 'interactions-stream') {
        const res = await runInteractionsStreamProtocol(
          modelId,
          params,
          apiVer,
          groundingSourcesMap,
          searchQueriesSet,
          metaPayloadBase
        );
        if (res.ok) {
          setProtocolHint(modelId, toolProfile, { protocol: 'interactions-stream', apiVersion: apiVer });
          return { ok: true, protocol: 'interactions-stream', apiVersion: apiVer, mode: 'interactions-stream' };
        }
        lastError = res.error;
        if (res.emittedAny || isAuthError(res.error) || isQuotaOrRateLimitError(res.error)) {
          return { ok: false, lastError: res.error, emittedAny: res.emittedAny };
        }
        if (isNotFoundError(res.error)) {
          continue;
        }
        break;
      }
    }

    // If model returned 404 on ALL API versions (default, v1beta, v1alpha, v1), skip remaining generateContent protocols
    if (lastError && isNotFoundError(lastError) && !workingApiVersion && protocol !== 'interactions-stream') {
      continue;
    }
  }

  return { ok: false, lastError, emittedAny: false };
}

function describeFailureReasonAr(modelId: string, err: any): string {
  const status = getErrorStatus(err);
  const rawMsg = String(err?.message || '').replace(/\s+/g, ' ').trim();
  const shortDetail = rawMsg ? rawMsg.slice(0, 90) : '';

  if (isQuotaOrRateLimitError(err)) {
    return `النموذج (${modelId}) يتطلب حصة أعلى أو مفتاحاً مدفوعاً (429)، فتم إكمال المهمة تلقائياً بنموذج متاح دون انقطاع.`;
  }
  if (isNotFoundError(err)) {
    return `معرّف النموذج (${modelId}) غير متاح على المفتاح الحالي أو إصدارات API (404)، ويمكنك استخدام مفتاحك المخصص من إعدادات النماذج؛ تم إكمال المهمة تلقائياً بنموذج متاح.`;
  }
  return `تعذر استجابة النموذج (${modelId}) (${status || shortDetail || 'انتهاء المهلة'})، فتم إكمال المهمة تلقائياً عبر بديل متاح.`;
}

/**
 * Main Entry Point: Universal Multi-Protocol Agentic Streaming Runner.
 * NEVER excludes or blacklists any model. Always runs the user's exact model across all protocols
 * (native-stream -> react-stream -> interactions-stream -> non-stream-bridge across v1beta/v1alpha/v1)
 * and only hands off transparently if the requested model hits an external hard error (e.g. 429 paid-only or retired 404).
 */
export async function runUniversalAgentStream(
  params: RunUniversalAgentParams
): Promise<RunUniversalAgentResult> {
  const groundingSourcesMap = new Map<string, { title: string; url: string }>();
  const searchQueriesSet = new Set<string>();

  // Phase 1: ALWAYS run the user's exact requested model with ALL protocols & API versions
  const primaryAttempt = await executeModelWithAllProtocols(
    params.requestedModel,
    params,
    groundingSourcesMap,
    searchQueriesSet,
    false
  );

  if (primaryAttempt.ok) {
    return {
      usedModel: params.requestedModel,
      requestedModel: params.requestedModel,
      protocol: primaryAttempt.protocol,
      apiVersion: primaryAttempt.apiVersion,
      mode: primaryAttempt.mode,
      fallbackApplied: false,
      grounding: {
        isGrounded: groundingSourcesMap.size > 0 || searchQueriesSet.size > 0,
        searchQueries: Array.from(searchQueriesSet),
        sources: Array.from(groundingSourcesMap.values()),
      },
    };
  }

  if (primaryAttempt.emittedAny || isAuthError(primaryAttempt.lastError)) {
    throw primaryAttempt.lastError || new Error(`تعذر إكمال البث عبر النموذج (${params.requestedModel}).`);
  }

  // Phase 2: Transparent recovery ONLY if the requested model failed all protocols/API versions externally
  const reason = describeFailureReasonAr(params.requestedModel, primaryAttempt.lastError);
  const recoveryCandidates = RECOVERY_MODELS.filter((m) => m !== params.requestedModel);

  let finalError = primaryAttempt.lastError;
  for (const fallbackModel of recoveryCandidates) {
    const rec = await executeModelWithAllProtocols(
      fallbackModel,
      params,
      groundingSourcesMap,
      searchQueriesSet,
      true,
      reason
    );
    if (rec.ok) {
      return {
        usedModel: fallbackModel,
        requestedModel: params.requestedModel,
        protocol: rec.protocol,
        apiVersion: rec.apiVersion,
        mode: rec.mode,
        fallbackApplied: true,
        fallbackReason: reason,
        grounding: {
          isGrounded: groundingSourcesMap.size > 0 || searchQueriesSet.size > 0,
          searchQueries: Array.from(searchQueriesSet),
          sources: Array.from(groundingSourcesMap.values()),
        },
      };
    }
    finalError = rec.lastError;
    if (rec.emittedAny) break;
  }

  throw finalError || new Error(`تعذر تشغيل البث اللحظي عبر النموذج (${params.requestedModel}).`);
}
