import dns from 'dns/promises';
import net from 'net';
import { URL } from 'url';
import { assertSafePublicUrl } from './osintTools';
import { isPrivateOrReservedIp, lookupRdap, normalizeDomain } from './osintIntel';

const USER_AGENT = 'NEXUS-OSINT-PowerLab/4.2';

/* ============================================================================
 * SHARED SAFE NETWORK HELPERS (SSRF-GUARDED, TIMEOUT & SIZE BOUNDED)
 * ========================================================================== */
async function fetchJsonBounded(
  url: string,
  timeoutMs = 7500,
  init?: RequestInit
): Promise<any | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      ...init,
      signal: controller.signal,
      headers: {
        'User-Agent': USER_AGENT,
        Accept: 'application/json',
        ...(init?.headers || {}),
      },
    });
    if (!resp.ok) return null;
    return await resp.json();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function fetchPublicTextStrict(
  rawUrl: string,
  timeoutMs = 7500,
  maxBytes = 250_000,
  maxRedirects = 4
): Promise<{
  finalUrl: string;
  resolvedIp: string;
  status: number;
  headers: Record<string, string>;
  text: string;
}> {
  let current = rawUrl.trim();
  if (!current.startsWith('http://') && !current.startsWith('https://')) {
    current = `https://${current}`;
  }

  let finalResp: globalThis.Response | null = null;
  let finalIp = '';

  for (let i = 0; i <= maxRedirects; i++) {
    const { url: safeUrl, resolvedIp } = await assertSafePublicUrl(current);
    finalIp = resolvedIp;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await fetch(safeUrl.toString(), {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'Mozilla/5.0 (compatible; NEXUS-OSINT-Miner/4.2)',
          Accept: 'text/html,application/javascript,text/javascript,application/json,text/plain,*/*;q=0.8',
        },
      });
      clearTimeout(timer);

      const loc = resp.headers.get('location');
      if (resp.status >= 300 && resp.status < 400 && loc && i < maxRedirects) {
        current = new URL(loc, safeUrl).toString();
        continue;
      }

      finalResp = resp;
      current = safeUrl.toString();
      break;
    } catch (err) {
      clearTimeout(timer);
      throw err;
    }
  }

  if (!finalResp) {
    throw new Error('تجاوز الحد الأقصى للتحويلات (Redirects).');
  }

  const headers: Record<string, string> = {};
  finalResp.headers.forEach((v, k) => {
    headers[k.toLowerCase()] = v;
  });

  const buf = Buffer.from(await finalResp.arrayBuffer());
  const sliced = buf.length > maxBytes ? buf.subarray(0, maxBytes) : buf;
  return {
    finalUrl: current,
    resolvedIp: finalIp,
    status: finalResp.status,
    headers,
    text: sliced.toString('utf8'),
  };
}

async function headPublicUrlStrict(rawUrl: string, timeoutMs = 4000): Promise<boolean> {
  try {
    const { url: safeUrl } = await assertSafePublicUrl(rawUrl);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await fetch(safeUrl.toString(), {
        method: 'HEAD',
        redirect: 'manual',
        signal: controller.signal,
        headers: { 'User-Agent': USER_AGENT },
      });
      return resp.status >= 200 && resp.status < 300;
    } finally {
      clearTimeout(timer);
    }
  } catch {
    return false;
  }
}

function maskSecretPreview(secret: string): string {
  const s = secret.trim();
  if (s.length <= 10) return `${s.slice(0, 2)}***${s.slice(-2)}`;
  return `${s.slice(0, 6)}...${s.slice(-4)}`;
}

/* ============================================================================
 * 1. EXPOSED JS, HIDDEN API ENDPOINTS & CLIENT-SIDE SECRETS MINER
 * ========================================================================== */
export interface JsSecretFinding {
  kind: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  maskedPreview: string;
  sourceUrl: string;
}

export interface JsEndpointMinerResult {
  targetUrl: string;
  resolvedIp: string;
  status: number;
  durationMs: number;
  scriptsScanned: number;
  scriptUrls: string[];
  apiEndpoints: string[];
  graphqlEndpoints: string[];
  cloudAssets: Array<{ provider: string; url: string }>;
  webhooksAndIntegrations: string[];
  exposedSourceMaps: string[];
  potentialSecrets: JsSecretFinding[];
  externalDomains: string[];
  riskScore: number;
  riskLevel: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
}

export async function mineJsAndApiEndpoints(rawTarget: string): Promise<JsEndpointMinerResult> {
  const startedAt = Date.now();
  const page = await fetchPublicTextStrict(rawTarget, 8500, 260_000, 4);
  const baseUrl = new URL(page.finalUrl);
  const baseOrigin = baseUrl.origin;
  const baseHost = baseUrl.hostname.toLowerCase();

  // Discover <script src="..."> bundles
  const scriptUrlSet = new Set<string>();
  const scriptSrcRegex = /<script[^>]+src=["']([^"']+)["'][^>]*>/gi;
  let sm: RegExpExecArray | null;
  while ((sm = scriptSrcRegex.exec(page.text)) !== null) {
    try {
      const abs = new URL(sm[1], page.finalUrl).toString();
      if (abs.startsWith('http://') || abs.startsWith('https://')) {
        scriptUrlSet.add(abs);
      }
    } catch {
      // ignore invalid script src
    }
  }

  // Prioritize first-party / app bundles before external CDNs
  const sortedScripts = Array.from(scriptUrlSet).sort((a, b) => {
    const aFirst = a.startsWith(baseOrigin) ? 0 : 1;
    const bFirst = b.startsWith(baseOrigin) ? 0 : 1;
    return aFirst - bFirst;
  });
  const scriptsToScan = sortedScripts.slice(0, 6);

  const scriptPayloads = await Promise.all(
    scriptsToScan.map(async (sUrl) => {
      try {
        const res = await fetchPublicTextStrict(sUrl, 6000, 220_000, 2);
        return { sourceUrl: res.finalUrl, text: res.text };
      } catch {
        return { sourceUrl: sUrl, text: '' };
      }
    })
  );

  const corpus: Array<{ sourceUrl: string; text: string }> = [
    { sourceUrl: page.finalUrl, text: page.text },
    ...scriptPayloads.filter((s) => s.text.length > 0),
  ];

  const apiEndpointSet = new Set<string>();
  const graphqlSet = new Set<string>();
  const cloudMap = new Map<string, { provider: string; url: string }>();
  const webhookSet = new Set<string>();
  const sourceMapCandidates = new Set<string>();
  const externalDomainSet = new Set<string>();
  const secretsFound: JsSecretFinding[] = [];
  const secretSeen = new Set<string>();

  const pushSecret = (
    kind: string,
    severity: JsSecretFinding['severity'],
    rawValue: string,
    sourceUrl: string
  ) => {
    const masked = maskSecretPreview(rawValue);
    const dedup = `${kind}:${masked}`;
    if (secretSeen.has(dedup)) return;
    secretSeen.add(dedup);
    secretsFound.push({ kind, severity, maskedPreview: masked, sourceUrl });
  };

  for (const item of corpus) {
    const txt = item.text;

    // 1. API Routes (/api/..., /v1/..., /v2/..., /graphql, /swagger, /openapi)
    const apiMatches = txt.match(/["'`]((?:https?:\/\/[^"'`\s<>]+)?\/(?:api|v1|v2|v3|graphql|rest|oauth|auth|admin|internal|swagger|openapi|wp-json)[a-zA-Z0-9_./{}:?=&-]*)["'`]/gi) || [];
    for (const raw of apiMatches) {
      const cleaned = raw.slice(1, -1).trim();
      if (cleaned.length < 4 || cleaned.length > 160) continue;
      if (/\.(png|jpg|jpeg|svg|css|woff2?|ico|gif)$/i.test(cleaned)) continue;
      if (/graphql/i.test(cleaned)) graphqlSet.add(cleaned);
      apiEndpointSet.add(cleaned);
    }

    // 2. Cloud Storage & Firebase / Sentry / Webhooks
    const cloudPatterns: Array<{ provider: string; rx: RegExp }> = [
      { provider: 'AWS S3', rx: /https?:\/\/[a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com(?:\/[^\s"'`<>]*)?/gi },
      { provider: 'Google Cloud Storage', rx: /https?:\/\/storage\.googleapis\.com\/[a-z0-9._-]+(?:\/[^\s"'`<>]*)?/gi },
      { provider: 'Azure Blob', rx: /https?:\/\/[a-z0-9-]+\.blob\.core\.windows\.net(?:\/[^\s"'`<>]*)?/gi },
      { provider: 'Firebase Realtime DB', rx: /https?:\/\/[a-z0-9-]+\.firebaseio\.com/gi },
      { provider: 'Supabase Project', rx: /https?:\/\/[a-z0-9-]+\.supabase\.co/gi },
    ];
    for (const cp of cloudPatterns) {
      for (const m of txt.match(cp.rx) || []) {
        if (!cloudMap.has(m)) {
          cloudMap.set(m, { provider: cp.provider, url: m });
        }
      }
    }

    const webhookMatches =
      txt.match(
        /https?:\/\/(?:hooks\.slack\.com\/services\/[A-Z0-9/]+|discord(?:app)?\.com\/api\/webhooks\/[0-9]+\/[a-zA-Z0-9_-]+|[a-f0-9]+@[a-z0-9.-]*ingest(?:\.[a-z0-9-]+)*\.sentry\.io\/[0-9]+)/gi
      ) || [];
    for (const w of webhookMatches) {
      webhookSet.add(w.includes('@') ? w.replace(/:[^@]+@/, ':***@') : maskSecretPreview(w));
    }

    // 3. External domains referenced inside HTML/JS
    for (const m of txt.match(/https?:\/\/([a-z0-9.-]+\.[a-z]{2,})/gi) || []) {
      try {
        const h = new URL(m).hostname.toLowerCase();
        if (h !== baseHost && !h.endsWith(`.${baseHost}`)) {
          externalDomainSet.add(h);
        }
      } catch {
        // ignore
      }
    }

    // 4. SourceMappingURL hints
    const mapMatch = txt.match(/\/\/[#@]\s*sourceMappingURL=([^\s"'<>]+\.map)/i);
    if (mapMatch?.[1]) {
      try {
        const mapAbs = new URL(mapMatch[1], item.sourceUrl).toString();
        sourceMapCandidates.add(mapAbs);
      } catch {
        // ignore
      }
    }

    // 5. Client-side exposed tokens / keys (always masked!)
    const secretRules: Array<{ kind: string; severity: JsSecretFinding['severity']; rx: RegExp }> = [
      { kind: 'AWS Access Key ID', severity: 'CRITICAL', rx: /\b(AKIA[0-9A-Z]{16})\b/g },
      { kind: 'GitHub Token', severity: 'CRITICAL', rx: /\b(gh[pousr]_[A-Za-z0-9_]{30,})\b/g },
      { kind: 'Stripe Live Secret Key', severity: 'CRITICAL', rx: /\b(sk_live_[0-9a-zA-Z]{20,})\b/g },
      { kind: 'Slack Bot/User Token', severity: 'CRITICAL', rx: /\b(xox[baprs]-[0-9A-Za-z-]{16,})\b/g },
      { kind: 'Private Key Block', severity: 'CRITICAL', rx: /(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/g },
      { kind: 'Google API Key', severity: 'MEDIUM', rx: /\b(AIza[0-9A-Za-z\-_]{35})\b/g },
      { kind: 'Stripe Publishable Key', severity: 'LOW', rx: /\b(pk_live_[0-9a-zA-Z]{20,})\b/g },
      { kind: 'Embedded JWT Token', severity: 'MEDIUM', rx: /\b(eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,})\b/g },
    ];
    for (const rule of secretRules) {
      for (const m of txt.match(rule.rx) || []) {
        pushSecret(rule.kind, rule.severity, m, item.sourceUrl);
      }
    }
  }

  // Verify up to 4 discovered sourceMaps via SSRF-safe HEAD
  const exposedMaps: string[] = [];
  await Promise.all(
    Array.from(sourceMapCandidates)
      .slice(0, 4)
      .map(async (mUrl) => {
        if (await headPublicUrlStrict(mUrl)) {
          exposedMaps.push(mUrl);
        }
      })
  );

  let riskScore = 10;
  for (const sec of secretsFound) {
    if (sec.severity === 'CRITICAL') riskScore += 35;
    else if (sec.severity === 'HIGH') riskScore += 22;
    else if (sec.severity === 'MEDIUM') riskScore += 10;
  }
  if (exposedMaps.length > 0) riskScore += 20;
  if (webhookSet.size > 0) riskScore += 12;
  riskScore = Math.min(100, riskScore);

  const riskLevel: JsEndpointMinerResult['riskLevel'] =
    riskScore >= 75 ? 'CRITICAL' : riskScore >= 50 ? 'HIGH' : riskScore >= 25 ? 'MEDIUM' : 'LOW';

  return {
    targetUrl: page.finalUrl,
    resolvedIp: page.resolvedIp,
    status: page.status,
    durationMs: Date.now() - startedAt,
    scriptsScanned: scriptsToScan.length,
    scriptUrls: sortedScripts.slice(0, 20),
    apiEndpoints: Array.from(apiEndpointSet).slice(0, 45),
    graphqlEndpoints: Array.from(graphqlSet).slice(0, 10),
    cloudAssets: Array.from(cloudMap.values()).slice(0, 20),
    webhooksAndIntegrations: Array.from(webhookSet).slice(0, 10),
    exposedSourceMaps: exposedMaps,
    potentialSecrets: secretsFound.slice(0, 20),
    externalDomains: Array.from(externalDomainSet).sort().slice(0, 35),
    riskScore,
    riskLevel,
  };
}

/* ============================================================================
 * 2. CLOUD TENANT, RECURSIVE SPF & SUBDOMAIN TAKEOVER AUDITOR
 * ========================================================================== */
const TAKEOVER_FINGERPRINTS: Array<{
  provider: string;
  cnamePatterns: string[];
  bodySignatures: string[];
}> = [
  {
    provider: 'GitHub Pages',
    cnamePatterns: ['.github.io'],
    bodySignatures: ["There isn't a GitHub Pages site here"],
  },
  {
    provider: 'Heroku',
    cnamePatterns: ['.herokuapp.com', '.herokudns.com'],
    bodySignatures: ['No such app', 'herokucdn.com/error-pages/no-such-app'],
  },
  {
    provider: 'AWS S3',
    cnamePatterns: ['.s3.amazonaws.com', '.s3-website'],
    bodySignatures: ['NoSuchBucket', 'The specified bucket does not exist'],
  },
  {
    provider: 'Azure App Service / Traffic Manager',
    cnamePatterns: ['.azurewebsites.net', '.trafficmanager.net', '.cloudapp.azure.com'],
    bodySignatures: ['404 Web Site not found'],
  },
  {
    provider: 'Shopify',
    cnamePatterns: ['shops.myshopify.com'],
    bodySignatures: ['Sorry, this shop is currently unavailable'],
  },
  {
    provider: 'Fastly',
    cnamePatterns: ['.fastly.net', '.fastlylb.net'],
    bodySignatures: ['Fastly error: unknown domain'],
  },
  {
    provider: 'Netlify',
    cnamePatterns: ['.netlify.app', '.netlify.com'],
    bodySignatures: ['Not Found - Request ID:'],
  },
  {
    provider: 'Zendesk',
    cnamePatterns: ['.zendesk.com'],
    bodySignatures: ['Help Center Closed'],
  },
];

const SPF_VENDOR_SIGNATURES: Array<{ match: string; vendor: string }> = [
  { match: '_spf.google.com', vendor: 'Google Workspace' },
  { match: 'spf.protection.outlook.com', vendor: 'Microsoft 365 / Exchange Online' },
  { match: 'sendgrid.net', vendor: 'SendGrid' },
  { match: 'mailgun.org', vendor: 'Mailgun' },
  { match: 'amazonses.com', vendor: 'Amazon SES' },
  { match: 'servers.mcsv.net', vendor: 'Mailchimp' },
  { match: 'zendesk.com', vendor: 'Zendesk' },
  { match: '_spf.salesforce.com', vendor: 'Salesforce' },
  { match: 'hubspotemail.net', vendor: 'HubSpot' },
  { match: 'spf.mandrillapp.com', vendor: 'Mandrill' },
  { match: 'postmarkapp.com', vendor: 'Postmark' },
];

export interface CloudTenantReconResult {
  domain: string;
  durationMs: number;
  microsoft365: {
    usesMicrosoft365: boolean;
    tenantId?: string;
    federationBrandName?: string;
    nameSpaceType?: string;
    cloudInstance?: string;
    federationAuthUrl?: string;
  };
  mailProvider: string;
  saasVerifications: Array<{ vendor: string; rawToken: string }>;
  spfAudit: {
    hasSpf: boolean;
    rootRecord: string | null;
    totalDnsLookups: number;
    exceedsRfcLimit: boolean;
    allQualifier: string | null;
    authorizedVendors: string[];
    includeTree: Array<{ domain: string; depth: number; lookups: number; record?: string }>;
    warnings: string[];
  };
  takeoverFindings: Array<{
    subdomain: string;
    cname: string;
    provider: string;
    danglingNxdomain: boolean;
    claimableBodyMatch: boolean;
    severity: 'HIGH' | 'MEDIUM' | 'LOW';
  }>;
  checkedSubdomainsCount: number;
}

export async function auditCloudAndTakeover(rawDomain: string): Promise<CloudTenantReconResult> {
  const startedAt = Date.now();
  const domain = normalizeDomain(rawDomain);

  // 1. Microsoft 365 / Entra ID Tenant Discovery + Domain TXT/MX
  const [oidcRes, realmRes, txtRaw, mxRaw] = await Promise.all([
    fetchJsonBounded(
      `https://login.microsoftonline.com/${encodeURIComponent(domain)}/v2.0/.well-known/openid-configuration`,
      5500
    ),
    fetchJsonBounded(
      `https://login.microsoftonline.com/getuserrealm.srf?login=${encodeURIComponent(`probe@${domain}`)}&json=1`,
      5500
    ),
    dns.resolveTxt(domain).catch(() => [] as string[][]),
    dns.resolveMx(domain).catch(() => [] as Array<{ exchange: string; priority: number }>),
  ]);

  let tenantId: string | undefined;
  if (typeof oidcRes?.issuer === 'string') {
    const m = oidcRes.issuer.match(/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/i);
    if (m) tenantId = m[1];
  }
  const usesM365 = Boolean(
    tenantId ||
      (realmRes?.NameSpaceType && realmRes.NameSpaceType !== 'Unknown') ||
      mxRaw.some((m) => m.exchange.toLowerCase().includes('outlook.com'))
  );

  // Determine Primary Mail Provider
  const mxList = mxRaw.map((m) => m.exchange.toLowerCase());
  let mailProvider = 'Custom / Self-Hosted';
  if (mxList.some((x) => x.includes('google.com') || x.includes('googlemail.com'))) mailProvider = 'Google Workspace';
  else if (mxList.some((x) => x.includes('outlook.com'))) mailProvider = 'Microsoft 365';
  else if (mxList.some((x) => x.includes('pphosted.com'))) mailProvider = 'Proofpoint SEG';
  else if (mxList.some((x) => x.includes('mimecast'))) mailProvider = 'Mimecast SEG';
  else if (mxList.some((x) => x.includes('cloudflare'))) mailProvider = 'Cloudflare Email Routing';
  else if (mxList.some((x) => x.includes('protonmail'))) mailProvider = 'Proton Mail';

  // SaaS Verification Tokens from TXT
  const flatTxt = txtRaw.map((c) => c.join(''));
  const saasMap: Array<{ rx: RegExp; vendor: string }> = [
    { rx: /google-site-verification=/i, vendor: 'Google Workspace / Search Console' },
    { rx: /^MS=/i, vendor: 'Microsoft 365 / Azure' },
    { rx: /atlassian-domain-verification=/i, vendor: 'Atlassian (Jira/Confluence)' },
    { rx: /facebook-domain-verification=/i, vendor: 'Meta Business' },
    { rx: /apple-domain-verification=/i, vendor: 'Apple Business' },
    { rx: /slack-domain-verification=/i, vendor: 'Slack' },
    { rx: /notion-domain-verification=/i, vendor: 'Notion' },
    { rx: /zoom-domain-verification=/i, vendor: 'Zoom' },
    { rx: /docusign=/i, vendor: 'DocuSign' },
    { rx: /stripe-verification=/i, vendor: 'Stripe' },
    { rx: /miro-verification=/i, vendor: 'Miro' },
    { rx: /hubspot-developer-verification=/i, vendor: 'HubSpot' },
    { rx: /adobe-idp-site-verification=/i, vendor: 'Adobe Enterprise' },
    { rx: /cisco-ci-domain-verification=/i, vendor: 'Cisco Webex' },
  ];
  const saasVerifications: Array<{ vendor: string; rawToken: string }> = [];
  for (const t of flatTxt) {
    for (const rule of saasMap) {
      if (rule.rx.test(t)) {
        saasVerifications.push({ vendor: rule.vendor, rawToken: t.slice(0, 90) });
      }
    }
  }

  // 2. Recursive SPF Lookup Counter (RFC 7208 10-lookup limit check)
  const rootSpf = flatTxt.find((t) => t.toLowerCase().startsWith('v=spf1')) || null;
  const includeTree: Array<{ domain: string; depth: number; lookups: number; record?: string }> = [];
  const authorizedVendors = new Set<string>();
  const spfWarnings: string[] = [];
  const visitedSpf = new Set<string>();
  let totalSpfLookups = 0;

  async function walkSpf(dom: string, depth: number, knownRecord?: string) {
    if (depth > 4 || visitedSpf.has(dom) || includeTree.length >= 25) return;
    visitedSpf.add(dom);

    let spfStr = knownRecord;
    if (!spfStr) {
      const recs = await dns.resolveTxt(dom).catch(() => [] as string[][]);
      spfStr = recs.map((r) => r.join('')).find((s) => s.toLowerCase().startsWith('v=spf1'));
    }
    if (!spfStr) return;

    for (const sig of SPF_VENDOR_SIGNATURES) {
      if (spfStr.toLowerCase().includes(sig.match) || dom.toLowerCase().includes(sig.match)) {
        authorizedVendors.add(sig.vendor);
      }
    }

    const tokens = spfStr.split(/\s+/);
    let localLookups = 0;
    const nextTargets: string[] = [];

    for (const tok of tokens) {
      const lower = tok.toLowerCase();
      if (lower.startsWith('include:')) {
        localLookups++;
        totalSpfLookups++;
        const incDom = tok.slice(8).trim();
        if (incDom && !incDom.includes('%')) nextTargets.push(incDom);
      } else if (lower.startsWith('redirect=')) {
        localLookups++;
        totalSpfLookups++;
        const redDom = tok.slice(9).trim();
        if (redDom && !redDom.includes('%')) nextTargets.push(redDom);
      } else if (/^[+?~-]?(?:a|mx|ptr|exists)(?::|$)/i.test(lower)) {
        localLookups++;
        totalSpfLookups++;
      }
    }

    includeTree.push({ domain: dom, depth, lookups: localLookups, record: spfStr.slice(0, 180) });
    for (const nxt of nextTargets.slice(0, 8)) {
      await walkSpf(nxt, depth + 1);
    }
  }

  let allQualifier: string | null = null;
  if (rootSpf) {
    await walkSpf(domain, 0, rootSpf);
    const allMatch = rootSpf.match(/\s([+?~-]all)\b/i);
    allQualifier = allMatch ? allMatch[1].toLowerCase() : null;
    if (totalSpfLookups > 10) {
      spfWarnings.push(`تجاوز حد RFC 7208 (${totalSpfLookups}/10 استعلامات DNS) مما قد يؤدي لفشل SPF PermError.`);
    }
    if (allQualifier === '+all') {
      spfWarnings.push('سجل SPF يحتوي على +all وهو يسمح لأي خادم بانتحال النطاق!');
    } else if (allQualifier === '?all') {
      spfWarnings.push('سجل SPF يستخدم وضع Neutral (?all) غير الحامي من الانتحال.');
    }
  } else {
    spfWarnings.push('لا يوجد سجل SPF منشور على النطاق الرئيسي.');
  }

  // 3. Subdomain Takeover (Dangling CNAME) Probe on high-value prefixes
  const commonSubPrefixes = [
    'www', 'blog', 'shop', 'status', 'docs', 'cdn', 'app', 'dev', 'staging',
    'portal', 'api', 'support', 'help', 'assets', 'media', 'mail', 'webmail', 'wiki',
  ];
  const candidateHosts = commonSubPrefixes.map((p) => `${p}.${domain}`);

  const takeoverFindings: CloudTenantReconResult['takeoverFindings'] = [];
  await Promise.all(
    candidateHosts.map(async (sub) => {
      const cnames = await dns.resolveCname(sub).catch(() => [] as string[]);
      if (!cnames.length) return;
      const cname = cnames[0].toLowerCase().replace(/\.$/, '');
      const matched = TAKEOVER_FINGERPRINTS.find((fp) =>
        fp.cnamePatterns.some((pat) => cname.endsWith(pat) || cname.includes(pat))
      );
      if (!matched) return;

      const resolved = await dns.resolve4(sub).catch(() => [] as string[]);
      const danglingNxdomain = resolved.length === 0;
      let claimableBodyMatch = false;

      if (!danglingNxdomain) {
        try {
          const probe = await fetchPublicTextStrict(`https://${sub}`, 4000, 35_000, 1);
          claimableBodyMatch = matched.bodySignatures.some((sig) =>
            probe.text.toLowerCase().includes(sig.toLowerCase())
          );
        } catch {
          // ignore TLS/HTTP error
        }
      }

      if (danglingNxdomain || claimableBodyMatch) {
        takeoverFindings.push({
          subdomain: sub,
          cname,
          provider: matched.provider,
          danglingNxdomain,
          claimableBodyMatch,
          severity: claimableBodyMatch ? 'HIGH' : 'MEDIUM',
        });
      }
    })
  );

  return {
    domain,
    durationMs: Date.now() - startedAt,
    microsoft365: {
      usesMicrosoft365: usesM365,
      tenantId,
      federationBrandName: realmRes?.FederationBrandName,
      nameSpaceType: realmRes?.NameSpaceType,
      cloudInstance: realmRes?.CloudInstanceName,
      federationAuthUrl: realmRes?.AuthURL,
    },
    mailProvider,
    saasVerifications: saasVerifications.slice(0, 15),
    spfAudit: {
      hasSpf: Boolean(rootSpf),
      rootRecord: rootSpf,
      totalDnsLookups: totalSpfLookups,
      exceedsRfcLimit: totalSpfLookups > 10,
      allQualifier,
      authorizedVendors: Array.from(authorizedVendors),
      includeTree,
      warnings: spfWarnings,
    },
    takeoverFindings,
    checkedSubdomainsCount: candidateHosts.length,
  };
}

/* ============================================================================
 * 3. CDN / WAF ORIGIN-IP DISCOVERY & BYPASS RECON
 * ========================================================================== */
const CDN_ASN_OR_ORG_KEYWORDS = [
  'cloudflare',
  'akamai',
  'fastly',
  'cloudfront',
  'amazon',
  'vercel',
  'netlify',
  'incapsula',
  'imperva',
  'sucuri',
  'edgecast',
  'ddos-guard',
];

export interface OriginCandidateIp {
  ip: string;
  source: string;
  org?: string;
  asn?: string;
  country?: string;
  httpStatus?: number;
  httpTitle?: string;
  matchesEdgeTitle: boolean;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
}

export interface OriginIpHunterResult {
  domain: string;
  durationMs: number;
  edgeIps: string[];
  detectedWafCdn: string[];
  edgeHttpStatus?: number;
  edgeTitle?: string;
  candidateCount: number;
  candidates: OriginCandidateIp[];
  conclusionAr: string;
  conclusionEn: string;
}

export async function huntOriginIpBehindCdn(rawDomain: string): Promise<OriginIpHunterResult> {
  const startedAt = Date.now();
  const domain = normalizeDomain(rawDomain);

  // 1. Inspect edge response & primary A records
  const [edgeIps, mxRaw, txtRaw] = await Promise.all([
    dns.resolve4(domain).catch(() => [] as string[]),
    dns.resolveMx(domain).catch(() => [] as Array<{ exchange: string; priority: number }>),
    dns.resolveTxt(domain).catch(() => [] as string[][]),
  ]);

  let edgeTitle = '';
  let edgeStatus: number | undefined;
  const detectedWafCdn = new Set<string>();

  try {
    const edgePage = await fetchPublicTextStrict(`https://${domain}`, 6500, 70_000, 3);
    edgeStatus = edgePage.status;
    const tm = edgePage.text.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
    edgeTitle = tm ? tm[1].replace(/\s+/g, ' ').trim() : '';

    const hdrStr = JSON.stringify(edgePage.headers).toLowerCase();
    if (edgePage.headers['cf-ray'] || hdrStr.includes('cloudflare')) detectedWafCdn.add('Cloudflare');
    if (edgePage.headers['x-amz-cf-id'] || hdrStr.includes('cloudfront')) detectedWafCdn.add('AWS CloudFront');
    if (edgePage.headers['x-fastly-request-id']) detectedWafCdn.add('Fastly');
    if (edgePage.headers['x-vercel-id']) detectedWafCdn.add('Vercel Edge');
    if (edgePage.headers['x-akamai-transformed']) detectedWafCdn.add('Akamai');
    if (edgePage.headers['x-sucuri-id']) detectedWafCdn.add('Sucuri WAF');
  } catch {
    // ignore edge fetch errors
  }

  const edgeIpSet = new Set(edgeIps);
  const candidateIpSources = new Map<string, Set<string>>();
  const addCandidateIp = (ip: string, source: string) => {
    if (net.isIP(ip) !== 4) return;
    if (isPrivateOrReservedIp(ip)) return;
    if (edgeIpSet.has(ip)) return;
    if (!candidateIpSources.has(ip)) candidateIpSources.set(ip, new Set());
    candidateIpSources.get(ip)!.add(source);
  };

  // 2. Gather IPs from SPF ip4: directives
  const flatTxt = txtRaw.map((c) => c.join(''));
  for (const txt of flatTxt) {
    for (const m of txt.matchAll(/\bip4:((?:\d{1,3}\.){3}\d{1,3})(?:\/(\d{1,2}))?/g)) {
      const prefix = m[2] ? parseInt(m[2], 10) : 32;
      if (prefix >= 29) {
        addCandidateIp(m[1], 'SPF ip4 Directive');
      }
    }
  }

  // 3. Resolve MX hosts & classic direct/origin subdomains
  const probeSubPrefixes = ['direct', 'origin', 'cpanel', 'webmail', 'mail', 'ftp', 'vpn', 'dev', 'staging', 'old', 'backend'];
  await Promise.all([
    ...mxRaw.slice(0, 6).map(async (mx) => {
      const ips = await dns.resolve4(mx.exchange).catch(() => [] as string[]);
      ips.forEach((ip) => addCandidateIp(ip, `MX (${mx.exchange})`));
    }),
    ...probeSubPrefixes.map(async (sub) => {
      const host = `${sub}.${domain}`;
      const ips = await dns.resolve4(host).catch(() => [] as string[]);
      ips.forEach((ip) => addCandidateIp(ip, `Subdomain (${host})`));
    }),
  ]);

  // 4. Filter out third-party SaaS mail/CDN providers & test remaining candidate IPs safely
  const uniqueIps = Array.from(candidateIpSources.keys()).slice(0, 10);
  const candidates: OriginCandidateIp[] = [];

  await Promise.all(
    uniqueIps.map(async (ip) => {
      const geo = await fetchJsonBounded(`https://ipwho.is/${encodeURIComponent(ip)}`, 4500);
      const org = String(geo?.connection?.org || geo?.connection?.isp || '').trim();
      const asn = geo?.connection?.asn ? `AS${geo.connection.asn}` : undefined;
      const orgLower = org.toLowerCase();

      // Skip known major CDN/shared-mail SaaS providers (not origin web servers)
      if (
        CDN_ASN_OR_ORG_KEYWORDS.some((kw) => orgLower.includes(kw)) ||
        orgLower.includes('google') ||
        orgLower.includes('microsoft') ||
        orgLower.includes('mimecast') ||
        orgLower.includes('proofpoint')
      ) {
        return;
      }

      // Safely probe HTTP over IP with Host header to verify if it serves the target site
      let httpStatus: number | undefined;
      let httpTitle = '';
      let matchesEdgeTitle = false;

      try {
        if (!isPrivateOrReservedIp(ip)) {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), 3500);
          try {
            const resp = await fetch(`http://${ip}/`, {
              method: 'GET',
              redirect: 'manual',
              signal: controller.signal,
              headers: {
                Host: domain,
                'User-Agent': 'Mozilla/5.0 (compatible; NEXUS-Origin-Probe/4.2)',
              },
            });
            httpStatus = resp.status;
            const body = (await resp.text()).slice(0, 24_000);
            const tm = body.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
            httpTitle = tm ? tm[1].replace(/\s+/g, ' ').trim() : '';
            if (edgeTitle && httpTitle && edgeTitle.toLowerCase() === httpTitle.toLowerCase()) {
              matchesEdgeTitle = true;
            }
          } finally {
            clearTimeout(timer);
          }
        }
      } catch {
        // port 80 closed or filtered
      }

      const sources = Array.from(candidateIpSources.get(ip) || []).join(' + ');
      const confidence: OriginCandidateIp['confidence'] = matchesEdgeTitle
        ? 'HIGH'
        : httpStatus && httpStatus >= 200 && httpStatus < 400
        ? 'MEDIUM'
        : 'LOW';

      candidates.push({
        ip,
        source: sources,
        org: org || undefined,
        asn,
        country: geo?.country_code || geo?.country,
        httpStatus,
        httpTitle: httpTitle || undefined,
        matchesEdgeTitle,
        confidence,
      });
    })
  );

  const order = { HIGH: 0, MEDIUM: 1, LOW: 2 };
  candidates.sort((a, b) => order[a.confidence] - order[b.confidence]);

  const highCount = candidates.filter((c) => c.confidence === 'HIGH').length;
  const conclusionAr =
    highCount > 0
      ? `تم رصد ${highCount} عنوان IP مرشح يطابق عنوان الصفحة الأصلية خلف الـ CDN/WAF (${Array.from(detectedWafCdn).join(', ') || 'Direct'}).`
      : candidates.length > 0
      ? `تم العثور على ${candidates.length} عنوان IP مرتبط بالبنية المحيطة (SPF/MX/Subdomains) دون تطابق HTTP مباشر مؤكد.`
      : `لم يتم العثور على تسريبات واضحة لعنوان الخادم الأصلي عبر سجلات DNS/SPF/MX العامة.`;

  const conclusionEn =
    highCount > 0
      ? `Detected ${highCount} candidate origin IP(s) matching the edge page title behind ${Array.from(detectedWafCdn).join(', ') || 'Edge'}.`
      : candidates.length > 0
      ? `Identified ${candidates.length} surrounding infrastructure IP(s) via SPF/MX/Subdomains without confirmed HTTP title match.`
      : `No obvious origin IP leaks detected across public DNS, SPF, MX, or common direct subdomains.`;

  return {
    domain,
    durationMs: Date.now() - startedAt,
    edgeIps,
    detectedWafCdn: Array.from(detectedWafCdn),
    edgeHttpStatus: edgeStatus,
    edgeTitle: edgeTitle || undefined,
    candidateCount: candidates.length,
    candidates,
    conclusionAr,
    conclusionEn,
  };
}

/* ============================================================================
 * 4. SUPPLY-CHAIN & PACKAGE AUDIT (npm, PyPI + Live OSV.dev CVEs)
 * ========================================================================== */
export interface AuditedPackageReport {
  name: string;
  ecosystem: 'npm' | 'PyPI';
  versionQueried?: string;
  latestVersion?: string;
  description?: string;
  license?: string;
  homepage?: string;
  repository?: string;
  maintainersCount?: number;
  createdAt?: string;
  lastModified?: string;
  deprecated?: string;
  installScriptsRisk: string[];
  vulnerabilities: Array<{
    id: string;
    summary: string;
    severity?: string;
    fixedIn?: string;
  }>;
  riskSignals: string[];
  riskLevel: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
}

export interface PackageSupplyChainResult {
  durationMs: number;
  totalAudited: number;
  vulnerablePackagesCount: number;
  packages: AuditedPackageReport[];
}

function parsePackageTargets(
  rawInput: string,
  preferredEcosystem: 'auto' | 'npm' | 'PyPI' = 'auto'
): Array<{ name: string; ecosystem: 'npm' | 'PyPI'; version?: string }> {
  const trimmed = rawInput.trim();
  const targets: Array<{ name: string; ecosystem: 'npm' | 'PyPI'; version?: string }> = [];

  // Case 1: Pasted package.json
  if (trimmed.startsWith('{')) {
    try {
      const pkg = JSON.parse(trimmed);
      const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
      for (const [name, ver] of Object.entries(deps)) {
        const cleanVer = String(ver || '').replace(/^[\^~>=<\s]+/, '').trim();
        targets.push({
          name,
          ecosystem: 'npm',
          version: /^\d+\.\d+/.test(cleanVer) ? cleanVer : undefined,
        });
      }
      return targets.slice(0, 12);
    } catch {
      // fall through to line parser
    }
  }

  // Case 2: Single or multi-line names / requirements.txt
  for (const rawLine of trimmed.split(/\r?\n|,/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    let eco: 'npm' | 'PyPI' = preferredEcosystem === 'auto' ? 'npm' : preferredEcosystem;
    let body = line;

    if (/^npm:/i.test(body)) {
      eco = 'npm';
      body = body.slice(4).trim();
    } else if (/^(?:pypi|pip|python):/i.test(body)) {
      eco = 'PyPI';
      body = body.slice(body.indexOf(':') + 1).trim();
    }

    // PyPI version specifier (==, >=)
    const pyMatch = body.match(/^([a-zA-Z0-9._-]+)\s*(?:==|>=|<=|~=)\s*([a-zA-Z0-9._-]+)/);
    if (pyMatch) {
      targets.push({
        name: pyMatch[1],
        ecosystem: preferredEcosystem === 'npm' ? 'npm' : 'PyPI',
        version: pyMatch[2],
      });
      continue;
    }

    // Scoped npm (@org/pkg@1.2.3) or pkg@1.2.3
    const atIdx = body.lastIndexOf('@');
    if (atIdx > 0) {
      const pkgName = body.slice(0, atIdx).trim();
      const ver = body.slice(atIdx + 1).trim();
      targets.push({ name: pkgName, ecosystem: eco, version: ver || undefined });
    } else {
      targets.push({ name: body, ecosystem: eco });
    }
  }

  return targets.slice(0, 12);
}

export async function auditPackageSupplyChain(
  rawInput: string,
  ecosystem: 'auto' | 'npm' | 'PyPI' = 'auto'
): Promise<PackageSupplyChainResult> {
  const startedAt = Date.now();
  const parsed = parsePackageTargets(rawInput, ecosystem);
  if (parsed.length === 0) {
    throw new Error('يرجى إدخال اسم حزمة (مثل express أو pypi:requests) أو لصق محتوى package.json / requirements.txt.');
  }

  const packages = await Promise.all(
    parsed.map(async (item): Promise<AuditedPackageReport> => {
      let eco = item.ecosystem;
      let meta: any = null;

      if (ecosystem === 'auto' && !item.name.startsWith('@')) {
        // Probe npm first; if missing and PyPI exists, switch automatically
        meta = await fetchJsonBounded(`https://registry.npmjs.org/${encodeURIComponent(item.name)}`, 6000);
        if (!meta || meta.error) {
          const pyMeta = await fetchJsonBounded(`https://pypi.org/pypi/${encodeURIComponent(item.name)}/json`, 6000);
          if (pyMeta?.info) {
            eco = 'PyPI';
            meta = pyMeta;
          }
        }
      } else if (eco === 'npm') {
        meta = await fetchJsonBounded(`https://registry.npmjs.org/${encodeURIComponent(item.name)}`, 6000);
      } else {
        meta = await fetchJsonBounded(`https://pypi.org/pypi/${encodeURIComponent(item.name)}/json`, 6000);
      }

      const installScriptsRisk: string[] = [];
      const riskSignals: string[] = [];
      let latestVersion: string | undefined;
      let description: string | undefined;
      let license: string | undefined;
      let homepage: string | undefined;
      let repository: string | undefined;
      let maintainersCount: number | undefined;
      let createdAt: string | undefined;
      let lastModified: string | undefined;
      let deprecated: string | undefined;

      if (eco === 'npm' && meta && !meta.error) {
        latestVersion = meta['dist-tags']?.latest;
        const targetVer = item.version || latestVersion;
        const verObj = targetVer ? meta.versions?.[targetVer] : undefined;
        description = verObj?.description || meta.description;
        license = typeof verObj?.license === 'string' ? verObj.license : verObj?.license?.type || meta.license;
        homepage = verObj?.homepage || meta.homepage;
        repository =
          typeof verObj?.repository === 'string'
            ? verObj.repository
            : verObj?.repository?.url?.replace(/^git\+/, '').replace(/\.git$/, '');
        maintainersCount = Array.isArray(meta.maintainers) ? meta.maintainers.length : undefined;
        createdAt = meta.time?.created;
        lastModified = meta.time?.modified;
        deprecated = typeof verObj?.deprecated === 'string' ? verObj.deprecated : undefined;

        const scripts = verObj?.scripts || {};
        for (const hook of ['preinstall', 'install', 'postinstall', 'preuninstall']) {
          if (scripts[hook]) {
            installScriptsRisk.push(`${hook}: ${String(scripts[hook]).slice(0, 120)}`);
            if (/(curl|wget|powershell|bash\s+-c|eval\(|base64|nc\s)/i.test(String(scripts[hook]))) {
              riskSignals.push(`أمر خطير محتمل داخل سكربت التثبيت (${hook})`);
            }
          }
        }
        if (deprecated) riskSignals.push('الحزمة مهجورة/متوقفة (Deprecated)');
        if (!repository) riskSignals.push('لا يوجد رابط مستودع مصدري موثّق');
      } else if (eco === 'PyPI' && meta?.info) {
        const info = meta.info;
        latestVersion = info.version;
        description = info.summary;
        license = info.license;
        homepage = info.home_page || info.project_urls?.Homepage;
        repository = info.project_urls?.Source || info.project_urls?.Repository;
        if (!repository && !homepage) riskSignals.push('غياب روابط المستودع الرسمي في PyPI');
      } else {
        riskSignals.push('تعذر العثور على الحزمة في السجل الرسمي (قد يشير لثغرة Dependency Confusion)');
      }

      if (createdAt) {
        const ageDays = Math.floor((Date.now() - new Date(createdAt).getTime()) / 86_400_000);
        if (ageDays < 14) {
          riskSignals.push(`حزمة حديثة الإنشاء جداً (${ageDays} يوماً فقط)`);
        }
      }

      // Query OSV.dev live vulnerability database
      const osvBody: Record<string, any> = {
        package: { name: item.name, ecosystem: eco },
      };
      if (item.version || latestVersion) {
        osvBody.version = item.version || latestVersion;
      }

      const osvData = await fetchJsonBounded('https://api.osv.dev/v1/query', 6500, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(osvBody),
      });

      const vulnsRaw: any[] = Array.isArray(osvData?.vulns) ? osvData.vulns : [];
      const vulnerabilities = vulnsRaw.slice(0, 10).map((v) => {
        const fixed = v.affected?.[0]?.ranges?.[0]?.events?.find((e: any) => e.fixed)?.fixed;
        return {
          id: String(v.id || ''),
          summary: String(v.summary || v.details || 'Known security vulnerability').slice(0, 200),
          severity: v.database_specific?.severity || v.severity?.[0]?.type,
          fixedIn: fixed ? String(fixed) : undefined,
        };
      });

      if (vulnerabilities.length > 0) {
        riskSignals.push(`${vulnerabilities.length} ثغرة معروفة مسجلة في OSV.dev`);
      }

      let riskLevel: AuditedPackageReport['riskLevel'] = 'LOW';
      if (vulnerabilities.length > 0 && installScriptsRisk.length > 0) riskLevel = 'CRITICAL';
      else if (vulnerabilities.length >= 2 || riskSignals.some((s) => s.includes('أمر خطير'))) riskLevel = 'CRITICAL';
      else if (vulnerabilities.length === 1 || installScriptsRisk.length > 0) riskLevel = 'HIGH';
      else if (riskSignals.length > 0) riskLevel = 'MEDIUM';

      return {
        name: item.name,
        ecosystem: eco,
        versionQueried: item.version || latestVersion,
        latestVersion,
        description: description?.slice(0, 220),
        license,
        homepage,
        repository,
        maintainersCount,
        createdAt,
        lastModified,
        deprecated,
        installScriptsRisk,
        vulnerabilities,
        riskSignals,
        riskLevel,
      };
    })
  );

  return {
    durationMs: Date.now() - startedAt,
    totalAudited: packages.length,
    vulnerablePackagesCount: packages.filter((p) => p.vulnerabilities.length > 0).length,
    packages,
  };
}

/* ============================================================================
 * 5. PUBLIC ENTITY & ORGANIZATION OPEN-SOURCE DOSSIER AGGREGATOR
 * ========================================================================== */
export interface EntityPublicDossierResult {
  query: string;
  durationMs: number;
  wikipedia: {
    found: boolean;
    title?: string;
    description?: string;
    extract?: string;
    thumbnailUrl?: string;
    articleUrl?: string;
  };
  github: {
    found: boolean;
    login?: string;
    name?: string;
    type?: string;
    verifiedDomain?: string;
    email?: string;
    location?: string;
    publicRepos?: number;
    followers?: number;
    profileUrl?: string;
    topRepositories: Array<{
      fullName: string;
      stars: number;
      language?: string;
      description?: string;
      url: string;
    }>;
  };
  hackerNewsMentions: Array<{
    title: string;
    url: string;
    author: string;
    points: number;
    commentsCount: number;
    createdAt: string;
  }>;
  domainRdap?: {
    domain: string;
    registrar?: string;
    createdAt?: string;
    domainAgeDays?: number;
  };
}

export async function aggregateEntityPublicDossier(rawQuery: string): Promise<EntityPublicDossierResult> {
  const startedAt = Date.now();
  const query = rawQuery.trim().slice(0, 120);
  if (!query) {
    throw new Error('يرجى إدخال اسم مؤسسة أو مشروع أو نطاق لبناء الملف الاستخباري المفتوح.');
  }

  const looksLikeDomain = /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(query);
  const searchTerm = looksLikeDomain ? query.split('.')[0] : query;
  const slug = encodeURIComponent(searchTerm.replace(/\s+/g, '_'));

  const [wikiEn, wikiAr, ghSearchRepos, ghOrg, hnSearch, rdapInfo] = await Promise.all([
    fetchJsonBounded(`https://en.wikipedia.org/api/rest_v1/page/summary/${slug}`, 5500),
    fetchJsonBounded(`https://ar.wikipedia.org/api/rest_v1/page/summary/${encodeURIComponent(query.replace(/\s+/g, '_'))}`, 5500),
    fetchJsonBounded(`https://api.github.com/search/repositories?q=${encodeURIComponent(searchTerm)}&sort=stars&per_page=5`, 6500),
    fetchJsonBounded(`https://api.github.com/users/${encodeURIComponent(searchTerm.replace(/\s+/g, '').toLowerCase())}`, 5500),
    fetchJsonBounded(`https://hn.algolia.com/api/v1/search?query=${encodeURIComponent(query)}&tags=story&hitsPerPage=8`, 6000),
    looksLikeDomain ? lookupRdap(query).catch(() => null) : Promise.resolve(null),
  ]);

  const wikiBest =
    wikiEn?.type === 'standard'
      ? wikiEn
      : wikiAr?.type === 'standard'
      ? wikiAr
      : wikiEn?.extract
      ? wikiEn
      : wikiAr;

  const topRepositories = Array.isArray(ghSearchRepos?.items)
    ? ghSearchRepos.items.slice(0, 5).map((r: any) => ({
        fullName: String(r.full_name || ''),
        stars: Number(r.stargazers_count || 0),
        language: r.language || undefined,
        description: r.description ? String(r.description).slice(0, 160) : undefined,
        url: String(r.html_url || ''),
      }))
    : [];

  const hnMentions = Array.isArray(hnSearch?.hits)
    ? hnSearch.hits.slice(0, 8).map((h: any) => ({
        title: String(h.title || h.story_title || 'Hacker News Discussion'),
        url:
          typeof h.url === 'string' && /^https?:\/\//i.test(h.url)
            ? h.url
            : `https://news.ycombinator.com/item?id=${h.objectID}`,
        author: String(h.author || ''),
        points: Number(h.points || 0),
        commentsCount: Number(h.num_comments || 0),
        createdAt: String(h.created_at || ''),
      }))
    : [];

  return {
    query,
    durationMs: Date.now() - startedAt,
    wikipedia: wikiBest?.extract
      ? {
          found: true,
          title: wikiBest.title,
          description: wikiBest.description,
          extract: String(wikiBest.extract).slice(0, 900),
          thumbnailUrl: wikiBest.thumbnail?.source,
          articleUrl: wikiBest.content_urls?.desktop?.page,
        }
      : { found: false },
    github: {
      found: Boolean(ghOrg?.login || topRepositories.length > 0),
      login: ghOrg?.login,
      name: ghOrg?.name,
      type: ghOrg?.type,
      verifiedDomain: ghOrg?.blog || undefined,
      email: ghOrg?.email || undefined,
      location: ghOrg?.location || undefined,
      publicRepos: typeof ghOrg?.public_repos === 'number' ? ghOrg.public_repos : undefined,
      followers: typeof ghOrg?.followers === 'number' ? ghOrg.followers : undefined,
      profileUrl: ghOrg?.html_url,
      topRepositories,
    },
    hackerNewsMentions: hnMentions,
    domainRdap:
      rdapInfo && rdapInfo.available
        ? {
            domain: rdapInfo.target,
            registrar: rdapInfo.registrar,
            createdAt: rdapInfo.createdAt,
            domainAgeDays: rdapInfo.domainAgeDays,
          }
        : undefined,
  };
}
