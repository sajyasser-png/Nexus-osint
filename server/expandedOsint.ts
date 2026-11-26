import dns from 'dns/promises';
import net from 'net';
import { URL } from 'url';
import { assertSafePublicUrl } from './osintTools';
import { isPrivateOrReservedIp, normalizeDomain } from './osintIntel';

const USER_AGENT = 'NEXUS-OSINT-ExpandedLab/4.5';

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

async function fetchPublicPathStrict(
  rawUrl: string,
  timeoutMs = 5500,
  maxBytes = 24_000,
  maxRedirects = 2
): Promise<{
  finalUrl: string;
  resolvedIp: string;
  status: number;
  contentType: string;
  text: string;
  redirectedToDifferentPath: boolean;
}> {
  let current = rawUrl.trim();
  const initialPath = new URL(current).pathname;
  let finalResp: globalThis.Response | null = null;
  let finalIp = '';
  let redirectedToDifferentPath = false;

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
          'User-Agent': 'Mozilla/5.0 (compatible; NEXUS-OSINT-Probe/4.5)',
          Accept: 'application/json,text/plain,text/html,*/*;q=0.5',
        },
      });
      clearTimeout(timer);

      const loc = resp.headers.get('location');
      if (resp.status >= 300 && resp.status < 400 && loc && i < maxRedirects) {
        const nextUrl = new URL(loc, safeUrl);
        if (nextUrl.pathname !== initialPath && nextUrl.pathname === '/') {
          redirectedToDifferentPath = true;
        }
        current = nextUrl.toString();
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
    throw new Error('تجاوز الحد الأقصى للتحويلات.');
  }

  const buf = Buffer.from(await finalResp.arrayBuffer());
  const sliced = buf.length > maxBytes ? buf.subarray(0, maxBytes) : buf;
  return {
    finalUrl: current,
    resolvedIp: finalIp,
    status: finalResp.status,
    contentType: (finalResp.headers.get('content-type') || '').toLowerCase(),
    text: sliced.toString('utf8'),
    redirectedToDifferentPath,
  };
}

function maskEnvSecrets(snippet: string): string {
  return snippet
    .split(/\r?\n/)
    .slice(0, 8)
    .map((line) => {
      const m = line.match(/^([A-Z0-9_]{2,64})\s*=\s*(.+)$/);
      if (!m) return line.slice(0, 120);
      const val = m[2].trim();
      const masked =
        val.length <= 4 ? '****' : `${val.slice(0, 2)}***${val.slice(-2)}`;
      return `${m[1]}=${masked}`;
    })
    .join('\n');
}

/* ============================================================================
 * 1. EXPOSED SENSITIVE PATHS, CONFIGS & ADMIN SURFACE PROBE
 * ========================================================================== */
export interface ExposedPathFinding {
  path: string;
  url: string;
  category: 'secret' | 'source' | 'api_spec' | 'admin' | 'recon';
  status: number;
  contentType: string;
  verifiedExposure: boolean;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  titleAr: string;
  titleEn: string;
  evidenceSnippet?: string;
}

export interface ExposedPathAuditResult {
  targetOrigin: string;
  resolvedIp: string;
  durationMs: number;
  probedCount: number;
  exposedCount: number;
  criticalCount: number;
  findings: ExposedPathFinding[];
  riskScore: number;
  riskLevel: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
}

interface ProbeSpec {
  path: string;
  category: ExposedPathFinding['category'];
  severity: ExposedPathFinding['severity'];
  titleAr: string;
  titleEn: string;
  validate: (status: number, ct: string, body: string) => { matched: boolean; snippet?: string };
}

const SENSITIVE_PROBE_SPECS: ProbeSpec[] = [
  {
    path: '/.env',
    category: 'secret',
    severity: 'CRITICAL',
    titleAr: 'ملف متغيرات البيئة (.env) مكشوف',
    titleEn: 'Exposed .env configuration file',
    validate: (status, ct, body) => {
      if (status !== 200 || ct.includes('text/html')) return { matched: false };
      const looksEnv = /^(?:[A-Z][A-Z0-9_]{2,}=.+)$/m.test(body) &&
        /(?:KEY|SECRET|TOKEN|PASSWORD|DB_|DATABASE|AWS_|REDIS|API_)/i.test(body);
      return looksEnv ? { matched: true, snippet: maskEnvSecrets(body) } : { matched: false };
    },
  },
  {
    path: '/.git/HEAD',
    category: 'source',
    severity: 'CRITICAL',
    titleAr: 'مستودع Git مكشوف للعامة (/.git/HEAD)',
    titleEn: 'Publicly exposed .git/HEAD repository',
    validate: (status, ct, body) => {
      if (status !== 200 || ct.includes('text/html')) return { matched: false };
      const matched = /^ref:\s+refs\/(?:heads|tags)\//m.test(body.trim()) || /^[a-f0-9]{40}$/i.test(body.trim());
      return matched ? { matched: true, snippet: body.trim().slice(0, 140) } : { matched: false };
    },
  },
  {
    path: '/.git/config',
    category: 'source',
    severity: 'CRITICAL',
    titleAr: 'إعدادات مستودع Git (/.git/config) مكشوفة',
    titleEn: 'Exposed .git/config repository metadata',
    validate: (status, ct, body) => {
      if (status !== 200 || ct.includes('text/html')) return { matched: false };
      const matched = /\[core\]/i.test(body) && /repositoryformatversion/i.test(body);
      return matched ? { matched: true, snippet: body.trim().slice(0, 260) } : { matched: false };
    },
  },
  {
    path: '/actuator/env',
    category: 'secret',
    severity: 'CRITICAL',
    titleAr: 'نقطة Spring Boot Actuator Env مكشوفة',
    titleEn: 'Spring Boot /actuator/env exposed',
    validate: (status, ct, body) => {
      if (status !== 200 || (!ct.includes('json') && !body.trim().startsWith('{'))) return { matched: false };
      const matched = /"propertySources"|"activeProfiles"/i.test(body);
      return matched ? { matched: true, snippet: body.slice(0, 220) } : { matched: false };
    },
  },
  {
    path: '/actuator/health',
    category: 'admin',
    severity: 'MEDIUM',
    titleAr: 'نقطة فحص صحة Spring Boot Actuator متاحة',
    titleEn: 'Spring Boot /actuator/health reachable',
    validate: (status, ct, body) => {
      if (status !== 200 || (!ct.includes('json') && !body.trim().startsWith('{'))) return { matched: false };
      const matched = /"status"\s*:\s*"(?:UP|DOWN|OUT_OF_SERVICE)"/i.test(body);
      return matched ? { matched: true, snippet: body.slice(0, 200) } : { matched: false };
    },
  },
  {
    path: '/server-status',
    category: 'admin',
    severity: 'HIGH',
    titleAr: 'صفحة حالة خادم Apache Server-Status مكشوفة',
    titleEn: 'Apache /server-status diagnostics exposed',
    validate: (status, _ct, body) => {
      if (status !== 200) return { matched: false };
      const matched = /Apache Server Status/i.test(body) && /Total accesses:/i.test(body);
      return matched ? { matched: true, snippet: body.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').slice(0, 240) } : { matched: false };
    },
  },
  {
    path: '/wp-json/wp/v2/users',
    category: 'recon',
    severity: 'MEDIUM',
    titleAr: 'تعداد مستخدمي WordPress عبر REST API متاح',
    titleEn: 'WordPress user enumeration via wp-json',
    validate: (status, ct, body) => {
      if (status !== 200 || (!ct.includes('json') && !body.trim().startsWith('['))) return { matched: false };
      try {
        const parsed = JSON.parse(body);
        if (Array.isArray(parsed) && parsed.length > 0 && parsed[0]?.slug) {
          const users = parsed.slice(0, 8).map((u: any) => `${u.id}:${u.slug}`).join(', ');
          return { matched: true, snippet: `Users: ${users}` };
        }
      } catch {
        // ignore
      }
      return { matched: false };
    },
  },
  {
    path: '/swagger.json',
    category: 'api_spec',
    severity: 'MEDIUM',
    titleAr: 'مواصفة Swagger OpenAPI مكشوفة للعامة',
    titleEn: 'Public Swagger API specification found',
    validate: (status, ct, body) => {
      if (status !== 200 || ct.includes('text/html')) return { matched: false };
      const matched = /"(?:swagger|openapi)"\s*:/i.test(body) && /"paths"\s*:/i.test(body);
      return matched ? { matched: true, snippet: body.slice(0, 220) } : { matched: false };
    },
  },
  {
    path: '/openapi.json',
    category: 'api_spec',
    severity: 'MEDIUM',
    titleAr: 'مواصفة OpenAPI Schema مكشوفة',
    titleEn: 'Public OpenAPI schema found',
    validate: (status, ct, body) => {
      if (status !== 200 || ct.includes('text/html')) return { matched: false };
      const matched = /"openapi"\s*:/i.test(body) && /"paths"\s*:/i.test(body);
      return matched ? { matched: true, snippet: body.slice(0, 220) } : { matched: false };
    },
  },
  {
    path: '/v2/api-docs',
    category: 'api_spec',
    severity: 'MEDIUM',
    titleAr: 'وثائق API (/v2/api-docs) متاحة للعموم',
    titleEn: 'Public /v2/api-docs endpoint exposed',
    validate: (status, ct, body) => {
      if (status !== 200 || ct.includes('text/html')) return { matched: false };
      const matched = /"swagger"\s*:/i.test(body) && /"paths"\s*:/i.test(body);
      return matched ? { matched: true, snippet: body.slice(0, 220) } : { matched: false };
    },
  },
  {
    path: '/graphql',
    category: 'api_spec',
    severity: 'LOW',
    titleAr: 'نقطة GraphQL مستجيبة',
    titleEn: 'GraphQL endpoint responds',
    validate: (status, ct, body) => {
      if (![200, 400, 405].includes(status)) return { matched: false };
      const matched =
        (ct.includes('json') && /"errors"|GraphQL|Query/i.test(body)) ||
        /GraphiQL|Playground/i.test(body);
      return matched ? { matched: true, snippet: body.slice(0, 180) } : { matched: false };
    },
  },
  {
    path: '/.well-known/security.txt',
    category: 'recon',
    severity: 'INFO',
    titleAr: 'ملف سياسة الإفصاح الأمني security.txt موجود',
    titleEn: 'security.txt disclosure policy present',
    validate: (status, ct, body) => {
      if (status !== 200 || ct.includes('text/html')) return { matched: false };
      const matched = /^Contact:/im.test(body);
      return matched ? { matched: true, snippet: body.trim().slice(0, 240) } : { matched: false };
    },
  },
  {
    path: '/robots.txt',
    category: 'recon',
    severity: 'INFO',
    titleAr: 'ملف robots.txt موجود (يحتوي مسارات موجهة)',
    titleEn: 'robots.txt directives available',
    validate: (status, ct, body) => {
      if (status !== 200 || ct.includes('text/html')) return { matched: false };
      const matched = /^(?:User-agent|Disallow|Allow|Sitemap):/im.test(body);
      return matched ? { matched: true, snippet: body.trim().slice(0, 240) } : { matched: false };
    },
  },
  {
    path: '/sitemap.xml',
    category: 'recon',
    severity: 'INFO',
    titleAr: 'خريطة الموقع sitemap.xml متاحة',
    titleEn: 'sitemap.xml index available',
    validate: (status, _ct, body) => {
      if (status !== 200) return { matched: false };
      const matched = /<(?:urlset|sitemapindex)\b/i.test(body);
      return matched ? { matched: true, snippet: body.trim().slice(0, 200) } : { matched: false };
    },
  },
];

export async function auditExposedPathsAndConfigs(rawTarget: string): Promise<ExposedPathAuditResult> {
  const startedAt = Date.now();
  let normalized = rawTarget.trim();
  if (!normalized.startsWith('http://') && !normalized.startsWith('https://')) {
    normalized = `https://${normalized}`;
  }
  const { url: safeRoot, resolvedIp } = await assertSafePublicUrl(normalized);
  const targetOrigin = safeRoot.origin;

  // Fetch a synthetic random path to detect soft-404 status/body length fingerprint
  let soft404Signature = '';
  try {
    const rand = await fetchPublicPathStrict(`${targetOrigin}/nexus-nonexistent-${Date.now().toString(36)}`, 4000, 8000, 1);
    if (rand.status === 200) {
      soft404Signature = rand.text.slice(0, 300).trim();
    }
  } catch {
    // ignore
  }

  const probeResults = await Promise.all(
    SENSITIVE_PROBE_SPECS.map(async (spec): Promise<ExposedPathFinding> => {
      const probeUrl = `${targetOrigin}${spec.path}`;
      try {
        const res = await fetchPublicPathStrict(probeUrl, 5000, 22_000, 2);
        const isSoft404Redirect = res.redirectedToDifferentPath ||
          (soft404Signature && res.status === 200 && res.text.slice(0, 300).trim() === soft404Signature);
        if (isSoft404Redirect) {
          return {
            path: spec.path,
            url: probeUrl,
            category: spec.category,
            status: res.status,
            contentType: res.contentType,
            verifiedExposure: false,
            severity: spec.severity,
            titleAr: spec.titleAr,
            titleEn: spec.titleEn,
          };
        }
        const check = spec.validate(res.status, res.contentType, res.text);
        return {
          path: spec.path,
          url: res.finalUrl,
          category: spec.category,
          status: res.status,
          contentType: res.contentType,
          verifiedExposure: check.matched,
          severity: spec.severity,
          titleAr: spec.titleAr,
          titleEn: spec.titleEn,
          evidenceSnippet: check.snippet,
        };
      } catch {
        return {
          path: spec.path,
          url: probeUrl,
          category: spec.category,
          status: 0,
          contentType: '',
          verifiedExposure: false,
          severity: spec.severity,
          titleAr: spec.titleAr,
          titleEn: spec.titleEn,
        };
      }
    })
  );

  const exposed = probeResults.filter((f) => f.verifiedExposure);
  const criticalCount = exposed.filter((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH').length;

  let riskScore = 0;
  for (const f of exposed) {
    if (f.severity === 'CRITICAL') riskScore += 40;
    else if (f.severity === 'HIGH') riskScore += 25;
    else if (f.severity === 'MEDIUM') riskScore += 12;
    else if (f.severity === 'LOW') riskScore += 5;
  }
  riskScore = Math.min(100, riskScore);
  const riskLevel: ExposedPathAuditResult['riskLevel'] =
    riskScore >= 70 ? 'CRITICAL' : riskScore >= 35 ? 'HIGH' : riskScore >= 12 ? 'MEDIUM' : 'LOW';

  // Sort verified exposures first, then by severity
  const sevRank: Record<string, number> = { CRITICAL: 5, HIGH: 4, MEDIUM: 3, LOW: 2, INFO: 1 };
  const sorted = [...probeResults].sort((a, b) => {
    if (a.verifiedExposure !== b.verifiedExposure) return a.verifiedExposure ? -1 : 1;
    return (sevRank[b.severity] || 0) - (sevRank[a.severity] || 0);
  });

  return {
    targetOrigin,
    resolvedIp,
    durationMs: Date.now() - startedAt,
    probedCount: SENSITIVE_PROBE_SPECS.length,
    exposedCount: exposed.length,
    criticalCount,
    findings: sorted,
    riskScore,
    riskLevel,
  };
}

/* ============================================================================
 * 2. CERTIFICATE TRANSPARENCY TIMELINE & SUBDOMAIN RISK RECON
 * ========================================================================== */
export interface CertTransparencyTimelineResult {
  domain: string;
  source: string;
  durationMs: number;
  totalCertificatesSampled: number;
  uniqueSubdomainsCount: number;
  wildcardCount: number;
  earliestCertDate: string | null;
  latestCertDate: string | null;
  yearlyIssuance: Array<{ year: string; count: number }>;
  issuers: Array<{ name: string; count: number }>;
  sensitiveHosts: Array<{ hostname: string; tag: string }>;
  subdomains: string[];
  recentCertificates: Array<{
    id: string;
    commonName: string;
    issuerName: string;
    notBefore: string;
    notAfter: string;
  }>;
}

const SENSITIVE_HOST_KEYWORDS: Array<{ regex: RegExp; tag: string }> = [
  { regex: /(?:^|\.)(?:admin|panel|dashboard|manage|console)\b/i, tag: 'Admin/Panel' },
  { regex: /(?:^|\.)(?:staging|stg|dev|uat|qa|test|sandbox|beta|preprod)\b/i, tag: 'Dev/Staging' },
  { regex: /(?:^|\.)(?:vpn|bastion|rdp|ssh|citrix|remote|portal)\b/i, tag: 'Remote Access' },
  { regex: /(?:^|\.)(?:jenkins|gitlab|git|ci|cd|argocd|grafana|kibana|prometheus|sonar|jira|confluence)\b/i, tag: 'DevOps/CI' },
  { regex: /(?:^|\.)(?:internal|intranet|corp|private|local|db|sql|redis|mongo)\b/i, tag: 'Internal/Data' },
  { regex: /(?:^|\.)(?:sso|auth|oauth|keycloak|okta|login|id)\b/i, tag: 'Identity/SSO' },
  { regex: /(?:^|\.)(?:api|graphql|gateway|webhook|ws)\b/i, tag: 'API Surface' },
];

export async function analyzeCertTransparencyTimeline(rawDomain: string): Promise<CertTransparencyTimelineResult> {
  const startedAt = Date.now();
  const domain = normalizeDomain(rawDomain);
  if (!domain || !domain.includes('.')) {
    throw new Error('يرجى إدخال اسم نطاق صالح لفحص سجلات شفافية الشهادات (CT).');
  }

  let source = 'crt.sh';
  let entries: Array<{
    id: string;
    commonName: string;
    dnsNames: string[];
    issuerName: string;
    notBefore: string;
    notAfter: string;
  }> = [];

  const crtRaw = await fetchJsonBounded(
    `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`,
    9000
  );

  if (Array.isArray(crtRaw) && crtRaw.length > 0) {
    entries = crtRaw.slice(0, 400).map((row: any) => {
      const namesRaw = String(row.name_value || row.common_name || '');
      const dnsNames = namesRaw
        .split(/\s+/)
        .map((n) => n.trim().toLowerCase())
        .filter((n) => n && (n === domain || n.endsWith(`.${domain}`)));
      const issuerFull = String(row.issuer_name || '');
      const issuerO = issuerFull.match(/O=([^,]+)/)?.[1]?.trim() || issuerFull.match(/CN=([^,]+)/)?.[1]?.trim() || 'Unknown CA';
      return {
        id: String(row.id || ''),
        commonName: String(row.common_name || dnsNames[0] || domain),
        dnsNames,
        issuerName: issuerO.replace(/^"|"$/g, ''),
        notBefore: String(row.not_before || row.entry_timestamp || '').slice(0, 10),
        notAfter: String(row.not_after || '').slice(0, 10),
      };
    });
  } else {
    // Fallback to CertSpotter public API
    source = 'certspotter';
    const csRaw = await fetchJsonBounded(
      `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names&expand=issuer`,
      8500
    );
    if (Array.isArray(csRaw)) {
      entries = csRaw.slice(0, 250).map((row: any) => {
        const dnsNames = Array.isArray(row.dns_names)
          ? row.dns_names.map((n: any) => String(n).toLowerCase()).filter((n: string) => n === domain || n.endsWith(`.${domain}`))
          : [];
        return {
          id: String(row.id || ''),
          commonName: dnsNames[0] || domain,
          dnsNames,
          issuerName: String(row.issuer?.name || row.issuer?.friendly_name || 'Unknown CA').slice(0, 80),
          notBefore: String(row.not_before || '').slice(0, 10),
          notAfter: String(row.not_after || '').slice(0, 10),
        };
      });
    }
  }

  const subSet = new Set<string>();
  const wildcardSet = new Set<string>();
  const yearCounts = new Map<string, number>();
  const issuerCounts = new Map<string, number>();
  let earliestCertDate: string | null = null;
  let latestCertDate: string | null = null;

  for (const e of entries) {
    for (const d of e.dnsNames) {
      if (d.startsWith('*.')) wildcardSet.add(d);
      else subSet.add(d);
    }
    if (e.notBefore && /^\d{4}-\d{2}-\d{2}/.test(e.notBefore)) {
      if (!earliestCertDate || e.notBefore < earliestCertDate) earliestCertDate = e.notBefore;
      if (!latestCertDate || e.notBefore > latestCertDate) latestCertDate = e.notBefore;
      const yr = e.notBefore.slice(0, 4);
      yearCounts.set(yr, (yearCounts.get(yr) || 0) + 1);
    }
    if (e.issuerName) {
      issuerCounts.set(e.issuerName, (issuerCounts.get(e.issuerName) || 0) + 1);
    }
  }

  const sortedSubs = Array.from(subSet).sort();
  const sensitiveHosts: Array<{ hostname: string; tag: string }> = [];
  for (const host of sortedSubs) {
    for (const rule of SENSITIVE_HOST_KEYWORDS) {
      if (rule.regex.test(host)) {
        sensitiveHosts.push({ hostname: host, tag: rule.tag });
        break;
      }
    }
  }

  const yearlyIssuance = Array.from(yearCounts.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([year, count]) => ({ year, count }));

  const issuers = Array.from(issuerCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([name, count]) => ({ name, count }));

  const recentCertificates = entries
    .slice()
    .sort((a, b) => (b.notBefore || '').localeCompare(a.notBefore || ''))
    .slice(0, 12)
    .map((e) => ({
      id: e.id,
      commonName: e.commonName,
      issuerName: e.issuerName,
      notBefore: e.notBefore,
      notAfter: e.notAfter,
    }));

  return {
    domain,
    source: entries.length > 0 ? source : `${source} (no records)`,
    durationMs: Date.now() - startedAt,
    totalCertificatesSampled: entries.length,
    uniqueSubdomainsCount: sortedSubs.length,
    wildcardCount: wildcardSet.size,
    earliestCertDate,
    latestCertDate,
    yearlyIssuance,
    issuers,
    sensitiveHosts: sensitiveHosts.slice(0, 40),
    subdomains: sortedSubs.slice(0, 120),
    recentCertificates,
  };
}

/* ============================================================================
 * 3. DEEP EMAIL AUTHENTICATION, DKIM, MTA-STS, BIMI, CAA & DNSSEC AUDIT
 * ========================================================================== */
const COMMON_DKIM_SELECTORS = [
  'default',
  'google',
  'selector1',
  'selector2',
  'k1',
  'k2',
  's1',
  's2',
  'dkim',
  'mail',
  'mandrill',
  'amazonses',
];

export interface EmailAuthDeepAuditResult {
  domain: string;
  durationMs: number;
  score: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  spf: { present: boolean; record: string | null; policy: string | null };
  dmarc: {
    present: boolean;
    record: string | null;
    policy: string | null;
    subdomainPolicy: string | null;
    pct: number | null;
    rua: string[];
  };
  dkim: {
    probedSelectorsCount: number;
    foundSelectors: Array<{ selector: string; recordType: 'TXT' | 'CNAME'; preview: string }>;
  };
  mtaSts: {
    dnsPresent: boolean;
    dnsRecord: string | null;
    policyFetched: boolean;
    mode: string | null;
    maxAge: number | null;
    mxPatterns: string[];
  };
  tlsRpt: { present: boolean; record: string | null };
  bimi: { present: boolean; record: string | null; logoUrl: string | null };
  caa: { present: boolean; records: Array<{ flags: number; tag: string; value: string }> };
  dnssec: { signed: boolean; adFlag: boolean; dsCount: number };
  recommendationsAr: string[];
  recommendationsEn: string[];
}

export async function auditEmailAuthAndDnssec(rawDomain: string): Promise<EmailAuthDeepAuditResult> {
  const startedAt = Date.now();
  const domain = normalizeDomain(rawDomain);
  if (!domain || !domain.includes('.')) {
    throw new Error('يرجى إدخال اسم نطاق صالح لتدقيق أمان البريد و DNSSEC.');
  }

  const resolveTxtJoined = async (host: string): Promise<string[]> => {
    try {
      const recs = await dns.resolveTxt(host);
      return recs.map((r) => r.join(''));
    } catch {
      return [];
    }
  };

  const [
    rootTxts,
    dmarcTxts,
    mtaStsTxts,
    tlsRptTxts,
    bimiTxts,
    caaRecs,
    dnssecJson,
    dkimProbes,
    mtaStsPolicyFetch,
  ] = await Promise.all([
    resolveTxtJoined(domain),
    resolveTxtJoined(`_dmarc.${domain}`),
    resolveTxtJoined(`_mta-sts.${domain}`),
    resolveTxtJoined(`_smtp._tls.${domain}`),
    resolveTxtJoined(`default._bimi.${domain}`),
    dns.resolveCaa(domain).catch(() => []),
    fetchJsonBounded(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=DS&do=1`,
      5500
    ),
    Promise.all(
      COMMON_DKIM_SELECTORS.map(async (sel) => {
        const fqdn = `${sel}._domainkey.${domain}`;
        const txts = await resolveTxtJoined(fqdn);
        const dkimTxt = txts.find((t) => /v=DKIM1|p=/i.test(t));
        if (dkimTxt) {
          return { selector: sel, recordType: 'TXT' as const, preview: dkimTxt.slice(0, 140) };
        }
        try {
          const cnames = await dns.resolveCname(fqdn);
          if (cnames.length > 0) {
            return { selector: sel, recordType: 'CNAME' as const, preview: `-> ${cnames[0]}` };
          }
        } catch {
          // ignore
        }
        return null;
      })
    ),
    (async () => {
      try {
        const res = await fetchPublicPathStrict(`https://mta-sts.${domain}/.well-known/mta-sts.txt`, 4500, 8000, 1);
        if (res.status === 200 && /mode\s*:/i.test(res.text)) {
          return res.text;
        }
      } catch {
        // ignore
      }
      return null;
    })(),
  ]);

  const spfRecord = rootTxts.find((t) => /^v=spf1\b/i.test(t.trim())) || null;
  const spfPolicy = spfRecord?.match(/([~?\-+]all)\b/i)?.[1] || null;

  const dmarcRecord = dmarcTxts.find((t) => /^v=DMARC1\b/i.test(t.trim())) || null;
  const dmarcPolicy = dmarcRecord?.match(/(?:^|;\s*)p=([a-z]+)/i)?.[1]?.toLowerCase() || null;
  const subdomainPolicy = dmarcRecord?.match(/(?:^|;\s*)sp=([a-z]+)/i)?.[1]?.toLowerCase() || null;
  const pctMatch = dmarcRecord?.match(/(?:^|;\s*)pct=(\d+)/i)?.[1];
  const ruaRaw = dmarcRecord?.match(/(?:^|;\s*)rua=([^;]+)/i)?.[1] || '';
  const rua = ruaRaw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const mtaStsDns = mtaStsTxts.find((t) => /v=STSv1/i.test(t)) || null;
  let mtaMode: string | null = null;
  let mtaMaxAge: number | null = null;
  const mtaMx: string[] = [];
  if (mtaStsPolicyFetch) {
    mtaMode = mtaStsPolicyFetch.match(/^mode\s*:\s*([a-z]+)/im)?.[1]?.toLowerCase() || null;
    const maxAgeStr = mtaStsPolicyFetch.match(/^max_age\s*:\s*(\d+)/im)?.[1];
    mtaMaxAge = maxAgeStr ? Number(maxAgeStr) : null;
    const mxMatches = mtaStsPolicyFetch.match(/^mx\s*:\s*(.+)$/gim) || [];
    for (const line of mxMatches) {
      const val = line.replace(/^mx\s*:\s*/i, '').trim();
      if (val) mtaMx.push(val);
    }
  }

  const tlsRptRec = tlsRptTxts.find((t) => /v=TLSRPTv1/i.test(t)) || null;
  const bimiRec = bimiTxts.find((t) => /v=BIMI1/i.test(t)) || null;
  const bimiLogo = bimiRec?.match(/(?:^|;\s*)l=([^;]+)/i)?.[1]?.trim() || null;

  const caaFormatted = Array.isArray(caaRecs)
    ? caaRecs.map((c: any) => ({
        flags: Number(c.critical ?? 0),
        tag: c.issue ? 'issue' : c.issuewild ? 'issuewild' : c.iodef ? 'iodef' : 'caa',
        value: String(c.issue || c.issuewild || c.iodef || ''),
      }))
    : [];

  const dsAnswers = Array.isArray(dnssecJson?.Answer)
    ? dnssecJson.Answer.filter((a: any) => a.type === 43)
    : [];
  const adFlag = Boolean(dnssecJson?.AD);
  const dnssecSigned = adFlag || dsAnswers.length > 0;

  const foundDkim = dkimProbes.filter(Boolean) as Array<{
    selector: string;
    recordType: 'TXT' | 'CNAME';
    preview: string;
  }>;

  let score = 0;
  const recommendationsAr: string[] = [];
  const recommendationsEn: string[] = [];

  if (spfRecord) {
    score += spfPolicy === '-all' ? 20 : spfPolicy === '~all' ? 16 : 8;
    if (spfPolicy === '?all' || spfPolicy === '+all') {
      recommendationsAr.push('تشديد سياسة SPF من ?all/+all إلى ~all أو -all لمنع انتحال المرسل.');
      recommendationsEn.push('Tighten SPF qualifier from ?all/+all to ~all or -all.');
    }
  } else {
    recommendationsAr.push('إضافة سجل SPF (v=spf1) لتحديد الخوادم المخولة بالإرسال.');
    recommendationsEn.push('Publish an SPF record (v=spf1) authorizing legitimate mail senders.');
  }

  if (dmarcRecord) {
    score += dmarcPolicy === 'reject' ? 25 : dmarcPolicy === 'quarantine' ? 18 : 8;
    if (dmarcPolicy === 'none') {
      recommendationsAr.push('ترقية سياسة DMARC من وضع المراقبة (p=none) إلى quarantine ثم reject.');
      recommendationsEn.push('Upgrade DMARC policy from p=none to quarantine/reject enforcement.');
    }
  } else {
    recommendationsAr.push('نشر سجل DMARC (_dmarc) لحماية النطاق من انتحال البريد الإلكتروني.');
    recommendationsEn.push('Publish a DMARC policy record under _dmarc to block spoofing.');
  }

  if (foundDkim.length > 0) {
    score += 15;
  } else {
    recommendationsAr.push('التأكد من تفعيل توقيع DKIM أو استخدام محددات مخصصة غير قياسية.');
    recommendationsEn.push('Ensure DKIM signing is enabled (no common default selectors detected).');
  }

  if (mtaStsDns && mtaMode === 'enforce') score += 15;
  else if (mtaStsDns) score += 10;
  else {
    recommendationsAr.push('نشر سياسة MTA-STS (_mta-sts) لفرض تشفير TLS على الرسائل الواردة ومنع هجمات خفض التشفير.');
    recommendationsEn.push('Deploy MTA-STS to enforce encrypted SMTP delivery and prevent downgrade attacks.');
  }

  if (tlsRptRec) score += 5;
  if (bimiRec) score += 5;
  if (caaFormatted.length > 0) score += 7;
  else {
    recommendationsAr.push('إضافة سجلات CAA لتقييد الجهات المسموح لها بإصدار شهادات SSL للنطاق.');
    recommendationsEn.push('Add DNS CAA records to restrict which CAs can issue certificates for this domain.');
  }

  if (dnssecSigned) score += 8;
  else {
    recommendationsAr.push('تفعيل DNSSEC لدى مسجل النطاق لحماية السجلات من التلاعب والتسميم.');
    recommendationsEn.push('Enable DNSSEC (DS records) to protect DNS responses from spoofing.');
  }

  score = Math.min(100, score);
  const grade: EmailAuthDeepAuditResult['grade'] =
    score >= 92 ? 'A+' : score >= 80 ? 'A' : score >= 65 ? 'B' : score >= 50 ? 'C' : score >= 30 ? 'D' : 'F';

  return {
    domain,
    durationMs: Date.now() - startedAt,
    score,
    grade,
    spf: { present: Boolean(spfRecord), record: spfRecord, policy: spfPolicy },
    dmarc: {
      present: Boolean(dmarcRecord),
      record: dmarcRecord,
      policy: dmarcPolicy,
      subdomainPolicy,
      pct: pctMatch ? Number(pctMatch) : null,
      rua,
    },
    dkim: { probedSelectorsCount: COMMON_DKIM_SELECTORS.length, foundSelectors: foundDkim },
    mtaSts: {
      dnsPresent: Boolean(mtaStsDns),
      dnsRecord: mtaStsDns,
      policyFetched: Boolean(mtaStsPolicyFetch),
      mode: mtaMode,
      maxAge: mtaMaxAge,
      mxPatterns: mtaMx.slice(0, 10),
    },
    tlsRpt: { present: Boolean(tlsRptRec), record: tlsRptRec },
    bimi: { present: Boolean(bimiRec), record: bimiRec, logoUrl: bimiLogo },
    caa: { present: caaFormatted.length > 0, records: caaFormatted },
    dnssec: { signed: dnssecSigned, adFlag, dsCount: dsAnswers.length },
    recommendationsAr,
    recommendationsEn,
  };
}

/* ============================================================================
 * 4. BGP PEERINGDB & IXP NETWORK TOPOLOGY MAPPER
 * ========================================================================== */
export interface BgpPeeringNetworkResult {
  query: string;
  asn: string;
  asnNumber: number;
  holder: string;
  resolvedIp?: string;
  durationMs: number;
  announcedPrefixesCount: number;
  ipv4Prefixes: string[];
  ipv6Prefixes: string[];
  upstreamsAndPeersCount: number;
  neighbours: Array<{ asn: string; type: string; power?: number }>;
  abuseContacts: string[];
  peeringDb: {
    found: boolean;
    orgName?: string;
    networkType?: string;
    website?: string;
    trafficRatio?: string;
    trafficLevels?: string;
    peeringPolicy?: string;
    ixpCount: number;
    ixps: Array<{ name: string; speedMbps?: number; ip4?: string; ip6?: string }>;
    facilitiesCount: number;
  };
}

export async function mapBgpAndPeeringNetwork(rawTarget: string): Promise<BgpPeeringNetworkResult> {
  const startedAt = Date.now();
  const query = rawTarget.trim();
  if (!query) {
    throw new Error('يرجى إدخال رقم ASN (مثل AS13335) أو عنوان IP أو نطاق.');
  }

  let asnNum: number | null = null;
  let resolvedIp: string | undefined;

  const asnDirect = query.match(/^(?:AS)?(\d{1,10})$/i);
  if (asnDirect) {
    asnNum = Number(asnDirect[1]);
  } else {
    let ipCandidate = query;
    if (net.isIP(ipCandidate) === 0) {
      const dom = normalizeDomain(query);
      const aRecs = await dns.resolve4(dom).catch(() => []);
      if (aRecs.length === 0) {
        throw new Error(`تعذر حل النطاق ${dom} إلى عنوان IP لاستعلام BGP.`);
      }
      ipCandidate = aRecs[0];
    }
    if (isPrivateOrReservedIp(ipCandidate)) {
      throw new Error('لا يمكن فحص عناوين IP خاصة أو محلية.');
    }
    resolvedIp = ipCandidate;
    const netInfo = await fetchJsonBounded(
      `https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ipCandidate)}`,
      6500
    );
    const asns: any[] = netInfo?.data?.asns || [];
    if (asns.length > 0) {
      asnNum = Number(String(asns[0]).replace(/^AS/i, ''));
    }
  }

  if (!asnNum || !Number.isFinite(asnNum) || asnNum <= 0) {
    throw new Error('تعذر تحديد رقم ASN صالح لهذا الهدف.');
  }

  const asnStr = `AS${asnNum}`;

  const [overview, prefixes, neighboursResp, abuseResp, pdbNetResp] = await Promise.all([
    fetchJsonBounded(`https://stat.ripe.net/data/as-overview/data.json?resource=${asnStr}`, 6500),
    fetchJsonBounded(`https://stat.ripe.net/data/announced-prefixes/data.json?resource=${asnStr}`, 7000),
    fetchJsonBounded(`https://stat.ripe.net/data/asn-neighbours/data.json?resource=${asnStr}`, 7000),
    fetchJsonBounded(`https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=${asnStr}`, 6500),
    fetchJsonBounded(`https://www.peeringdb.com/api/net?asn=${asnNum}`, 6500),
  ]);

  const holder = String(overview?.data?.holder || asnStr);
  const rawPrefixes: any[] = Array.isArray(prefixes?.data?.prefixes) ? prefixes.data.prefixes : [];
  const ipv4Prefixes = rawPrefixes
    .map((p) => String(p.prefix || ''))
    .filter((p) => p && !p.includes(':'))
    .slice(0, 30);
  const ipv6Prefixes = rawPrefixes
    .map((p) => String(p.prefix || ''))
    .filter((p) => p && p.includes(':'))
    .slice(0, 20);

  const rawNeigh: any[] = Array.isArray(neighboursResp?.data?.neighbours) ? neighboursResp.data.neighbours : [];
  const neighbours = rawNeigh.slice(0, 24).map((n: any) => ({
    asn: `AS${n.asn}`,
    type: String(n.type || 'uncertain'),
    power: typeof n.power === 'number' ? n.power : undefined,
  }));

  const abuseContacts: string[] = Array.isArray(abuseResp?.data?.abuse_contacts)
    ? abuseResp.data.abuse_contacts.map((c: any) => String(c))
    : [];

  let peeringDb: BgpPeeringNetworkResult['peeringDb'] = {
    found: false,
    ixpCount: 0,
    ixps: [],
    facilitiesCount: 0,
  };

  const netObj = Array.isArray(pdbNetResp?.data) ? pdbNetResp.data[0] : null;
  if (netObj?.id) {
    const [ixResp, facResp] = await Promise.all([
      fetchJsonBounded(`https://www.peeringdb.com/api/netixlan?net_id=${netObj.id}`, 6000),
      fetchJsonBounded(`https://www.peeringdb.com/api/netfac?net_id=${netObj.id}`, 6000),
    ]);
    const ixItems: any[] = Array.isArray(ixResp?.data) ? ixResp.data : [];
    const facItems: any[] = Array.isArray(facResp?.data) ? facResp.data : [];
    peeringDb = {
      found: true,
      orgName: netObj.name || undefined,
      networkType: netObj.info_type || undefined,
      website: typeof netObj.website === 'string' && /^https?:\/\//i.test(netObj.website) ? netObj.website : undefined,
      trafficRatio: netObj.info_ratio || undefined,
      trafficLevels: netObj.info_traffic || undefined,
      peeringPolicy: netObj.policy_general || undefined,
      ixpCount: ixItems.length,
      ixps: ixItems.slice(0, 20).map((ix: any) => ({
        name: String(ix.name || `IX-${ix.ix_id || ''}`),
        speedMbps: typeof ix.speed === 'number' ? ix.speed : undefined,
        ip4: ix.ipaddr4 || undefined,
        ip6: ix.ipaddr6 || undefined,
      })),
      facilitiesCount: facItems.length,
    };
  }

  return {
    query,
    asn: asnStr,
    asnNumber: asnNum,
    holder,
    resolvedIp,
    durationMs: Date.now() - startedAt,
    announcedPrefixesCount: rawPrefixes.length,
    ipv4Prefixes,
    ipv6Prefixes,
    upstreamsAndPeersCount: rawNeigh.length,
    neighbours,
    abuseContacts,
    peeringDb,
  };
}

/* ============================================================================
 * 5. MULTI-CHAIN BLOCKCHAIN TX & ENS (.ETH) INSPECTOR
 * ========================================================================== */
export interface BlockchainTxInspectResult {
  query: string;
  mode: 'BTC_TX' | 'ETH_TX' | 'ENS_PROFILE';
  network: 'BTC' | 'ETH';
  durationMs: number;
  explorerUrl: string;
  btcTx?: {
    txid: string;
    confirmed: boolean;
    blockHeight?: number;
    blockTime?: string;
    sizeBytes: number;
    feeSats: number;
    feeRateSatVb: number;
    totalInputBtc: number;
    totalOutputBtc: number;
    inputsCount: number;
    outputsCount: number;
    inputs: Array<{ address: string; valueBtc: number }>;
    outputs: Array<{ address: string; valueBtc: number; scriptType?: string }>;
  };
  ethTx?: {
    hash: string;
    status: string;
    blockNumber?: number;
    timestamp?: string;
    from: string;
    to: string | null;
    valueEth: number;
    feeEth?: number;
    gasLimit?: string;
    gasUsed?: string;
    methodName?: string;
    txTypes?: string[];
  };
  ensProfile?: {
    name: string;
    address: string | null;
    displayName?: string;
    avatar?: string;
    balanceEth?: number;
    txCount?: number;
    isContract?: boolean;
  };
}

export async function inspectBlockchainTxOrEns(rawQuery: string): Promise<BlockchainTxInspectResult> {
  const startedAt = Date.now();
  const q = rawQuery.trim();
  if (!q) {
    throw new Error('يرجى إدخال معرف معاملة BTC أو ETH أو اسم ENS (.eth).');
  }

  // 1. ETH Transaction Hash (0x + 64 hex)
  if (/^0x[a-fA-F0-9]{64}$/.test(q)) {
    const explorerUrl = `https://eth.blockscout.com/tx/${q}`;
    const bs = await fetchJsonBounded(`https://eth.blockscout.com/api/v2/transactions/${q}`, 8000);

    if (bs && bs.hash) {
      const valWei = Number(bs.value || 0);
      const feeWei = Number(bs.fee?.value || 0);
      return {
        query: q,
        mode: 'ETH_TX',
        network: 'ETH',
        durationMs: Date.now() - startedAt,
        explorerUrl,
        ethTx: {
          hash: String(bs.hash),
          status: String(bs.status || bs.result || 'unknown').toUpperCase(),
          blockNumber: typeof bs.block_number === 'number' ? bs.block_number : undefined,
          timestamp: bs.timestamp || undefined,
          from: String(bs.from?.hash || ''),
          to: bs.to?.hash ? String(bs.to.hash) : null,
          valueEth: Number((valWei / 1e18).toFixed(6)),
          feeEth: feeWei ? Number((feeWei / 1e18).toFixed(6)) : undefined,
          gasLimit: bs.gas_limit ? String(bs.gas_limit) : undefined,
          gasUsed: bs.gas_used ? String(bs.gas_used) : undefined,
          methodName: bs.method || bs.decoded_input?.method_call || undefined,
          txTypes: Array.isArray(bs.tx_types) ? bs.tx_types.map(String) : undefined,
        },
      };
    }

    // Fallback to Cloudflare/Public Ethereum JSON-RPC
    const rpcEndpoints = [
      'https://ethereum-rpc.publicnode.com',
      'https://cloudflare-eth.com',
    ];
    for (const rpcUrl of rpcEndpoints) {
      const txRpc = await fetchJsonBounded(rpcUrl, 6000, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_getTransactionByHash', params: [q] }),
      });
      if (txRpc?.result) {
        const t = txRpc.result;
        const valWei = parseInt(t.value || '0x0', 16);
        return {
          query: q,
          mode: 'ETH_TX',
          network: 'ETH',
          durationMs: Date.now() - startedAt,
          explorerUrl,
          ethTx: {
            hash: String(t.hash || q),
            status: t.blockNumber ? 'CONFIRMED' : 'PENDING',
            blockNumber: t.blockNumber ? parseInt(t.blockNumber, 16) : undefined,
            from: String(t.from || ''),
            to: t.to ? String(t.to) : null,
            valueEth: Number((valWei / 1e18).toFixed(6)),
            gasLimit: t.gas ? String(parseInt(t.gas, 16)) : undefined,
          },
        };
      }
    }
    throw new Error('لم يتم العثور على معاملة Ethereum بهذا المعرف.');
  }

  // 2. BTC Transaction Hash (64 hex chars, no 0x)
  if (/^[a-fA-F0-9]{64}$/.test(q)) {
    const tx =
      (await fetchJsonBounded(`https://blockstream.info/api/tx/${q}`, 7500)) ||
      (await fetchJsonBounded(`https://mempool.space/api/tx/${q}`, 7500));
    if (!tx || !tx.txid) {
      throw new Error('لم يتم العثور على معاملة Bitcoin بهذا المعرف.');
    }

    const vinList: any[] = Array.isArray(tx.vin) ? tx.vin : [];
    const voutList: any[] = Array.isArray(tx.vout) ? tx.vout : [];

    const inputs = vinList.slice(0, 15).map((v: any) => ({
      address: String(v.prevout?.scriptpubkey_address || (v.is_coinbase ? 'COINBASE' : 'Unknown')),
      valueBtc: Number(((v.prevout?.value || 0) / 1e8).toFixed(8)),
    }));
    const outputs = voutList.slice(0, 15).map((v: any) => ({
      address: String(v.scriptpubkey_address || v.scriptpubkey_type || 'OP_RETURN'),
      valueBtc: Number(((v.value || 0) / 1e8).toFixed(8)),
      scriptType: v.scriptpubkey_type || undefined,
    }));

    const totalInSats = vinList.reduce((acc, v) => acc + Number(v.prevout?.value || 0), 0);
    const totalOutSats = voutList.reduce((acc, v) => acc + Number(v.value || 0), 0);
    const feeSats = Number(tx.fee || 0);
    const weight = Number(tx.weight || tx.size * 4 || 4);
    const vbytes = Math.max(1, weight / 4);

    return {
      query: q,
      mode: 'BTC_TX',
      network: 'BTC',
      durationMs: Date.now() - startedAt,
      explorerUrl: `https://mempool.space/tx/${tx.txid}`,
      btcTx: {
        txid: String(tx.txid),
        confirmed: Boolean(tx.status?.confirmed),
        blockHeight: tx.status?.block_height ? Number(tx.status.block_height) : undefined,
        blockTime: tx.status?.block_time
          ? new Date(tx.status.block_time * 1000).toISOString()
          : undefined,
        sizeBytes: Number(tx.size || 0),
        feeSats,
        feeRateSatVb: Number((feeSats / vbytes).toFixed(2)),
        totalInputBtc: Number((totalInSats / 1e8).toFixed(8)),
        totalOutputBtc: Number((totalOutSats / 1e8).toFixed(8)),
        inputsCount: vinList.length,
        outputsCount: voutList.length,
        inputs,
        outputs,
      },
    };
  }

  // 3. ENS Domain (*.eth)
  if (/^[a-z0-9-]+\.eth$/i.test(q)) {
    const ensName = q.toLowerCase();
    const resolved = await fetchJsonBounded(
      `https://api.ensideas.com/ens/resolve/${encodeURIComponent(ensName)}`,
      7000
    );
    const addr =
      typeof resolved?.address === 'string' && /^0x[a-fA-F0-9]{40}$/.test(resolved.address)
        ? resolved.address
        : null;

    let balanceEth: number | undefined;
    let txCount: number | undefined;
    let isContract: boolean | undefined;

    if (addr) {
      const bsAddr = await fetchJsonBounded(`https://eth.blockscout.com/api/v2/addresses/${addr}`, 6500);
      if (bsAddr) {
        if (bsAddr.coin_balance) {
          balanceEth = Number((Number(bsAddr.coin_balance) / 1e18).toFixed(6));
        }
        isContract = Boolean(bsAddr.is_contract);
      }
      const bsCounters = await fetchJsonBounded(`https://eth.blockscout.com/api/v2/addresses/${addr}/counters`, 5500);
      if (bsCounters?.transactions_count !== undefined) {
        txCount = Number(bsCounters.transactions_count);
      }
    }

    return {
      query: ensName,
      mode: 'ENS_PROFILE',
      network: 'ETH',
      durationMs: Date.now() - startedAt,
      explorerUrl: addr
        ? `https://eth.blockscout.com/address/${addr}`
        : `https://app.ens.domains/${ensName}`,
      ensProfile: {
        name: ensName,
        address: addr,
        displayName: resolved?.displayName || resolved?.name || ensName,
        avatar:
          typeof resolved?.avatar === 'string' && /^https?:\/\//i.test(resolved.avatar)
            ? resolved.avatar
            : undefined,
        balanceEth,
        txCount,
        isContract,
      },
    };
  }

  throw new Error('صيغة الاستعلام غير مدعومة: أدخل TXID لبيتكوين (64 حرفاً hex) أو 0x TX لإيثيريوم أو اسم ENS (.eth).');
}
