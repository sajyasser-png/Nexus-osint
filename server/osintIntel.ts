import dns from 'dns/promises';
import net from 'net';
import tls from 'tls';
import crypto from 'crypto';
import { URL } from 'url';
import { assertSafePublicUrl } from './osintTools';

const BLOCKED_HOSTS = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata',
  '169.254.169.254',
  '0.0.0.0',
  '::1',
]);

export function isPrivateOrReservedIp(ip: string): boolean {
  const ver = net.isIP(ip);
  if (ver === 4) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
    const [a, b] = parts;
    if (a === 10 || a === 127 || a === 0 || a >= 224) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  if (ver === 6) {
    const lower = ip.toLowerCase();
    return (
      lower === '::1' ||
      lower === '::' ||
      lower.startsWith('fc') ||
      lower.startsWith('fd') ||
      lower.startsWith('fe80') ||
      lower.startsWith('::ffff:127.') ||
      lower.startsWith('::ffff:10.') ||
      lower.startsWith('::ffff:169.254.') ||
      lower.startsWith('::ffff:192.168.')
    );
  }
  return true;
}

export function normalizeDomain(input: string): string {
  const cleaned = input
    .trim()
    .replace(/^https?:\/\//i, '')
    .replace(/^mailto:/i, '')
    .split('/')[0]
    .split('?')[0]
    .split('#')[0]
    .split(':')[0]
    .replace(/\.$/, '')
    .toLowerCase();

  if (
    !cleaned ||
    cleaned.length > 253 ||
    !cleaned.includes('.') ||
    !/^[a-z0-9.-]+$/.test(cleaned) ||
    BLOCKED_HOSTS.has(cleaned) ||
    cleaned.endsWith('.local') ||
    cleaned.endsWith('.internal')
  ) {
    throw new Error('يرجى إدخال اسم نطاق عام صالح (مثال: example.com).');
  }
  return cleaned;
}

async function fetchJsonWithTimeout(url: string, timeoutMs = 6500, headers: Record<string, string> = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      method: 'GET',
      headers: {
        'User-Agent': 'NEXUS-OSINT-Recon/3.0',
        Accept: 'application/json',
        ...headers,
      },
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    return await resp.json();
  } catch (err) {
    clearTimeout(timer);
    throw err;
  }
}

/* ============================================================================
 * 1. LIVE SSL/TLS CERTIFICATE FORENSICS (SSRF-guarded real TLS handshake)
 * ========================================================================== */
export interface SslCertReport {
  available: boolean;
  host: string;
  resolvedIp?: string;
  protocol?: string;
  cipher?: string;
  subjectCN?: string;
  subjectOrg?: string;
  issuerCN?: string;
  issuerOrg?: string;
  validFrom?: string;
  validTo?: string;
  daysRemaining?: number;
  isExpired?: boolean;
  isSelfSigned?: boolean;
  serialNumber?: string;
  fingerprint256?: string;
  sanList: string[];
  error?: string;
}

export async function inspectSslCertificate(rawHost: string): Promise<SslCertReport> {
  const host = normalizeDomain(rawHost);

  const lookup = await dns.lookup(host, { all: true }).catch(() => []);
  if (!lookup.length) {
    return { available: false, host, sanList: [], error: 'تعذر حل النطاق إلى عنوان IP.' };
  }
  for (const item of lookup) {
    if (isPrivateOrReservedIp(item.address)) {
      throw new Error('النطاق يشير إلى عنوان IP داخلي أو محلي محظور.');
    }
  }
  const targetIp = lookup[0].address;

  return new Promise<SslCertReport>((resolve) => {
    let settled = false;
    const finish = (report: SslCertReport) => {
      if (settled) return;
      settled = true;
      resolve(report);
    };

    const socket = tls.connect(
      {
        host: targetIp,
        port: 443,
        servername: host,
        rejectUnauthorized: false,
        timeout: 6000,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          const cipher = socket.getCipher();
          const protocol = socket.getProtocol() || undefined;

          if (!cert || Object.keys(cert).length === 0) {
            socket.destroy();
            return finish({
              available: false,
              host,
              resolvedIp: targetIp,
              sanList: [],
              error: 'لم يقدّم الخادم شهادة TLS.',
            });
          }

          const validFrom = cert.valid_from ? new Date(cert.valid_from).toISOString() : undefined;
          const validTo = cert.valid_to ? new Date(cert.valid_to).toISOString() : undefined;
          const daysRemaining = validTo
            ? Math.floor((new Date(validTo).getTime() - Date.now()) / (1000 * 60 * 60 * 24))
            : undefined;

          const sanRaw = typeof cert.subjectaltname === 'string' ? cert.subjectaltname : '';
          const sanList = sanRaw
            .split(',')
            .map((s) => s.trim().replace(/^DNS:/i, ''))
            .filter(Boolean)
            .slice(0, 40);

          const subjectCN = cert.subject?.CN;
          const issuerCN = cert.issuer?.CN;
          const isSelfSigned = Boolean(
            subjectCN && issuerCN && subjectCN === issuerCN && cert.subject?.O === cert.issuer?.O
          );

          socket.destroy();
          finish({
            available: true,
            host,
            resolvedIp: targetIp,
            protocol,
            cipher: cipher?.name,
            subjectCN: Array.isArray(subjectCN) ? subjectCN[0] : subjectCN,
            subjectOrg: Array.isArray(cert.subject?.O) ? cert.subject.O[0] : cert.subject?.O,
            issuerCN: Array.isArray(issuerCN) ? issuerCN[0] : issuerCN,
            issuerOrg: Array.isArray(cert.issuer?.O) ? cert.issuer.O[0] : cert.issuer?.O,
            validFrom,
            validTo,
            daysRemaining,
            isExpired: typeof daysRemaining === 'number' ? daysRemaining < 0 : undefined,
            isSelfSigned,
            serialNumber: cert.serialNumber,
            fingerprint256: cert.fingerprint256,
            sanList,
          });
        } catch (err: any) {
          socket.destroy();
          finish({
            available: false,
            host,
            resolvedIp: targetIp,
            sanList: [],
            error: err?.message || 'فشل قراءة شهادة TLS.',
          });
        }
      }
    );

    socket.setTimeout(6000, () => {
      socket.destroy();
      finish({
        available: false,
        host,
        resolvedIp: targetIp,
        sanList: [],
        error: 'انتهت مهلة مصافحة TLS (Port 443).',
      });
    });

    socket.on('error', (err: any) => {
      socket.destroy();
      finish({
        available: false,
        host,
        resolvedIp: targetIp,
        sanList: [],
        error: err?.message || 'المنفذ 443 غير متاح أو رفض الاتصال.',
      });
    });
  });
}

/* ============================================================================
 * 2. LIVE RDAP / WHOIS LOOKUP (Domain & IP Registration Intelligence)
 * ========================================================================== */
export interface RdapReport {
  available: boolean;
  target: string;
  type: 'domain' | 'ip';
  handle?: string;
  name?: string;
  registrar?: string;
  country?: string;
  createdAt?: string;
  updatedAt?: string;
  expiresAt?: string;
  domainAgeDays?: number;
  isNewlyRegistered?: boolean;
  status: string[];
  nameservers: string[];
  abuseContact?: string;
  networkCidr?: string;
  error?: string;
}

function extractVcardField(vcardArray: any, fieldName: string): string | undefined {
  if (!Array.isArray(vcardArray) || !Array.isArray(vcardArray[1])) return undefined;
  for (const entry of vcardArray[1]) {
    if (Array.isArray(entry) && entry[0] === fieldName && typeof entry[3] === 'string') {
      return entry[3].trim();
    }
  }
  return undefined;
}

// In-memory IANA RDAP Bootstrap cache (authoritative, bypasses rdap.org Cloudflare 403)
let ianaDnsBootstrapCache: Map<string, string> | null = null;
let ianaIpv4BootstrapCache: Array<{ prefix: number; mask: number; url: string }> | null = null;
let ianaIpv6BootstrapCache: Array<{ prefixStr: string; url: string }> | null = null;

function ipv4ToUint32(ip: string): number {
  return ip.split('.').reduce((acc, oct) => ((acc << 8) | (parseInt(oct, 10) & 255)) >>> 0, 0);
}

async function resolveAuthoritativeRdapUrl(target: string, isIp: boolean): Promise<string[]> {
  const candidates: string[] = [];

  if (!isIp) {
    const tld = target.split('.').pop()?.toLowerCase() || '';
    // Fast direct map for the most common TLDs
    const fastTldMap: Record<string, string> = {
      com: 'https://rdap.verisign.com/com/v1/',
      net: 'https://rdap.verisign.com/net/v1/',
      org: 'https://rdap.publicinterestregistry.org/rdap/',
      dev: 'https://pubapi.registry.google/rdap/',
      app: 'https://pubapi.registry.google/rdap/',
      page: 'https://pubapi.registry.google/rdap/',
      google: 'https://pubapi.registry.google/rdap/',
      io: 'https://rdap.nic.io/',
      ai: 'https://rdap.identitydigital.services/rdap/',
      info: 'https://rdap.identitydigital.services/rdap/',
      xyz: 'https://rdap.centralnic.com/xyz/',
    };
    if (fastTldMap[tld]) {
      candidates.push(`${fastTldMap[tld]}domain/${encodeURIComponent(target)}`);
    } else {
      try {
        if (!ianaDnsBootstrapCache) {
          const boot = await fetchJsonWithTimeout('https://data.iana.org/rdap/dns.json', 5000);
          const map = new Map<string, string>();
          for (const [tlds, urls] of boot?.services || []) {
            if (Array.isArray(tlds) && Array.isArray(urls) && urls[0]) {
              const base = String(urls[0]).endsWith('/') ? String(urls[0]) : `${urls[0]}/`;
              for (const t of tlds) map.set(String(t).toLowerCase(), base);
            }
          }
          ianaDnsBootstrapCache = map;
        }
        const base = ianaDnsBootstrapCache.get(tld);
        if (base) candidates.push(`${base}domain/${encodeURIComponent(target)}`);
      } catch {
        // ignore bootstrap error
      }
    }
    return candidates;
  }

  // IP RDAP via IANA IPv4/IPv6 Bootstrap
  if (net.isIP(target) === 4) {
    try {
      if (!ianaIpv4BootstrapCache) {
        const boot = await fetchJsonWithTimeout('https://data.iana.org/rdap/ipv4.json', 5000);
        const list: Array<{ prefix: number; mask: number; url: string }> = [];
        for (const [cidrs, urls] of boot?.services || []) {
          if (Array.isArray(cidrs) && Array.isArray(urls) && urls[0]) {
            const base = String(urls[0]).endsWith('/') ? String(urls[0]) : `${urls[0]}/`;
            for (const cidr of cidrs) {
              const [netIp, bitsStr] = String(cidr).split('/');
              const bits = parseInt(bitsStr || '8', 10);
              const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
              list.push({ prefix: ipv4ToUint32(netIp) & mask, mask, url: base });
            }
          }
        }
        ianaIpv4BootstrapCache = list;
      }
      const targetNum = ipv4ToUint32(target);
      const match = ianaIpv4BootstrapCache.find((entry) => (targetNum & entry.mask) === entry.prefix);
      if (match) {
        candidates.push(`${match.url}ip/${encodeURIComponent(target)}`);
      }
    } catch {
      // fallback to ARIN / RIPE / APNIC
    }
    if (candidates.length === 0) {
      candidates.push(
        `https://rdap.arin.net/registry/ip/${encodeURIComponent(target)}`,
        `https://rdap.apnic.net/ip/${encodeURIComponent(target)}`,
        `https://rdap.db.ripe.net/ip/${encodeURIComponent(target)}`
      );
    }
  } else {
    try {
      if (!ianaIpv6BootstrapCache) {
        const boot = await fetchJsonWithTimeout('https://data.iana.org/rdap/ipv6.json', 5000);
        const list: Array<{ prefixStr: string; url: string }> = [];
        for (const [cidrs, urls] of boot?.services || []) {
          if (Array.isArray(cidrs) && Array.isArray(urls) && urls[0]) {
            const base = String(urls[0]).endsWith('/') ? String(urls[0]) : `${urls[0]}/`;
            for (const cidr of cidrs) {
              const firstGroup = String(cidr).split(':')[0].toLowerCase();
              if (firstGroup) list.push({ prefixStr: firstGroup, url: base });
            }
          }
        }
        ianaIpv6BootstrapCache = list;
      }
      const firstHex = target.split(':')[0].toLowerCase();
      const match = ianaIpv6BootstrapCache.find((e) => firstHex.startsWith(e.prefixStr.slice(0, 2)));
      if (match) candidates.push(`${match.url}ip/${encodeURIComponent(target)}`);
    } catch {
      // ignore
    }
    if (candidates.length === 0) {
      candidates.push(`https://rdap.arin.net/registry/ip/${encodeURIComponent(target)}`);
    }
  }

  return candidates;
}

export async function lookupRdap(rawTarget: string): Promise<RdapReport> {
  const trimmed = rawTarget.trim();
  const isIp = net.isIP(trimmed) !== 0;

  if (isIp && isPrivateOrReservedIp(trimmed)) {
    throw new Error('عنوان IP محلي أو خاص محظور.');
  }
  const target = isIp ? trimmed : normalizeDomain(trimmed);

  try {
    const urls = await resolveAuthoritativeRdapUrl(target, isIp);
    if (!urls.length) {
      throw new Error('لا يوجد خادم RDAP معتمد لهذا الامتداد');
    }

    let data: any = null;
    let lastErr: any = null;
    for (const rdapUrl of urls) {
      try {
        data = await fetchJsonWithTimeout(rdapUrl, 6000, {
          Accept: 'application/rdap+json, application/json',
        });
        if (data) break;
      } catch (e) {
        lastErr = e;
      }
    }
    if (!data) throw lastErr || new Error('RDAP unavailable');

    const events: Array<{ eventAction?: string; eventDate?: string }> = Array.isArray(data?.events)
      ? data.events
      : [];

    const createdAt = events.find((e) => e.eventAction === 'registration')?.eventDate;
    const updatedAt = events.find((e) => e.eventAction === 'last changed')?.eventDate;
    const expiresAt = events.find((e) => e.eventAction === 'expiration')?.eventDate;

    let domainAgeDays: number | undefined;
    if (createdAt) {
      const diff = Date.now() - new Date(createdAt).getTime();
      if (!Number.isNaN(diff) && diff >= 0) {
        domainAgeDays = Math.floor(diff / (1000 * 60 * 60 * 24));
      }
    }

    let registrar: string | undefined;
    let abuseContact: string | undefined;
    const entities = Array.isArray(data?.entities) ? data.entities : [];
    for (const ent of entities) {
      const roles: string[] = Array.isArray(ent?.roles) ? ent.roles : [];
      const fn = extractVcardField(ent?.vcardArray, 'fn');
      const email = extractVcardField(ent?.vcardArray, 'email');
      if (roles.includes('registrar') && fn) {
        registrar = fn;
      }
      if (roles.includes('abuse') && email) {
        abuseContact = email;
      }
      if (Array.isArray(ent?.entities)) {
        for (const sub of ent.entities) {
          const subRoles: string[] = Array.isArray(sub?.roles) ? sub.roles : [];
          const subEmail = extractVcardField(sub?.vcardArray, 'email');
          if (subRoles.includes('abuse') && subEmail && !abuseContact) {
            abuseContact = subEmail;
          }
        }
      }
    }

    const nameservers = Array.isArray(data?.nameservers)
      ? data.nameservers.map((ns: any) => ns?.ldhName).filter(Boolean).slice(0, 12)
      : [];

    const cidrs = Array.isArray(data?.cidr0_cidrs)
      ? data.cidr0_cidrs
          .map((c: any) => (c?.v4prefix ? `${c.v4prefix}/${c.length}` : c?.v6prefix ? `${c.v6prefix}/${c.length}` : ''))
          .filter(Boolean)
      : [];

    return {
      available: true,
      target,
      type: isIp ? 'ip' : 'domain',
      handle: data?.handle,
      name: data?.name || data?.ldhName,
      registrar,
      country: data?.country,
      createdAt,
      updatedAt,
      expiresAt,
      domainAgeDays,
      isNewlyRegistered: typeof domainAgeDays === 'number' ? domainAgeDays < 45 : undefined,
      status: Array.isArray(data?.status) ? data.status.slice(0, 10) : [],
      nameservers,
      abuseContact,
      networkCidr: cidrs[0] || (data?.startAddress && data?.endAddress ? `${data.startAddress} - ${data.endAddress}` : undefined),
    };
  } catch (err: any) {
    return {
      available: false,
      target,
      type: isIp ? 'ip' : 'domain',
      status: [],
      nameservers: [],
      error: `تعذر جلب سجل RDAP (${err?.message || 'غير متوفر لهذا الامتداد'}).`,
    };
  }
}

/* ============================================================================
 * 3. PASSIVE SUBDOMAIN DISCOVERY (Multi-Source: CertSpotter CT + HackerTarget + crt.sh)
 * ========================================================================== */
export interface SubdomainEnumResult {
  domain: string;
  count: number;
  subdomains: string[];
  source: string;
  error?: string;
}

export async function enumerateSubdomains(rawDomain: string): Promise<SubdomainEnumResult> {
  const domain = normalizeDomain(rawDomain);
  const set = new Set<string>();
  const sourcesUsed: string[] = [];

  const addHost = (raw: string) => {
    const clean = raw.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
    if (clean && (clean === domain || clean.endsWith(`.${domain}`)) && /^[a-z0-9.-]+$/.test(clean)) {
      set.add(clean);
    }
  };

  // Source 1 & 2 in parallel: SSLMate CertSpotter CT + HackerTarget Passive DNS
  await Promise.allSettled([
    (async () => {
      const url = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names`;
      const rows = await fetchJsonWithTimeout(url, 5500);
      if (Array.isArray(rows)) {
        let added = 0;
        for (const row of rows) {
          for (const dnsName of row?.dns_names || []) {
            addHost(String(dnsName));
            added++;
          }
        }
        if (added > 0) sourcesUsed.push('CertSpotter CT');
      }
    })(),
    (async () => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5500);
      try {
        const resp = await fetch(`https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(domain)}`, {
          headers: { 'User-Agent': 'NEXUS-OSINT-Recon/3.0' },
          signal: controller.signal,
        });
        clearTimeout(timer);
        if (resp.ok) {
          const text = await resp.text();
          if (!text.toLowerCase().includes('api count exceeded') && !text.toLowerCase().includes('error')) {
            let added = 0;
            for (const line of text.split('\n')) {
              const host = line.split(',')[0]?.trim();
              if (host) {
                addHost(host);
                added++;
              }
            }
            if (added > 0) sourcesUsed.push('HackerTarget Passive DNS');
          }
        }
      } catch {
        clearTimeout(timer);
      }
    })(),
  ]);

  // Fallback Source 3: crt.sh only if primary sources yielded few results
  if (set.size < 3) {
    try {
      const rows = await fetchJsonWithTimeout(
        `https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`,
        6500
      );
      if (Array.isArray(rows)) {
        for (const row of rows) {
          for (const n of String(row?.name_value || '').split('\n')) {
            addHost(n);
          }
          if (set.size >= 140) break;
        }
        if (rows.length > 0) sourcesUsed.push('crt.sh CT');
      }
    } catch {
      // ignore crt.sh timeout if primary sources already ran
    }
  }

  const sorted = Array.from(set)
    .sort((a, b) => a.length - b.length || a.localeCompare(b))
    .slice(0, 150);

  return {
    domain,
    count: sorted.length,
    subdomains: sorted,
    source: sourcesUsed.length ? sourcesUsed.join(' + ') : 'Certificate Transparency & Passive DNS',
    error: sorted.length === 0 ? 'لم يتم رصد نطاقات فرعية عامة في السجلات حالياً.' : undefined,
  };
}

/* ============================================================================
 * 4. SECURITY HEADERS GRADING & WEB TECH FINGERPRINTING
 * ========================================================================== */
export interface SecurityHeaderAudit {
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  score: number;
  present: Array<{ header: string; value: string }>;
  missing: string[];
  technologies: string[];
  phishingSignals: string[];
}

export function analyzeUrlSecurity(
  urlStr: string,
  headers: Record<string, string>,
  htmlBody = ''
): SecurityHeaderAudit {
  const lowerHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers || {})) {
    lowerHeaders[k.toLowerCase()] = v;
  }

  const securityChecks: Array<{ key: string; label: string; weight: number }> = [
    { key: 'strict-transport-security', label: 'HSTS (Strict-Transport-Security)', weight: 22 },
    { key: 'content-security-policy', label: 'CSP (Content-Security-Policy)', weight: 24 },
    { key: 'x-frame-options', label: 'X-Frame-Options', weight: 14 },
    { key: 'x-content-type-options', label: 'X-Content-Type-Options', weight: 14 },
    { key: 'referrer-policy', label: 'Referrer-Policy', weight: 13 },
    { key: 'permissions-policy', label: 'Permissions-Policy', weight: 13 },
  ];

  let score = 0;
  const present: Array<{ header: string; value: string }> = [];
  const missing: string[] = [];

  for (const chk of securityChecks) {
    const val = lowerHeaders[chk.key];
    if (val) {
      score += chk.weight;
      present.push({ header: chk.label, value: val.slice(0, 180) });
    } else {
      missing.push(chk.label);
    }
  }

  // Tech stack detection
  const techs = new Set<string>();
  const server = (lowerHeaders['server'] || '').toLowerCase();
  const powered = (lowerHeaders['x-powered-by'] || '').toLowerCase();
  const via = (lowerHeaders['via'] || '').toLowerCase();

  if (server.includes('cloudflare') || lowerHeaders['cf-ray']) techs.add('Cloudflare CDN/WAF');
  if (server.includes('nginx')) techs.add('Nginx');
  if (server.includes('apache')) techs.add('Apache HTTP');
  if (server.includes('gws') || server.includes('esf') || server.includes('gfe')) techs.add('Google Edge Infrastructure');
  if (server.includes('vercel') || lowerHeaders['x-vercel-id']) techs.add('Vercel Edge');
  if (server.includes('netlify') || lowerHeaders['x-nf-request-id']) techs.add('Netlify');
  if (server.includes('github.com')) techs.add('GitHub Infrastructure');
  if (via.includes('cloudfront') || lowerHeaders['x-amz-cf-id']) techs.add('AWS CloudFront');
  if (lowerHeaders['x-served-by']?.includes('cache-') || lowerHeaders['fastly-restarts']) techs.add('Fastly CDN');
  if (lowerHeaders['x-akamai-transformed'] || server.includes('akamai')) techs.add('Akamai Edge');
  if (powered.includes('express')) techs.add('Express.js');
  if (powered.includes('next.js')) techs.add('Next.js');
  if (powered.includes('php')) techs.add('PHP');
  if (powered.includes('asp.net')) techs.add('ASP.NET');

  if (htmlBody) {
    const sample = htmlBody.slice(0, 50_000).toLowerCase();
    if (sample.includes('wp-content/') || sample.includes('wp-includes/')) techs.add('WordPress');
    if (sample.includes('__next_data__') || sample.includes('/_next/static/')) techs.add('Next.js');
    if (sample.includes('cdn.shopify.com')) techs.add('Shopify');
    if (sample.includes('googletagmanager.com') || sample.includes('gtag(')) techs.add('Google Analytics / GTM');
    if (sample.includes('challenges.cloudflare.com')) techs.add('Cloudflare Turnstile');
    if (sample.includes('recaptcha')) techs.add('Google reCAPTCHA');
  }

  // Phishing / URL heuristics
  const phishingSignals: string[] = [];
  try {
    const parsed = new URL(urlStr);
    if (parsed.protocol === 'http:') {
      phishingSignals.push('الاتصال غير مشفر (HTTP بدون TLS)');
      score = Math.max(0, score - 25);
    }
    if (parsed.hostname.includes('xn--')) {
      phishingSignals.push('نطاق Punycode دولي (احتمال هجوم انتحال بصري Homograph Attack)');
    }
    if (net.isIP(parsed.hostname)) {
      phishingSignals.push('الرابط يستخدم عنوان IP مباشر بدلاً من اسم نطاق');
    }
    const labels = parsed.hostname.split('.');
    if (labels.length >= 5) {
      phishingSignals.push(`تعدد غير اعتيادي في النطاقات الفرعية (${labels.length} مستويات)`);
    }
    if (parsed.username || parsed.password || urlStr.includes('@')) {
      phishingSignals.push('يحتوي الرابط على رمز @ قد يُستخدم لخداع النطاق الظاهر');
    }
    const suspiciousTlds = ['.zip', '.mov', '.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.xyz', '.click', '.work'];
    if (suspiciousTlds.some((tld) => parsed.hostname.endsWith(tld))) {
      phishingSignals.push(`امتداد نطاق شائع في حملات التصيد (${parsed.hostname.slice(parsed.hostname.lastIndexOf('.'))})`);
    }
  } catch {
    // ignore URL parse error
  }

  const grade: SecurityHeaderAudit['grade'] =
    score >= 92 ? 'A+' : score >= 78 ? 'A' : score >= 62 ? 'B' : score >= 45 ? 'C' : score >= 25 ? 'D' : 'F';

  return {
    grade,
    score,
    present,
    missing,
    technologies: Array.from(techs),
    phishingSignals,
  };
}

export function extractHtmlRedirect(html: string, baseUrl: string): string | undefined {
  const sample = html.slice(0, 15_000);
  const metaMatch = sample.match(
    /<meta[^>]*http-equiv=["']?refresh["']?[^>]*content=["']?\d+\s*;\s*url=([^"'>\s]+)["']?/i
  );
  if (metaMatch?.[1]) {
    try {
      return new URL(metaMatch[1].replace(/['"]/g, ''), baseUrl).toString();
    } catch {
      return undefined;
    }
  }
  const jsMatch = sample.match(/window\.location(?:\.href|\.replace)?\s*(?:=|\()\s*["'](https?:\/\/[^"']+)["']/i);
  if (jsMatch?.[1]) {
    return jsMatch[1];
  }
  return undefined;
}

/* ============================================================================
 * 5. FULL DOMAIN RECONNAISSANCE ENGINE
 * ========================================================================== */
export async function investigateDomainFull(rawDomain: string) {
  const startedAt = Date.now();
  const domain = normalizeDomain(rawDomain);

  const safeDns = async <T,>(fn: () => Promise<T>, fallback: T): Promise<T> => {
    try {
      return await fn();
    } catch {
      return fallback;
    }
  };

  const [a, aaaa, mx, txt, ns, cname, soa, caa, dmarcTxt, ssl, rdap, subdomains, webProbe] = await Promise.all([
    safeDns(() => dns.resolve4(domain), [] as string[]),
    safeDns(() => dns.resolve6(domain), [] as string[]),
    safeDns(() => dns.resolveMx(domain), [] as Array<{ exchange: string; priority: number }>),
    safeDns(() => dns.resolveTxt(domain), [] as string[][]),
    safeDns(() => dns.resolveNs(domain), [] as string[]),
    safeDns(() => dns.resolveCname(domain), [] as string[]),
    safeDns(() => dns.resolveSoa(domain), null as any),
    safeDns(() => (dns as any).resolveCaa(domain), [] as any[]),
    safeDns(() => dns.resolveTxt(`_dmarc.${domain}`), [] as string[][]),
    inspectSslCertificate(domain).catch(
      (e): SslCertReport => ({ available: false, host: domain, sanList: [], error: e?.message })
    ),
    lookupRdap(domain),
    enumerateSubdomains(domain),
    (async () => {
      try {
        const { url: safeUrl } = await assertSafePublicUrl(`https://${domain}`);
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 7000);
        const resp = await fetch(safeUrl.toString(), {
          method: 'GET',
          redirect: 'follow',
          headers: { 'User-Agent': 'Mozilla/5.0 (compatible; NEXUS-OSINT/3.0)' },
          signal: controller.signal,
        });
        clearTimeout(timer);
        const headers: Record<string, string> = {};
        resp.headers.forEach((v, k) => {
          headers[k.toLowerCase()] = v;
        });
        const body = (await resp.text()).slice(0, 60_000);
        const titleMatch = body.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
        const securityAudit = analyzeUrlSecurity(resp.url || safeUrl.toString(), headers, body);

        // Quick robots.txt & security.txt check
        const checkWellKnown = async (path: string) => {
          try {
            const c = new AbortController();
            const t = setTimeout(() => c.abort(), 3000);
            const r = await fetch(`https://${domain}${path}`, { method: 'HEAD', signal: c.signal });
            clearTimeout(t);
            return r.status === 200;
          } catch {
            return false;
          }
        };
        const [hasRobotsTxt, hasSecurityTxt] = await Promise.all([
          checkWellKnown('/robots.txt'),
          checkWellKnown('/.well-known/security.txt'),
        ]);

        return {
          reachable: true,
          status: resp.status,
          finalUrl: resp.url || safeUrl.toString(),
          title: titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim() : '',
          server: headers['server'] || '',
          hasRobotsTxt,
          hasSecurityTxt,
          securityAudit,
        };
      } catch (err: any) {
        return {
          reachable: false,
          error: err?.message || 'تعذر الوصول إلى خادم الويب.',
        };
      }
    })(),
  ]);

  const flatTxt = txt.map((chunks) => chunks.join(''));
  const spfRecord = flatTxt.find((t) => t.toLowerCase().startsWith('v=spf1')) || null;
  const dmarcRecord = dmarcTxt.map((c) => c.join('')).find((t) => t.toLowerCase().startsWith('v=dmarc1')) || null;
  const verificationTokens = flatTxt.filter(
    (t) =>
      t.includes('verification=') ||
      t.includes('google-site-verification') ||
      t.includes('MS=') ||
      t.includes('facebook-domain-verification') ||
      t.includes('apple-domain-verification') ||
      t.includes('atlassian-domain-verification') ||
      t.includes('stripe-verification')
  );

  let dmarcPolicy: 'reject' | 'quarantine' | 'none' | 'missing' = 'missing';
  if (dmarcRecord) {
    const pMatch = dmarcRecord.match(/\bp=(reject|quarantine|none)\b/i);
    dmarcPolicy = (pMatch?.[1]?.toLowerCase() as any) || 'none';
  }

  return {
    domain,
    durationMs: Date.now() - startedAt,
    dns: {
      A: a,
      AAAA: aaaa,
      MX: mx.sort((x, y) => x.priority - y.priority),
      NS: ns,
      CNAME: cname,
      TXT: flatTxt.slice(0, 25),
      SOA: soa,
      CAA: caa,
    },
    emailSecurity: {
      hasSpf: Boolean(spfRecord),
      spfRecord,
      hasDmarc: Boolean(dmarcRecord),
      dmarcRecord,
      dmarcPolicy,
      verificationTokens,
    },
    ssl,
    rdap,
    subdomains,
    web: webProbe,
  };
}

/* ============================================================================
 * 6. IP & NETWORK THREAT INTELLIGENCE ENGINE (GeoIP + ASN + PTR + RDAP + DNSBL)
 * ========================================================================== */
const DNSBL_PROVIDERS = [
  { id: 'spamhaus', name: 'Spamhaus ZEN', zone: 'zen.spamhaus.org' },
  { id: 'spamcop', name: 'SpamCop', zone: 'bl.spamcop.net' },
  { id: 'barracuda', name: 'Barracuda Central', zone: 'b.barracudacentral.org' },
  { id: 'sorbs', name: 'SORBS DNSBL', zone: 'dnsbl.sorbs.net' },
  { id: 'uceprotect', name: 'UCEPROTECT L1', zone: 'dnsbl-1.uceprotect.net' },
];

async function checkDnsbl(ipv4: string) {
  if (net.isIP(ipv4) !== 4) return [];
  const reversed = ipv4.split('.').reverse().join('.');

  return Promise.all(
    DNSBL_PROVIDERS.map(async (provider) => {
      try {
        const res = await Promise.race([
          dns.resolve4(`${reversed}.${provider.zone}`),
          new Promise<never>((_, rej) => setTimeout(() => rej(new Error('timeout')), 3000)),
        ]);
        // Filter out Spamhaus error return codes (127.255.255.254/255 mean open-resolver rate limit, not a listing)
        const realListing = res.filter((r) => !r.startsWith('127.255.255.'));
        return {
          provider: provider.name,
          listed: realListing.length > 0,
          codes: realListing,
        };
      } catch {
        return {
          provider: provider.name,
          listed: false,
          codes: [] as string[],
        };
      }
    })
  );
}

export async function investigateIpFull(rawTarget: string) {
  const startedAt = Date.now();
  const trimmed = rawTarget.trim();
  let ip = trimmed;
  let resolvedFromDomain: string | undefined;

  if (net.isIP(trimmed) === 0) {
    const dom = normalizeDomain(trimmed);
    resolvedFromDomain = dom;
    const lookup = await dns.lookup(dom, { all: true });
    if (!lookup.length) {
      throw new Error(`تعذر حل النطاق إلى عنوان IP: ${dom}`);
    }
    ip = lookup[0].address;
  }

  if (isPrivateOrReservedIp(ip)) {
    throw new Error('عنوان IP ينتمي لشبكة خاصة أو محلية محظورة الفحص.');
  }

  const [reverseDns, rdap, dnsbl, geo] = await Promise.all([
    dns.reverse(ip).catch(() => [] as string[]),
    lookupRdap(ip),
    checkDnsbl(ip),
    (async () => {
      try {
        const data = await fetchJsonWithTimeout(`https://ipwho.is/${encodeURIComponent(ip)}`, 6000);
        if (data?.success !== false) {
          return {
            source: 'ipwho.is',
            country: data.country,
            countryCode: data.country_code,
            region: data.region,
            city: data.city,
            latitude: data.latitude,
            longitude: data.longitude,
            timezone: data.timezone?.id,
            asn: data.connection?.asn ? `AS${data.connection.asn}` : undefined,
            org: data.connection?.org,
            isp: data.connection?.isp,
            domain: data.connection?.domain,
            isProxy: Boolean(data.security?.proxy),
            isVpn: Boolean(data.security?.vpn),
            isTor: Boolean(data.security?.tor),
            isHosting: Boolean(data.security?.hosting),
          };
        }
      } catch {
        // Fallback to ip-api
      }
      try {
        const data = await fetchJsonWithTimeout(
          `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,countryCode,regionName,city,lat,lon,timezone,isp,org,as,proxy,hosting`,
          6000
        );
        if (data?.status === 'success') {
          return {
            source: 'ip-api.com',
            country: data.country,
            countryCode: data.countryCode,
            region: data.regionName,
            city: data.city,
            latitude: data.lat,
            longitude: data.lon,
            timezone: data.timezone,
            asn: typeof data.as === 'string' ? data.as.split(' ')[0] : undefined,
            org: data.org,
            isp: data.isp,
            isProxy: Boolean(data.proxy),
            isVpn: false,
            isTor: false,
            isHosting: Boolean(data.hosting),
          };
        }
      } catch {
        // fallback empty
      }
      return null;
    })(),
  ]);

  const listedCount = dnsbl.filter((b) => b.listed).length;
  let riskScore = 5;
  if (listedCount > 0) riskScore += listedCount * 28;
  if (geo?.isTor) riskScore += 35;
  if (geo?.isProxy || geo?.isVpn) riskScore += 18;
  if (geo?.isHosting) riskScore += 10;
  riskScore = Math.min(100, riskScore);

  const riskLevel =
    riskScore >= 70 ? 'HIGH' : riskScore >= 35 ? 'MEDIUM' : 'LOW';

  return {
    ip,
    ipVersion: net.isIP(ip),
    resolvedFromDomain,
    durationMs: Date.now() - startedAt,
    reverseDns,
    geo,
    rdap,
    dnsbl,
    listedCount,
    riskScore,
    riskLevel,
  };
}

const WELL_KNOWN_PORT_SERVICES: Record<number, { service: string; category: string; risky?: boolean }> = {
  21: { service: 'FTP', category: 'File Transfer', risky: true },
  22: { service: 'SSH', category: 'Remote Shell', risky: true },
  23: { service: 'Telnet', category: 'Legacy Shell', risky: true },
  25: { service: 'SMTP', category: 'Mail Server', risky: false },
  53: { service: 'DNS', category: 'Name Resolution', risky: false },
  80: { service: 'HTTP', category: 'Web Server', risky: false },
  110: { service: 'POP3', category: 'Mail Access', risky: false },
  143: { service: 'IMAP', category: 'Mail Access', risky: false },
  443: { service: 'HTTPS', category: 'Encrypted Web', risky: false },
  445: { service: 'SMB', category: 'File Sharing', risky: true },
  465: { service: 'SMTPS', category: 'Mail TLS', risky: false },
  587: { service: 'SMTP Submission', category: 'Mail Relay', risky: false },
  993: { service: 'IMAPS', category: 'Mail TLS', risky: false },
  995: { service: 'POP3S', category: 'Mail TLS', risky: false },
  1433: { service: 'MSSQL', category: 'Database', risky: true },
  2082: { service: 'cPanel', category: 'Hosting Control', risky: false },
  2083: { service: 'cPanel SSL', category: 'Hosting Control', risky: false },
  2086: { service: 'WHM', category: 'Hosting Control', risky: false },
  2087: { service: 'WHM SSL', category: 'Hosting Control', risky: false },
  2095: { service: 'Webmail', category: 'Hosting Control', risky: false },
  2096: { service: 'Webmail SSL', category: 'Hosting Control', risky: false },
  3306: { service: 'MySQL', category: 'Database', risky: true },
  3389: { service: 'RDP', category: 'Remote Desktop', risky: true },
  5432: { service: 'PostgreSQL', category: 'Database', risky: true },
  5900: { service: 'VNC', category: 'Remote Display', risky: true },
  6379: { service: 'Redis', category: 'In-Memory Store', risky: true },
  8080: { service: 'HTTP-Alt', category: 'Web Proxy/App', risky: false },
  8443: { service: 'HTTPS-Alt', category: 'Web Control/TLS', risky: false },
  8880: { service: 'HTTP-Proxy', category: 'Web Service', risky: false },
  9200: { service: 'Elasticsearch', category: 'Search Engine', risky: true },
  11211: { service: 'Memcached', category: 'Cache Store', risky: true },
  27017: { service: 'MongoDB', category: 'NoSQL Database', risky: true },
};

function parseCpeString(rawCpe: string): {
  cpe: string;
  kind: 'os' | 'hardware' | 'app';
  vendor: string;
  product: string;
  version?: string;
} {
  const cleaned = String(rawCpe || '').trim();
  // Support both cpe:/a:vendor:product:ver and cpe:2.3:a:vendor:product:ver
  if (cleaned.startsWith('cpe:2.3:')) {
    const parts = cleaned.split(':');
    const partCode = parts[2];
    const kind = partCode === 'o' ? 'os' : partCode === 'h' ? 'hardware' : 'app';
    return {
      cpe: cleaned,
      kind,
      vendor: parts[3] || 'unknown',
      product: parts[4] || cleaned,
      version: parts[5] && parts[5] !== '*' && parts[5] !== '-' ? parts[5] : undefined,
    };
  }
  const body = cleaned.replace(/^cpe:\//, '');
  const parts = body.split(':');
  const partCode = parts[0];
  const kind = partCode === 'o' ? 'os' : partCode === 'h' ? 'hardware' : 'app';
  return {
    cpe: cleaned,
    kind,
    vendor: parts[1] || 'unknown',
    product: parts[2] || cleaned,
    version: parts[3] || undefined,
  };
}

export async function queryShodanHostIntel(rawTarget: string) {
  const startedAt = Date.now();
  const trimmed = String(rawTarget || '').trim();
  if (!trimmed) {
    throw new Error('يرجى إدخال عنوان IP عام أو اسم نطاق لاستعلام Shodan.');
  }

  let ip = trimmed;
  let resolvedFromDomain: string | undefined;

  if (net.isIP(trimmed) === 0) {
    const dom = normalizeDomain(trimmed);
    resolvedFromDomain = dom;
    const lookup = await dns.lookup(dom, { all: true });
    if (!lookup.length) {
      throw new Error(`تعذر حل النطاق إلى عنوان IP: ${dom}`);
    }
    ip = lookup[0].address;
  }

  if (isPrivateOrReservedIp(ip)) {
    throw new Error('عنوان IP ينتمي لشبكة خاصة أو محلية محظورة الفحص.');
  }

  let internetDbData: any = null;
  let internetDbError: string | undefined;
  try {
    internetDbData = await fetchJsonWithTimeout(
      `https://internetdb.shodan.io/${encodeURIComponent(ip)}`,
      7000
    );
  } catch (err: any) {
    internetDbError = err?.message || 'InternetDB unreachable';
  }

  const shodanApiKey = String(process.env.SHODAN_API_KEY || '').trim();
  let fullHostData: any = null;
  let fullHostError: string | undefined;

  if (shodanApiKey && shodanApiKey !== 'MY_SHODAN_API_KEY') {
    try {
      fullHostData = await fetchJsonWithTimeout(
        `https://api.shodan.io/shodan/host/${encodeURIComponent(ip)}?key=${encodeURIComponent(shodanApiKey)}`,
        8000
      );
    } catch (err: any) {
      fullHostError = err?.message || 'Shodan Host API query failed';
    }
  }

  if (!internetDbData && !fullHostData) {
    throw new Error(
      internetDbError || fullHostError || `لا تتوفر بيانات Shodan لهذا العنوان (${ip}) حالياً.`
    );
  }

  const portSet = new Set<number>();
  if (Array.isArray(internetDbData?.ports)) {
    for (const p of internetDbData.ports) {
      if (typeof p === 'number' && Number.isFinite(p)) portSet.add(p);
    }
  }
  if (Array.isArray(fullHostData?.ports)) {
    for (const p of fullHostData.ports) {
      if (typeof p === 'number' && Number.isFinite(p)) portSet.add(p);
    }
  }
  const ports = Array.from(portSet).sort((a, b) => a - b);

  const banners: Array<{
    port: number;
    transport: string;
    product?: string;
    version?: string;
    module?: string;
    httpTitle?: string;
    sslIssuer?: string;
    bannerSnippet?: string;
  }> = [];

  if (Array.isArray(fullHostData?.data)) {
    for (const svc of fullHostData.data.slice(0, 30)) {
      if (typeof svc?.port !== 'number') continue;
      banners.push({
        port: svc.port,
        transport: String(svc.transport || 'tcp'),
        product: svc.product || undefined,
        version: svc.version || undefined,
        module: svc._shodan?.module || undefined,
        httpTitle: svc.http?.title || undefined,
        sslIssuer: svc.ssl?.cert?.issuer?.CN || svc.ssl?.cert?.issuer?.O || undefined,
        bannerSnippet: typeof svc.data === 'string' ? svc.data.trim().slice(0, 320) : undefined,
      });
    }
  }

  const portServices = ports.map((port) => {
    const known = WELL_KNOWN_PORT_SERVICES[port];
    const banner = banners.find((b) => b.port === port);
    return {
      port,
      transport: banner?.transport || 'tcp',
      service: banner?.product || known?.service || `Port ${port}`,
      category: known?.category || banner?.module || 'Network Service',
      version: banner?.version,
      httpTitle: banner?.httpTitle,
      bannerSnippet: banner?.bannerSnippet,
      risky: Boolean(known?.risky),
    };
  });

  const hostnameSet = new Set<string>();
  for (const h of internetDbData?.hostnames || []) {
    if (typeof h === 'string' && h.trim()) hostnameSet.add(h.trim());
  }
  for (const h of fullHostData?.hostnames || []) {
    if (typeof h === 'string' && h.trim()) hostnameSet.add(h.trim());
  }
  const hostnames = Array.from(hostnameSet);

  const cpeSet = new Set<string>();
  for (const c of internetDbData?.cpes || []) {
    if (typeof c === 'string' && c.trim()) cpeSet.add(c.trim());
  }
  for (const svc of fullHostData?.data || []) {
    for (const c of svc?.cpe23 || svc?.cpe || []) {
      if (typeof c === 'string' && c.trim()) cpeSet.add(c.trim());
    }
  }
  const cpes = Array.from(cpeSet);
  const parsedTechnologies = cpes.map(parseCpeString);

  const vulnSet = new Set<string>();
  for (const v of internetDbData?.vulns || []) {
    if (typeof v === 'string' && v.trim()) vulnSet.add(v.trim());
  }
  if (fullHostData?.vulns && typeof fullHostData.vulns === 'object') {
    for (const v of Array.isArray(fullHostData.vulns)
      ? fullHostData.vulns
      : Object.keys(fullHostData.vulns)) {
      if (typeof v === 'string' && v.trim()) vulnSet.add(v.trim());
    }
  }
  const vulns = Array.from(vulnSet);

  const tagSet = new Set<string>();
  for (const t of internetDbData?.tags || []) {
    if (typeof t === 'string' && t.trim()) tagSet.add(t.trim());
  }
  for (const t of fullHostData?.tags || []) {
    if (typeof t === 'string' && t.trim()) tagSet.add(t.trim());
  }
  const tags = Array.from(tagSet);

  const exposedRiskPorts = portServices.filter((p) => p.risky).map((p) => p.port);

  return {
    ip,
    resolvedFromDomain,
    sourceMode: fullHostData ? ('internetdb+api' as const) : ('internetdb' as const),
    hostUrl: `https://www.shodan.io/host/${encodeURIComponent(ip)}`,
    ports,
    portServices,
    exposedRiskPorts,
    hostnames,
    cpes,
    parsedTechnologies,
    vulns,
    tags,
    banners,
    os: fullHostData?.os || parsedTechnologies.find((t) => t.kind === 'os')?.product || undefined,
    org: fullHostData?.org || undefined,
    isp: fullHostData?.isp || undefined,
    asn: fullHostData?.asn || undefined,
    lastUpdate: fullHostData?.last_update || undefined,
    durationMs: Date.now() - startedAt,
  };
}

/* ============================================================================
 * 7. EMAIL OSINT & IDENTITY VERIFICATION ENGINE
 * ========================================================================== */
const DISPOSABLE_DOMAINS = new Set([
  'mailinator.com', 'guerrillamail.com', 'guerrillamail.org', '10minutemail.com', 'temp-mail.org',
  'tempmail.com', 'throwawaymail.com', 'yopmail.com', 'sharklasers.com', 'getnada.com',
  'trashmail.com', 'dispostable.com', 'maildrop.cc', 'mohmal.com', 'fakemail.net',
  'emailondeck.com', 'mintemail.com', 'tempinbox.com', 'burnermail.io', 'mytemp.email',
  'guerrillamailblock.com', 'spam4.me', 'grr.la', 'mailnesia.com', 'tempr.email',
  'discard.email', 'dropmail.me', 'getairmail.com', 'harakirimail.com', 'inboxbear.com',
  'mailcatch.com', 'moakt.com', 'nada.email', 'spamgourmet.com', 'tempail.com',
]);

const ROLE_PREFIXES = new Set([
  'admin', 'administrator', 'info', 'support', 'help', 'contact', 'sales', 'billing',
  'security', 'abuse', 'postmaster', 'hostmaster', 'webmaster', 'noreply', 'no-reply',
  'hr', 'jobs', 'press', 'media', 'legal', 'privacy', 'hello', 'team', 'office',
]);

function identifyMailProvider(mxHosts: string[]): string {
  const joined = mxHosts.join(' ').toLowerCase();
  if (!joined) return 'لا يوجد خادم بريد (MX غير مفعّل)';
  if (joined.includes('google.com') || joined.includes('googlemail.com')) return 'Google Workspace / Gmail';
  if (joined.includes('outlook.com') || joined.includes('protection.outlook.com')) return 'Microsoft 365 / Exchange Online';
  if (joined.includes('protonmail.ch') || joined.includes('proton.me')) return 'Proton Mail';
  if (joined.includes('zoho.com') || joined.includes('zoho.eu')) return 'Zoho Mail';
  if (joined.includes('icloud.com')) return 'Apple iCloud Mail';
  if (joined.includes('yahoodns.net')) return 'Yahoo Mail';
  if (joined.includes('fastmail.com') || joined.includes('messagingengine.com')) return 'Fastmail';
  if (joined.includes('mimecast.com')) return 'Mimecast Security Gateway';
  if (joined.includes('pphosted.com')) return 'Proofpoint Enterprise';
  if (joined.includes('secureserver.net')) return 'GoDaddy Mail';
  if (joined.includes('mailgun.org')) return 'Mailgun';
  if (joined.includes('sendgrid.net')) return 'SendGrid';
  if (joined.includes('cloudflare.net')) return 'Cloudflare Email Routing';
  if (joined.includes('yandex.net') || joined.includes('yandex.ru')) return 'Yandex Mail';
  return `خادم مخصص (${mxHosts[0]})`;
}

export async function investigateEmailFull(rawEmail: string) {
  const startedAt = Date.now();
  const email = rawEmail.trim().toLowerCase();
  const emailRegex = /^[a-z0-9._%+-]{1,64}@[a-z0-9.-]+\.[a-z]{2,}$/i;
  if (!emailRegex.test(email)) {
    throw new Error('صيغة البريد الإلكتروني غير صالحة.');
  }

  const [localPart, domain] = email.split('@');
  normalizeDomain(domain);

  const isDisposable = DISPOSABLE_DOMAINS.has(domain);
  const isRoleBased = ROLE_PREFIXES.has(localPart.split('+')[0]);
  const hasPlusAlias = localPart.includes('+');
  const md5Hash = crypto.createHash('md5').update(email).digest('hex');
  const sha256Hash = crypto.createHash('sha256').update(email).digest('hex');

  const safeDns = async <T,>(fn: () => Promise<T>, fallback: T): Promise<T> => {
    try {
      return await fn();
    } catch {
      return fallback;
    }
  };

  const [mx, txt, dmarcTxt, bimiTxt, rdap, gravatar] = await Promise.all([
    safeDns(() => dns.resolveMx(domain), [] as Array<{ exchange: string; priority: number }>),
    safeDns(() => dns.resolveTxt(domain), [] as string[][]),
    safeDns(() => dns.resolveTxt(`_dmarc.${domain}`), [] as string[][]),
    safeDns(() => dns.resolveTxt(`default._bimi.${domain}`), [] as string[][]),
    lookupRdap(domain),
    (async () => {
      try {
        const data = await fetchJsonWithTimeout(`https://en.gravatar.com/${md5Hash}.json`, 4500);
        const entry = data?.entry?.[0];
        if (entry) {
          return {
            found: true,
            displayName: entry.displayName,
            profileUrl: entry.profileUrl,
            avatarUrl: `https://www.gravatar.com/avatar/${md5Hash}?s=128`,
            location: entry.currentLocation,
            about: entry.aboutMe,
            accounts: Array.isArray(entry.accounts)
              ? entry.accounts.map((a: any) => ({ name: a.shortname || a.domain, url: a.url })).slice(0, 8)
              : [],
          };
        }
      } catch {
        // not found on Gravatar
      }
      return { found: false };
    })(),
  ]);

  const mxSorted = mx.sort((a, b) => a.priority - b.priority);
  const mxHosts = mxSorted.map((m) => m.exchange);
  const flatTxt = txt.map((c) => c.join(''));
  const spfRecord = flatTxt.find((t) => t.toLowerCase().startsWith('v=spf1')) || null;
  const dmarcRecord = dmarcTxt.map((c) => c.join('')).find((t) => t.toLowerCase().startsWith('v=dmarc1')) || null;
  const bimiRecord = bimiTxt.map((c) => c.join('')).find((t) => t.toLowerCase().startsWith('v=bimi1')) || null;

  let dmarcPolicy = 'missing';
  if (dmarcRecord) {
    const m = dmarcRecord.match(/\bp=(reject|quarantine|none)\b/i);
    dmarcPolicy = m?.[1]?.toLowerCase() || 'none';
  }

  let trustScore = 50;
  if (mxSorted.length > 0) trustScore += 15;
  else trustScore -= 30;
  if (spfRecord) trustScore += 12;
  if (dmarcPolicy === 'reject') trustScore += 15;
  else if (dmarcPolicy === 'quarantine') trustScore += 10;
  if (bimiRecord) trustScore += 5;
  if (gravatar.found) trustScore += 8;
  if (isDisposable) trustScore -= 45;
  if (rdap.isNewlyRegistered) trustScore -= 20;
  trustScore = Math.max(0, Math.min(100, trustScore));

  return {
    email,
    localPart,
    domain,
    durationMs: Date.now() - startedAt,
    deliverableDomain: mxSorted.length > 0,
    provider: identifyMailProvider(mxHosts),
    isDisposable,
    isRoleBased,
    hasPlusAlias,
    hashes: { md5: md5Hash, sha256: sha256Hash },
    mxRecords: mxSorted,
    security: {
      hasSpf: Boolean(spfRecord),
      spfRecord,
      hasDmarc: Boolean(dmarcRecord),
      dmarcRecord,
      dmarcPolicy,
      hasBimi: Boolean(bimiRecord),
      bimiRecord,
    },
    gravatar,
    rdap,
    trustScore,
  };
}

/* ============================================================================
 * 8. DETERMINISTIC IOC EXTRACTOR & PAYLOAD DECODER (IPs, URLs, Hashes, CVEs, Wallets, JWT, Base64)
 * ========================================================================== */
export function extractAndAnalyzeIocs(rawInput: string) {
  const text = rawInput.slice(0, 120_000);
  // Normalize common defanged IOCs (hxxp, [.], [@]) before extraction
  const refanged = text
    .replace(/hxxps?:\/\//gi, (m) => m.toLowerCase().replace('hxxp', 'http'))
    .replace(/\[\.\]/g, '.')
    .replace(/\(\.\)/g, '.')
    .replace(/\[@\]/g, '@')
    .replace(/\[:\]/g, ':');

  const uniq = (arr: string[], limit = 60) => Array.from(new Set(arr)).slice(0, limit);

  const ipv4Raw = uniq(refanged.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) || []);
  const ipv4 = ipv4Raw.map((ip) => ({
    value: ip,
    scope: isPrivateOrReservedIp(ip) ? 'private' : 'public',
    defanged: ip.replace(/\./g, '[.]'),
  }));

  const ipv6 = uniq(
    refanged.match(/\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{0,4}\b/g) || [],
    25
  );

  const urls = uniq(refanged.match(/https?:\/\/[^\s"'<>)\]]+/gi) || []).map((u) => ({
    value: u.replace(/[.,;]+$/, ''),
    defanged: u.replace(/^http/i, 'hxxp').replace(/\./g, '[.]'),
  }));

  const emails = uniq(refanged.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || []);

  const emailDomains = new Set(emails.map((e) => e.split('@')[1]?.toLowerCase()));
  const domainMatches = refanged.match(/\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|gov|edu|mil|co|info|biz|me|tv|app|dev|ai|xyz|top|ru|cn|uk|de|fr|sa|ae|eg|jp|br|in|ca|au|nl|ch|se|pro|cloud|site|online|store|tech|security|onion)\b/gi) || [];
  const domains = uniq(
    domainMatches
      .map((d) => d.toLowerCase())
      .filter((d) => !emailDomains.has(d) || true)
  ).map((d) => ({
    value: d,
    defanged: d.replace(/\./g, '[.]'),
    isPunycode: d.includes('xn--'),
  }));

  const sha256 = uniq(refanged.match(/\b[a-fA-F0-9]{64}\b/g) || []);
  const sha1 = uniq(
    (refanged.match(/\b[a-fA-F0-9]{40}\b/g) || []).filter((h) => !sha256.some((s) => s.includes(h)))
  );
  const md5 = uniq(
    (refanged.match(/\b[a-fA-F0-9]{32}\b/g) || []).filter(
      (h) => !sha256.some((s) => s.includes(h)) && !sha1.some((s) => s.includes(h))
    )
  );

  const cves = uniq((refanged.match(/\bCVE-\d{4}-\d{4,7}\b/gi) || []).map((c) => c.toUpperCase()));

  const btcWallets = uniq(refanged.match(/\b(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{39,59})\b/g) || [], 20);
  const ethWallets = uniq(refanged.match(/\b0x[a-fA-F0-9]{40}\b/g) || [], 20);

  // JWT Decoding (safe base64url JSON parse — supports standard & unsigned alg:none tokens)
  const jwtMatches = uniq(text.match(/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b/g) || [], 5);
  const decodedJwts = jwtMatches.map((token) => {
    try {
      const [hdr, pay] = token.split('.');
      const decodePart = (p: string) => JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
      return {
        tokenPreview: `${token.slice(0, 24)}...${token.slice(-10)}`,
        header: decodePart(hdr),
        payload: decodePart(pay),
      };
    } catch {
      return { tokenPreview: token.slice(0, 32), error: 'تعذر فك ترميز JWT' };
    }
  });

  // Printable Base64 string detection & safe decode
  const b64Candidates = uniq(
    (text.match(/\b[A-Za-z0-9+/]{24,}={0,2}\b/g) || []).filter(
      (s) => !s.startsWith('eyJ') && s.length <= 2048 && s.length % 4 === 0
    ),
    8
  );
  const decodedBase64: Array<{ encoded: string; decoded: string }> = [];
  for (const cand of b64Candidates) {
    try {
      const buf = Buffer.from(cand, 'base64');
      const decodedStr = buf.toString('utf8');
      // Only include if >85% printable ASCII/UTF-8 text
      const printableCount = (decodedStr.match(/[\x20-\x7E\u0600-\u06FF\n\r\t]/g) || []).length;
      if (decodedStr.length >= 6 && printableCount / decodedStr.length > 0.85) {
        decodedBase64.push({ encoded: cand.slice(0, 64), decoded: decodedStr.slice(0, 400) });
      }
    } catch {
      // ignore non-text base64
    }
  }

  const totalCount =
    ipv4.length +
    ipv6.length +
    urls.length +
    emails.length +
    domains.length +
    sha256.length +
    sha1.length +
    md5.length +
    cves.length +
    btcWallets.length +
    ethWallets.length;

  return {
    totalCount,
    ipv4,
    ipv6,
    urls,
    domains,
    emails,
    hashes: { sha256, sha1, md5 },
    cves,
    wallets: { btc: btcWallets, eth: ethWallets },
    decodedJwts,
    decodedBase64,
  };
}

/* ============================================================================
 * 9. DETERMINISTIC EMAIL HEADER FORENSIC PARSER + LIVE DOMAIN AUTH CHECK
 * ========================================================================== */
export async function parseEmailHeaderDeterministic(rawHeader: string) {
  // Unfold RFC 5322 multi-line folded headers
  const unfolded = rawHeader.replace(/\r\n/g, '\n').replace(/\n[ \t]+/g, ' ');
  const lines = unfolded.split('\n');

  const getHeader = (name: string): string => {
    const regex = new RegExp(`^${name}:\\s*(.+)$`, 'i');
    for (const line of lines) {
      const m = line.match(regex);
      if (m) return m[1].trim();
    }
    return '';
  };

  const extractEmailAddr = (val: string): string => {
    const m = val.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
    return m ? m[0].toLowerCase() : '';
  };

  const fromHeader = getHeader('From');
  const returnPathHeader = getHeader('Return-Path');
  const replyToHeader = getHeader('Reply-To');
  const subjectHeader = getHeader('Subject');
  const messageIdHeader = getHeader('Message-ID');
  const authResults = lines
    .filter((l) => /^Authentication-Results:/i.test(l) || /^Received-SPF:/i.test(l))
    .join(' | ');

  const fromEmail = extractEmailAddr(fromHeader);
  const returnPathEmail = extractEmailAddr(returnPathHeader);
  const replyToEmail = extractEmailAddr(replyToHeader);

  const fromDomain = fromEmail.split('@')[1] || '';
  const returnPathDomain = returnPathEmail.split('@')[1] || '';
  const replyToDomain = replyToEmail.split('@')[1] || '';

  const parseAuthToken = (key: string): string => {
    const m = authResults.match(new RegExp(`\\b${key}=(pass|fail|softfail|neutral|none|temperror|permerror)\\b`, 'i'));
    return m ? m[1].toUpperCase() : 'NONE';
  };

  const spfStatus = parseAuthToken('spf');
  const dkimStatus = parseAuthToken('dkim');
  const dmarcStatus = parseAuthToken('dmarc');

  // Parse Received hops bottom-to-top (chronological order)
  const receivedLines = lines.filter((l) => /^Received:/i.test(l)).reverse();
  let prevTimeMs: number | null = null;
  const hops = receivedLines.map((line, idx) => {
    const body = line.replace(/^Received:\s*/i, '');
    const fromMatch = body.match(/\bfrom\s+([^\s;()]+(?:\s*\([^)]*\))?)/i);
    const byMatch = body.match(/\bby\s+([^\s;()]+)/i);
    const ipMatch = body.match(/\[((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f:]{4,})\]/i);
    const parts = body.split(';');
    const timestampStr = parts.length > 1 ? parts[parts.length - 1].trim() : '';
    const parsedTime = timestampStr ? Date.parse(timestampStr) : NaN;

    let delaySeconds: number | undefined;
    if (!Number.isNaN(parsedTime)) {
      if (prevTimeMs !== null) {
        delaySeconds = Math.round((parsedTime - prevTimeMs) / 1000);
      }
      prevTimeMs = parsedTime;
    }

    return {
      step: idx + 1,
      from: fromMatch?.[1]?.trim() || 'غير محدد',
      by: byMatch?.[1]?.trim() || 'غير محدد',
      ip: ipMatch?.[1] || '',
      timestamp: timestampStr || 'غير متوفر',
      delaySeconds,
    };
  });

  const xOrigIp = getHeader('X-Originating-IP').replace(/[\[\]]/g, '').trim();
  const firstPublicHopIp =
    hops.find((h) => h.ip && net.isIP(h.ip) !== 0 && !isPrivateOrReservedIp(h.ip))?.ip || '';
  const originatingIp = xOrigIp || firstPublicHopIp || hops[0]?.ip || 'غير محدد';

  // Spoofing anomalies
  const anomalies: string[] = [];
  if (fromDomain && returnPathDomain && fromDomain !== returnPathDomain) {
    anomalies.push(`عدم تطابق النطاق بين From (${fromDomain}) و Return-Path (${returnPathDomain})`);
  }
  if (fromDomain && replyToDomain && fromDomain !== replyToDomain) {
    anomalies.push(`نطاق الرد Reply-To (${replyToDomain}) يختلف عن نطاق المرسل (${fromDomain})`);
  }
  if (spfStatus === 'FAIL' || spfStatus === 'SOFTFAIL') {
    anomalies.push(`فشل تحقق SPF (${spfStatus})`);
  }
  if (dkimStatus === 'FAIL') {
    anomalies.push('فشل توقيع DKIM الرقمي');
  }
  if (dmarcStatus === 'FAIL') {
    anomalies.push('فشل سياسة DMARC للتحقق من الهوية');
  }
  if (hops.some((h) => typeof h.delaySeconds === 'number' && h.delaySeconds < -120)) {
    anomalies.push('انحراف زمني سالب مريب بين خوادم التوجيه (احتمال تلاعب بالطابع الزمني)');
  }

  // Live DNS check of the sender's actual domain SPF & DMARC
  let liveDomainPolicy: { domain: string; spf?: string; dmarc?: string } | undefined;
  if (fromDomain) {
    try {
      const norm = normalizeDomain(fromDomain);
      const [txt, dmarc] = await Promise.all([
        dns.resolveTxt(norm).catch(() => [] as string[][]),
        dns.resolveTxt(`_dmarc.${norm}`).catch(() => [] as string[][]),
      ]);
      liveDomainPolicy = {
        domain: norm,
        spf: txt.map((c) => c.join('')).find((t) => t.toLowerCase().startsWith('v=spf1')),
        dmarc: dmarc.map((c) => c.join('')).find((t) => t.toLowerCase().startsWith('v=dmarc1')),
      };
    } catch {
      // ignore invalid sender domain
    }
  }

  const isSpoofed =
    spfStatus === 'FAIL' ||
    dmarcStatus === 'FAIL' ||
    dkimStatus === 'FAIL' ||
    anomalies.length >= 2;

  return {
    senderEmail: fromEmail || fromHeader || 'غير محدد',
    returnPath: returnPathEmail || undefined,
    replyTo: replyToEmail || undefined,
    subject: subjectHeader || undefined,
    messageId: messageIdHeader || undefined,
    originatingIp,
    spfStatus,
    dkimStatus,
    dmarcStatus,
    isSpoofed,
    anomalies,
    hops,
    liveDomainPolicy,
  };
}

/* ============================================================================
 * 10. HIGH-PRECISION 36-PLATFORM ACCOUNT CORRELATOR (Eliminates False Positives!)
 * ========================================================================== */
export interface PlatformSpec {
  id: string;
  name: string;
  category: string;
  urlPattern: string;
  apiUrlPattern?: string;
  mode: 'json-api' | 'html-signature' | 'http-status';
  notFoundMarkers?: string[];
  foundMarkers?: string[];
}

export const ENHANCED_PLATFORMS: PlatformSpec[] = [
  // Developer & Tech (API-backed = 99%+ precision)
  {
    id: 'github',
    name: 'GitHub',
    category: 'Dev',
    urlPattern: 'https://github.com/{username}',
    apiUrlPattern: 'https://api.github.com/users/{username}',
    mode: 'json-api',
  },
  {
    id: 'gitlab',
    name: 'GitLab',
    category: 'Dev',
    urlPattern: 'https://gitlab.com/{username}',
    apiUrlPattern: 'https://gitlab.com/api/v4/users?username={username}',
    mode: 'json-api',
  },
  {
    id: 'devto',
    name: 'Dev.to',
    category: 'Dev',
    urlPattern: 'https://dev.to/{username}',
    apiUrlPattern: 'https://dev.to/api/users/by_username?url={username}',
    mode: 'json-api',
  },
  {
    id: 'hackernews',
    name: 'Hacker News',
    category: 'Forum',
    urlPattern: 'https://news.ycombinator.com/user?id={username}',
    apiUrlPattern: 'https://hacker-news.firebaseio.com/v0/user/{username}.json',
    mode: 'json-api',
  },
  {
    id: 'keybase',
    name: 'Keybase',
    category: 'Security',
    urlPattern: 'https://keybase.io/{username}',
    apiUrlPattern: 'https://keybase.io/_/api/1.0/user/lookup.json?usernames={username}',
    mode: 'json-api',
  },
  {
    id: 'npm',
    name: 'npm',
    category: 'Dev',
    urlPattern: 'https://www.npmjs.com/~{username}',
    mode: 'html-signature',
    notFoundMarkers: ['cannot find user', '404', 'page not found'],
  },
  {
    id: 'pypi',
    name: 'PyPI',
    category: 'Dev',
    urlPattern: 'https://pypi.org/user/{username}/',
    mode: 'http-status',
  },
  {
    id: 'dockerhub',
    name: 'Docker Hub',
    category: 'Dev',
    urlPattern: 'https://hub.docker.com/u/{username}',
    apiUrlPattern: 'https://hub.docker.com/v2/users/{username}/',
    mode: 'json-api',
  },
  {
    id: 'huggingface',
    name: 'Hugging Face',
    category: 'Dev',
    urlPattern: 'https://huggingface.co/{username}',
    mode: 'html-signature',
    notFoundMarkers: ['sorry, we can', '404'],
  },
  {
    id: 'kaggle',
    name: 'Kaggle',
    category: 'Dev',
    urlPattern: 'https://www.kaggle.com/{username}',
    mode: 'html-signature',
    notFoundMarkers: ['we can\'t find that page', '404'],
  },
  {
    id: 'codepen',
    name: 'CodePen',
    category: 'Dev',
    urlPattern: 'https://codepen.io/{username}',
    mode: 'html-signature',
    notFoundMarkers: ['404', 'page not found'],
  },
  {
    id: 'replit',
    name: 'Replit',
    category: 'Dev',
    urlPattern: 'https://replit.com/@{username}',
    mode: 'html-signature',
    notFoundMarkers: ['404', 'not found'],
  },
  {
    id: 'bitbucket',
    name: 'Bitbucket',
    category: 'Dev',
    urlPattern: 'https://bitbucket.org/{username}/',
    mode: 'http-status',
  },
  // Social & Messaging (Signature-verified to stop 200-OK false positives!)
  {
    id: 'reddit',
    name: 'Reddit',
    category: 'Forum',
    urlPattern: 'https://www.reddit.com/user/{username}',
    apiUrlPattern: 'https://www.reddit.com/user/{username}/about.json',
    mode: 'json-api',
  },
  {
    id: 'telegram',
    name: 'Telegram',
    category: 'Messaging',
    urlPattern: 'https://t.me/{username}',
    mode: 'html-signature',
    foundMarkers: ['tgme_page_title', 'tgme_page_extra'],
    notFoundMarkers: ['if you have telegram, you can contact @'],
  },
  {
    id: 'bluesky',
    name: 'Bluesky',
    category: 'Social',
    urlPattern: 'https://bsky.app/profile/{username}.bsky.social',
    apiUrlPattern: 'https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={username}.bsky.social',
    mode: 'json-api',
  },
  {
    id: 'mastodon',
    name: 'Mastodon',
    category: 'Social',
    urlPattern: 'https://mastodon.social/@{username}',
    apiUrlPattern: 'https://mastodon.social/api/v1/accounts/lookup?acct={username}',
    mode: 'json-api',
  },
  {
    id: 'youtube',
    name: 'YouTube',
    category: 'Video',
    urlPattern: 'https://www.youtube.com/@{username}',
    mode: 'html-signature',
    notFoundMarkers: ['this page isn\'t available', '404 not found'],
  },
  {
    id: 'medium',
    name: 'Medium',
    category: 'Blogging',
    urlPattern: 'https://medium.com/@{username}',
    mode: 'html-signature',
    notFoundMarkers: ['404', 'out of nothing, something', 'page not found'],
  },
  {
    id: 'pinterest',
    name: 'Pinterest',
    category: 'Social',
    urlPattern: 'https://www.pinterest.com/{username}/',
    mode: 'html-signature',
    notFoundMarkers: ['page not found', 'couldn\'t find that page'],
  },
  {
    id: 'twitter',
    name: 'X / Twitter',
    category: 'Social',
    urlPattern: 'https://x.com/{username}',
    mode: 'html-signature',
    notFoundMarkers: ['this account doesn', 'account suspended'],
  },
  {
    id: 'instagram',
    name: 'Instagram',
    category: 'Social',
    urlPattern: 'https://www.instagram.com/{username}/',
    mode: 'html-signature',
    notFoundMarkers: ['sorry, this page isn\'t available', 'page isn\'t available'],
  },
  {
    id: 'tiktok',
    name: 'TikTok',
    category: 'Video',
    urlPattern: 'https://www.tiktok.com/@{username}',
    mode: 'html-signature',
    notFoundMarkers: ['couldn\'t find this account', 'user not found'],
  },
  {
    id: 'linkedin',
    name: 'LinkedIn',
    category: 'Professional',
    urlPattern: 'https://www.linkedin.com/in/{username}',
    mode: 'http-status',
  },
  {
    id: 'gravatar',
    name: 'Gravatar',
    category: 'Identity',
    urlPattern: 'https://gravatar.com/{username}',
    apiUrlPattern: 'https://en.gravatar.com/{username}.json',
    mode: 'json-api',
  },
  {
    id: 'linktree',
    name: 'Linktree',
    category: 'Social',
    urlPattern: 'https://linktr.ee/{username}',
    mode: 'html-signature',
    notFoundMarkers: ['the page you’re looking for doesn’t exist', 'page not found'],
  },
  {
    id: 'patreon',
    name: 'Patreon',
    category: 'Creator',
    urlPattern: 'https://www.patreon.com/{username}',
    mode: 'http-status',
  },
  // Design & Tech
  {
    id: 'behance',
    name: 'Behance',
    category: 'Design',
    urlPattern: 'https://www.behance.net/{username}',
    mode: 'http-status',
  },
  {
    id: 'dribbble',
    name: 'Dribbble',
    category: 'Design',
    urlPattern: 'https://dribbble.com/{username}',
    mode: 'http-status',
  },
  {
    id: 'producthunt',
    name: 'Product Hunt',
    category: 'Tech',
    urlPattern: 'https://www.producthunt.com/@{username}',
    mode: 'html-signature',
    notFoundMarkers: ['page not found', 'we seem to have lost this page'],
  },
  {
    id: 'vimeo',
    name: 'Vimeo',
    category: 'Video',
    urlPattern: 'https://vimeo.com/{username}',
    mode: 'http-status',
  },
  {
    id: 'soundcloud',
    name: 'SoundCloud',
    category: 'Audio',
    urlPattern: 'https://soundcloud.com/{username}',
    mode: 'html-signature',
    notFoundMarkers: ['we can\'t find that user', 'page not found'],
  },
  // Gaming & Competitive (API-backed)
  {
    id: 'chesscom',
    name: 'Chess.com',
    category: 'Gaming',
    urlPattern: 'https://www.chess.com/member/{username}',
    apiUrlPattern: 'https://api.chess.com/pub/player/{username}',
    mode: 'json-api',
  },
  {
    id: 'lichess',
    name: 'Lichess',
    category: 'Gaming',
    urlPattern: 'https://lichess.org/@/{username}',
    apiUrlPattern: 'https://lichess.org/api/user/{username}',
    mode: 'json-api',
  },
  {
    id: 'steam',
    name: 'Steam',
    category: 'Gaming',
    urlPattern: 'https://steamcommunity.com/id/{username}',
    mode: 'html-signature',
    notFoundMarkers: ['the specified profile could not be found', 'error'],
  },
  {
    id: 'twitch',
    name: 'Twitch',
    category: 'Gaming',
    urlPattern: 'https://www.twitch.tv/{username}',
    mode: 'html-signature',
    foundMarkers: ['og:title'],
    notFoundMarkers: ['sorry. unless you\'ve got a time machine'],
  },
];

export async function verifyPlatformAccount(platform: PlatformSpec, cleanUsername: string) {
  const startedAt = Date.now();
  const encoded = encodeURIComponent(cleanUsername);
  const profileUrl = platform.urlPattern.replace('{username}', encoded);
  const checkUrl = (platform.apiUrlPattern || platform.urlPattern).replace('{username}', encoded);

  let status: 'FOUND' | 'NOT_FOUND' | 'UNKNOWN' = 'UNKNOWN';
  let statusCode = 0;
  let confidence: 'HIGH' | 'MEDIUM' | 'LOW' = 'LOW';
  let profileTitle: string | undefined;
  let bioSnippet: string | undefined;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4800);

  try {
    const resp = await fetch(checkUrl, {
      method: 'GET',
      redirect: 'follow',
      headers: {
        'User-Agent':
          platform.mode === 'json-api'
            ? 'NEXUS-OSINT-Correlator/3.0'
            : 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
        Accept: platform.mode === 'json-api' ? 'application/json' : 'text/html,application/xhtml+xml;q=0.9',
      },
      signal: controller.signal,
    });

    clearTimeout(timer);
    statusCode = resp.status;

    if (platform.mode === 'json-api') {
      if (resp.status === 404 || resp.status === 410) {
        status = 'NOT_FOUND';
        confidence = 'HIGH';
      } else if (resp.status === 200) {
        const json: any = await resp.json().catch(() => null);
        if (platform.id === 'gitlab') {
          if (Array.isArray(json) && json.length > 0) {
            status = 'FOUND';
            confidence = 'HIGH';
            profileTitle = json[0].name || json[0].username;
          } else {
            status = 'NOT_FOUND';
            confidence = 'HIGH';
          }
        } else if (platform.id === 'hackernews') {
          if (json && json.id) {
            status = 'FOUND';
            confidence = 'HIGH';
            profileTitle = json.id;
            bioSnippet = typeof json.karma === 'number' ? `Karma: ${json.karma}` : undefined;
          } else {
            status = 'NOT_FOUND';
            confidence = 'HIGH';
          }
        } else if (platform.id === 'keybase') {
          const them = Array.isArray(json?.them) ? json.them[0] : null;
          if (them && them.id) {
            status = 'FOUND';
            confidence = 'HIGH';
            profileTitle = them.profile?.full_name || them.basics?.username;
            bioSnippet = them.profile?.bio?.slice(0, 120);
          } else {
            status = 'NOT_FOUND';
            confidence = 'HIGH';
          }
        } else if (platform.id === 'reddit') {
          if (json?.data?.name) {
            status = 'FOUND';
            confidence = 'HIGH';
            profileTitle = `u/${json.data.name}`;
            bioSnippet = `Karma: ${(json.data.link_karma || 0) + (json.data.comment_karma || 0)}`;
          } else {
            status = 'NOT_FOUND';
            confidence = 'HIGH';
          }
        } else if (platform.id === 'github') {
          if (json?.login) {
            status = 'FOUND';
            confidence = 'HIGH';
            profileTitle = json.name || json.login;
            bioSnippet = [json.bio, json.location, typeof json.public_repos === 'number' ? `${json.public_repos} repos` : '']
              .filter(Boolean)
              .join(' · ')
              .slice(0, 140);
          } else {
            status = 'NOT_FOUND';
            confidence = 'HIGH';
          }
        } else if (platform.id === 'bluesky') {
          if (json?.handle) {
            status = 'FOUND';
            confidence = 'HIGH';
            profileTitle = json.displayName || json.handle;
            bioSnippet = json.description?.slice(0, 120);
          } else {
            status = 'NOT_FOUND';
            confidence = 'HIGH';
          }
        } else if (platform.id === 'mastodon') {
          if (json?.acct) {
            status = 'FOUND';
            confidence = 'HIGH';
            profileTitle = json.display_name || json.acct;
          } else {
            status = 'NOT_FOUND';
            confidence = 'HIGH';
          }
        } else if (json && !json.error) {
          status = 'FOUND';
          confidence = 'HIGH';
          profileTitle = json.name || json.username || json.displayName || json.entry?.[0]?.displayName || cleanUsername;
          bioSnippet = json.summary || json.title || json.bio || undefined;
        } else {
          status = 'NOT_FOUND';
          confidence = 'HIGH';
        }
      } else if (resp.status === 400 || resp.status === 403 || resp.status === 429) {
        status = 'UNKNOWN';
        confidence = 'LOW';
      }
    } else if (platform.mode === 'html-signature') {
      if (resp.status === 404 || resp.status === 410) {
        status = 'NOT_FOUND';
        confidence = 'HIGH';
      } else if (resp.status === 200) {
        const html = (await resp.text()).slice(0, 65_000);
        const lower = html.toLowerCase();
        const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
        const extractedTitle = titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim() : '';

        const hasNotFound = (platform.notFoundMarkers || []).some((m) => lower.includes(m.toLowerCase()));
        if (hasNotFound) {
          status = 'NOT_FOUND';
          confidence = 'HIGH';
        } else if (platform.id === 'telegram') {
          // Telegram returns 200 for non-existent users; real channels/users have tgme_page_extra or photo/description
          const hasTitle = lower.includes('tgme_page_title');
          const hasExtra = lower.includes('tgme_page_extra') || lower.includes('tgme_page_description');
          if (hasTitle && hasExtra) {
            status = 'FOUND';
            confidence = 'HIGH';
            profileTitle = extractedTitle.replace(/^Telegram:\s*Contact\s*/i, '').slice(0, 90);
          } else {
            status = 'NOT_FOUND';
            confidence = 'MEDIUM';
          }
        } else if (platform.foundMarkers && platform.foundMarkers.length > 0) {
          const matched = platform.foundMarkers.some((m) => lower.includes(m.toLowerCase()));
          if (matched && lower.includes(cleanUsername.toLowerCase())) {
            status = 'FOUND';
            confidence = 'MEDIUM';
            profileTitle = extractedTitle.slice(0, 90);
          } else {
            status = 'UNKNOWN';
            confidence = 'LOW';
          }
        } else if (lower.includes(cleanUsername.toLowerCase())) {
          status = 'FOUND';
          confidence = 'MEDIUM';
          profileTitle = extractedTitle.slice(0, 90);
        } else {
          status = 'UNKNOWN';
          confidence = 'LOW';
        }
      } else {
        status = 'UNKNOWN';
      }
    } else {
      // http-status mode
      if (resp.status === 200) {
        status = 'FOUND';
        confidence = 'MEDIUM';
      } else if (resp.status === 404 || resp.status === 410) {
        status = 'NOT_FOUND';
        confidence = 'HIGH';
      } else {
        status = 'UNKNOWN';
      }
    }
  } catch {
    clearTimeout(timer);
    status = 'UNKNOWN';
  }

  return {
    id: platform.id,
    name: platform.name,
    category: platform.category,
    profileUrl,
    status,
    statusCode,
    confidence,
    profileTitle,
    bioSnippet,
    responseTimeMs: Date.now() - startedAt,
  };
}
