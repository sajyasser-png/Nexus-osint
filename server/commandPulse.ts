import net from 'net';
import {
  investigateDomainFull,
  investigateEmailFull,
  investigateIpFull,
  isPrivateOrReservedIp,
  normalizeDomain,
} from './osintIntel';
import {
  fingerprintWebSurface,
  investigateCryptoWallet,
  investigateCveIntel,
  queryWaybackHistory,
  scanTyposquattingDomains,
} from './advancedOsint';

async function fetchJsonWithTimeout(url: string, timeoutMs = 7500): Promise<any> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      signal: controller.signal,
      headers: {
        'User-Agent': 'NEXUS-OSINT-Command/3.0',
        Accept: 'application/json, text/plain, */*',
      },
    });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    return await resp.json();
  } finally {
    clearTimeout(timer);
  }
}

async function fetchTextWithTimeout(url: string, timeoutMs = 7500): Promise<string> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      signal: controller.signal,
      headers: {
        'User-Agent': 'NEXUS-OSINT-Command/3.0',
        Accept: 'application/rss+xml, application/xml, text/xml, */*',
      },
    });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    return await resp.text();
  } finally {
    clearTimeout(timer);
  }
}

function decodeXmlEntities(str: string): string {
  return str
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function parseCisaRssAdvisories(xml: string) {
  const items: Array<{
    title: string;
    link: string;
    pubDate: string;
    category: string;
    summary: string;
  }> = [];
  const itemRegex = /<item>([\s\S]*?)<\/item>/gi;
  let match: RegExpExecArray | null;
  while ((match = itemRegex.exec(xml)) !== null && items.length < 14) {
    const block = match[1];
    const title = decodeXmlEntities(block.match(/<title>([\s\S]*?)<\/title>/i)?.[1] || '');
    const link = decodeXmlEntities(block.match(/<link>([\s\S]*?)<\/link>/i)?.[1] || '');
    const pubDate = decodeXmlEntities(block.match(/<pubDate>([\s\S]*?)<\/pubDate>/i)?.[1] || '');
    const category = decodeXmlEntities(block.match(/<category>([\s\S]*?)<\/category>/i)?.[1] || 'Advisory');
    const description = decodeXmlEntities(block.match(/<description>([\s\S]*?)<\/description>/i)?.[1] || '');
    if (title && /^https?:\/\//i.test(link)) {
      items.push({
        title,
        link,
        pubDate,
        category,
        summary: description.slice(0, 220),
      });
    }
  }
  return items;
}

/* ============================================================================
 * 1. LIVE GLOBAL THREAT & INFRASTRUCTURE PULSE AGGREGATOR
 * ========================================================================== */
let pulseCache: { fetchedAtMs: number; payload: any } | null = null;
const PULSE_CACHE_TTL_MS = 4 * 60 * 1000;

export async function fetchLiveThreatPulse(forceRefresh = false) {
  if (!forceRefresh && pulseCache && Date.now() - pulseCache.fetchedAtMs < PULSE_CACHE_TTL_MS) {
    return { ...pulseCache.payload, fromCache: true };
  }

  const startedAt = Date.now();
  const now = new Date();
  const sevenDaysAgo = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
  const nvdUrl = `https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=${sevenDaysAgo
    .toISOString()
    .slice(0, 19)}.000&pubEndDate=${now.toISOString().slice(0, 19)}.000&resultsPerPage=16`;

  const [kevRaw, cisaXml, feodoRaw, nvdRaw, cfStatus, ghStatus, oaStatus] = await Promise.all([
    fetchJsonWithTimeout('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', 8500).catch(
      () => null
    ),
    fetchTextWithTimeout('https://www.cisa.gov/cybersecurity-advisories/all.xml', 7500).catch(() => ''),
    fetchJsonWithTimeout('https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json', 7000).catch(() => []),
    fetchJsonWithTimeout(nvdUrl, 8500).catch(() => null),
    fetchJsonWithTimeout('https://www.cloudflarestatus.com/api/v2/summary.json', 6000).catch(() => null),
    fetchJsonWithTimeout('https://www.githubstatus.com/api/v2/summary.json', 6000).catch(() => null),
    fetchJsonWithTimeout('https://status.openai.com/api/v2/summary.json', 6000).catch(() => null),
  ]);

  // 1. CISA KEV newest entries
  const allKev: any[] = Array.isArray(kevRaw?.vulnerabilities) ? kevRaw.vulnerabilities : [];
  const sortedKev = [...allKev].sort((a, b) => String(b?.dateAdded || '').localeCompare(String(a?.dateAdded || '')));
  const kevItems = sortedKev.slice(0, 15).map((v) => ({
    cveId: String(v?.cveID || ''),
    vendorProject: String(v?.vendorProject || ''),
    product: String(v?.product || ''),
    vulnerabilityName: String(v?.vulnerabilityName || ''),
    dateAdded: String(v?.dateAdded || ''),
    dueDate: String(v?.dueDate || ''),
    requiredAction: String(v?.requiredAction || ''),
    ransomwareUse: String(v?.knownRansomwareCampaignUse || 'Unknown'),
  }));
  const kevRansomwareCount = allKev.filter((v) => String(v?.knownRansomwareCampaignUse || '').toLowerCase() === 'known').length;

  // 2. CISA Official Advisories RSS
  const advisories = parseCisaRssAdvisories(cisaXml);

  // 3. Feodo Tracker Active Botnet C2s
  const botnetC2s = (Array.isArray(feodoRaw) ? feodoRaw : []).slice(0, 20).map((row: any) => ({
    ip: String(row?.ip_address || ''),
    port: Number(row?.port || 0),
    status: String(row?.status || 'online'),
    malware: String(row?.malware || 'Botnet C2'),
    firstSeen: String(row?.first_seen || ''),
    lastOnline: String(row?.last_online || ''),
    asNumber: row?.as_number ? `AS${row.as_number}` : '',
    asName: String(row?.as_name || ''),
    country: String(row?.country || ''),
  })).filter((r) => Boolean(r.ip));

  // 4. Recent NIST NVD CVEs + FIRST EPSS batch enrichment
  const nvdList: any[] = Array.isArray(nvdRaw?.vulnerabilities) ? nvdRaw.vulnerabilities : [];
  const parsedNvd = nvdList
    .map((entry: any) => {
      const cve = entry?.cve;
      const cveId = String(cve?.id || '').toUpperCase();
      const descs: any[] = Array.isArray(cve?.descriptions) ? cve.descriptions : [];
      const desc = descs.find((d) => d.lang === 'en')?.value || descs[0]?.value || '';
      const m31 = cve?.metrics?.cvssMetricV31?.[0]?.cvssData;
      const m30 = cve?.metrics?.cvssMetricV30?.[0]?.cvssData;
      const m2 = cve?.metrics?.cvssMetricV2?.[0]?.cvssData;
      const cvss = m31 || m30 || m2;
      const score = typeof cvss?.baseScore === 'number' ? cvss.baseScore : undefined;
      const rawSev = String(cvss?.baseSeverity || '').toUpperCase();
      const severity =
        rawSev === 'CRITICAL' || (score !== undefined && score >= 9)
          ? 'CRITICAL'
          : rawSev === 'HIGH' || (score !== undefined && score >= 7)
          ? 'HIGH'
          : rawSev === 'MEDIUM' || (score !== undefined && score >= 4)
          ? 'MEDIUM'
          : rawSev === 'LOW' || (score !== undefined && score > 0)
          ? 'LOW'
          : 'UNKNOWN';
      return {
        cveId,
        published: String(cve?.published || ''),
        description: String(desc).slice(0, 260),
        cvssScore: score,
        cvssSeverity: severity,
        epssProbability: undefined as number | undefined,
      };
    })
    .filter((c) => Boolean(c.cveId));

  if (parsedNvd.length > 0) {
    try {
      const epssData = await fetchJsonWithTimeout(
        `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(parsedNvd.map((c) => c.cveId).join(','))}`,
        5000
      );
      const epssById = new Map<string, number>();
      for (const row of epssData?.data || []) {
        if (row?.cve) {
          epssById.set(String(row.cve).toUpperCase(), Math.round(Number(row.epss || 0) * 10000) / 100);
        }
      }
      for (const item of parsedNvd) {
        if (epssById.has(item.cveId)) {
          item.epssProbability = epssById.get(item.cveId);
        }
      }
    } catch {
      // ignore EPSS outage
    }
  }
  parsedNvd.sort((a, b) => (b.cvssScore ?? -1) - (a.cvssScore ?? -1));

  // 5. Global Cloud & Infrastructure Status Radar
  const normalizeStatus = (name: string, fallbackUrl: string, raw: any) => {
    if (!raw?.status) {
      return {
        provider: name,
        indicator: 'unknown',
        description: 'Status unreachable',
        url: fallbackUrl,
        activeIncidents: [] as Array<{ name: string; impact: string; status: string; updatedAt: string }>,
        updatedAt: now.toISOString(),
      };
    }
    return {
      provider: name,
      indicator: String(raw.status.indicator || 'none'),
      description: String(raw.status.description || 'All Systems Operational'),
      url: String(raw.page?.url || fallbackUrl),
      activeIncidents: (Array.isArray(raw.incidents) ? raw.incidents : []).slice(0, 4).map((inc: any) => ({
        name: String(inc?.name || ''),
        impact: String(inc?.impact || 'minor'),
        status: String(inc?.status || 'investigating'),
        updatedAt: String(inc?.updated_at || ''),
      })),
      updatedAt: String(raw.page?.updated_at || now.toISOString()),
    };
  };

  const cloudStatus = [
    normalizeStatus('Cloudflare', 'https://www.cloudflarestatus.com', cfStatus),
    normalizeStatus('GitHub', 'https://www.githubstatus.com', ghStatus),
    normalizeStatus('OpenAI', 'https://status.openai.com', oaStatus),
  ];

  const activeCloudIncidents = cloudStatus.reduce((acc, s) => acc + s.activeIncidents.length, 0);

  const payload = {
    success: true,
    fetchedAt: now.toISOString(),
    durationMs: Date.now() - startedAt,
    fromCache: false,
    summary: {
      kevCatalogTotal: allKev.length,
      kevRansomwareTotal: kevRansomwareCount,
      advisoriesCount: advisories.length,
      activeBotnetC2Count: botnetC2s.length,
      recentCvesCount: parsedNvd.length,
      activeCloudIncidents,
    },
    kevItems,
    advisories,
    recentCves: parsedNvd.slice(0, 12),
    botnetC2s,
    cloudStatus,
  };

  pulseCache = { fetchedAtMs: Date.now(), payload };
  return payload;
}

/* ============================================================================
 * 2. UNIFIED 360° SMART AUTO-PIVOT INVESTIGATOR
 * ========================================================================== */
function refangTarget(input: string): string {
  return input
    .trim()
    .replace(/hxxps?:\/\//gi, (m) => (m.toLowerCase().startsWith('hxxps') ? 'https://' : 'http://'))
    .replace(/\[\.\]/g, '.')
    .replace(/\(\.\)/g, '.')
    .replace(/\[@\]/g, '@')
    .replace(/\(@\)/g, '@');
}

export type AutoTargetType = 'cve' | 'crypto' | 'email' | 'ip' | 'url' | 'domain';

export function classifyAutoTarget(raw: string): { type: AutoTargetType; normalized: string } {
  const cleaned = refangTarget(raw);
  if (/^CVE-\d{4}-\d{4,7}$/i.test(cleaned)) {
    return { type: 'cve', normalized: cleaned.toUpperCase() };
  }
  if (/^0x[a-fA-F0-9]{40}$/.test(cleaned) || /^(?:bc1[ac-hj-np-z02-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(cleaned)) {
    return { type: 'crypto', normalized: cleaned };
  }
  if (/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(cleaned)) {
    return { type: 'email', normalized: cleaned.toLowerCase() };
  }
  if (net.isIP(cleaned) !== 0) {
    return { type: 'ip', normalized: cleaned };
  }
  if (/^https?:\/\//i.test(cleaned)) {
    return { type: 'url', normalized: cleaned };
  }
  return { type: 'domain', normalized: normalizeDomain(cleaned) };
}

export async function runAutoInvestigate360(rawTarget: string) {
  const startedAt = Date.now();
  const { type, normalized } = classifyAutoTarget(rawTarget);

  if (type === 'ip' && isPrivateOrReservedIp(normalized)) {
    throw new Error('العنوان المطلوب ينتمي لشبكة خاصة أو محلية محظورة.');
  }

  let riskScore = 10;
  const signalsAr: string[] = [];
  const signalsEn: string[] = [];
  const enginesRun: string[] = [];
  const findings: Record<string, any> = {};
  const graphNodes: Array<{ id: string; label: string; type: string; riskLevel: 'LOW' | 'MEDIUM' | 'HIGH'; notes?: string }> = [];
  const graphEdges: Array<{ id: string; source: string; target: string; relation: string }> = [];
  const ts = Date.now();

  if (type === 'domain' || type === 'url') {
    const targetUrl = type === 'url' ? normalized : `https://${normalized}`;
    let host = normalized;
    if (type === 'url') {
      const parsed = new URL(normalized);
      host = parsed.hostname.toLowerCase();
    }

    const [domainRes, surfaceRes, typoRes, wbRes] = await Promise.allSettled([
      investigateDomainFull(host),
      fingerprintWebSurface(targetUrl),
      scanTyposquattingDomains(host),
      queryWaybackHistory(host),
    ]);

    const rootId = `auto_dom_${host}_${ts}`;
    graphNodes.push({ id: rootId, label: host, type: 'DOMAIN', riskLevel: 'LOW', notes: '360° Auto-Pivot Root' });

    if (domainRes.status === 'fulfilled') {
      enginesRun.push('Domain Recon (DNS + SSL + RDAP + CT Subdomains)');
      const d = domainRes.value;
      findings.domainRecon = {
        domain: d.domain,
        aRecords: d.dns.A,
        mxCount: d.dns.MX.length,
        nsRecords: d.dns.NS,
        dmarcPolicy: d.emailSecurity.dmarcPolicy,
        hasSpf: d.emailSecurity.hasSpf,
        sslAvailable: d.ssl.available,
        sslIssuer: d.ssl.issuerOrg || d.ssl.issuerCN,
        sslDaysRemaining: d.ssl.daysRemaining,
        sslExpired: d.ssl.isExpired,
        registrar: d.rdap.registrar,
        domainAgeDays: d.rdap.domainAgeDays,
        isNewlyRegistered: d.rdap.isNewlyRegistered,
        subdomainsCount: d.subdomains.count,
        sampleSubdomains: d.subdomains.subdomains.slice(0, 12),
        securityGrade: d.web.securityAudit?.grade,
      };

      if (d.rdap.isNewlyRegistered) {
        riskScore += 30;
        signalsAr.push(`نطاق مسجّل حديثاً (عمر ${d.rdap.domainAgeDays} يوماً) — مؤشر شائع لحملات التصيّد`);
        signalsEn.push(`Newly registered domain (${d.rdap.domainAgeDays} days old) — elevated phishing indicator`);
      }
      if (!d.ssl.available || d.ssl.isExpired) {
        riskScore += 20;
        signalsAr.push('شهادة SSL/TLS غير متوفرة أو منتهية الصلاحية');
        signalsEn.push('SSL/TLS certificate missing or expired');
      }
      if (d.emailSecurity.dmarcPolicy === 'missing' || d.emailSecurity.dmarcPolicy === 'none') {
        riskScore += 15;
        signalsAr.push(`سياسة DMARC غير صارمة (${d.emailSecurity.dmarcPolicy}) مما يسهّل انتحال البريد`);
        signalsEn.push(`Weak/missing DMARC policy (${d.emailSecurity.dmarcPolicy}) allows email spoofing`);
      }

      d.dns.A.slice(0, 3).forEach((ip, idx) => {
        const ipId = `auto_ip_${idx}_${ip}_${ts}`;
        graphNodes.push({ id: ipId, label: ip, type: 'IP', riskLevel: 'LOW' });
        graphEdges.push({ id: `e_${rootId}_${ipId}`, source: rootId, target: ipId, relation: 'DNS A' });
      });
    }

    if (surfaceRes.status === 'fulfilled') {
      enginesRun.push('Deep Surface Fingerprint (Shodan Favicon + WAF + Pivot IDs)');
      const s = surfaceRes.value;
      findings.surface = {
        resolvedIp: s.resolvedIp,
        status: s.status,
        server: s.server,
        shodanFaviconQuery: s.favicon?.shodanQuery || null,
        wafAndCdn: s.wafAndCdn,
        frameworks: s.frameworks,
        pivotIds: s.pivotIds,
        cookiesCount: s.cookieAudit.length,
        insecureCookiesCount: s.cookieAudit.filter((c) => !c.httpOnly || !c.secure).length,
        thirdPartyDomainsCount: s.thirdPartyDomains.length,
        hasRobotsTxt: Boolean(s.robots?.found),
        hasSecurityTxt: Boolean(s.securityTxt?.found),
      };
      if (s.favicon?.shodanQuery) {
        signalsAr.push(`بصمة Shodan Favicon جاهزة للربط: ${s.favicon.shodanQuery}`);
        signalsEn.push(`Shodan Favicon pivot computed: ${s.favicon.shodanQuery}`);
      }
      const pivots = [...s.pivotIds.ga4Ids, ...s.pivotIds.gtmIds, ...s.pivotIds.uaIds];
      pivots.slice(0, 3).forEach((pid, idx) => {
        const pId = `auto_piv_${idx}_${ts}`;
        graphNodes.push({ id: pId, label: pid, type: 'HANDLE', riskLevel: 'MEDIUM', notes: 'Analytics Pivot ID' });
        graphEdges.push({ id: `e_${rootId}_${pId}`, source: rootId, target: pId, relation: 'Owner Pivot' });
      });
    }

    if (typoRes.status === 'fulfilled') {
      enginesRun.push('Live Typosquatting & Lookalike Hunter');
      const t = typoRes.value;
      findings.typosquatting = {
        totalChecked: t.totalGenerated,
        activeCount: t.activeCount,
        criticalCount: t.criticalCount,
        mxReadyCount: t.mxReadyCount,
        topLookalikes: t.results.filter((r) => r.registered).slice(0, 8),
      };
      if (t.criticalCount > 0) {
        riskScore += 18;
        signalsAr.push(`رُصد ${t.criticalCount} نطاقاً منتحلاً حرجاً نشطاً (A + MX) يستهدف العلامة`);
        signalsEn.push(`Detected ${t.criticalCount} critical active lookalike domains (A + MX)`);
      }
      t.results
        .filter((r) => r.riskLevel === 'CRITICAL')
        .slice(0, 4)
        .forEach((lk, idx) => {
          const lkId = `auto_lk_${idx}_${ts}`;
          graphNodes.push({ id: lkId, label: lk.domain, type: 'DOMAIN', riskLevel: 'HIGH', notes: lk.technique });
          graphEdges.push({ id: `e_${rootId}_${lkId}`, source: rootId, target: lkId, relation: 'Critical Lookalike' });
        });
    }

    if (wbRes.status === 'fulfilled') {
      enginesRun.push('Wayback Machine Historical Archive');
      const w = wbRes.value;
      findings.wayback = {
        firstSeen: w.firstSeen,
        lastSeen: w.lastSeen,
        totalSnapshotsSampled: w.totalSnapshotsSampled,
        interestingUrlsCount: w.interestingUrls.length,
      };
      if (w.firstSeen) {
        signalsAr.push(`التاريخ الأرشيفي في Wayback Machine: من ${w.firstSeen} حتى ${w.lastSeen || 'اليوم'}`);
        signalsEn.push(`Wayback Machine archive span: ${w.firstSeen} to ${w.lastSeen || 'present'}`);
      }
    }
  } else if (type === 'ip') {
    enginesRun.push('IP Threat Intel (GeoIP + ASN + PTR + RDAP + DNSBL)');
    const ipData = await investigateIpFull(normalized);
    findings.ipIntel = ipData;
    riskScore = ipData.riskScore;
    if (ipData.listedCount > 0) {
      signalsAr.push(`العنوان مُدرج في ${ipData.listedCount} قائمة سوداء (DNSBL)`);
      signalsEn.push(`IP is listed on ${ipData.listedCount} DNSBL blacklist(s)`);
    } else {
      signalsAr.push('سجل نظيف في قوائم DNSBL المفحوصة');
      signalsEn.push('Clean across checked DNSBL blacklists');
    }
    if (ipData.geo?.org || ipData.geo?.asn) {
      signalsAr.push(`الشبكة: ${ipData.geo.asn || ''} ${ipData.geo.org || ''} (${ipData.geo.country || '--'})`);
      signalsEn.push(`Network: ${ipData.geo.asn || ''} ${ipData.geo.org || ''} (${ipData.geo.country || '--'})`);
    }

    const rootId = `auto_ip_${normalized}_${ts}`;
    const ipRisk: 'LOW' | 'MEDIUM' | 'HIGH' =
      ipData.riskLevel === 'HIGH' || ipData.riskLevel === 'CRITICAL'
        ? 'HIGH'
        : ipData.riskLevel === 'MEDIUM'
        ? 'MEDIUM'
        : 'LOW';
    graphNodes.push({ id: rootId, label: normalized, type: 'IP', riskLevel: ipRisk });
    ipData.reverseDns.slice(0, 3).forEach((ptr, idx) => {
      const pId = `auto_ptr_${idx}_${ts}`;
      graphNodes.push({ id: pId, label: ptr, type: 'DOMAIN', riskLevel: 'LOW' });
      graphEdges.push({ id: `e_${rootId}_${pId}`, source: rootId, target: pId, relation: 'PTR Reverse DNS' });
    });
  } else if (type === 'email') {
    const domain = normalized.split('@')[1];
    const [emRes, domRes] = await Promise.allSettled([
      investigateEmailFull(normalized),
      investigateDomainFull(domain),
    ]);

    const rootId = `auto_em_${normalized}_${ts}`;
    graphNodes.push({ id: rootId, label: normalized, type: 'EMAIL', riskLevel: 'LOW' });

    if (emRes.status === 'fulfilled') {
      enginesRun.push('Email OSINT (MX + SPF/DMARC/BIMI + Disposable + Gravatar)');
      const em = emRes.value;
      findings.emailIntel = em;
      riskScore = Math.max(5, 100 - em.trustScore);
      if (em.isDisposable) {
        signalsAr.push('تحذير: نطاق بريد مؤقت/وهمي (Disposable Burner Email)');
        signalsEn.push('Warning: Disposable / burner email domain detected');
      }
      if (em.gravatar.found) {
        signalsAr.push(`تم ربط ملف Gravatar عام: ${em.gravatar.displayName || 'موجود'}`);
        signalsEn.push(`Public Gravatar profile correlated: ${em.gravatar.displayName || 'Found'}`);
      }
      signalsAr.push(`مزود البريد: ${em.provider} · سياسة DMARC: ${em.security.dmarcPolicy}`);
      signalsEn.push(`Mail provider: ${em.provider} · DMARC policy: ${em.security.dmarcPolicy}`);
    }

    if (domRes.status === 'fulfilled') {
      enginesRun.push('Email Domain Infrastructure (DNS + SSL + RDAP)');
      findings.domainRecon = {
        domain: domRes.value.domain,
        registrar: domRes.value.rdap.registrar,
        domainAgeDays: domRes.value.rdap.domainAgeDays,
        sslIssuer: domRes.value.ssl.issuerOrg || domRes.value.ssl.issuerCN,
        subdomainsCount: domRes.value.subdomains.count,
      };
      const domId = `auto_emdom_${domain}_${ts}`;
      graphNodes.push({ id: domId, label: domain, type: 'DOMAIN', riskLevel: 'LOW' });
      graphEdges.push({ id: `e_${rootId}_${domId}`, source: rootId, target: domId, relation: 'Email Domain' });
    }
  } else if (type === 'cve') {
    enginesRun.push('CVE Correlator (NIST NVD v2 + MITRE + FIRST EPSS + CISA KEV)');
    const cveData = await investigateCveIntel(normalized);
    findings.cveIntel = cveData;
    const item = cveData.items[0];
    if (item) {
      riskScore = item.inCisaKev
        ? 95
        : item.cvssScore !== undefined
        ? Math.round(item.cvssScore * 9)
        : 45;
      if (item.inCisaKev) {
        signalsAr.push(`مدرجة في CISA KEV (مستغلّة فعلياً الآن) · الفدية: ${item.kevDetails?.ransomwareUse}`);
        signalsEn.push(`Listed in CISA KEV (Actively Exploited) · Ransomware: ${item.kevDetails?.ransomwareUse}`);
      }
      if (item.epssProbability !== undefined) {
        signalsAr.push(`احتمالية الاستغلال (FIRST EPSS): ${item.epssProbability}%`);
        signalsEn.push(`FIRST EPSS Exploit Probability: ${item.epssProbability}%`);
      }
      const rootId = `auto_cve_${item.cveId}_${ts}`;
      graphNodes.push({
        id: rootId,
        label: item.cveId,
        type: 'TARGET',
        riskLevel: item.inCisaKev || (item.cvssScore ?? 0) >= 8 ? 'HIGH' : 'MEDIUM',
        notes: `CVSS ${item.cvssScore ?? '--'} | EPSS ${item.epssProbability ?? '--'}%`,
      });
    }
  } else if (type === 'crypto') {
    enginesRun.push('On-Chain Blockchain Wallet Forensics (BTC Mempool / ETH RPC)');
    const wData = await investigateCryptoWallet(normalized);
    findings.cryptoIntel = wData;
    riskScore = wData.txCount > 1000 ? 45 : 20;
    signalsAr.push(
      `شبكة ${wData.network} (${wData.addressType}) · الرصيد: ${wData.balance} ${wData.unit} · المعاملات: ${wData.txCount.toLocaleString()}`
    );
    signalsEn.push(
      `${wData.network} (${wData.addressType}) · Balance: ${wData.balance} ${wData.unit} · Tx Count: ${wData.txCount.toLocaleString()}`
    );
    if (wData.isContract) {
      signalsAr.push(`العنوان عبارة عن عقد ذكي (Smart Contract — ${wData.bytecodeBytes ?? 0} بايت)`);
      signalsEn.push(`Address is a Smart Contract (${wData.bytecodeBytes ?? 0} bytes bytecode)`);
    }
    const rootId = `auto_wal_${normalized.slice(0, 12)}_${ts}`;
    graphNodes.push({
      id: rootId,
      label: `${wData.network}: ${normalized.slice(0, 14)}...`,
      type: 'WALLET',
      riskLevel: 'MEDIUM',
      notes: `${wData.balance} ${wData.unit} | ${wData.txCount} tx`,
    });
  }

  riskScore = Math.max(0, Math.min(100, Math.round(riskScore)));
  const riskLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' =
    riskScore >= 80 ? 'CRITICAL' : riskScore >= 55 ? 'HIGH' : riskScore >= 30 ? 'MEDIUM' : 'LOW';

  return {
    success: true,
    target: normalized,
    targetType: type,
    durationMs: Date.now() - startedAt,
    riskScore,
    riskLevel,
    enginesRun,
    signalsAr,
    signalsEn,
    findings,
    graphEntities: { nodes: graphNodes, edges: graphEdges },
  };
}
