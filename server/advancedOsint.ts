import dns from 'dns/promises';
import crypto from 'crypto';
import { assertSafePublicUrl } from './osintTools';
import { normalizeDomain } from './osintIntel';

/* ============================================================================
 * SHARED HELPERS
 * ========================================================================== */
async function fetchJsonSafe(url: string, timeoutMs = 7000, init?: RequestInit): Promise<any> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      ...init,
      headers: {
        'User-Agent': 'NEXUS-OSINT-Intel/4.0',
        Accept: 'application/json',
        ...(init?.headers || {}),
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

async function fetchTextSafe(url: string, timeoutMs = 6000): Promise<{ status: number; text: string; headers: Record<string, string> }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      method: 'GET',
      redirect: 'follow',
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; NEXUS-OSINT-Intel/4.0)' },
      signal: controller.signal,
    });
    clearTimeout(timer);
    const headers: Record<string, string> = {};
    resp.headers.forEach((v, k) => {
      headers[k.toLowerCase()] = v;
    });
    const text = (await resp.text()).slice(0, 120_000);
    return { status: resp.status, text, headers };
  } catch (err) {
    clearTimeout(timer);
    throw err;
  }
}

async function runWithConcurrency<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let idx = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (idx < items.length) {
      const current = idx++;
      results[current] = await fn(items[current]);
    }
  });
  await Promise.all(workers);
  return results;
}

/* ============================================================================
 * 1. LIVE TYPOSQUATTING, LOOKALIKE & BRAND SPOOFING HUNTER
 * ========================================================================== */
export interface TyposquatCandidateResult {
  domain: string;
  technique: string;
  techniqueAr: string;
  registered: boolean;
  aRecords: string[];
  mxRecords: string[];
  nsRecords: string[];
  riskLevel: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'NONE';
  riskReasonAr?: string;
}

function generateLookalikeCandidates(domain: string): Array<{ domain: string; technique: string; techniqueAr: string }> {
  const parts = domain.split('.');
  if (parts.length < 2) return [];
  const tld = parts.slice(1).join('.');
  const sld = parts[0];
  if (sld.length < 2 || sld.length > 40) return [];

  const seen = new Set<string>([domain]);
  const out: Array<{ domain: string; technique: string; techniqueAr: string }> = [];

  const push = (candidate: string, technique: string, techniqueAr: string) => {
    const clean = candidate.toLowerCase().replace(/^-+|-+$/g, '').replace(/--+/g, '-');
    if (
      clean &&
      clean !== domain &&
      !seen.has(clean) &&
      /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9-]{2,})+$/.test(clean)
    ) {
      seen.add(clean);
      out.push({ domain: clean, technique, techniqueAr });
    }
  };

  // 1. High-abuse TLD swaps
  const altTlds = ['com', 'net', 'org', 'co', 'io', 'app', 'xyz', 'top', 'online', 'site', 'info'];
  for (const alt of altTlds) {
    if (alt !== tld) {
      push(`${sld}.${alt}`, 'TLD Swap', 'استبدال الامتداد (TLD)');
    }
  }

  // 2. Phishing brand keyword combos
  const prefixes = ['login-', 'secure-', 'verify-', 'auth-', 'my-'];
  const suffixes = ['-login', '-secure', '-support', '-verify', '-app'];
  for (const pre of prefixes.slice(0, 3)) {
    push(`${pre}${sld}.${tld}`, 'Phishing Prefix', 'بادئة تصيّد');
  }
  for (const suf of suffixes.slice(0, 3)) {
    push(`${sld}${suf}.${tld}`, 'Phishing Suffix', 'لاحقة تصيّد');
  }

  // 3. Homoglyphs (visual spoofing)
  const homoglyphMap: Array<[RegExp, string]> = [
    [/o/, '0'],
    [/l/, '1'],
    [/i/, 'l'],
    [/m/, 'rn'],
    [/rn/, 'm'],
    [/w/, 'vv'],
    [/a/, 'e'],
    [/e/, 'a'],
  ];
  for (const [rx, rep] of homoglyphMap) {
    if (rx.test(sld)) {
      push(`${sld.replace(rx, rep)}.${tld}`, 'Homoglyph', 'تمويه بصري (Homoglyph)');
    }
  }

  // 4. Character omission (missing keystroke)
  if (sld.length >= 4) {
    for (let i = 1; i < Math.min(sld.length, 5); i++) {
      push(`${sld.slice(0, i)}${sld.slice(i + 1)}.${tld}`, 'Omission', 'حذف حرف');
    }
  }

  // 5. Adjacent transposition (swapped keystrokes)
  if (sld.length >= 4) {
    for (let i = 0; i < Math.min(sld.length - 1, 4); i++) {
      if (sld[i] !== sld[i + 1]) {
        const swapped = sld.slice(0, i) + sld[i + 1] + sld[i] + sld.slice(i + 2);
        push(`${swapped}.${tld}`, 'Transposition', 'تبديل حرفين متجاورين');
      }
    }
  }

  // 6. Character duplication & hyphenation
  if (sld.length >= 3) {
    push(`${sld[0]}${sld}.${tld}`, 'Repetition', 'تكرار حرف');
    push(`${sld}${sld[sld.length - 1]}.${tld}`, 'Repetition', 'تكرار حرف');
    const mid = Math.floor(sld.length / 2);
    push(`${sld.slice(0, mid)}-${sld.slice(mid)}.${tld}`, 'Hyphenation', 'إدراج شرطة (-)');
  }

  return out.slice(0, 32);
}

export async function scanTyposquattingDomains(rawDomain: string) {
  const startedAt = Date.now();
  const domain = normalizeDomain(rawDomain);
  // Reduce to registrable apex if subdomain given (e.g. www.github.com -> github.com)
  const parts = domain.split('.');
  const baseDomain = parts.length > 2 && parts[0] === 'www' ? parts.slice(1).join('.') : domain;

  const candidates = generateLookalikeCandidates(baseDomain);

  const safeResolve = async <T,>(fn: () => Promise<T>, fallback: T): Promise<T> => {
    try {
      return await Promise.race([
        fn(),
        new Promise<T>((resolve) => setTimeout(() => resolve(fallback), 2400)),
      ]);
    } catch {
      return fallback;
    }
  };

  const results = await runWithConcurrency(candidates, 10, async (cand): Promise<TyposquatCandidateResult> => {
    const [aRecords, mxRaw, nsRecords] = await Promise.all([
      safeResolve(() => dns.resolve4(cand.domain), [] as string[]),
      safeResolve(() => dns.resolveMx(cand.domain), [] as Array<{ exchange: string; priority: number }>),
      safeResolve(() => dns.resolveNs(cand.domain), [] as string[]),
    ]);

    const mxRecords = mxRaw.map((m) => m.exchange).slice(0, 4);
    const registered = aRecords.length > 0 || mxRecords.length > 0 || nsRecords.length > 0;

    let riskLevel: TyposquatCandidateResult['riskLevel'] = 'NONE';
    let riskReasonAr: string | undefined;

    if (aRecords.length > 0 && mxRecords.length > 0) {
      riskLevel = 'CRITICAL';
      riskReasonAr = 'نطاق شبيه نشط يمتلك خادم ويب (A) وخادم بريد (MX) — جاهز لحملات التصيّد وانتحال البريد';
    } else if (mxRecords.length > 0) {
      riskLevel = 'HIGH';
      riskReasonAr = 'يمتلك سجلات بريد (MX) نشطة قد تُستخدم لإرسال رسائل تصيّد منتحلة';
    } else if (aRecords.length > 0) {
      riskLevel = 'HIGH';
      riskReasonAr = 'نطاق شبيه نشط يشير إلى عنوان IP عام وموقع قابل للاستضافة';
    } else if (nsRecords.length > 0) {
      riskLevel = 'MEDIUM';
      riskReasonAr = 'نطاق مسجل بخوادم أسماء (NS) وقد يتم تفعيله لاحقاً';
    }

    return {
      domain: cand.domain,
      technique: cand.technique,
      techniqueAr: cand.techniqueAr,
      registered,
      aRecords: aRecords.slice(0, 4),
      mxRecords,
      nsRecords: nsRecords.slice(0, 4),
      riskLevel,
      riskReasonAr,
    };
  });

  // Sort active high-risk lookalikes first
  const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, NONE: 3 };
  results.sort((a, b) => order[a.riskLevel] - order[b.riskLevel]);

  const activeCount = results.filter((r) => r.registered).length;
  const criticalCount = results.filter((r) => r.riskLevel === 'CRITICAL').length;
  const mxReadyCount = results.filter((r) => r.mxRecords.length > 0).length;

  return {
    domain: baseDomain,
    durationMs: Date.now() - startedAt,
    totalGenerated: results.length,
    activeCount,
    criticalCount,
    mxReadyCount,
    results,
  };
}

/* ============================================================================
 * 2. WAYBACK MACHINE HISTORICAL OSINT & PASSIVE ARCHIVED ENDPOINTS
 * ========================================================================== */
const SENSITIVE_ARCHIVE_PATTERNS = [
  /admin/i,
  /login|signin|auth/i,
  /\/api\/|graphql|swagger|openapi/i,
  /\.env|\.git|\.sql|\.bak|\.zip|\.tar|\.log/i,
  /config|secret|backup|staging|dev\./i,
  /robots\.txt|sitemap\.xml|security\.txt/i,
  /\.json|\.xml|\.yaml|\.yml/i,
];

function formatWaybackTs(ts: string): string {
  if (!ts || ts.length < 8) return ts;
  return `${ts.slice(0, 4)}-${ts.slice(4, 6)}-${ts.slice(6, 8)}`;
}

export async function queryWaybackHistory(rawTarget: string) {
  const startedAt = Date.now();
  const domain = normalizeDomain(rawTarget);

  const [firstRows, recentRows, pathRows] = await Promise.all([
    // True earliest archived capture on record (fast O(1) index head lookup)
    fetchJsonSafe(
      `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain)}&output=json&fl=timestamp,original,statuscode,mimetype&limit=1`,
      7000
    ).catch(() => []),
    // Latest 48 monthly snapshots up to today (fast O(1) index tail lookup)
    fetchJsonSafe(
      `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain)}&output=json&fl=timestamp,original,statuscode,mimetype&collapse=timestamp:6&limit=-48`,
      8000
    ).catch(() => []),
    // Fast distinct archived URLs under domain (stops immediately once 80 unique keys collected)
    fetchJsonSafe(
      `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain + '/*')}&output=json&fl=timestamp,original,statuscode,mimetype&collapse=urlkey&limit=80`,
      8000
    ).catch(() => []),
  ]);

  const parseRows = (rows: any[]) => {
    if (!Array.isArray(rows) || rows.length < 2) return [];
    return rows.slice(1).map((r: any[]) => ({
      timestamp: String(r[0] || ''),
      date: formatWaybackTs(String(r[0] || '')),
      year: String(r[0] || '').slice(0, 4),
      originalUrl: String(r[1] || ''),
      statusCode: String(r[2] || ''),
      mimeType: String(r[3] || ''),
      archiveUrl: `https://web.archive.org/web/${encodeURIComponent(String(r[0] || ''))}/${String(r[1] || '')}`,
    }));
  };

  const firstSnapshots = parseRows(firstRows);
  const recentMonthly = parseRows(recentRows);
  const discoveredUrls = parseRows(pathRows);

  // Combine earliest anchor and recent monthly snapshots uniquely by timestamp
  const combinedMap = new Map<string, ReturnType<typeof parseRows>[number]>();
  for (const s of [...firstSnapshots, ...recentMonthly]) {
    if (s.timestamp && !combinedMap.has(s.timestamp)) {
      combinedMap.set(s.timestamp, s);
    }
  }
  const snapshots = Array.from(combinedMap.values()).sort((a, b) => a.timestamp.localeCompare(b.timestamp));

  const yearMap = new Map<string, number>();
  for (const s of snapshots) {
    if (s.year && /^\d{4}$/.test(s.year)) {
      yearMap.set(s.year, (yearMap.get(s.year) || 0) + 1);
    }
  }
  const yearlyDistribution = Array.from(yearMap.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([year, count]) => ({ year, count }));

  const interestingUrls = discoveredUrls
    .filter((u) => SENSITIVE_ARCHIVE_PATTERNS.some((rx) => rx.test(u.originalUrl)))
    .slice(0, 40);

  return {
    domain,
    durationMs: Date.now() - startedAt,
    totalSnapshotsSampled: snapshots.length,
    totalArchivedUrlsSampled: discoveredUrls.length,
    firstSeen: firstSnapshots[0]?.date || snapshots[0]?.date || discoveredUrls[0]?.date || null,
    lastSeen:
      recentMonthly[recentMonthly.length - 1]?.date ||
      snapshots[snapshots.length - 1]?.date ||
      discoveredUrls[discoveredUrls.length - 1]?.date ||
      null,
    yearlyDistribution,
    recentSnapshots: (recentMonthly.length > 0 ? recentMonthly : snapshots).slice(-24).reverse(),
    interestingUrls,
    allDiscoveredUrls: discoveredUrls.slice(0, 60),
  };
}

/* ============================================================================
 * 3. LIVE CVE + NIST NVD + MITRE + FIRST EPSS + CISA KEV CORRELATOR
 * ========================================================================== */
interface KevEntry {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  requiredAction: string;
  dueDate: string;
  knownRansomwareCampaignUse: string;
}

let cisaKevCache: { loadedAt: number; byId: Map<string, KevEntry>; list: KevEntry[] } | null = null;

async function getCisaKevCatalog() {
  const SIX_HOURS = 6 * 60 * 60 * 1000;
  if (cisaKevCache && Date.now() - cisaKevCache.loadedAt < SIX_HOURS) {
    return cisaKevCache;
  }
  try {
    const data = await fetchJsonSafe(
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      8500
    );
    const list: KevEntry[] = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : [];
    const byId = new Map<string, KevEntry>();
    for (const v of list) {
      if (v?.cveID) byId.set(String(v.cveID).toUpperCase(), v);
    }
    cisaKevCache = { loadedAt: Date.now(), byId, list };
    return cisaKevCache;
  } catch {
    return cisaKevCache || { loadedAt: 0, byId: new Map<string, KevEntry>(), list: [] };
  }
}

async function fetchEpssBatch(cveIds: string[]): Promise<Map<string, { epss: number; percentile: number }>> {
  const map = new Map<string, { epss: number; percentile: number }>();
  const clean = cveIds.filter((c) => /^CVE-\d{4}-\d{4,7}$/i.test(c)).slice(0, 20);
  if (!clean.length) return map;
  try {
    const data = await fetchJsonSafe(
      `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(clean.join(','))}`,
      6000
    );
    for (const item of data?.data || []) {
      if (item?.cve) {
        map.set(String(item.cve).toUpperCase(), {
          epss: Number(item.epss || 0),
          percentile: Number(item.percentile || 0),
        });
      }
    }
  } catch {
    // ignore EPSS outage
  }
  return map;
}

export interface CveIntelItem {
  cveId: string;
  published?: string;
  lastModified?: string;
  description: string;
  cvssScore?: number;
  cvssSeverity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
  cvssVector?: string;
  cwes: string[];
  epssProbability?: number;
  epssPercentile?: number;
  inCisaKev: boolean;
  kevDetails?: {
    vendorProject: string;
    product: string;
    vulnerabilityName: string;
    dateAdded: string;
    dueDate: string;
    requiredAction: string;
    ransomwareUse: string;
  };
  references: string[];
}

function parseNvdCveRecord(
  cveObj: any,
  epssMap: Map<string, { epss: number; percentile: number }>,
  kevMap: Map<string, KevEntry>
): CveIntelItem {
  const cveId = String(cveObj?.id || '').toUpperCase();
  const descs: any[] = Array.isArray(cveObj?.descriptions) ? cveObj.descriptions : [];
  const enDesc = descs.find((d) => d.lang === 'en')?.value || descs[0]?.value || 'No description available.';

  const m31 = cveObj?.metrics?.cvssMetricV31?.[0]?.cvssData;
  const m30 = cveObj?.metrics?.cvssMetricV30?.[0]?.cvssData;
  const m2 = cveObj?.metrics?.cvssMetricV2?.[0]?.cvssData;
  const cvssData = m31 || m30 || m2;
  const cvssScore = typeof cvssData?.baseScore === 'number' ? cvssData.baseScore : undefined;
  const rawSeverity = String(
    cvssData?.baseSeverity || cveObj?.metrics?.cvssMetricV2?.[0]?.baseSeverity || ''
  ).toUpperCase();

  let cvssSeverity: CveIntelItem['cvssSeverity'] = 'UNKNOWN';
  if (rawSeverity === 'CRITICAL' || (cvssScore !== undefined && cvssScore >= 9)) cvssSeverity = 'CRITICAL';
  else if (rawSeverity === 'HIGH' || (cvssScore !== undefined && cvssScore >= 7)) cvssSeverity = 'HIGH';
  else if (rawSeverity === 'MEDIUM' || (cvssScore !== undefined && cvssScore >= 4)) cvssSeverity = 'MEDIUM';
  else if (rawSeverity === 'LOW' || (cvssScore !== undefined && cvssScore > 0)) cvssSeverity = 'LOW';

  const cwes = Array.from(
    new Set(
      (cveObj?.weaknesses || [])
        .flatMap((w: any) => (w?.description || []).map((d: any) => String(d?.value || '')))
        .filter((v: string) => v.startsWith('CWE-'))
    )
  ).slice(0, 6) as string[];

  const references = Array.from(
    new Set(
      (cveObj?.references || [])
        .map((r: any) => String(r?.url || ''))
        .filter((u: string) => /^https?:\/\//i.test(u))
    )
  ).slice(0, 8) as string[];

  const epss = epssMap.get(cveId);
  const kev = kevMap.get(cveId);

  return {
    cveId,
    published: cveObj?.published,
    lastModified: cveObj?.lastModified,
    description: enDesc,
    cvssScore,
    cvssSeverity,
    cvssVector: cvssData?.vectorString,
    cwes,
    epssProbability: epss ? Math.round(epss.epss * 10000) / 100 : undefined,
    epssPercentile: epss ? Math.round(epss.percentile * 10000) / 100 : undefined,
    inCisaKev: Boolean(kev),
    kevDetails: kev
      ? {
          vendorProject: kev.vendorProject,
          product: kev.product,
          vulnerabilityName: kev.vulnerabilityName,
          dateAdded: kev.dateAdded,
          dueDate: kev.dueDate,
          requiredAction: kev.requiredAction,
          ransomwareUse: kev.knownRansomwareCampaignUse,
        }
      : undefined,
    references,
  };
}

export async function investigateCveIntel(rawQuery: string) {
  const startedAt = Date.now();
  const query = rawQuery.trim().slice(0, 120);
  if (!query) {
    throw new Error('يرجى إدخال معرّف ثغرة (مثل CVE-2024-3094) أو اسم منتج للبحث.');
  }

  const isExactCve = /^CVE-\d{4}-\d{4,7}$/i.test(query);
  const kevCatalog = await getCisaKevCatalog();

  if (isExactCve) {
    const cveId = query.toUpperCase();
    const [nvdRes, mitreRes, epssMap] = await Promise.all([
      fetchJsonSafe(`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId)}`, 7500).catch(
        () => null
      ),
      fetchJsonSafe(`https://cveawg.mitre.org/api/cve/${encodeURIComponent(cveId)}`, 6500).catch(() => null),
      fetchEpssBatch([cveId]),
    ]);

    const items: CveIntelItem[] = [];
    const nvdCve = nvdRes?.vulnerabilities?.[0]?.cve;
    if (nvdCve) {
      items.push(parseNvdCveRecord(nvdCve, epssMap, kevCatalog.byId));
    } else if (mitreRes?.containers?.cna) {
      const cna = mitreRes.containers.cna;
      const desc =
        cna.descriptions?.find((d: any) => d.lang?.startsWith('en'))?.value ||
        cna.descriptions?.[0]?.value ||
        'No description available.';
      const metric = cna.metrics?.find((m: any) => m.cvssV3_1 || m.cvssV3_0);
      const cvss = metric?.cvssV3_1 || metric?.cvssV3_0;
      const epss = epssMap.get(cveId);
      const kev = kevCatalog.byId.get(cveId);
      items.push({
        cveId,
        published: mitreRes?.cveMetadata?.datePublished,
        lastModified: mitreRes?.cveMetadata?.dateUpdated,
        description: desc,
        cvssScore: cvss?.baseScore,
        cvssSeverity: (String(cvss?.baseSeverity || 'UNKNOWN').toUpperCase() as any) || 'UNKNOWN',
        cvssVector: cvss?.vectorString,
        cwes: [],
        epssProbability: epss ? Math.round(epss.epss * 10000) / 100 : undefined,
        epssPercentile: epss ? Math.round(epss.percentile * 10000) / 100 : undefined,
        inCisaKev: Boolean(kev),
        kevDetails: kev
          ? {
              vendorProject: kev.vendorProject,
              product: kev.product,
              vulnerabilityName: kev.vulnerabilityName,
              dateAdded: kev.dateAdded,
              dueDate: kev.dueDate,
              requiredAction: kev.requiredAction,
              ransomwareUse: kev.knownRansomwareCampaignUse,
            }
          : undefined,
        references: (cna.references || [])
          .map((r: any) => String(r?.url || ''))
          .filter((u: string) => /^https?:\/\//i.test(u))
          .slice(0, 8),
      });
    }

    return {
      query: cveId,
      mode: 'cve_id' as const,
      durationMs: Date.now() - startedAt,
      totalFound: items.length,
      kevMatchesCount: items.filter((i) => i.inCisaKev).length,
      items,
    };
  }

  // Keyword / Product search (NIST NVD v2 + CISA KEV local catalog match + batch EPSS)
  const nvdSearch = await fetchJsonSafe(
    `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(query)}&resultsPerPage=12`,
    8500
  ).catch(() => null);

  const nvdVulns: any[] = Array.isArray(nvdSearch?.vulnerabilities) ? nvdSearch.vulnerabilities : [];
  const cveIds = nvdVulns.map((v) => String(v?.cve?.id || '').toUpperCase()).filter(Boolean);

  // Also check CISA KEV catalog for actively exploited matches on that product
  const qLower = query.toLowerCase();
  const kevProductMatches = kevCatalog.list
    .filter(
      (k) =>
        k.vendorProject.toLowerCase().includes(qLower) ||
        k.product.toLowerCase().includes(qLower) ||
        k.vulnerabilityName.toLowerCase().includes(qLower)
    )
    .slice(0, 6);

  for (const k of kevProductMatches) {
    if (!cveIds.includes(k.cveID.toUpperCase())) {
      cveIds.push(k.cveID.toUpperCase());
    }
  }

  const epssMap = await fetchEpssBatch(cveIds);
  const items: CveIntelItem[] = nvdVulns.map((v) => parseNvdCveRecord(v.cve, epssMap, kevCatalog.byId));

  // Prepend actively exploited KEV items not already in NVD's top page
  for (const k of kevProductMatches) {
    const id = k.cveID.toUpperCase();
    if (!items.some((i) => i.cveId === id)) {
      const epss = epssMap.get(id);
      items.unshift({
        cveId: id,
        published: k.dateAdded,
        description: k.shortDescription,
        cvssSeverity: 'CRITICAL',
        cwes: [],
        epssProbability: epss ? Math.round(epss.epss * 10000) / 100 : undefined,
        epssPercentile: epss ? Math.round(epss.percentile * 10000) / 100 : undefined,
        inCisaKev: true,
        kevDetails: {
          vendorProject: k.vendorProject,
          product: k.product,
          vulnerabilityName: k.vulnerabilityName,
          dateAdded: k.dateAdded,
          dueDate: k.dueDate,
          requiredAction: k.requiredAction,
          ransomwareUse: k.knownRansomwareCampaignUse,
        },
        references: [`https://nvd.nist.gov/vuln/detail/${id}`],
      });
    }
  }

  // Sort: CISA KEV first, then highest EPSS / CVSS
  items.sort((a, b) => {
    if (a.inCisaKev !== b.inCisaKev) return a.inCisaKev ? -1 : 1;
    return (b.epssProbability || 0) - (a.epssProbability || 0) || (b.cvssScore || 0) - (a.cvssScore || 0);
  });

  return {
    query,
    mode: 'keyword' as const,
    durationMs: Date.now() - startedAt,
    totalFound: nvdSearch?.totalResults || items.length,
    kevMatchesCount: items.filter((i) => i.inCisaKev).length,
    items: items.slice(0, 15),
  };
}

/* ============================================================================
 * 4. DEEP ATTACK-SURFACE & SHODAN FAVICON / OWNER PIVOT-ID FINGERPRINTER
 * ========================================================================== */
// Exact signed 32-bit MurmurHash3 (seed=0) matching Shodan's http.favicon.hash algorithm
function murmurHash3_32(input: Buffer, seed = 0): number {
  let h1 = seed >>> 0;
  const c1 = 0xcc9e2d51;
  const c2 = 0x1b873593;
  const len = input.length;
  const nblocks = Math.floor(len / 4);

  for (let i = 0; i < nblocks; i++) {
    let k1 =
      (input[i * 4] & 0xff) |
      ((input[i * 4 + 1] & 0xff) << 8) |
      ((input[i * 4 + 2] & 0xff) << 16) |
      ((input[i * 4 + 3] & 0xff) << 24);

    k1 = Math.imul(k1, c1);
    k1 = (k1 << 15) | (k1 >>> 17);
    k1 = Math.imul(k1, c2);

    h1 ^= k1;
    h1 = (h1 << 13) | (h1 >>> 19);
    h1 = (Math.imul(h1, 5) + 0xe6546b64) >>> 0;
  }

  let k1 = 0;
  const tail = nblocks * 4;
  switch (len & 3) {
    case 3:
      k1 ^= (input[tail + 2] & 0xff) << 16;
    // falls through
    case 2:
      k1 ^= (input[tail + 1] & 0xff) << 8;
    // falls through
    case 1:
      k1 ^= input[tail] & 0xff;
      k1 = Math.imul(k1, c1);
      k1 = (k1 << 15) | (k1 >>> 17);
      k1 = Math.imul(k1, c2);
      h1 ^= k1;
  }

  h1 ^= len;
  h1 ^= h1 >>> 16;
  h1 = Math.imul(h1, 0x85ebca6b);
  h1 ^= h1 >>> 13;
  h1 = Math.imul(h1, 0xc2b2ae35);
  h1 ^= h1 >>> 16;

  // Return signed 32-bit int (Shodan format)
  return h1 | 0;
}

function computeShodanFaviconHash(iconBuffer: Buffer): number {
  const b64 = iconBuffer.toString('base64');
  // Shodan hashes RFC2045 base64 with \n every 76 chars + trailing \n
  const wrapped = (b64.match(/.{1,76}/g) || []).join('\n') + '\n';
  return murmurHash3_32(Buffer.from(wrapped, 'ascii'), 0);
}

export async function fingerprintWebSurface(rawTarget: string) {
  const startedAt = Date.now();
  let candidateUrl = rawTarget.trim();
  if (!candidateUrl.startsWith('http://') && !candidateUrl.startsWith('https://')) {
    candidateUrl = `https://${candidateUrl}`;
  }

  const { url: safeUrl, resolvedIp } = await assertSafePublicUrl(candidateUrl);
  const origin = safeUrl.origin;

  // Fetch primary page
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  let resp: globalThis.Response;
  try {
    resp = await fetch(safeUrl.toString(), {
      method: 'GET',
      redirect: 'follow',
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36',
        Accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
      },
      signal: controller.signal,
    });
    clearTimeout(timer);
  } catch (err) {
    clearTimeout(timer);
    throw err;
  }

  // Re-validate final redirect URL for SSRF
  const finalUrlStr = resp.url || safeUrl.toString();
  await assertSafePublicUrl(finalUrlStr);

  const headers: Record<string, string> = {};
  resp.headers.forEach((v, k) => {
    headers[k.toLowerCase()] = v;
  });

  // Extract Set-Cookie headers safely
  const rawCookies: string[] =
    typeof (resp.headers as any).getSetCookie === 'function'
      ? (resp.headers as any).getSetCookie()
      : headers['set-cookie']
      ? [headers['set-cookie']]
      : [];

  const cookieAudit = rawCookies.slice(0, 12).map((c) => {
    const [pair, ...attrs] = c.split(';').map((s) => s.trim());
    const name = pair.split('=')[0] || 'cookie';
    const lowerAttrs = attrs.map((a) => a.toLowerCase());
    const httpOnly = lowerAttrs.includes('httponly');
    const secure = lowerAttrs.includes('secure');
    const sameSiteAttr = attrs.find((a) => a.toLowerCase().startsWith('samesite='));
    const sameSite = sameSiteAttr ? sameSiteAttr.split('=')[1] : 'Missing';
    return { name, httpOnly, secure, sameSite };
  });

  const html = (await resp.text()).slice(0, 160_000);
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const generatorMatch = html.match(/<meta[^>]*name=["']generator["'][^>]*content=["']([^"']+)["']/i);

  // Extract favicon URL from HTML or fallback to /favicon.ico
  const iconHrefMatch = html.match(/<link[^>]*rel=["'][^"']*icon[^"']*["'][^>]*href=["']([^"']+)["']/i);
  let faviconUrl = `${origin}/favicon.ico`;
  if (iconHrefMatch?.[1]) {
    try {
      faviconUrl = new URL(iconHrefMatch[1], finalUrlStr).toString();
    } catch {
      faviconUrl = `${origin}/favicon.ico`;
    }
  }

  // Parallel probes: Favicon hash + robots.txt + security.txt
  const [faviconInfo, robotsInfo, securityTxtInfo] = await Promise.all([
    (async () => {
      try {
        await assertSafePublicUrl(faviconUrl);
        const c = new AbortController();
        const t = setTimeout(() => c.abort(), 5000);
        const r = await fetch(faviconUrl, { signal: c.signal });
        clearTimeout(t);
        if (!r.ok) return null;
        const ab = await r.arrayBuffer();
        const buf = Buffer.from(ab.slice(0, 512_000));
        if (buf.length === 0) return null;
        const shodanHash = computeShodanFaviconHash(buf);
        const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
        return {
          url: faviconUrl,
          sizeBytes: buf.length,
          contentType: r.headers.get('content-type') || 'image/x-icon',
          shodanMmh3Hash: shodanHash,
          shodanQuery: `http.favicon.hash:${shodanHash}`,
          sha256,
        };
      } catch {
        return null;
      }
    })(),
    (async () => {
      try {
        const r = await fetchTextSafe(`${origin}/robots.txt`, 4500);
        if (r.status !== 200 || r.text.trim().startsWith('<')) return null;
        const disallowed: string[] = [];
        const sitemaps: string[] = [];
        for (const line of r.text.split('\n')) {
          const clean = line.trim();
          if (/^disallow:/i.test(clean)) {
            const p = clean.replace(/^disallow:/i, '').trim();
            if (p && p !== '/') disallowed.push(p);
          } else if (/^sitemap:/i.test(clean)) {
            const s = clean.replace(/^sitemap:/i, '').trim();
            if (s) sitemaps.push(s);
          }
        }
        return {
          found: true,
          disallowedPaths: Array.from(new Set(disallowed)).slice(0, 35),
          sitemaps: Array.from(new Set(sitemaps)).slice(0, 10),
        };
      } catch {
        return null;
      }
    })(),
    (async () => {
      try {
        const r = await fetchTextSafe(`${origin}/.well-known/security.txt`, 4500);
        if (r.status !== 200 || r.text.trim().startsWith('<')) return null;
        const fields: Record<string, string[]> = {};
        for (const line of r.text.split('\n')) {
          const clean = line.trim();
          if (!clean || clean.startsWith('#')) continue;
          const idx = clean.indexOf(':');
          if (idx > 0) {
            const k = clean.slice(0, idx).trim();
            const v = clean.slice(idx + 1).trim();
            if (!fields[k]) fields[k] = [];
            fields[k].push(v);
          }
        }
        return { found: true, fields };
      } catch {
        return null;
      }
    })(),
  ]);

  // Extract Cross-Site Owner Pivot IDs (Analytics, Ads, Verification Tokens)
  const uniq = (m: RegExpMatchArray | null) => Array.from(new Set(m || [])).slice(0, 12);
  const pivotIds = {
    ga4Ids: uniq(html.match(/\bG-[A-Z0-9]{7,12}\b/g)),
    uaIds: uniq(html.match(/\bUA-\d{4,10}-\d{1,4}\b/g)),
    gtmIds: uniq(html.match(/\bGTM-[A-Z0-9]{5,10}\b/g)),
    adsenseIds: uniq(html.match(/\b(?:ca-)?pub-\d{12,18}\b/g)),
    metaVerification: Array.from(
      new Set(
        [
          ...html.matchAll(
            /<meta[^>]*name=["'](google-site-verification|facebook-domain-verification|msvalidate\.01|yandex-verification|apple-domain-verification)["'][^>]*content=["']([^"']+)["']/gi
          ),
        ].map((m) => `${m[1]}=${m[2]}`)
      )
    ).slice(0, 10),
  };

  // Detect WAF / CDN / Frameworks
  const wafAndCdn = new Set<string>();
  const hStr = JSON.stringify(headers).toLowerCase();
  if (headers['cf-ray'] || hStr.includes('cloudflare')) wafAndCdn.add('Cloudflare WAF/CDN');
  if (headers['x-amz-cf-id'] || hStr.includes('cloudfront')) wafAndCdn.add('AWS CloudFront');
  if (headers['x-vercel-id'] || headers['server']?.toLowerCase().includes('vercel')) wafAndCdn.add('Vercel Edge');
  if (headers['x-fastly-request-id'] || headers['via']?.toLowerCase().includes('varnish')) wafAndCdn.add('Fastly / Varnish');
  if (headers['x-akamai-transformed'] || hStr.includes('akamai')) wafAndCdn.add('Akamai Edge/WAF');
  if (headers['x-sucuri-id']) wafAndCdn.add('Sucuri WAF');
  if (headers['x-nf-request-id']) wafAndCdn.add('Netlify Edge');
  if (headers['server']?.toLowerCase().includes('nginx')) wafAndCdn.add('Nginx');
  if (headers['server']?.toLowerCase().includes('apache')) wafAndCdn.add('Apache');
  if (headers['server']?.toLowerCase().includes('envoy') || headers['server']?.toLowerCase().includes('gws')) {
    wafAndCdn.add('Google Edge / Envoy');
  }

  const frameworks = new Set<string>();
  if (generatorMatch?.[1]) frameworks.add(generatorMatch[1].trim());
  if (html.includes('__NEXT_DATA__') || html.includes('/_next/')) frameworks.add('Next.js');
  if (html.includes('__NUXT__') || html.includes('/_nuxt/')) frameworks.add('Nuxt.js');
  if (html.includes('wp-content') || html.includes('wp-includes')) frameworks.add('WordPress');
  if (html.includes('Shopify.theme') || html.includes('cdn.shopify.com')) frameworks.add('Shopify');
  if (html.includes('data-reactroot') || html.includes('react-dom')) frameworks.add('React');
  if (html.includes('ng-version')) frameworks.add('Angular');
  if (html.includes('svelte')) frameworks.add('Svelte');
  if (html.includes('tailwindcss') || /class="[^"]*\b(flex|grid|bg-slate-|text-sm)\b/.test(html)) {
    frameworks.add('Tailwind CSS');
  }

  // Extract External Third-Party Script / Resource Domains
  const mainHost = new URL(finalUrlStr).hostname.toLowerCase();
  const thirdPartyDomains = new Set<string>();
  for (const m of html.matchAll(/(?:src|href)=["'](https?:\/\/[^"'\s>]+)["']/gi)) {
    try {
      const h = new URL(m[1]).hostname.toLowerCase();
      if (h !== mainHost && !h.endsWith(`.${mainHost}`)) {
        thirdPartyDomains.add(h);
      }
    } catch {
      // ignore invalid URL
    }
  }

  return {
    targetUrl: finalUrlStr,
    host: mainHost,
    resolvedIp,
    status: resp.status,
    title: titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim() : undefined,
    server: headers['server'],
    poweredBy: headers['x-powered-by'],
    durationMs: Date.now() - startedAt,
    favicon: faviconInfo,
    pivotIds,
    wafAndCdn: Array.from(wafAndCdn),
    frameworks: Array.from(frameworks),
    robots: robotsInfo,
    securityTxt: securityTxtInfo,
    cookieAudit,
    thirdPartyDomains: Array.from(thirdPartyDomains).sort().slice(0, 35),
  };
}

/* ============================================================================
 * 5. LIVE BLOCKCHAIN WALLET FORENSICS (Bitcoin Mempool.space + Ethereum RPC)
 * ========================================================================== */
export async function investigateCryptoWallet(rawAddress: string) {
  const startedAt = Date.now();
  const address = rawAddress.trim();

  const isEth = /^0x[a-fA-F0-9]{40}$/.test(address);
  const isBtc = /^(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{39,59})$/.test(address);

  if (!isEth && !isBtc) {
    throw new Error('صيغة المحفظة غير صالحة. يرجى إدخال عنوان Bitcoin (1.../3.../bc1...) أو Ethereum (0x...).');
  }

  if (isBtc) {
    const [info, txs] = await Promise.all([
      fetchJsonSafe(`https://mempool.space/api/address/${encodeURIComponent(address)}`, 7500),
      fetchJsonSafe(`https://mempool.space/api/address/${encodeURIComponent(address)}/txs`, 7500).catch(() => []),
    ]);

    const chain = info?.chain_stats || {};
    const mempool = info?.mempool_stats || {};
    const fundedSats = Number(chain.funded_txo_sum || 0);
    const spentSats = Number(chain.spent_txo_sum || 0);
    const confirmedSats = fundedSats - spentSats;
    const mempoolDeltaSats = Number(mempool.funded_txo_sum || 0) - Number(mempool.spent_txo_sum || 0);
    const toBtc = (sats: number) => Number((sats / 1e8).toFixed(8));

    const recentTxs = (Array.isArray(txs) ? txs : []).slice(0, 10).map((tx: any) => {
      const receivedByTarget = (tx.vout || [])
        .filter((o: any) => o.scriptpubkey_address === address)
        .reduce((acc: number, o: any) => acc + Number(o.value || 0), 0);
      const sentByTarget = (tx.vin || [])
        .filter((i: any) => i.prevout?.scriptpubkey_address === address)
        .reduce((acc: number, i: any) => acc + Number(i.prevout?.value || 0), 0);
      const netSats = receivedByTarget - sentByTarget;
      return {
        txid: String(tx.txid || ''),
        confirmed: Boolean(tx.status?.confirmed),
        blockHeight: tx.status?.block_height,
        timestamp: tx.status?.block_time ? new Date(tx.status.block_time * 1000).toISOString() : undefined,
        direction: netSats >= 0 ? ('IN' as const) : ('OUT' as const),
        netAmount: toBtc(Math.abs(netSats)),
        feeSats: Number(tx.fee || 0),
        explorerUrl: `https://mempool.space/tx/${tx.txid}`,
      };
    });

    return {
      network: 'BTC' as const,
      address,
      addressType: address.startsWith('bc1')
        ? 'Bech32 (SegWit)'
        : address.startsWith('3')
        ? 'P2SH (Script/MultiSig)'
        : 'P2PKH (Legacy)',
      balance: toBtc(confirmedSats),
      pendingBalance: toBtc(mempoolDeltaSats),
      unit: 'BTC',
      totalReceived: toBtc(fundedSats),
      totalSent: toBtc(spentSats),
      txCount: Number(chain.tx_count || 0),
      isContract: false,
      recentTxs,
      explorerUrl: `https://mempool.space/address/${address}`,
      durationMs: Date.now() - startedAt,
    };
  }

  // Ethereum live JSON-RPC (parallel balance, tx count, bytecode check)
  const rpcCall = async (method: string, params: any[]) =>
    fetchJsonSafe('https://ethereum-rpc.publicnode.com', 7000, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    });

  const [balRes, nonceRes, codeRes] = await Promise.all([
    rpcCall('eth_getBalance', [address, 'latest']),
    rpcCall('eth_getTransactionCount', [address, 'latest']),
    rpcCall('eth_getCode', [address, 'latest']),
  ]);

  const weiBig = BigInt(balRes?.result || '0x0');
  const ethInt = weiBig / 1000000000000000000n;
  const ethFrac = ((weiBig % 1000000000000000000n) * 1000000n) / 1000000000000000000n;
  const balanceEth = Number(`${ethInt}.${ethFrac.toString().padStart(6, '0')}`);
  const txCount = parseInt(nonceRes?.result || '0x0', 16);
  const bytecode = String(codeRes?.result || '0x');
  const isContract = bytecode !== '0x' && bytecode.length > 2;

  return {
    network: 'ETH' as const,
    address,
    addressType: isContract ? 'Smart Contract (EVM)' : 'EOA Wallet (Externally Owned)',
    balance: balanceEth,
    unit: 'ETH',
    txCount,
    isContract,
    bytecodeBytes: isContract ? Math.floor((bytecode.length - 2) / 2) : 0,
    recentTxs: [],
    explorerUrl: `https://etherscan.io/address/${address}`,
    durationMs: Date.now() - startedAt,
  };
}
