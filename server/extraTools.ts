import dns from 'dns/promises';
import net from 'net';
import {
  analyzeUrlSecurity,
  ENHANCED_PLATFORMS,
  enumerateSubdomains,
  inspectSslCertificate,
  lookupRdap,
  verifyPlatformAccount,
} from './osintIntel';
import { assertSafePublicUrl, performDnsLookup } from './osintTools';

async function fetchJsonSafe(url: string, timeoutMs = 8000, init?: RequestInit): Promise<any | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      ...init,
      signal: controller.signal,
      headers: {
        'User-Agent': 'NEXUS-OSINT-Agent/2.0',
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

async function fetchTextSafe(url: string, timeoutMs = 8000): Promise<string | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      signal: controller.signal,
      headers: { 'User-Agent': 'NEXUS-OSINT-Agent/2.0' },
    });
    if (!resp.ok) return null;
    return await resp.text();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * 1. Live ASN & BGP Prefix / Abuse Contact Intelligence (RIPEstat + RDAP)
 */
export async function investigateAsnBgp(rawTarget: string): Promise<Record<string, any>> {
  const startedAt = Date.now();
  const clean = rawTarget.trim().replace(/^https?:\/\//i, '').split('/')[0];
  let asnNumber: string | undefined;
  let resolvedIp: string | undefined;

  const asnMatch = clean.match(/^(?:AS)?(\d{1,10})$/i);
  if (asnMatch) {
    asnNumber = `AS${asnMatch[1]}`;
  } else if (net.isIP(clean)) {
    resolvedIp = clean;
  } else {
    const addrs = await dns.resolve4(clean).catch(() => []);
    if (addrs.length > 0) resolvedIp = addrs[0];
  }

  let prefixInfo: any = null;
  if (resolvedIp) {
    const netInfo = await fetchJsonSafe(
      `https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(resolvedIp)}`,
      8000
    );
    const asns = netInfo?.data?.asns;
    if (Array.isArray(asns) && asns.length > 0) {
      asnNumber = `AS${asns[0]}`;
    }
    prefixInfo = netInfo?.data
      ? { prefix: netInfo.data.prefix, asns: netInfo.data.asns || [] }
      : null;
  }

  if (!asnNumber) {
    const rdap = await lookupRdap(resolvedIp || clean);
    return {
      target: clean,
      resolvedIp,
      asn: null,
      rdapFallback: rdap,
      durationMs: Date.now() - startedAt,
    };
  }

  const [overview, announced, abuse, neighbors] = await Promise.all([
    fetchJsonSafe(`https://stat.ripe.net/data/as-overview/data.json?resource=${encodeURIComponent(asnNumber)}`, 8500),
    fetchJsonSafe(`https://stat.ripe.net/data/announced-prefixes/data.json?resource=${encodeURIComponent(asnNumber)}`, 8500),
    fetchJsonSafe(`https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=${encodeURIComponent(asnNumber)}`, 8500),
    fetchJsonSafe(`https://stat.ripe.net/data/asn-neighbours/data.json?resource=${encodeURIComponent(asnNumber)}`, 8500),
  ]);

  const allPrefixes: string[] = Array.isArray(announced?.data?.prefixes)
    ? announced.data.prefixes.map((p: any) => String(p.prefix)).filter(Boolean)
    : [];
  const ipv4Prefixes = allPrefixes.filter((p) => !p.includes(':'));
  const ipv6Prefixes = allPrefixes.filter((p) => p.includes(':'));

  const upstreams = Array.isArray(neighbors?.data?.neighbours)
    ? neighbors.data.neighbours
        .filter((n: any) => n.type === 'left')
        .slice(0, 10)
        .map((n: any) => `AS${n.asn}`)
    : [];

  return {
    target: clean,
    resolvedIp,
    asn: asnNumber,
    holder: overview?.data?.holder || null,
    announced: Boolean(overview?.data?.announced),
    block: overview?.data?.block || null,
    ipPrefix: prefixInfo?.prefix || null,
    abuseContacts: abuse?.data?.abuse_contacts || [],
    authoritativeResource: abuse?.data?.authoritative_rir || null,
    announcedPrefixesCount: allPrefixes.length,
    ipv4PrefixesSample: ipv4Prefixes.slice(0, 20),
    ipv6PrefixesSample: ipv6Prefixes.slice(0, 10),
    upstreamPeersSample: upstreams,
    durationMs: Date.now() - startedAt,
  };
}

/**
 * 2. Live Threat Feed IOC Reputation Check (ThreatFox, Feodo C2, Tor Exit List)
 */
let torExitCache: { ips: Set<string>; expiresAt: number } | null = null;

async function getTorExitSet(): Promise<Set<string>> {
  if (torExitCache && torExitCache.expiresAt > Date.now()) {
    return torExitCache.ips;
  }
  const txt = await fetchTextSafe('https://check.torproject.org/torbulkexitlist', 7000);
  const ips = new Set<string>();
  if (txt) {
    for (const line of txt.split(/\r?\n/)) {
      const clean = line.trim();
      if (clean && !clean.startsWith('#') && net.isIP(clean)) {
        ips.add(clean);
      }
    }
  }
  if (ips.size > 0) {
    torExitCache = { ips, expiresAt: Date.now() + 20 * 60 * 1000 };
  }
  return ips;
}

export async function checkThreatFeedsIoc(rawIndicator: string): Promise<Record<string, any>> {
  const startedAt = Date.now();
  const indicator = rawIndicator.trim();
  const isIp = net.isIP(indicator) > 0;
  const isHash = /^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/.test(indicator);

  const [threatFoxRes, feodoRes, torSet] = await Promise.all([
    fetchJsonSafe('https://threatfox-api.abuse.ch/api/v1/', 8000, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(
        isHash
          ? { query: 'search_hash', hash: indicator }
          : { query: 'search_ioc', search_term: indicator }
      ),
    }),
    isIp ? fetchJsonSafe('https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json', 7000) : Promise.resolve(null),
    isIp ? getTorExitSet() : Promise.resolve(new Set<string>()),
  ]);

  const tfMatches = Array.isArray(threatFoxRes?.data)
    ? threatFoxRes.data.slice(0, 8).map((item: any) => ({
        id: item.id,
        ioc: item.ioc,
        threatType: item.threat_type,
        malware: item.malware_printable || item.malware,
        confidenceLevel: item.confidence_level,
        firstSeen: item.first_seen,
        lastSeen: item.last_seen,
        reporter: item.reporter,
        tags: item.tags,
      }))
    : [];

  const feodoMatches =
    isIp && Array.isArray(feodoRes)
      ? feodoRes.filter((item: any) => item?.ip_address === indicator).slice(0, 5)
      : [];

  const isTorExitNode = isIp ? torSet.has(indicator) : false;
  const maliciousHits = tfMatches.length + feodoMatches.length;

  return {
    indicator,
    indicatorType: isIp ? 'ip' : isHash ? 'hash' : 'domain_or_url',
    verdict: maliciousHits > 0 ? 'MALICIOUS_MATCH' : isTorExitNode ? 'ANONYMIZER_TOR_EXIT' : 'NO_PUBLIC_FEED_HIT',
    threatFoxMatches: tfMatches,
    feodoBotnetC2Matches: feodoMatches,
    isTorExitNode,
    checkedSources: ['abuse.ch ThreatFox', ...(isIp ? ['abuse.ch Feodo Tracker', 'Tor Project Exit List'] : [])],
    durationMs: Date.now() - startedAt,
  };
}

/**
 * 3. GitHub / Open-Source Repository & Developer OSINT
 */
export async function investigateCodeRepoOsint(rawTarget: string): Promise<Record<string, any>> {
  const startedAt = Date.now();
  let clean = rawTarget.trim().replace(/^https?:\/\/(?:www\.)?github\.com\//i, '').replace(/\/+$/, '');
  if (clean.startsWith('@')) clean = clean.slice(1);
  const parts = clean.split('/').filter(Boolean);

  if (parts.length >= 2) {
    const owner = parts[0];
    const repo = parts[1].replace(/\.git$/i, '');
    const [repoData, commitsData, advisories] = await Promise.all([
      fetchJsonSafe(`https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`, 8000),
      fetchJsonSafe(`https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/commits?per_page=8`, 8000),
      fetchJsonSafe(`https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/security-advisories?per_page=5`, 8000),
    ]);

    if (!repoData) {
      return { target: `${owner}/${repo}`, found: false, error: 'تعذر العثور على المستودع أو تم بلوغ حد طلبات GitHub API.', durationMs: Date.now() - startedAt };
    }

    const commitAuthors = Array.isArray(commitsData)
      ? commitsData.map((c: any) => ({
          sha: String(c?.sha || '').slice(0, 7),
          authorName: c?.commit?.author?.name,
          authorEmail: c?.commit?.author?.email,
          date: c?.commit?.author?.date,
          message: String(c?.commit?.message || '').split('\n')[0].slice(0, 100),
        }))
      : [];

    return {
      mode: 'repository',
      found: true,
      fullName: repoData.full_name,
      description: repoData.description,
      homepage: repoData.homepage,
      language: repoData.language,
      stars: repoData.stargazers_count,
      forks: repoData.forks_count,
      openIssues: repoData.open_issues_count,
      license: repoData.license?.spdx_id,
      createdAt: repoData.created_at,
      pushedAt: repoData.pushed_at,
      topics: repoData.topics || [],
      recentCommitsAndEmails: commitAuthors,
      securityAdvisoriesCount: Array.isArray(advisories) ? advisories.length : 0,
      url: repoData.html_url,
      durationMs: Date.now() - startedAt,
    };
  }

  const user = parts[0] || clean;
  const [userData, reposData] = await Promise.all([
    fetchJsonSafe(`https://api.github.com/users/${encodeURIComponent(user)}`, 8000),
    fetchJsonSafe(`https://api.github.com/users/${encodeURIComponent(user)}/repos?sort=updated&per_page=8`, 8000),
  ]);

  if (!userData) {
    return { target: user, found: false, error: 'تعذر العثور على الحساب/المنظمة في GitHub.', durationMs: Date.now() - startedAt };
  }

  return {
    mode: 'user_or_org',
    found: true,
    login: userData.login,
    type: userData.type,
    name: userData.name,
    company: userData.company,
    blog: userData.blog,
    location: userData.location,
    email: userData.email,
    bio: userData.bio,
    publicRepos: userData.public_repos,
    followers: userData.followers,
    createdAt: userData.created_at,
    topRecentRepos: Array.isArray(reposData)
      ? reposData.map((r: any) => ({
          name: r.name,
          language: r.language,
          stars: r.stargazers_count,
          updatedAt: r.pushed_at,
          description: r.description,
        }))
      : [],
    profileUrl: userData.html_url,
    durationMs: Date.now() - startedAt,
  };
}

/**
 * 4. Cross-Platform Username Recon inside AI Agent
 */
export async function runUsernameReconAgentTool(rawUsername: string): Promise<Record<string, any>> {
  const startedAt = Date.now();
  const clean = rawUsername.trim().replace(/^@+/, '');
  if (!clean || clean.length < 2) {
    throw new Error('يرجى إدخال اسم مستخدم صالح للبحث.');
  }

  const targets = ENHANCED_PLATFORMS.slice(0, 18);
  const results = await Promise.all(targets.map((p) => verifyPlatformAccount(p, clean)));
  const found = results.filter((r) => r.status === 'FOUND');

  return {
    username: clean,
    checkedCount: targets.length,
    foundCount: found.length,
    foundProfiles: found.map((f) => ({
      platform: f.name,
      category: f.category,
      url: f.profileUrl,
      confidence: f.confidence,
      title: f.profileTitle,
    })),
    notFoundCount: results.filter((r) => r.status === 'NOT_FOUND').length,
    unknownCount: results.filter((r) => r.status === 'UNKNOWN').length,
    durationMs: Date.now() - startedAt,
  };
}

/**
 * 5. Deep Web Security Headers & TLS Grade Audit
 */
export async function auditSecurityHeadersDeep(rawUrl: string): Promise<Record<string, any>> {
  const startedAt = Date.now();
  const { url: safeUrl, resolvedIp } = await assertSafePublicUrl(rawUrl);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 9000);
  try {
    const resp = await fetch(safeUrl.toString(), {
      method: 'GET',
      redirect: 'follow',
      signal: controller.signal,
      headers: { 'User-Agent': 'NEXUS-OSINT-SecurityAudit/2.0' },
    });
    const html = (await resp.text()).slice(0, 60_000);
    const hdrObj: Record<string, string> = {};
    resp.headers.forEach((v, k) => {
      hdrObj[k.toLowerCase()] = v;
    });

    const audit = analyzeUrlSecurity(resp.url || safeUrl.toString(), hdrObj, html);
    const ssl = safeUrl.protocol === 'https:' ? await inspectSslCertificate(safeUrl.hostname) : null;

    return {
      targetUrl: resp.url || safeUrl.toString(),
      status: resp.status,
      resolvedIp,
      grade: audit.grade,
      score: audit.score,
      presentHeaders: audit.present,
      missingHeaders: audit.missing,
      detectedTechnologies: audit.technologies,
      corsHeader: hdrObj['access-control-allow-origin'] || null,
      tlsProtocol: ssl?.protocol,
      tlsCipher: ssl?.cipher,
      tlsIssuer: ssl?.issuerOrg || ssl?.issuerCN,
      tlsDaysRemaining: ssl?.daysRemaining,
      durationMs: Date.now() - startedAt,
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * 6. Live File Hash Intelligence (CIRCL Hashlookup + ThreatFox + Team Cymru MHR DNS)
 */
export async function lookupFileHashIntel(rawHash: string): Promise<Record<string, any>> {
  const startedAt = Date.now();
  const hash = rawHash.trim().toLowerCase();
  const hashType =
    hash.length === 64 ? 'sha256' : hash.length === 40 ? 'sha1' : hash.length === 32 ? 'md5' : null;
  if (!hashType || !/^[a-f0-9]+$/.test(hash)) {
    throw new Error('يرجى إدخال بصمة هاش صالحة (MD5 أو SHA1 أو SHA256).');
  }

  const cymruLookup =
    hashType === 'md5' || hashType === 'sha1'
      ? dns.resolveTxt(`${hash}.malware.hash.cymru.com`).catch(() => null)
      : Promise.resolve(null);

  const [circlRes, tfRes, cymruRes] = await Promise.all([
    fetchJsonSafe(`https://hashlookup.circl.lu/lookup/${hashType}/${hash}`, 7000),
    fetchJsonSafe('https://threatfox-api.abuse.ch/api/v1/', 7000, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: 'search_hash', hash }),
    }),
    cymruLookup,
  ]);

  const cymruTxt = Array.isArray(cymruRes) && cymruRes[0] ? cymruRes[0].join('') : null;
  const tfHits = Array.isArray(tfRes?.data) ? tfRes.data.slice(0, 6) : [];

  return {
    hash,
    hashType: hashType.toUpperCase(),
    knownBenignSoftware: circlRes
      ? {
          fileName: circlRes.FileName,
          product: circlRes.ProductCode?.ProductName || circlRes.source,
          sha256: circlRes.SHA256,
        }
      : null,
    threatFoxMalwareHits: tfHits,
    cymruMalwareRegistry: cymruTxt,
    verdict:
      tfHits.length > 0 || cymruTxt
        ? 'MALICIOUS_DETECTED'
        : circlRes
        ? 'KNOWN_BENIGN_SOFTWARE'
        : 'UNKNOWN_HASH',
    durationMs: Date.now() - startedAt,
  };
}

/**
 * 7. Reverse Infrastructure & Sibling Domain Pivot (DNS + TLS SANs + crt.sh)
 */
export async function pivotDomainInfrastructure(rawDomain: string): Promise<Record<string, any>> {
  const startedAt = Date.now();
  const domain = rawDomain.trim().replace(/^https?:\/\//i, '').split('/')[0].toLowerCase();

  const [dnsRes, sslRes, subRes] = await Promise.all([
    performDnsLookup(domain),
    inspectSslCertificate(domain),
    enumerateSubdomains(domain),
  ]);

  const relatedExternalDomains = Array.from(
    new Set(
      (sslRes.sanList || [])
        .map((s) => s.replace(/^\*\./, '').toLowerCase())
        .filter((s) => s !== domain && !s.endsWith(`.${domain}`))
    )
  ).slice(0, 30);

  return {
    domain,
    primaryIps: dnsRes.A,
    ipv6: dnsRes.AAAA,
    mailGateways: dnsRes.MX.map((m) => m.exchange),
    nameservers: dnsRes.NS,
    tlsIssuer: sslRes.issuerOrg || sslRes.issuerCN,
    tlsSanTotal: sslRes.sanList.length,
    siblingExternalDomainsInSameCert: relatedExternalDomains,
    subdomainsCount: subRes.count,
    subdomainsSample: subRes.subdomains.slice(0, 25),
    durationMs: Date.now() - startedAt,
  };
}
