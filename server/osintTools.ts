import { FunctionDeclaration, Type } from '@google/genai';
import dns from 'dns/promises';
import net from 'net';
import fs from 'fs/promises';
import path from 'path';
import { URL } from 'url';
import {
  inspectSslCertificate,
  lookupRdap,
  enumerateSubdomains,
  investigateIpFull,
  investigateEmailFull,
  extractAndAnalyzeIocs,
} from './osintIntel';
import {
  scanTyposquattingDomains,
  queryWaybackHistory,
  investigateCveIntel,
  fingerprintWebSurface,
  investigateCryptoWallet,
} from './advancedOsint';
import { fetchLiveThreatPulse, runAutoInvestigate360 } from './commandPulse';
import { inspectUploadedArtifactForensics } from './artifactForensics';
import {
  investigateAsnBgp,
  checkThreatFeedsIoc,
  investigateCodeRepoOsint,
  runUsernameReconAgentTool,
  auditSecurityHeadersDeep,
  lookupFileHashIntel,
  pivotDomainInfrastructure,
} from './extraTools';
import {
  mineJsAndApiEndpoints,
  auditCloudAndTakeover,
  huntOriginIpBehindCdn,
  auditPackageSupplyChain,
  aggregateEntityPublicDossier,
} from './powerOsint';
import {
  auditExposedPathsAndConfigs,
  analyzeCertTransparencyTimeline,
  auditEmailAuthAndDnssec,
  mapBgpAndPeeringNetwork,
  inspectBlockchainTxOrEns,
} from './expandedOsint';
import {
  buildLocalDeviceToolDeclarations,
  executeLocalDeviceTool,
  getAuthorizedRoots,
  isLocalDeviceToolName,
  LocalExecutionBridge,
} from './localAgent';
import {
  discoverAvailableCommands,
  executeCliRunCommand,
  executeFindTool,
  executeGrepTool,
} from './cliToolkit';

export type AgentToolId = 'thought' | 'search' | 'fetch' | 'read' | 'shell' | 'reflect' | 'local';

export interface ToolExecutionResult {
  ok: boolean;
  summary: string;
  data: Record<string, any>;
  durationMs: number;
}

const MAX_OUTPUT_CHARS = 6500;
const WORKSPACE_ROOT = path.resolve(process.cwd());

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata',
  '169.254.169.254',
  '0.0.0.0',
  '::1',
]);

function isPrivateOrLoopbackIp(ip: string): boolean {
  const version = net.isIP(ip);
  if (version === 4) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
    const [a, b] = parts;
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 169 && b === 254) return true; // link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // multicast/reserved
    return false;
  }
  if (version === 6) {
    const lower = ip.toLowerCase();
    if (
      lower === '::1' ||
      lower === '::' ||
      lower.startsWith('fc') ||
      lower.startsWith('fd') ||
      lower.startsWith('fe80') ||
      lower.startsWith('::ffff:127.') ||
      lower.startsWith('::ffff:10.') ||
      lower.startsWith('::ffff:169.254.') ||
      lower.startsWith('::ffff:192.168.')
    ) {
      return true;
    }
    return false;
  }
  return true;
}

export async function assertSafePublicUrl(rawUrl: string): Promise<{ url: URL; resolvedIp: string }> {
  let normalized = rawUrl.trim();
  if (!normalized.startsWith('http://') && !normalized.startsWith('https://')) {
    normalized = `https://${normalized}`;
  }

  const parsed = new URL(normalized);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('يُسمح فقط ببروتوكول http أو https.');
  }

  const host = parsed.hostname.toLowerCase();
  if (!host || BLOCKED_HOSTNAMES.has(host) || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error('الوصول إلى العناوين المحلية أو الداخلية محظور لأغراض الأمان.');
  }

  if (net.isIP(host)) {
    if (isPrivateOrLoopbackIp(host)) {
      throw new Error('العنوان المطلوب ينتمي لشبكة خاصة أو محلية محظورة.');
    }
    return { url: parsed, resolvedIp: host };
  }

  const lookup = await dns.lookup(host, { all: true });
  if (!lookup.length) {
    throw new Error(`تعذر حل النطاق: ${host}`);
  }
  for (const entry of lookup) {
    if (isPrivateOrLoopbackIp(entry.address)) {
      throw new Error('النطاق يشير إلى عنوان IP داخلي أو محلي محظور.');
    }
  }

  return { url: parsed, resolvedIp: lookup[0].address };
}

function stripHtmlToReadableText(html: string): {
  title: string;
  description: string;
  text: string;
  links: string[];
} {
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const descMatch =
    html.match(/<meta[^>]*name=["']description["'][^>]*content=["']([^"']+)["']/i) ||
    html.match(/<meta[^>]*property=["']og:description["'][^>]*content=["']([^"']+)["']/i);

  const linkMatches: string[] = [];
  const hrefRegex = /href=["'](https?:\/\/[^"'#\s]+)["']/gi;
  let m: RegExpExecArray | null;
  while ((m = hrefRegex.exec(html)) !== null && linkMatches.length < 20) {
    if (!linkMatches.includes(m[1])) {
      linkMatches.push(m[1]);
    }
  }

  const cleaned = html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/\s+/g, ' ')
    .trim();

  return {
    title: titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim() : '',
    description: descMatch ? descMatch[1].trim() : '',
    text: cleaned.slice(0, MAX_OUTPUT_CHARS),
    links: linkMatches,
  };
}

function extractIocsFromText(content: string) {
  const ips = Array.from(new Set(content.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [])).slice(0, 25);
  const emails = Array.from(
    new Set(content.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || [])
  ).slice(0, 25);
  const urls = Array.from(new Set(content.match(/https?:\/\/[^\s"'<>]+/g) || [])).slice(0, 25);
  const sha256 = Array.from(new Set(content.match(/\b[a-fA-F0-9]{64}\b/g) || [])).slice(0, 15);
  return { ips, emails, urls, sha256 };
}

export async function performSafeFetch(rawUrl: string, maxRedirects = 5) {
  let current = rawUrl.trim();
  const redirectChain: Array<{ url: string; status: number; location?: string }> = [];
  let finalResponse: globalThis.Response | null = null;
  let finalIp = '';

  for (let i = 0; i <= maxRedirects; i++) {
    const { url: safeUrl, resolvedIp } = await assertSafePublicUrl(current);
    finalIp = resolvedIp;

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);

    try {
      const resp = await fetch(safeUrl.toString(), {
        method: 'GET',
        redirect: 'manual',
        headers: {
          'User-Agent': 'Mozilla/5.0 (compatible; NEXUS-OSINT-Agent/2.0)',
          Accept: 'text/html,application/json,text/plain;q=0.9,*/*;q=0.8',
          'Accept-Language': 'ar,en-US;q=0.9,en;q=0.8',
        },
        signal: controller.signal,
      });

      clearTimeout(timeout);
      const loc = resp.headers.get('location') || undefined;
      redirectChain.push({ url: safeUrl.toString(), status: resp.status, location: loc });

      if (resp.status >= 300 && resp.status < 400 && loc && i < maxRedirects) {
        current = new URL(loc, safeUrl).toString();
        continue;
      }

      finalResponse = resp;
      current = safeUrl.toString();
      break;
    } catch (err) {
      clearTimeout(timeout);
      throw err;
    }
  }

  if (!finalResponse) {
    throw new Error('تجاوز الحد الأقصى للتحويلات (Redirects).');
  }

  const headers: Record<string, string> = {};
  finalResponse.headers.forEach((v, k) => {
    headers[k.toLowerCase()] = v;
  });

  const rawText = (await finalResponse.text()).slice(0, 180_000);
  const contentType = headers['content-type'] || '';
  const isHtml = contentType.includes('text/html');

  const extracted = isHtml
    ? stripHtmlToReadableText(rawText)
    : {
        title: '',
        description: '',
        text: rawText.slice(0, MAX_OUTPUT_CHARS),
        links: [],
      };

  return {
    finalUrl: current,
    resolvedIp: finalIp,
    status: finalResponse.status,
    statusText: finalResponse.statusText,
    contentType,
    redirectCount: Math.max(0, redirectChain.length - 1),
    redirectChain,
    headers: {
      server: headers['server'],
      'content-type': headers['content-type'],
      'x-powered-by': headers['x-powered-by'],
      'strict-transport-security': headers['strict-transport-security'],
      'content-security-policy': headers['content-security-policy']?.slice(0, 240),
      'cache-control': headers['cache-control'],
    },
    title: extracted.title,
    description: extracted.description,
    content: extracted.text,
    links: extracted.links,
  };
}

export async function performDnsLookup(domainInput: string) {
  const domain = domainInput
    .trim()
    .replace(/^https?:\/\//i, '')
    .split('/')[0]
    .split(':')[0]
    .toLowerCase();

  if (!domain || !/^[a-z0-9.-]+$/.test(domain) || BLOCKED_HOSTNAMES.has(domain)) {
    throw new Error('نطاق غير صالح أو محظور للفحص.');
  }

  const safeResolve = async <T,>(fn: () => Promise<T>, fallback: T): Promise<T> => {
    try {
      return await fn();
    } catch {
      return fallback;
    }
  };

  const [a, aaaa, mx, txt, ns, cname] = await Promise.all([
    safeResolve(() => dns.resolve4(domain), [] as string[]),
    safeResolve(() => dns.resolve6(domain), [] as string[]),
    safeResolve(() => dns.resolveMx(domain), [] as Array<{ exchange: string; priority: number }>),
    safeResolve(() => dns.resolveTxt(domain), [] as string[][]),
    safeResolve(() => dns.resolveNs(domain), [] as string[]),
    safeResolve(() => dns.resolveCname(domain), [] as string[]),
  ]);

  return {
    domain,
    A: a,
    AAAA: aaaa,
    MX: mx,
    TXT: txt.map((chunks) => chunks.join('')).slice(0, 15),
    NS: ns,
    CNAME: cname,
  };
}


async function performSafeRead(target: string, mode: string = 'auto') {
  const trimmed = target.trim();

  // Case 1: URL read & IOC extraction
  if (trimmed.startsWith('http://') || trimmed.startsWith('https://') || mode === 'url') {
    const fetched = await performSafeFetch(trimmed, 4);
    const iocs = extractIocsFromText(fetched.content);
    return {
      sourceType: 'web-url',
      url: fetched.finalUrl,
      status: fetched.status,
      title: fetched.title,
      headers: fetched.headers,
      iocs,
      excerpt: fetched.content.slice(0, 4000),
    };
  }

  // Case 2: Safe read-only workspace file inspection (strictly confined, never secrets/.env)
  if (mode === 'file' || /^[a-zA-Z0-9._/-]+\.(md|json|txt|ts|tsx|css|html)$/i.test(trimmed)) {
    const resolved = path.resolve(WORKSPACE_ROOT, trimmed);
    if (!resolved.startsWith(WORKSPACE_ROOT + path.sep)) {
      throw new Error('مسار الملف خارج نطاق مساحة العمل المسموحة.');
    }
    const relLower = path.relative(WORKSPACE_ROOT, resolved).toLowerCase();
    if (
      relLower.includes('.env') ||
      relLower.includes('secret') ||
      relLower.includes('credential') ||
      relLower.endsWith('.pem') ||
      relLower.endsWith('.key') ||
      relLower.includes('node_modules')
    ) {
      throw new Error('الوصول إلى ملفات الأسرار أو البيئة محظور.');
    }

    const raw = await fs.readFile(resolved, 'utf8');
    return {
      sourceType: 'workspace-file',
      path: path.relative(WORKSPACE_ROOT, resolved),
      sizeBytes: Buffer.byteLength(raw, 'utf8'),
      content: raw.slice(0, MAX_OUTPUT_CHARS),
    };
  }

  // Case 3: Raw text / IOC extraction
  const iocs = extractIocsFromText(trimmed);
  return {
    sourceType: 'raw-text-analysis',
    length: trimmed.length,
    iocs,
    preview: trimmed.slice(0, 1200),
  };
}

async function performLiveWebSearch(query: string): Promise<{
  query: string;
  results: Array<{ title: string; url: string; snippet: string }>;
}> {
  const cleanQuery = query.trim().slice(0, 300);
  if (!cleanQuery) {
    throw new Error('يرجى تزويد نص بحث صالح.');
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 7000);

  try {
    const searchUrl = `https://html.duckduckgo.com/html/?q=${encodeURIComponent(cleanQuery)}`;
    const resp = await fetch(searchUrl, {
      method: 'GET',
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
        'Accept-Language': 'ar,en-US;q=0.9,en;q=0.8',
      },
      signal: controller.signal,
    });

    clearTimeout(timeout);
    const html = await resp.text();
    const results: Array<{ title: string; url: string; snippet: string }> = [];

    const linkRegex = /<a[^>]*class="result__a"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi;
    const snippetRegex = /<a[^>]*class="result__snippet"[^>]*>([\s\S]*?)<\/a>|<div[^>]*class="result__snippet"[^>]*>([\s\S]*?)<\/div>/gi;

    const snippets: string[] = [];
    let sm: RegExpExecArray | null;
    while ((sm = snippetRegex.exec(html)) !== null && snippets.length < 10) {
      const rawSnippet = (sm[1] || sm[2] || '').replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim();
      snippets.push(rawSnippet);
    }

    let lm: RegExpExecArray | null;
    let idx = 0;
    while ((lm = linkRegex.exec(html)) !== null && results.length < 6) {
      let href = lm[1].replace(/&amp;/g, '&');
      // Unwrap DuckDuckGo uddg redirect parameter if present
      if (href.includes('uddg=')) {
        try {
          const parsed = new URL(href.startsWith('//') ? `https:${href}` : href, 'https://duckduckgo.com');
          const uddg = parsed.searchParams.get('uddg');
          if (uddg) href = uddg;
        } catch {
          // keep original href
        }
      }

      if (!href.startsWith('http://') && !href.startsWith('https://')) {
        idx++;
        continue;
      }

      const title = lm[2]
        .replace(/<[^>]+>/g, '')
        .replace(/&amp;/g, '&')
        .replace(/&quot;/g, '"')
        .replace(/&#x27;/g, "'")
        .replace(/\s+/g, ' ')
        .trim();

      results.push({
        title: title || href,
        url: href,
        snippet: snippets[idx] || '',
      });
      idx++;
    }

    return { query: cleanQuery, results };
  } catch (err) {
    clearTimeout(timeout);
    throw err;
  }
}

/**
 * Returns FunctionDeclarations filtered by the user's enabled tool categories.
 */
export function buildFunctionDeclarations(
  enabledTools: Set<AgentToolId>,
  options?: { hasAttachments?: boolean; isLocalhost?: boolean }
): FunctionDeclaration[] {
  const decls: FunctionDeclaration[] = [];

  if (enabledTools.has('thought')) {
    decls.push({
      name: 'thought_plan',
      description:
        'Record a structured analytical reasoning step or investigation hypothesis before calling external tools or forming a conclusion.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          step: { type: Type.STRING, description: 'Current reasoning step or OSINT hypothesis.' },
          nextAction: { type: Type.STRING, description: 'Planned next verification or tool step.' },
        },
        required: ['step'],
      },
    });
  }

  if (enabledTools.has('reflect')) {
    decls.push({
      name: 'reflect_and_verify',
      description:
        'Perform critical self-reflection on gathered evidence, check for biases, verify consistency, rate confidence (0-100), and identify any missing OSINT checks before finalizing the answer.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          findingsSummary: { type: Type.STRING, description: 'Summary of findings collected so far.' },
          critique: { type: Type.STRING, description: 'Potential flaws, assumptions, or false positives to guard against.' },
          confidenceScore: { type: Type.NUMBER, description: 'Confidence level from 0 to 100.' },
          needsMoreChecks: { type: Type.BOOLEAN, description: 'Whether another tool call is needed.' },
        },
        required: ['findingsSummary', 'critique', 'confidenceScore'],
      },
    });
  }

  if (enabledTools.has('search')) {
    decls.push({
      name: 'web_search',
      description:
        'Search the live web for real-time news, cybersecurity threats, CVEs, domains, or public OSINT references and return verified URLs and snippets.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          query: { type: Type.STRING, description: 'Search query string.' },
        },
        required: ['query'],
      },
    });
  }

  if (enabledTools.has('fetch')) {
    decls.push({
      name: 'fetch_web',
      description:
        'Fetch a live public webpage or API endpoint (http/https), follow redirects, inspect HTTP security headers, resolve its IP, and extract readable text and outbound links.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          url: { type: Type.STRING, description: 'Public http or https URL to fetch.' },
        },
        required: ['url'],
      },
    });
  }

  if (enabledTools.has('read')) {
    decls.push({
      name: 'read_resource',
      description:
        'Read and deeply inspect a public URL, safe non-sensitive workspace file, or text payload to extract IOCs (IPs, emails, URLs, SHA256 hashes), headers, and clean text.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          target: { type: Type.STRING, description: 'Public URL, safe relative file path, or text snippet to inspect.' },
          mode: {
            type: Type.STRING,
            description: 'Optional mode: auto, url, file, or text.',
          },
        },
        required: ['target'],
      },
    });
  }

  if (enabledTools.has('shell')) {
    const discovered = discoverAvailableCommands();
    const availPreview = discovered.availableNames.join(', ');

    decls.push({
      name: 'run_command',
      description: `Execute any available read-only CLI command safely (no shell interpolation, path-confined, SSRF-guarded). Available commands on this machine (${discovered.usableWithFallbackCount}): ${availPreview}. Supports grep, egrep, fgrep, find, ls, stat, file, strings, head, tail, cat, wc, sed, awk, cut, tr, sort, uniq, diff, base64, md5sum, sha256sum, sha512sum, hexdump, od, tar -tf, gzip -l, zip -sf, jq, xmllint, curl, whois, dig, nslookup, host, ping, openssl, ss, ps, free, df, du, uname, uptime, date, git, which, plus stdin or artifactId piping.`,
      parameters: {
        type: Type.OBJECT,
        properties: {
          command: {
            type: Type.STRING,
            description: 'Command executable name (e.g. "grep", "find", "strings", "sha256sum", "sed", "awk", "curl", "whois", "ss", "ps", "git").',
          },
          args: {
            type: Type.ARRAY,
            items: { type: Type.STRING },
            description: 'Array of command arguments (e.g., ["-rn", "pattern", "src"]).',
          },
          stdin: {
            type: Type.STRING,
            description: 'Optional raw text to pipe into the command stdin (useful for grep, awk, sed, jq, wc, base64, sha256sum).',
          },
          artifactId: {
            type: Type.STRING,
            description: 'Optional uploaded artifactId to pipe directly as binary/text stdin.',
          },
          cwd: {
            type: Type.STRING,
            description: 'Optional relative working directory inside workspace.',
          },
        },
        required: ['command'],
      },
    });

    decls.push({
      name: 'grep_search',
      description:
        'Search patterns, keywords, or regular expressions using native grep/egrep/fgrep/rg across workspace files, raw text, or an uploaded artifact.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          pattern: { type: Type.STRING, description: 'Text or regex pattern to search for.' },
          targetPath: { type: Type.STRING, description: 'Relative directory or file path (default ".").' },
          text: { type: Type.STRING, description: 'Optional raw text buffer to search instead of filesystem.' },
          artifactId: { type: Type.STRING, description: 'Optional uploaded artifactId to grep inside.' },
          caseInsensitive: { type: Type.BOOLEAN, description: 'Case-insensitive search (-i).' },
          regex: { type: Type.BOOLEAN, description: 'Treat pattern as Extended Regex (-E). Default true.' },
          fixedStrings: { type: Type.BOOLEAN, description: 'Treat pattern as fixed literal string (-F).' },
          contextLines: { type: Type.NUMBER, description: 'Optional context lines around matches (-C).' },
          invertMatch: { type: Type.BOOLEAN, description: 'Return non-matching lines (-v).' },
          countOnly: { type: Type.BOOLEAN, description: 'Return only match counts per file (-c).' },
          includeGlob: { type: Type.STRING, description: 'Optional filename glob filter (e.g. "*.ts").' },
        },
        required: ['pattern'],
      },
    });

    decls.push({
      name: 'find_files',
      description:
        'Recursively find files and directories inside the workspace using native find (read-only, skips node_modules/.git/.env).',
      parameters: {
        type: Type.OBJECT,
        properties: {
          directory: { type: Type.STRING, description: 'Starting relative directory (default ".").' },
          namePattern: { type: Type.STRING, description: 'Optional filename wildcard pattern (e.g. "*.tsx" or "*osint*").' },
          type: { type: Type.STRING, description: 'Filter by type: "file", "dir", or "all".' },
          maxDepth: { type: Type.NUMBER, description: 'Maximum directory depth (1-8).' },
        },
      },
    });

    decls.push({
      name: 'cli_available_tools',
      description:
        'Discover and list all CLI commands and binaries currently installed and available on this host environment (grep, find, forensics, text, network, system).',
      parameters: {
        type: Type.OBJECT,
        properties: {
          refresh: { type: Type.BOOLEAN, description: 'Set true to re-scan PATH.' },
        },
      },
    });

    decls.push({
      name: 'shell_exec',
      description: `Run a safe read-only CLI or OSINT/network command. Supports all available commands: ${availPreview}.`,
      parameters: {
        type: Type.OBJECT,
        properties: {
          command: {
            type: Type.STRING,
            description: 'Command name (e.g., grep, find, dig, nslookup, host, whois, ping, curl, strings, sha256sum, sed, awk, ps, ss, date, uname, uptime).',
          },
          args: {
            type: Type.ARRAY,
            items: { type: Type.STRING },
            description: 'Command arguments.',
          },
          stdin: {
            type: Type.STRING,
            description: 'Optional stdin text.',
          },
        },
        required: ['command'],
      },
    });

    decls.push({
      name: 'dns_intel',
      description:
        'Query live DNS records (A, AAAA, MX, TXT/SPF/DMARC, NS, CNAME) for any public domain.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          domain: { type: Type.STRING, description: 'Public domain name (e.g., example.com).' },
        },
        required: ['domain'],
      },
    });

    decls.push({
      name: 'ssl_inspect',
      description:
        'Perform a live TLS/SSL handshake on port 443 to inspect certificate issuer, subject CN, SANs, validity dates, days remaining, cipher, and self-signed/expired status.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          host: { type: Type.STRING, description: 'Public domain or hostname (e.g., github.com).' },
        },
        required: ['host'],
      },
    });

    decls.push({
      name: 'rdap_lookup',
      description:
        'Query live RDAP/WHOIS registration intelligence for a domain or public IP (registrar, creation/expiry dates, domain age, nameservers, CIDR, abuse contact).',
      parameters: {
        type: Type.OBJECT,
        properties: {
          target: { type: Type.STRING, description: 'Public domain or IPv4/IPv6 address.' },
        },
        required: ['target'],
      },
    });

    decls.push({
      name: 'subdomain_enum',
      description:
        'Passively discover subdomains of a target domain via Certificate Transparency logs (crt.sh).',
      parameters: {
        type: Type.OBJECT,
        properties: {
          domain: { type: Type.STRING, description: 'Root domain (e.g., example.com).' },
        },
        required: ['domain'],
      },
    });

    decls.push({
      name: 'ip_intel',
      description:
        'Run full IP & network threat intelligence: GeoIP, ASN/ISP, VPN/Proxy/Tor/Hosting flags, Reverse PTR DNS, RDAP CIDR, and live DNSBL spam/reputation blacklist checks.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          target: { type: Type.STRING, description: 'Public IPv4/IPv6 address or domain to resolve.' },
        },
        required: ['target'],
      },
    });
  }

  if (enabledTools.has('read')) {
    decls.push({
      name: 'email_osint',
      description:
        'Investigate an email address: disposable/burner check, live MX mail provider detection, SPF/DMARC/BIMI policies, RDAP domain age, and live Gravatar profile lookup.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          email: { type: Type.STRING, description: 'Email address to investigate.' },
        },
        required: ['email'],
      },
    });

    decls.push({
      name: 'ioc_extract',
      description:
        'Deterministically extract and decode IOCs from raw logs or text: IPv4/IPv6, URLs, domains, emails, MD5/SHA1/SHA256 hashes, CVEs, BTC/ETH wallets, JWT payloads, and Base64 strings.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          text: { type: Type.STRING, description: 'Raw text, log snippet, or suspicious payload.' },
        },
        required: ['text'],
      },
    });

    decls.push({
      name: 'cve_intel',
      description:
        'Correlate live vulnerability intelligence across NIST NVD, MITRE CVE, FIRST EPSS exploit prediction probability, and CISA Known Exploited Vulnerabilities (KEV) catalog.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          query: { type: Type.STRING, description: 'CVE ID (e.g. CVE-2024-3094) or product/vendor keyword.' },
        },
        required: ['query'],
      },
    });

    decls.push({
      name: 'crypto_intel',
      description:
        'Investigate a Bitcoin (1.../3.../bc1...) or Ethereum (0x...) wallet address live on mainnet for balance, tx count, contract status, and recent transactions.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          address: { type: Type.STRING, description: 'Public BTC or ETH wallet address.' },
        },
        required: ['address'],
      },
    });
  }

  if (enabledTools.has('shell')) {
    decls.push({
      name: 'typosquat_scan',
      description:
        'Generate and live-DNS-verify lookalike/typosquatting/homoglyph phishing domains against a target brand domain (flags active A and MX mail-spoofing domains).',
      parameters: {
        type: Type.OBJECT,
        properties: {
          domain: { type: Type.STRING, description: 'Brand domain to hunt spoofed lookalikes for (e.g. github.com).' },
        },
        required: ['domain'],
      },
    });

    decls.push({
      name: 'wayback_history',
      description:
        'Query Internet Archive Wayback Machine CDX logs for historical domain snapshots and passively discovered archived sensitive endpoints.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          domain: { type: Type.STRING, description: 'Domain to inspect in Wayback Machine archives.' },
        },
        required: ['domain'],
      },
    });

    decls.push({
      name: 'surface_fingerprint',
      description:
        'Fingerprint a public website attack surface: exact Shodan Favicon MurmurHash3 hash, cross-site owner pivot IDs (GA4/GTM/AdSense), WAF/CDN, robots.txt, security.txt, and cookie security flags.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          url: { type: Type.STRING, description: 'Public website URL or domain to fingerprint.' },
        },
        required: ['url'],
      },
    });

    decls.push({
      name: 'auto_investigate',
      description:
        'Run a unified 360-degree multi-engine OSINT investigation on ANY target (Domain, URL, IP, Email, CVE ID, or BTC/ETH wallet), auto-classifying it and returning a unified risk score and cross-engine evidence.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          target: { type: Type.STRING, description: 'Any OSINT target: domain, URL, IP, email, CVE ID, or BTC/ETH address.' },
        },
        required: ['target'],
      },
    });
  }

  if (enabledTools.has('search') || enabledTools.has('read')) {
    decls.push({
      name: 'live_threat_pulse',
      description:
        'Pull the live real-time global threat & outage pulse right now: newest CISA KEV active exploits, official CISA advisories, recent NIST NVD CVEs with FIRST EPSS scores, active Feodo Tracker botnet C2 IPs, and live Cloudflare/GitHub/OpenAI cloud status.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          refresh: { type: Type.BOOLEAN, description: 'Optional: force live bypass of short cache.' },
        },
      },
    });

    decls.push({
      name: 'threat_feed_ioc',
      description:
        'Query live abuse.ch ThreatFox, Feodo Tracker botnet C2 blocklist, and Tor Project exit-node list for an IP, domain, URL, or malware file hash.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          indicator: { type: Type.STRING, description: 'IP address, domain, URL, or MD5/SHA1/SHA256 hash.' },
        },
        required: ['indicator'],
      },
    });
  }

  if (enabledTools.has('read') || enabledTools.has('search')) {
    decls.push({
      name: 'code_repo_osint',
      description:
        'Investigate a GitHub repository (owner/repo or URL) or GitHub user/organization: metadata, stars, commit author emails, recent commits, and security advisories.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          target: { type: Type.STRING, description: 'GitHub username, org, owner/repo, or full GitHub URL.' },
        },
        required: ['target'],
      },
    });

    decls.push({
      name: 'username_recon',
      description:
        'Search a username/handle across 18 high-signal OSINT platforms (Dev, Cyber, Social, Identity) and return confirmed live profiles with confidence scores.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          username: { type: Type.STRING, description: 'Target handle or username (without @).' },
        },
        required: ['username'],
      },
    });
  }

  if (enabledTools.has('read') || enabledTools.has('shell')) {
    decls.push({
      name: 'hash_malware_lookup',
      description:
        'Check an MD5, SHA1, or SHA256 file hash against CIRCL Hashlookup (known benign software), abuse.ch ThreatFox malware IOCs, and Team Cymru Malware Hash Registry DNS.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          hash: { type: Type.STRING, description: 'MD5 (32), SHA1 (40), or SHA256 (64) hex hash.' },
        },
        required: ['hash'],
      },
    });
  }

  if (enabledTools.has('fetch') || enabledTools.has('shell')) {
    decls.push({
      name: 'security_headers_audit',
      description:
        'Audit a public URL HTTP security posture (HSTS, CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy, CORS), grade it A+ to F, detect technologies, and inspect live TLS.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          url: { type: Type.STRING, description: 'Public https/http URL to audit.' },
        },
        required: ['url'],
      },
    });
  }

  if (enabledTools.has('shell')) {
    decls.push({
      name: 'asn_bgp_intel',
      description:
        'Query live RIPEstat BGP routing intelligence for an AS number (e.g. AS13335), IP, or domain: AS holder, announced IPv4/IPv6 prefixes, upstream BGP peers, and abuse contacts.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          target: { type: Type.STRING, description: 'AS number (e.g. AS13335), IP address, or domain.' },
        },
        required: ['target'],
      },
    });

    decls.push({
      name: 'whois_reverse_pivot',
      description:
        'Pivot on a domain infrastructure: extract shared sibling external domains from TLS SAN certificates, mail gateways, nameservers, IPs, and passive subdomains.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          domain: { type: Type.STRING, description: 'Root public domain to pivot from.' },
        },
        required: ['domain'],
      },
    });
  }

  if (enabledTools.has('fetch') || enabledTools.has('read')) {
    decls.push({
      name: 'js_endpoint_miner',
      description:
        'Mine a public webpage and its linked JS bundles to uncover hidden API endpoints (/api, /graphql), S3/GCS/Firebase cloud buckets, exposed .js.map files, and masked client-side secrets/tokens.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          url: { type: Type.STRING, description: 'Public webpage URL or domain to mine.' },
        },
        required: ['url'],
      },
    });

    decls.push({
      name: 'package_supply_chain',
      description:
        'Audit npm or PyPI packages (or pasted package.json / requirements.txt) live against official registries and OSV.dev CVE database, checking lifecycle install scripts and supply-chain risk.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          target: { type: Type.STRING, description: 'Package name (e.g. express, pypi:requests) or raw package.json/requirements.txt.' },
          ecosystem: { type: Type.STRING, description: 'Optional: auto, npm, or PyPI.' },
        },
        required: ['target'],
      },
    });
  }

  if (enabledTools.has('shell') || enabledTools.has('fetch')) {
    decls.push({
      name: 'cloud_tenant_recon',
      description:
        'Audit cloud & email attack surface for a domain: Microsoft 365/Entra Tenant ID discovery, SaaS TXT verifications, recursive SPF 10-lookup audit, and dangling CNAME subdomain takeover checks.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          domain: { type: Type.STRING, description: 'Root domain (e.g. example.com).' },
        },
        required: ['domain'],
      },
    });

    decls.push({
      name: 'origin_ip_hunter',
      description:
        'Hunt potential origin server IPs behind CDNs/WAFs (Cloudflare, CloudFront, Fastly, Akamai) using SPF ip4 ranges, MX hosts, direct subdomains, and SSRF-safe HTTP Host header title matching.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          domain: { type: Type.STRING, description: 'Target domain behind CDN/WAF.' },
        },
        required: ['domain'],
      },
    });
  }

  if (enabledTools.has('search') || enabledTools.has('read')) {
    decls.push({
      name: 'entity_public_dossier',
      description:
        'Build an instant open-source dossier on any organization, vendor, or software project from Wikipedia, GitHub org/repos, Hacker News mentions, and RDAP.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          query: { type: Type.STRING, description: 'Organization name, product, or domain.' },
        },
        required: ['query'],
      },
    });
  }

  if (enabledTools.has('fetch') || enabledTools.has('shell')) {
    decls.push({
      name: 'exposed_env_audit',
      description:
        'Safely probe a public origin for verified sensitive exposures (/.env, /.git/HEAD, /.git/config, /actuator/env, /swagger.json, /openapi.json, /graphql, /wp-json/wp/v2/users, /server-status, security.txt, robots.txt) with soft-404 filtering and secret masking.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          url: { type: Type.STRING, description: 'Target public URL or domain origin.' },
        },
        required: ['url'],
      },
    });
  }

  if (enabledTools.has('shell') || enabledTools.has('read')) {
    decls.push({
      name: 'cert_transparency_timeline',
      description:
        'Analyze Certificate Transparency logs (crt.sh / CertSpotter) for a domain: certificate issuance timeline by year, CA issuers, wildcard certs, and high-signal dev/staging/admin/VPN subdomains.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          domain: { type: Type.STRING, description: 'Root public domain (e.g. example.com).' },
        },
        required: ['domain'],
      },
    });

    decls.push({
      name: 'email_auth_deep_audit',
      description:
        'Perform a deep DNS & email authentication posture audit: SPF, DMARC (p/sp/pct/rua), 12 common DKIM selectors, MTA-STS policy file, TLS-RPT, BIMI, CAA certificate restrictions, and DNSSEC DS signing.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          domain: { type: Type.STRING, description: 'Domain name to audit.' },
        },
        required: ['domain'],
      },
    });
  }

  if (enabledTools.has('shell')) {
    decls.push({
      name: 'bgp_peering_network_map',
      description:
        'Map an AS number (e.g. AS13335), IP, or domain via RIPEstat and PeeringDB: network holder, announced IPv4/IPv6 prefixes, BGP upstreams/peers, abuse contacts, PeeringDB network type, and connected Internet Exchange Points (IXPs).',
      parameters: {
        type: Type.OBJECT,
        properties: {
          target: { type: Type.STRING, description: 'ASN (e.g. AS13335), IP address, or domain.' },
        },
        required: ['target'],
      },
    });
  }

  if (enabledTools.has('read')) {
    decls.push({
      name: 'blockchain_tx_explorer',
      description:
        'Inspect live Bitcoin transaction hashes (64-hex), Ethereum transaction hashes (0x + 64-hex), or ENS (.eth) domain profiles via Blockstream/Mempool, Blockscout, and ENS resolvers.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          query: { type: Type.STRING, description: 'BTC TXID, ETH 0x TX hash, or ENS name (e.g. vitalik.eth).' },
        },
        required: ['query'],
      },
    });
  }

  if (
    options?.hasAttachments ||
    enabledTools.has('read') ||
    enabledTools.has('fetch') ||
    enabledTools.has('shell')
  ) {
    decls.push({
      name: 'inspect_uploaded_artifact',
      description:
        'Forensically inspect ANY user-uploaded file, image (EXIF/GPS), video/audio/PDF metadata, network capture (.pcap/.pcapng/.har), email (.eml), ZIP/APK/PE/ELF binary, or raw log: computes MD5/SHA1/SHA256, magic file type, Shannon entropy, secrets, and embedded IOCs.',
      parameters: {
        type: Type.OBJECT,
        properties: {
          artifactId: { type: Type.STRING, description: 'Exact artifactId from [الملفات والحزم المرفقة بالطلب].' },
          focus: {
            type: Type.STRING,
            description: 'Optional focus: auto, exif_gps, packet_iocs, email_headers, binary_strings, secrets.',
          },
        },
        required: ['artifactId'],
      },
    });
  }

  if (options?.isLocalhost && enabledTools.has('local')) {
    decls.push(...buildLocalDeviceToolDeclarations());
  }

  return decls;
}

/**
 * Executes a model-requested tool call safely on the server.
 */
export async function executeAgentTool(
  name: string,
  args: Record<string, any> = {},
  localBridge?: LocalExecutionBridge
): Promise<ToolExecutionResult> {
  const startedAt = Date.now();

  if (isLocalDeviceToolName(name)) {
    return executeLocalDeviceTool(name, args, localBridge);
  }

  try {
    switch (name) {
      case 'thought_plan': {
        const step = String(args.step || '');
        const nextAction = args.nextAction ? String(args.nextAction) : undefined;
        return {
          ok: true,
          summary: step.slice(0, 140),
          data: { status: 'recorded', step, nextAction },
          durationMs: Date.now() - startedAt,
        };
      }

      case 'reflect_and_verify': {
        const score = Number(args.confidenceScore ?? 80);
        const critique = String(args.critique || '');
        return {
          ok: true,
          summary: `ثقة التحقق: ${Math.max(0, Math.min(100, score))}% — ${critique.slice(0, 100)}`,
          data: {
            verified: true,
            findingsSummary: String(args.findingsSummary || ''),
            critique,
            confidenceScore: Math.max(0, Math.min(100, score)),
            needsMoreChecks: Boolean(args.needsMoreChecks),
          },
          durationMs: Date.now() - startedAt,
        };
      }

      case 'web_search': {
        const query = String(args.query || '');
        const searchRes = await performLiveWebSearch(query);
        return {
          ok: true,
          summary: `"${searchRes.query}" · ${searchRes.results.length} نتائج`,
          data: searchRes,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'fetch_web': {
        const url = String(args.url || '');
        const fetched = await performSafeFetch(url);
        return {
          ok: true,
          summary: `HTTP ${fetched.status} · ${fetched.finalUrl} (${fetched.resolvedIp})`,
          data: fetched,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'read_resource': {
        const target = String(args.target || '');
        const mode = args.mode ? String(args.mode) : 'auto';
        const readData = await performSafeRead(target, mode);
        return {
          ok: true,
          summary: `${readData.sourceType} · ${target.slice(0, 80)}`,
          data: readData,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'run_command':
      case 'shell_exec': {
        const command = String(args.command || '');
        const cmdArgs = Array.isArray(args.args) ? args.args.map(String) : [];
        const allowedRoots = localBridge?.isLocalhost ? getAuthorizedRoots() : [WORKSPACE_ROOT];
        const cliRes = await executeCliRunCommand({
          command,
          args: cmdArgs,
          cwd: args.cwd ? String(args.cwd) : undefined,
          stdin: typeof args.stdin === 'string' ? args.stdin : undefined,
          artifactId: args.artifactId ? String(args.artifactId) : undefined,
          allowedRoots,
          assertPublicUrl: assertSafePublicUrl,
          fetchPublicUrl: (u) => performSafeFetch(u, 3),
          dnsLookupFn: performDnsLookup,
        });
        return {
          ok: cliRes.ok,
          summary: `$ ${cliRes.command} (${cliRes.mode})`,
          data: cliRes,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'grep_search': {
        const allowedRoots = localBridge?.isLocalhost ? getAuthorizedRoots() : [WORKSPACE_ROOT];
        const grepRes = await executeGrepTool({
          pattern: String(args.pattern || ''),
          targetPath: args.targetPath ? String(args.targetPath) : undefined,
          text: typeof args.text === 'string' ? args.text : undefined,
          artifactId: args.artifactId ? String(args.artifactId) : undefined,
          caseInsensitive: Boolean(args.caseInsensitive),
          regex: args.regex !== false,
          fixedStrings: Boolean(args.fixedStrings),
          contextLines: args.contextLines !== undefined ? Number(args.contextLines) : undefined,
          invertMatch: Boolean(args.invertMatch),
          countOnly: Boolean(args.countOnly),
          includeGlob: args.includeGlob ? String(args.includeGlob) : undefined,
          allowedRoots,
        });
        return {
          ok: grepRes.ok,
          summary: `$ ${grepRes.command}`,
          data: grepRes,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'find_files': {
        const allowedRoots = localBridge?.isLocalhost ? getAuthorizedRoots() : [WORKSPACE_ROOT];
        const findRes = await executeFindTool({
          directory: args.directory ? String(args.directory) : '.',
          namePattern: args.namePattern ? String(args.namePattern) : undefined,
          type:
            args.type === 'file' || args.type === 'dir' || args.type === 'all'
              ? args.type
              : 'all',
          maxDepth: args.maxDepth !== undefined ? Number(args.maxDepth) : 4,
          allowedRoots,
        });
        return {
          ok: findRes.ok,
          summary: `$ ${findRes.command}`,
          data: findRes,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'cli_available_tools': {
        const discovery = discoverAvailableCommands(Boolean(args.refresh));
        return {
          ok: true,
          summary: `CLI Tools: ${discovery.installedCount} مثبتة + ${discovery.usableWithFallbackCount} متاحة (${discovery.platform}/${discovery.arch})`,
          data: discovery,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'dns_intel': {
        const domain = String(args.domain || '');
        const dnsData = await performDnsLookup(domain);
        return {
          ok: true,
          summary: `DNS ${dnsData.domain} · A(${dnsData.A.length}) MX(${dnsData.MX.length}) TXT(${dnsData.TXT.length})`,
          data: dnsData,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'ssl_inspect': {
        const host = String(args.host || args.domain || '');
        const ssl = await inspectSslCertificate(host);
        return {
          ok: ssl.available,
          summary: ssl.available
            ? `TLS ${ssl.host} · ${ssl.issuerOrg || ssl.issuerCN || 'CA'} · ${ssl.daysRemaining ?? '?'}d left · SANs(${ssl.sanList.length})`
            : ssl.error || `تعذر فحص شهادة TLS لـ ${host}`,
          data: ssl,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'rdap_lookup': {
        const target = String(args.target || args.domain || args.ip || '');
        const rdap = await lookupRdap(target);
        return {
          ok: rdap.available,
          summary: rdap.available
            ? `RDAP ${rdap.target} · ${rdap.registrar || rdap.name || rdap.handle || 'OK'}${rdap.domainAgeDays !== undefined ? ` · ${rdap.domainAgeDays}d` : ''}`
            : rdap.error || `RDAP غير متاح لـ ${target}`,
          data: rdap,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'subdomain_enum': {
        const domain = String(args.domain || '');
        const subRes = await enumerateSubdomains(domain);
        return {
          ok: !subRes.error || subRes.count > 0,
          summary: `CT Subdomains ${subRes.domain} · ${subRes.count} نطاق فرعي`,
          data: subRes,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'ip_intel': {
        const target = String(args.target || args.ip || args.domain || '');
        const ipRes = await investigateIpFull(target);
        return {
          ok: true,
          summary: `IP ${ipRes.ip} · ${ipRes.geo?.countryCode || '--'} · ${ipRes.geo?.asn || 'ASN?'} · DNSBL(${ipRes.listedCount}/${ipRes.dnsbl.length})`,
          data: ipRes,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'email_osint': {
        const email = String(args.email || '');
        const emailRes = await investigateEmailFull(email);
        return {
          ok: true,
          summary: `Email ${emailRes.email} · ${emailRes.provider} · DMARC(${emailRes.security.dmarcPolicy}) · Trust ${emailRes.trustScore}/100`,
          data: emailRes,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'ioc_extract': {
        const text = String(args.text || '');
        const iocRes = extractAndAnalyzeIocs(text);
        return {
          ok: true,
          summary: `IOC Extract · ${iocRes.totalCount} مؤشر (IPs:${iocRes.ipv4.length}, URLs:${iocRes.urls.length}, CVEs:${iocRes.cves.length})`,
          data: iocRes,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'typosquat_scan': {
        const domain = String(args.domain || '');
        const res = await scanTyposquattingDomains(domain);
        return {
          ok: true,
          summary: `Typosquat ${res.domain} · ${res.activeCount}/${res.totalGenerated} نشط (${res.criticalCount} حرج · ${res.mxReadyCount} MX)`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'wayback_history': {
        const domain = String(args.domain || args.url || '');
        const res = await queryWaybackHistory(domain);
        return {
          ok: true,
          summary: `Wayback ${res.domain} · ${res.totalSnapshotsSampled} لقطة (${res.firstSeen || '--'} → ${res.lastSeen || '--'}) · ${res.interestingUrls.length} مسار مهم`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'cve_intel': {
        const query = String(args.query || args.cve || '');
        const res = await investigateCveIntel(query);
        const top = res.items[0];
        return {
          ok: true,
          summary: top
            ? `CVE ${top.cveId} · CVSS ${top.cvssScore ?? 'N/A'} (${top.cvssSeverity}) · EPSS ${top.epssProbability ?? '?'}%${top.inCisaKev ? ' · CISA KEV!' : ''}`
            : `CVE Search "${res.query}" · 0 نتائج`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'surface_fingerprint': {
        const url = String(args.url || args.domain || '');
        const res = await fingerprintWebSurface(url);
        return {
          ok: true,
          summary: `Surface ${res.host} · ${res.wafAndCdn.join('/') || 'Direct'}${res.favicon ? ` · Favicon(${res.favicon.shodanMmh3Hash})` : ''} · 3rdParty(${res.thirdPartyDomains.length})`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'crypto_intel': {
        const address = String(args.address || args.wallet || '');
        const res = await investigateCryptoWallet(address);
        return {
          ok: true,
          summary: `${res.network} ${res.address.slice(0, 12)}... · ${res.balance} ${res.unit} · ${res.txCount} معاملة`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'auto_investigate': {
        const target = String(args.target || args.query || '');
        const res = await runAutoInvestigate360(target);
        return {
          ok: true,
          summary: `360° ${res.targetType.toUpperCase()} ${res.target} · Risk ${res.riskScore}/100 (${res.riskLevel}) · ${res.enginesRun.length} محركات`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'live_threat_pulse': {
        const refresh = Boolean(args.refresh);
        const pulse = await fetchLiveThreatPulse(refresh);
        return {
          ok: true,
          summary: `Live Pulse · KEV(${pulse.summary.kevCatalogTotal}) · C2(${pulse.summary.activeBotnetC2Count}) · Advisories(${pulse.summary.advisoriesCount}) · CloudIncidents(${pulse.summary.activeCloudIncidents})`,
          data: {
            fetchedAt: pulse.fetchedAt,
            summary: pulse.summary,
            newestKev: pulse.kevItems.slice(0, 6),
            latestAdvisories: pulse.advisories.slice(0, 5),
            recentCriticalCves: pulse.recentCves.slice(0, 6),
            activeBotnetC2s: pulse.botnetC2s.slice(0, 6),
            cloudStatus: pulse.cloudStatus,
          },
          durationMs: Date.now() - startedAt,
        };
      }

      case 'asn_bgp_intel': {
        const target = String(args.target || args.asn || args.ip || '');
        const res = await investigateAsnBgp(target);
        return {
          ok: true,
          summary: `BGP ${res.asn || res.target} · ${res.holder || 'RIPEstat'} · ${res.announcedPrefixesCount ?? 0} prefixes`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'threat_feed_ioc': {
        const indicator = String(args.indicator || args.target || args.ioc || '');
        const res = await checkThreatFeedsIoc(indicator);
        return {
          ok: true,
          summary: `ThreatFeed ${res.indicator} · ${res.verdict} (TF:${res.threatFoxMatches.length}, Feodo:${res.feodoBotnetC2Matches.length})`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'code_repo_osint': {
        const target = String(args.target || args.repo || args.url || '');
        const res = await investigateCodeRepoOsint(target);
        return {
          ok: Boolean(res.found),
          summary: res.found
            ? `GitHub ${res.fullName || res.login} · ${res.mode === 'repository' ? `${res.stars ?? 0}★` : `${res.publicRepos ?? 0} repos`}`
            : res.error || `GitHub ${target} غير موجود`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'username_recon': {
        const username = String(args.username || args.handle || '');
        const res = await runUsernameReconAgentTool(username);
        return {
          ok: true,
          summary: `SOCMINT @${res.username} · ${res.foundCount}/${res.checkedCount} حسابات مؤكدة`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'security_headers_audit': {
        const url = String(args.url || args.target || '');
        const res = await auditSecurityHeadersDeep(url);
        return {
          ok: true,
          summary: `SecHeaders ${res.targetUrl} · Grade ${res.grade} (${res.score}/100) · TLS ${res.tlsProtocol || 'N/A'}`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'hash_malware_lookup': {
        const hash = String(args.hash || '');
        const res = await lookupFileHashIntel(hash);
        return {
          ok: true,
          summary: `${res.hashType} ${res.hash.slice(0, 12)}... · ${res.verdict}`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'whois_reverse_pivot': {
        const domain = String(args.domain || '');
        const res = await pivotDomainInfrastructure(domain);
        return {
          ok: true,
          summary: `Pivot ${res.domain} · Siblings(${res.siblingExternalDomainsInSameCert.length}) · Subdomains(${res.subdomainsCount})`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'js_endpoint_miner': {
        const url = String(args.url || args.target || '');
        const res = await mineJsAndApiEndpoints(url);
        return {
          ok: true,
          summary: `JS Miner ${res.targetUrl} · ${res.scriptsScanned} JS · APIs(${res.apiEndpoints.length}) · Secrets(${res.potentialSecrets.length}) · Maps(${res.exposedSourceMaps.length})`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'cloud_tenant_recon': {
        const domain = String(args.domain || args.target || '');
        const res = await auditCloudAndTakeover(domain);
        return {
          ok: true,
          summary: `Cloud/SPF ${res.domain} · ${res.mailProvider} · SPF(${res.spfAudit.totalDnsLookups}/10) · Takeover(${res.takeoverFindings.length})`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'origin_ip_hunter': {
        const domain = String(args.domain || args.target || '');
        const res = await huntOriginIpBehindCdn(domain);
        return {
          ok: true,
          summary: `OriginHunter ${res.domain} · WAF(${res.detectedWafCdn.join('/') || 'None'}) · Candidates(${res.candidateCount})`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'package_supply_chain': {
        const target = String(args.target || args.package || '');
        const eco = args.ecosystem === 'npm' || args.ecosystem === 'PyPI' ? args.ecosystem : 'auto';
        const res = await auditPackageSupplyChain(target, eco);
        return {
          ok: true,
          summary: `SupplyChain · Audited(${res.totalAudited}) · Vulnerable(${res.vulnerablePackagesCount})`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'entity_public_dossier': {
        const query = String(args.query || args.target || '');
        const res = await aggregateEntityPublicDossier(query);
        return {
          ok: true,
          summary: `Dossier "${res.query}" · Wiki(${res.wikipedia.found ? 'Yes' : 'No'}) · GitHub(${res.github.found ? 'Yes' : 'No'}) · HN(${res.hackerNewsMentions.length})`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'exposed_env_audit': {
        const url = String(args.url || args.target || '');
        const res = await auditExposedPathsAndConfigs(url);
        return {
          ok: true,
          summary: `ExposedAudit ${res.targetOrigin} · Verified(${res.exposedCount}/${res.probedCount}) · Critical/High(${res.criticalCount}) · Risk ${res.riskLevel}`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'cert_transparency_timeline': {
        const domain = String(args.domain || args.target || '');
        const res = await analyzeCertTransparencyTimeline(domain);
        return {
          ok: true,
          summary: `CT Timeline ${res.domain} · Certs(${res.totalCertificatesSampled}) · Subdomains(${res.uniqueSubdomainsCount}) · Sensitive(${res.sensitiveHosts.length})`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'email_auth_deep_audit': {
        const domain = String(args.domain || args.target || '');
        const res = await auditEmailAuthAndDnssec(domain);
        return {
          ok: true,
          summary: `EmailAuth ${res.domain} · Grade ${res.grade} (${res.score}/100) · DKIM(${res.dkim.foundSelectors.length}) · DNSSEC(${res.dnssec.signed ? 'Yes' : 'No'})`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'bgp_peering_network_map': {
        const target = String(args.target || args.asn || '');
        const res = await mapBgpAndPeeringNetwork(target);
        return {
          ok: true,
          summary: `BGP/Peering ${res.asn} (${res.holder}) · Prefixes(${res.announcedPrefixesCount}) · IXPs(${res.peeringDb.ixpCount})`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'blockchain_tx_explorer': {
        const query = String(args.query || args.txid || args.hash || '');
        const res = await inspectBlockchainTxOrEns(query);
        return {
          ok: true,
          summary: `Chain ${res.network} (${res.mode}) · ${res.query.slice(0, 16)}...`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      case 'inspect_uploaded_artifact': {
        const artifactId = String(args.artifactId || args.id || '');
        const focus = args.focus ? String(args.focus) : undefined;
        const res = await inspectUploadedArtifactForensics(artifactId, focus);
        return {
          ok: true,
          summary: `Forensics ${res.filename} (${res.magicType}) · Entropy ${res.shannonEntropy} · SHA256 ${String(res.hashes?.sha256 || '').slice(0, 10)}...`,
          data: res,
          durationMs: Date.now() - startedAt,
        };
      }

      default:
        return {
          ok: false,
          summary: `أداة غير معروفة: ${name}`,
          data: { error: `Unknown tool: ${name}` },
          durationMs: Date.now() - startedAt,
        };
    }
  } catch (err: any) {
    return {
      ok: false,
      summary: err?.message || 'فشل تنفيذ الأداة',
      data: { error: err?.message || 'Tool execution error' },
      durationMs: Date.now() - startedAt,
    };
  }
}
