import crypto from 'crypto';
import exifr from 'exifr';
import { extractAndAnalyzeIocs } from './osintIntel';

export type ArtifactCategory =
  | 'image'
  | 'video'
  | 'audio'
  | 'packet'
  | 'email'
  | 'pdf'
  | 'archive_binary'
  | 'document_code';

export interface StoredArtifact {
  id: string;
  filename: string;
  mimeType: string;
  sizeBytes: number;
  category: ArtifactCategory;
  magicType: string;
  sha256: string;
  md5: string;
  sha1: string;
  entropy: number;
  buffer: Buffer;
  uploadedAt: number;
}

export interface UploadedArtifactManifest {
  artifactId: string;
  filename: string;
  mimeType: string;
  sizeBytes: number;
  category: ArtifactCategory;
  magicType: string;
  sha256: string;
  md5: string;
  entropy: number;
  multimodalSupported: boolean;
}

const MAX_ARTIFACTS = 40;
const ARTIFACT_TTL_MS = 45 * 60 * 1000; // 45 minutes
const MAX_UPLOAD_BYTES = 26 * 1024 * 1024; // 26 MB

const artifactVault = new Map<string, StoredArtifact>();

function pruneArtifacts() {
  const now = Date.now();
  for (const [id, entry] of artifactVault.entries()) {
    if (now - entry.uploadedAt > ARTIFACT_TTL_MS) {
      artifactVault.delete(id);
    }
  }
  while (artifactVault.size >= MAX_ARTIFACTS) {
    const oldest = artifactVault.keys().next().value;
    if (!oldest) break;
    artifactVault.delete(oldest);
  }
}

export function computeShannonEntropy(buf: Buffer): number {
  if (!buf || buf.length === 0) return 0;
  const sample = buf.length > 512 * 1024 ? buf.subarray(0, 512 * 1024) : buf;
  const counts = new Uint32Array(256);
  for (let i = 0; i < sample.length; i++) {
    counts[sample[i]]++;
  }
  let entropy = 0;
  const len = sample.length;
  for (let i = 0; i < 256; i++) {
    const c = counts[i];
    if (c > 0) {
      const p = c / len;
      entropy -= p * Math.log2(p);
    }
  }
  return Number(entropy.toFixed(3));
}

export function detectMagicSignature(buf: Buffer, filename: string, declaredMime: string): {
  magicType: string;
  inferredMime: string;
  category: ArtifactCategory;
} {
  const ext = filename.split('.').pop()?.toLowerCase() || '';
  const mime = (declaredMime || '').toLowerCase();

  if (buf.length >= 4) {
    const h4 = buf.subarray(0, 4).toString('hex');
    const h8 = buf.subarray(0, Math.min(8, buf.length)).toString('hex');

    if (h8 === '89504e470d0a1a0a') return { magicType: 'PNG Image', inferredMime: 'image/png', category: 'image' };
    if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
      return { magicType: 'JPEG Image', inferredMime: 'image/jpeg', category: 'image' };
    }
    if (buf.subarray(0, 4).toString('ascii') === 'GIF8') {
      return { magicType: 'GIF Image', inferredMime: 'image/gif', category: 'image' };
    }
    if (buf.subarray(0, 4).toString('ascii') === 'RIFF' && buf.length >= 12) {
      const sub = buf.subarray(8, 12).toString('ascii');
      if (sub === 'WEBP') return { magicType: 'WebP Image', inferredMime: 'image/webp', category: 'image' };
      if (sub === 'WAVE') return { magicType: 'WAV Audio', inferredMime: 'audio/wav', category: 'audio' };
      if (sub === 'AVI ') return { magicType: 'AVI Video', inferredMime: 'video/x-msvideo', category: 'video' };
    }
    if (buf.subarray(0, 4).toString('ascii') === '%PDF') {
      return { magicType: 'PDF Document', inferredMime: 'application/pdf', category: 'pdf' };
    }
    if (h4 === 'd4c3b2a1' || h4 === 'a1b2c3d4' || h4 === '4d3cb2a1' || h4 === 'a1b23c4d') {
      return { magicType: 'PCAP Packet Capture', inferredMime: 'application/vnd.tcpdump.pcap', category: 'packet' };
    }
    if (h4 === '0a0d0d0a') {
      return { magicType: 'PCAPNG Packet Capture', inferredMime: 'application/x-pcapng', category: 'packet' };
    }
    if (buf[0] === 0x4d && buf[1] === 0x5a) {
      return { magicType: 'Windows PE Executable (MZ)', inferredMime: 'application/x-msdownload', category: 'archive_binary' };
    }
    if (h4 === '7f454c46') {
      return { magicType: 'Linux ELF Binary', inferredMime: 'application/x-elf', category: 'archive_binary' };
    }
    if (h4 === '504b0304' || h4 === '504b0506') {
      const isApk = ext === 'apk';
      const isDoc = ['docx', 'xlsx', 'pptx'].includes(ext);
      return {
        magicType: isApk ? 'Android APK Archive' : isDoc ? `Office OpenXML (${ext.toUpperCase()})` : 'ZIP Archive',
        inferredMime: mime || 'application/zip',
        category: 'archive_binary',
      };
    }
    if (buf[0] === 0x1f && buf[1] === 0x8b) {
      return { magicType: 'GZIP Archive', inferredMime: 'application/gzip', category: 'archive_binary' };
    }
    if (h4 === '1a45dfa3') {
      return {
        magicType: ext === 'mkv' ? 'Matroska Video' : 'WebM Media',
        inferredMime: mime || 'video/webm',
        category: ext === 'weba' ? 'audio' : 'video',
      };
    }
    if (buf.length >= 12 && buf.subarray(4, 8).toString('ascii') === 'ftyp') {
      return {
        magicType: 'MP4 / ISO Base Media',
        inferredMime: mime || 'video/mp4',
        category: ext === 'm4a' || mime.startsWith('audio/') ? 'audio' : 'video',
      };
    }
    if (buf.subarray(0, 3).toString('ascii') === 'ID3' || (buf[0] === 0xff && (buf[1] & 0xe0) === 0xe0)) {
      return { magicType: 'MP3 Audio', inferredMime: 'audio/mpeg', category: 'audio' };
    }
    if (buf.subarray(0, 4).toString('ascii') === 'OggS') {
      return { magicType: 'OGG Media', inferredMime: 'audio/ogg', category: 'audio' };
    }
    if (buf.subarray(0, 4).toString('ascii') === 'fLaC') {
      return { magicType: 'FLAC Audio', inferredMime: 'audio/flac', category: 'audio' };
    }
    if (buf.subarray(0, 15).toString('ascii') === 'SQLite format 3') {
      return { magicType: 'SQLite 3 Database', inferredMime: 'application/x-sqlite3', category: 'archive_binary' };
    }
  }

  // Fallback by extension & MIME
  if (ext === 'har' || ext === 'pcap' || ext === 'pcapng' || ext === 'cap') {
    return {
      magicType: ext === 'har' ? 'HTTP Archive (HAR)' : 'Network Capture',
      inferredMime: mime || (ext === 'har' ? 'application/json' : 'application/octet-stream'),
      category: 'packet',
    };
  }
  if (ext === 'eml' || ext === 'msg' || mime === 'message/rfc822') {
    return { magicType: 'Email Message (EML/RFC822)', inferredMime: 'message/rfc822', category: 'email' };
  }
  if (mime.startsWith('image/') || ['png', 'jpg', 'jpeg', 'webp', 'gif', 'bmp', 'svg'].includes(ext)) {
    return { magicType: `Image (${ext || 'unknown'})`, inferredMime: mime || `image/${ext || 'png'}`, category: 'image' };
  }
  if (mime.startsWith('video/') || ['mp4', 'mov', 'webm', 'avi', 'mkv'].includes(ext)) {
    return { magicType: `Video (${ext || 'unknown'})`, inferredMime: mime || `video/${ext || 'mp4'}`, category: 'video' };
  }
  if (mime.startsWith('audio/') || ['mp3', 'wav', 'ogg', 'm4a', 'aac', 'flac'].includes(ext)) {
    return { magicType: `Audio (${ext || 'unknown'})`, inferredMime: mime || `audio/${ext || 'mpeg'}`, category: 'audio' };
  }
  if (ext === 'pdf' || mime === 'application/pdf') {
    return { magicType: 'PDF Document', inferredMime: 'application/pdf', category: 'pdf' };
  }
  if (['zip', 'tar', 'gz', '7z', 'rar', 'exe', 'dll', 'so', 'bin', 'apk', 'elf'].includes(ext)) {
    return { magicType: `Binary/Archive (${ext.toUpperCase()})`, inferredMime: mime || 'application/octet-stream', category: 'archive_binary' };
  }

  return {
    magicType: 'Text / Structured Log / Script',
    inferredMime: mime || 'text/plain',
    category: 'document_code',
  };
}

export function isMultimodalMimeSupported(mimeType: string, sizeBytes: number): boolean {
  if (sizeBytes > 16 * 1024 * 1024) return false;
  const m = mimeType.toLowerCase();
  return (
    m.startsWith('image/png') ||
    m.startsWith('image/jpeg') ||
    m.startsWith('image/webp') ||
    m.startsWith('image/gif') ||
    m.startsWith('video/mp4') ||
    m.startsWith('video/webm') ||
    m.startsWith('video/quicktime') ||
    m.startsWith('audio/') ||
    m === 'application/pdf'
  );
}

export function saveUploadedArtifact(params: {
  filename: string;
  mimeType?: string;
  buffer: Buffer;
}): UploadedArtifactManifest {
  if (!params.buffer || params.buffer.length === 0) {
    throw new Error('الملف المرفوع فارغ.');
  }
  if (params.buffer.length > MAX_UPLOAD_BYTES) {
    throw new Error(`حجم الملف يتجاوز الحد الأقصى المسموح (${Math.round(MAX_UPLOAD_BYTES / (1024 * 1024))} MB).`);
  }

  pruneArtifacts();

  const cleanName = pathSanitizeFilename(params.filename || 'artifact.bin');
  const detected = detectMagicSignature(params.buffer, cleanName, params.mimeType || '');
  const sha256 = crypto.createHash('sha256').update(params.buffer).digest('hex');
  const sha1 = crypto.createHash('sha1').update(params.buffer).digest('hex');
  const md5 = crypto.createHash('md5').update(params.buffer).digest('hex');
  const entropy = computeShannonEntropy(params.buffer);

  const id = `art_${Date.now().toString(36)}_${crypto.randomBytes(4).toString('hex')}`;
  const entry: StoredArtifact = {
    id,
    filename: cleanName,
    mimeType: detected.inferredMime,
    sizeBytes: params.buffer.length,
    category: detected.category,
    magicType: detected.magicType,
    sha256,
    md5,
    sha1,
    entropy,
    buffer: params.buffer,
    uploadedAt: Date.now(),
  };

  artifactVault.set(id, entry);

  return {
    artifactId: entry.id,
    filename: entry.filename,
    mimeType: entry.mimeType,
    sizeBytes: entry.sizeBytes,
    category: entry.category,
    magicType: entry.magicType,
    sha256: entry.sha256,
    md5: entry.md5,
    entropy: entry.entropy,
    multimodalSupported: isMultimodalMimeSupported(entry.mimeType, entry.sizeBytes),
  };
}

export function getUploadedArtifact(artifactId: string): StoredArtifact | undefined {
  pruneArtifacts();
  return artifactVault.get(artifactId);
}

export function getArtifactInlineDataPart(
  artifactId: string
): { inlineData: { mimeType: string; data: string } } | null {
  const entry = getUploadedArtifact(artifactId);
  if (!entry || !isMultimodalMimeSupported(entry.mimeType, entry.sizeBytes)) {
    return null;
  }
  return {
    inlineData: {
      mimeType: entry.mimeType,
      data: entry.buffer.toString('base64'),
    },
  };
}

function pathSanitizeFilename(name: string): string {
  return name.replace(/[\\/:*?"<>|\x00-\x1f]/g, '_').slice(0, 140) || 'artifact.bin';
}

function extractPrintableStrings(buf: Buffer, minLen = 5, maxStrings = 120): string[] {
  const sample = buf.length > 1024 * 1024 ? buf.subarray(0, 1024 * 1024) : buf;
  const out: string[] = [];
  const seen = new Set<string>();
  let current = '';

  for (let i = 0; i < sample.length; i++) {
    const ch = sample[i];
    if (ch >= 0x20 && ch <= 0x7e) {
      current += String.fromCharCode(ch);
      if (current.length > 220) {
        if (!seen.has(current)) {
          seen.add(current);
          out.push(current);
          if (out.length >= maxStrings) return out;
        }
        current = '';
      }
    } else {
      if (current.length >= minLen && !seen.has(current)) {
        seen.add(current);
        out.push(current);
        if (out.length >= maxStrings) return out;
      }
      current = '';
    }
  }
  if (current.length >= minLen && !seen.has(current) && out.length < maxStrings) {
    out.push(current);
  }
  return out;
}

function listZipEntries(buf: Buffer): string[] {
  const names: string[] = [];
  let offset = 0;
  while (offset + 30 < buf.length && names.length < 80) {
    const sig = buf.readUInt32LE(offset);
    if (sig === 0x04034b50) {
      const fnameLen = buf.readUInt16LE(offset + 26);
      const extraLen = buf.readUInt16LE(offset + 28);
      const compSize = buf.readUInt32LE(offset + 18);
      const nameStart = offset + 30;
      if (nameStart + fnameLen <= buf.length) {
        const name = buf.subarray(nameStart, nameStart + fnameLen).toString('utf8');
        names.push(name);
      }
      const next = nameStart + fnameLen + extraLen + compSize;
      if (next <= offset) break;
      offset = next;
    } else {
      break;
    }
  }
  return names;
}

function inspectHarText(rawText: string) {
  const parsed = JSON.parse(rawText);
  const entries = Array.isArray(parsed?.log?.entries) ? parsed.log.entries : [];
  const hosts = new Set<string>();
  const serverIps = new Set<string>();
  const methods: Record<string, number> = {};
  const statusCodes: Record<string, number> = {};
  const sensitiveHeadersFound: Array<{ url: string; header: string }> = [];
  const sampleRequests: Array<{ method: string; url: string; status: number; serverIp?: string; mime?: string }> = [];

  for (const e of entries.slice(0, 400)) {
    const method = String(e?.request?.method || 'GET');
    const urlStr = String(e?.request?.url || '');
    const status = Number(e?.response?.status || 0);
    const serverIp = e?.serverIPAddress ? String(e.serverIPAddress) : undefined;
    const mime = e?.response?.content?.mimeType ? String(e.response.content.mimeType) : undefined;

    methods[method] = (methods[method] || 0) + 1;
    if (status) statusCodes[String(status)] = (statusCodes[String(status)] || 0) + 1;
    if (serverIp) serverIps.add(serverIp);

    try {
      const u = new URL(urlStr);
      hosts.add(u.hostname);
    } catch {}

    const reqHeaders = Array.isArray(e?.request?.headers) ? e.request.headers : [];
    for (const h of reqHeaders) {
      const hName = String(h?.name || '').toLowerCase();
      if (['authorization', 'cookie', 'x-api-key', 'x-auth-token'].includes(hName) && sensitiveHeadersFound.length < 15) {
        sensitiveHeadersFound.push({ url: urlStr.slice(0, 100), header: hName });
      }
    }

    if (sampleRequests.length < 25) {
      sampleRequests.push({ method, url: urlStr.slice(0, 140), status, serverIp, mime });
    }
  }

  return {
    harVersion: parsed?.log?.version,
    creator: parsed?.log?.creator?.name,
    totalRequests: entries.length,
    uniqueHosts: Array.from(hosts).slice(0, 50),
    serverIps: Array.from(serverIps).slice(0, 30),
    methods,
    statusCodes,
    sensitiveHeadersCount: sensitiveHeadersFound.length,
    sensitiveHeadersSample: sensitiveHeadersFound,
    sampleRequests,
  };
}

function inspectPcapBinary(buf: Buffer) {
  const h4 = buf.subarray(0, 4).toString('hex');
  const isPcapNg = h4 === '0a0d0d0a';
  let format = isPcapNg ? 'PCAPNG' : 'PCAP';
  let packetCount = 0;
  let firstTs: string | undefined;
  let lastTs: string | undefined;
  let linkType: number | undefined;

  if (!isPcapNg && buf.length >= 24) {
    const littleEndian = h4 === 'd4c3b2a1' || h4 === '4d3cb2a1';
    const nano = h4 === '4d3cb2a1' || h4 === 'a1b23c4d';
    linkType = littleEndian ? buf.readUInt32LE(20) : buf.readUInt32BE(20);
    format = nano ? 'PCAP (Nanosecond)' : 'PCAP (Microsecond)';
    let offset = 24;
    while (offset + 16 <= buf.length && packetCount < 50000) {
      const tsSec = littleEndian ? buf.readUInt32LE(offset) : buf.readUInt32BE(offset);
      const inclLen = littleEndian ? buf.readUInt32LE(offset + 8) : buf.readUInt32BE(offset + 8);
      if (inclLen > 262144 || offset + 16 + inclLen > buf.length) break;
      const iso = new Date(tsSec * 1000).toISOString();
      if (!firstTs) firstTs = iso;
      lastTs = iso;
      packetCount++;
      offset += 16 + inclLen;
    }
  } else if (isPcapNg) {
    let offset = 0;
    while (offset + 12 <= buf.length && packetCount < 50000) {
      const blockType = buf.readUInt32LE(offset);
      const blockLen = buf.readUInt32LE(offset + 4);
      if (blockLen < 12 || offset + blockLen > buf.length) break;
      if (blockType === 0x00000006 || blockType === 0x00000003) {
        packetCount++;
      }
      offset += blockLen;
    }
  }

  const strings = extractPrintableStrings(buf, 6, 140);
  const combinedStrings = strings.join('\n');
  const iocs = extractAndAnalyzeIocs(combinedStrings);

  const httpLines = strings.filter((s) =>
    /^(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|HTTP\/1\.|Host:|User-Agent:|Cookie:|Authorization:)/i.test(s)
  );
  const dnsOrHostCandidates = Array.from(
    new Set(
      strings
        .filter((s) => /\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\b/i.test(s))
        .flatMap((s) => s.match(/\b[a-z0-9-]+(?:\.[a-z0-9-]+){1,4}\b/gi) || [])
    )
  ).slice(0, 40);

  return {
    format,
    linkType,
    packetCount,
    captureWindow: firstTs ? { firstPacketUtc: firstTs, lastPacketUtc: lastTs } : undefined,
    httpCleartextSample: httpLines.slice(0, 25),
    extractedHostnames: dnsOrHostCandidates,
    iocs,
    printableStringsSample: strings.slice(0, 40),
  };
}

function detectPotentialSecrets(text: string): Array<{ type: string; preview: string }> {
  const patterns: Array<{ type: string; regex: RegExp }> = [
    { type: 'Google API Key', regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g },
    { type: 'AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/g },
    { type: 'GitHub Token', regex: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g },
    { type: 'Private Key Header', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
    { type: 'Bearer Token', regex: /Bearer\s+[A-Za-z0-9\-._~+/]{20,}=*/gi },
    { type: 'JWT Token', regex: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b/g },
  ];
  const findings: Array<{ type: string; preview: string }> = [];
  for (const p of patterns) {
    const matches = text.match(p.regex);
    if (matches) {
      for (const m of matches.slice(0, 4)) {
        findings.push({
          type: p.type,
          preview: m.length > 18 ? `${m.slice(0, 8)}...${m.slice(-4)}` : m,
        });
      }
    }
  }
  return findings;
}

export async function inspectUploadedArtifactForensics(
  artifactId: string,
  focus?: string
): Promise<Record<string, any>> {
  const artifact = getUploadedArtifact(artifactId);
  if (!artifact) {
    throw new Error(`لم يتم العثور على الملف المرفق (${artifactId}) أو انتهت صلاحية الجلسة. أعد رفع الملف.`);
  }

  const base: Record<string, any> = {
    artifactId: artifact.id,
    filename: artifact.filename,
    mimeType: artifact.mimeType,
    category: artifact.category,
    magicType: artifact.magicType,
    sizeBytes: artifact.sizeBytes,
    hashes: {
      sha256: artifact.sha256,
      sha1: artifact.sha1,
      md5: artifact.md5,
    },
    shannonEntropy: artifact.entropy,
    highEntropyWarning: artifact.entropy >= 7.2,
    focus: focus || 'auto',
  };

  if (artifact.category === 'image') {
    try {
      const exif = await exifr.parse(artifact.buffer, {
        tiff: true,
        exif: true,
        gps: true,
        iptc: true,
        xmp: true,
      });
      const cleanExif = exif
        ? Object.fromEntries(
            Object.entries(exif)
              .filter(([, v]) => v !== undefined && v !== null && (typeof v !== 'object' || v instanceof Date))
              .slice(0, 45)
          )
        : null;
      const lat = typeof exif?.latitude === 'number' ? Number(exif.latitude.toFixed(6)) : undefined;
      const lon = typeof exif?.longitude === 'number' ? Number(exif.longitude.toFixed(6)) : undefined;

      base.imageForensics = {
        hasExifMetadata: Boolean(exif && Object.keys(exif).length > 0),
        cameraMake: exif?.Make,
        cameraModel: exif?.Model,
        software: exif?.Software || exif?.CreatorTool,
        dateTimeOriginal: exif?.DateTimeOriginal || exif?.CreateDate,
        dimensions:
          exif?.ImageWidth && exif?.ImageHeight ? `${exif.ImageWidth}x${exif.ImageHeight}` : undefined,
        gps:
          lat !== undefined && lon !== undefined
            ? {
                latitude: lat,
                longitude: lon,
                googleMapsUrl: `https://maps.google.com/?q=${lat},${lon}`,
              }
            : null,
        rawExifSample: cleanExif,
      };
    } catch (e: any) {
      base.imageForensics = {
        hasExifMetadata: false,
        note: 'لا توجد بيانات EXIF أو أنها مجرّدة مسبقاً.',
        error: e?.message,
      };
    }
    return base;
  }

  if (artifact.category === 'packet') {
    const ext = artifact.filename.split('.').pop()?.toLowerCase();
    if (ext === 'har' || artifact.buffer.subarray(0, 200).toString('utf8').trimStart().startsWith('{')) {
      try {
        base.harAnalysis = inspectHarText(artifact.buffer.toString('utf8'));
        return base;
      } catch {
        // Fall through to PCAP/text inspection
      }
    }
    base.packetAnalysis = inspectPcapBinary(artifact.buffer);
    return base;
  }

  if (artifact.category === 'email') {
    const rawEmail = artifact.buffer.toString('utf8', 0, Math.min(artifact.buffer.length, 250_000));
    const headerEnd = rawEmail.search(/\r?\n\r?\n/);
    const headerBlock = headerEnd > 0 ? rawEmail.slice(0, headerEnd) : rawEmail.slice(0, 12000);
    const bodySnippet = headerEnd > 0 ? rawEmail.slice(headerEnd + 2, headerEnd + 6000) : '';
    const getHdr = (name: string) => {
      const m = headerBlock.match(new RegExp(`^${name}:\\s*(.+)$`, 'im'));
      return m ? m[1].trim() : undefined;
    };
    const receivedLines = headerBlock.match(/^Received:\s*[\s\S]*?(?=\r?\n[^\s]|$)/gim) || [];
    const iocs = extractAndAnalyzeIocs(rawEmail.slice(0, 80_000));

    base.emailForensics = {
      from: getHdr('From'),
      to: getHdr('To'),
      subject: getHdr('Subject'),
      date: getHdr('Date'),
      returnPath: getHdr('Return-Path'),
      replyTo: getHdr('Reply-To'),
      authenticationResults: getHdr('Authentication-Results'),
      receivedHopsCount: receivedLines.length,
      receivedHops: receivedLines.slice(0, 12),
      extractedIocs: iocs,
      bodyPreview: bodySnippet.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 1500),
    };
    return base;
  }

  if (artifact.category === 'archive_binary') {
    const zipEntries = artifact.magicType.includes('ZIP') || artifact.magicType.includes('APK') || artifact.magicType.includes('Office')
      ? listZipEntries(artifact.buffer)
      : [];
    const strings = extractPrintableStrings(artifact.buffer, 6, 120);
    const iocs = extractAndAnalyzeIocs(strings.join('\n'));
    const secrets = detectPotentialSecrets(strings.join('\n'));
    base.binaryForensics = {
      isPackedOrEncryptedLikely: artifact.entropy >= 7.2,
      archiveEntriesCount: zipEntries.length,
      archiveEntriesSample: zipEntries.slice(0, 50),
      extractedIocs: iocs,
      potentialSecrets: secrets,
      interestingStrings: strings.slice(0, 60),
    };
    return base;
  }

  if (artifact.category === 'video' || artifact.category === 'audio' || artifact.category === 'pdf') {
    const strings = extractPrintableStrings(artifact.buffer, 6, 80);
    const iocs = extractAndAnalyzeIocs(strings.join('\n'));
    base.mediaOrDocumentForensics = {
      multimodalAttachedToModel: isMultimodalMimeSupported(artifact.mimeType, artifact.sizeBytes),
      note: 'الملف متاح للتحليل البصري/السمعي/المستنداتي المباشر من قِبل النموذج إلى جانب البصمات والتواقيع السداسية.',
      extractedAsciiLinksOrIocs: iocs.totalCount > 0 ? iocs : undefined,
      metadataStringsSample: strings.slice(0, 30),
    };
    return base;
  }

  // document_code / logs / json / csv / scripts
  const rawText = artifact.buffer.toString('utf8', 0, Math.min(artifact.buffer.length, 300_000));
  const lines = rawText.split(/\r?\n/);
  const iocs = extractAndAnalyzeIocs(rawText.slice(0, 100_000));
  const secrets = detectPotentialSecrets(rawText.slice(0, 100_000));

  base.textForensics = {
    totalLinesSampled: lines.length,
    nonEmptyLines: lines.filter((l) => l.trim().length > 0).length,
    potentialSecretsFound: secrets,
    extractedIocs: iocs,
    contentPreview: rawText.slice(0, 4500),
    truncated: artifact.buffer.length > 4500,
  };
  return base;
}
