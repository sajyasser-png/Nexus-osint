import { InvestigationCase, InvestigationLogEntry } from '../types/osint';

export interface InvestigationExportFilters {
  targetQuery?: string;
  operationType?: string;
  operationLabel?: string;
  riskLevel?: string;
  fromDate?: string;
  toDate?: string;
}

export interface PdfExportOptions {
  lang: 'ar' | 'en';
  filters?: InvestigationExportFilters;
  operationLabelsMap?: Record<string, { ar: string; en: string }>;
  fileNamePrefix?: string;
  reportTitleAr?: string;
  reportTitleEn?: string;
}

const A4_PT_WIDTH = 595.28;
const A4_PT_HEIGHT = 841.89;
const PAGE_PX_WIDTH = 1240;
const PAGE_PX_HEIGHT = 1754;
const MARGIN_X = 68;
const MARGIN_TOP = 64;
const FOOTER_HEIGHT = 76;
const CONTENT_WIDTH = PAGE_PX_WIDTH - MARGIN_X * 2;

function toLocalYmd(date: Date): string {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, '0');
  const d = String(date.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function base64ToUint8Array(base64: string): Uint8Array {
  const binary = atob(base64);
  const len = binary.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function asciiBytes(str: string): Uint8Array {
  const bytes = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) {
    bytes[i] = str.charCodeAt(i) & 0xff;
  }
  return bytes;
}

/**
 * Zero-dependency spec-compliant PDF 1.4 writer wrapping high-DPI JPEG pages.
 * Guarantees crisp RTL Arabic shaping via browser HarfBuzz/Canvas without font-encoding garbling.
 */
function buildPdfFromJpegPages(
  pages: Array<{ bytes: Uint8Array; width: number; height: number }>
): Uint8Array {
  const chunks: Uint8Array[] = [];
  let cursor = 0;
  const offsets: number[] = [0]; // index 0 unused (object 0)

  const pushChunk = (u8: Uint8Array) => {
    chunks.push(u8);
    cursor += u8.length;
  };

  const pushStr = (s: string) => {
    pushChunk(asciiBytes(s));
  };

  // PDF Header with binary comment bytes
  pushChunk(new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x34, 0x0a, 0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a]));

  // Object 1: Catalog
  offsets[1] = cursor;
  pushStr('1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');

  // Page object IDs start at 3 (each page uses 3 objects: Page, Contents, Image)
  const pageIds: number[] = [];
  for (let i = 0; i < pages.length; i++) {
    pageIds.push(3 + i * 3);
  }

  // Object 2: Pages tree
  offsets[2] = cursor;
  pushStr(
    `2 0 obj\n<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${pages.length} >>\nendobj\n`
  );

  for (let i = 0; i < pages.length; i++) {
    const page = pages[i];
    const pageObjId = 3 + i * 3;
    const contentObjId = pageObjId + 1;
    const imageObjId = pageObjId + 2;

    // Page Object
    offsets[pageObjId] = cursor;
    pushStr(
      `${pageObjId} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${A4_PT_WIDTH} ${A4_PT_HEIGHT}] /Resources << /XObject << /Im0 ${imageObjId} 0 R >> >> /Contents ${contentObjId} 0 R >>\nendobj\n`
    );

    // Content stream drawing the full-page JPEG XObject
    const streamCmd = `q\n${A4_PT_WIDTH} 0 0 ${A4_PT_HEIGHT} 0 0 cm\n/Im0 Do\nQ\n`;
    offsets[contentObjId] = cursor;
    pushStr(
      `${contentObjId} 0 obj\n<< /Length ${streamCmd.length} >>\nstream\n${streamCmd}endstream\nendobj\n`
    );

    // Image XObject (DCTDecode raw JPEG)
    offsets[imageObjId] = cursor;
    pushStr(
      `${imageObjId} 0 obj\n<< /Type /XObject /Subtype /Image /Width ${page.width} /Height ${page.height} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${page.bytes.length} >>\nstream\n`
    );
    pushChunk(page.bytes);
    pushStr('\nendstream\nendobj\n');
  }

  const totalObjects = 2 + pages.length * 3;
  const xrefStart = cursor;

  pushStr(`xref\n0 ${totalObjects + 1}\n`);
  pushStr('0000000000 65535 f \n');
  for (let id = 1; id <= totalObjects; id++) {
    const offStr = String(offsets[id] || 0).padStart(10, '0');
    pushStr(`${offStr} 00000 n \n`);
  }

  pushStr(`trailer\n<< /Size ${totalObjects + 1} /Root 1 0 R >>\nstartxref\n${xrefStart}\n%%EOF\n`);

  const merged = new Uint8Array(cursor);
  let pos = 0;
  for (const ch of chunks) {
    merged.set(ch, pos);
    pos += ch.length;
  }
  return merged;
}

function wrapCanvasText(
  ctx: CanvasRenderingContext2D,
  text: string,
  maxWidth: number,
  maxLines = 4
): string[] {
  const clean = String(text || '').replace(/\s+/g, ' ').trim();
  if (!clean) return [];

  const words = clean.split(' ');
  const lines: string[] = [];
  let current = '';

  const pushWrappedLongToken = (token: string) => {
    let chunk = '';
    for (const ch of token) {
      const candidate = chunk + ch;
      if (ctx.measureText(candidate).width > maxWidth && chunk.length > 0) {
        lines.push(chunk);
        chunk = ch;
        if (lines.length >= maxLines) return;
      } else {
        chunk = candidate;
      }
    }
    current = chunk;
  };

  for (const word of words) {
    if (lines.length >= maxLines) break;
    const candidate = current ? `${current} ${word}` : word;
    if (ctx.measureText(candidate).width <= maxWidth) {
      current = candidate;
    } else {
      if (current) {
        lines.push(current);
        current = '';
        if (lines.length >= maxLines) break;
      }
      if (ctx.measureText(word).width > maxWidth) {
        pushWrappedLongToken(word);
      } else {
        current = word;
      }
    }
  }

  if (current && lines.length < maxLines) {
    lines.push(current);
  } else if (current && lines.length === maxLines) {
    const last = lines[maxLines - 1];
    lines[maxLines - 1] = last.length > 3 ? `${last.slice(0, -1)}…` : `${last}…`;
  }

  return lines;
}

function drawRoundedRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number
): void {
  const radius = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  ctx.moveTo(x + radius, y);
  ctx.arcTo(x + w, y, x + w, y + h, radius);
  ctx.arcTo(x + w, y + h, x, y + h, radius);
  ctx.arcTo(x, y + h, x, y, radius);
  ctx.arcTo(x, y, x + w, y, radius);
  ctx.closePath();
}

function getSeverityStyles(risk?: InvestigationLogEntry['riskLevel']): {
  bg: string;
  border: string;
  fg: string;
} {
  switch (risk) {
    case 'CRITICAL':
    case 'HIGH':
      return { bg: '#fff1f2', border: '#fda4af', fg: '#be123c' };
    case 'MEDIUM':
      return { bg: '#fffbeb', border: '#fcd34d', fg: '#b45309' };
    case 'LOW':
      return { bg: '#ecfdf5', border: '#6ee7b7', fg: '#047857' };
    default:
      return { bg: '#f1f5f9', border: '#cbd5e1', fg: '#334155' };
  }
}

export function exportInvestigationLogJson(
  entries: InvestigationLogEntry[],
  filters?: InvestigationExportFilters
): void {
  const bySeverity: Record<string, number> = {};
  const byOperation: Record<string, number> = {};

  for (const item of entries) {
    const sev = item.riskLevel || 'INFO';
    bySeverity[sev] = (bySeverity[sev] || 0) + 1;
    byOperation[item.operationType] = (byOperation[item.operationType] || 0) + 1;
  }

  const payload = {
    platform: 'NEXUS OSINT Intelligence Grid',
    reportType: 'Investigation Operations Log',
    exportedAt: new Date().toISOString(),
    filters: {
      targetQuery: filters?.targetQuery?.trim() || null,
      operationType: filters?.operationType || 'all',
      riskLevel: filters?.riskLevel || 'all',
      fromDate: filters?.fromDate || null,
      toDate: filters?.toDate || null,
    },
    statistics: {
      totalMatched: entries.length,
      bySeverity,
      byOperation,
    },
    entries,
  };

  const blob = new Blob([JSON.stringify(payload, null, 2)], {
    type: 'application/json;charset=utf-8',
  });
  triggerBlobDownload(blob, `nexus-investigation-log-${toLocalYmd(new Date())}.json`);
}

export async function exportInvestigationLogPdf(
  entries: InvestigationLogEntry[],
  options: PdfExportOptions
): Promise<void> {
  const isAr = options.lang === 'ar';

  if (typeof document !== 'undefined' && (document as any).fonts?.ready) {
    await Promise.race([
      (document as any).fonts.ready,
      new Promise((resolve) => setTimeout(resolve, 600)),
    ]);
  }

  const canvases: HTMLCanvasElement[] = [];

  const createNewPage = (): { canvas: HTMLCanvasElement; ctx: CanvasRenderingContext2D; y: number } => {
    const canvas = document.createElement('canvas');
    canvas.width = PAGE_PX_WIDTH;
    canvas.height = PAGE_PX_HEIGHT;
    const ctx = canvas.getContext('2d')!;

    // Crisp white printable canvas
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, PAGE_PX_WIDTH, PAGE_PX_HEIGHT);

    // Top thin brand accent rule
    ctx.fillStyle = '#059669';
    ctx.fillRect(0, 0, PAGE_PX_WIDTH, 10);

    canvases.push(canvas);
    return { canvas, ctx, y: MARGIN_TOP };
  };

  let page = createNewPage();
  const { ctx } = page;
  const baseFont = isAr ? '"Readex Pro", system-ui, sans-serif' : 'system-ui, "Readex Pro", sans-serif';
  const monoFont = '"IBM Plex Mono", ui-monospace, SFMono-Regular, monospace';

  // --- Cover Header on Page 1 ---
  const drawCoverHeader = (c: CanvasRenderingContext2D, startY: number): number => {
    let y = startY;
    c.direction = isAr ? 'rtl' : 'ltr';
    c.textAlign = isAr ? 'right' : 'left';
    const anchorX = isAr ? PAGE_PX_WIDTH - MARGIN_X : MARGIN_X;
    const oppX = isAr ? MARGIN_X : PAGE_PX_WIDTH - MARGIN_X;

    // Header Card Container
    drawRoundedRect(c, MARGIN_X, y, CONTENT_WIDTH, 178, 16);
    c.fillStyle = '#f8fafc';
    c.fill();
    c.strokeStyle = '#cbd5e1';
    c.lineWidth = 2;
    c.stroke();

    // Brand tag
    c.font = `700 18px "Chakra Petch", ${baseFont}`;
    c.fillStyle = '#047857';
    c.fillText('NEXUS OSINT · INTELLIGENCE REPORT', anchorX, y + 36);

    // Export date on opposite side
    c.save();
    c.direction = 'ltr';
    c.textAlign = isAr ? 'left' : 'right';
    c.font = `500 16px ${monoFont}`;
    c.fillStyle = '#475569';
    c.fillText(new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC', oppX, y + 36);
    c.restore();

    // Report Main Title
    c.font = `700 32px ${baseFont}`;
    c.fillStyle = '#0f172a';
    c.fillText(
      isAr
        ? options.reportTitleAr || 'تقرير سجل التحقيقات والعمليات الاستخبارية'
        : options.reportTitleEn || 'Investigation Operations Log Report',
      anchorX,
      y + 82
    );

    // Filter Context Line
    const f = options.filters;
    const filterParts: string[] = [];
    if (f?.targetQuery?.trim()) {
      filterParts.push(
        isAr ? `الهدف: "${f.targetQuery.trim()}"` : `Target: "${f.targetQuery.trim()}"`
      );
    }
    if (f?.operationLabel && f.operationType !== 'all') {
      filterParts.push(isAr ? `العملية: ${f.operationLabel}` : `Operation: ${f.operationLabel}`);
    }
    if (f?.riskLevel && f.riskLevel !== 'all') {
      filterParts.push(isAr ? `الخطورة: ${f.riskLevel}` : `Severity: ${f.riskLevel}`);
    }
    if (f?.fromDate || f?.toDate) {
      filterParts.push(
        isAr
          ? `الفترة: ${f.fromDate || 'البداية'} ← ${f.toDate || 'الآن'}`
          : `Dates: ${f.fromDate || 'Start'} → ${f.toDate || 'Now'}`
      );
    }
    const filterLine =
      filterParts.length > 0
        ? filterParts.join('  ·  ')
        : isAr
        ? 'نطاق التقرير: جميع العمليات المسجلة دون تصفية مقيّدة'
        : 'Scope: All recorded investigation operations';

    c.font = `400 17px ${baseFont}`;
    c.fillStyle = '#475569';
    const wrappedFilter = wrapCanvasText(c, filterLine, CONTENT_WIDTH - 48, 1);
    c.fillText(wrappedFilter[0] || '', anchorX, y + 118);

    // KPI Strip
    const highCount = entries.filter(
      (e) => e.riskLevel === 'HIGH' || e.riskLevel === 'CRITICAL'
    ).length;
    const medCount = entries.filter((e) => e.riskLevel === 'MEDIUM').length;
    const lowCount = entries.length - highCount - medCount;

    const kpiLine = isAr
      ? `إجمالي السجلات: ${entries.length}    |    حرج / عالٍ: ${highCount}    |    متوسط: ${medCount}    |    منخفض / معلوماتي: ${lowCount}`
      : `Total Entries: ${entries.length}    |    Critical / High: ${highCount}    |    Medium: ${medCount}    |    Low / Info: ${lowCount}`;

    c.font = `600 17px ${baseFont}`;
    c.fillStyle = '#0f172a';
    c.fillText(kpiLine, anchorX, y + 154);

    return y + 206;
  };

  page.y = drawCoverHeader(ctx, page.y);

  // Measure and render each entry card
  for (let idx = 0; idx < entries.length; idx++) {
    const entry = entries[idx];
    const measureCtx = page.ctx;
    measureCtx.font = `600 20px ${monoFont}`;
    const targetLines = wrapCanvasText(measureCtx, entry.target, CONTENT_WIDTH - 44, 2);

    measureCtx.font = `400 18px ${baseFont}`;
    const summaryText = isAr ? entry.summaryAr : entry.summaryEn;
    const summaryLines = wrapCanvasText(measureCtx, summaryText, CONTENT_WIDTH - 44, 3);

    const hasTags = Boolean(entry.tags && entry.tags.length > 0);
    const cardHeight =
      58 +
      targetLines.length * 28 +
      summaryLines.length * 26 +
      (hasTags ? 34 : 0) +
      20;

    if (page.y + cardHeight > PAGE_PX_HEIGHT - FOOTER_HEIGHT) {
      page = createNewPage();
      // Compact continuation header on subsequent pages
      const c = page.ctx;
      c.direction = isAr ? 'rtl' : 'ltr';
      c.textAlign = isAr ? 'right' : 'left';
      c.font = `600 18px ${baseFont}`;
      c.fillStyle = '#475569';
      c.fillText(
        isAr
          ? 'NEXUS OSINT · استكمال سجل التحقيقات'
          : 'NEXUS OSINT · Investigation Log (Continued)',
        isAr ? PAGE_PX_WIDTH - MARGIN_X : MARGIN_X,
        page.y + 18
      );
      c.strokeStyle = '#e2e8f0';
      c.lineWidth = 2;
      c.beginPath();
      c.moveTo(MARGIN_X, page.y + 34);
      c.lineTo(PAGE_PX_WIDTH - MARGIN_X, page.y + 34);
      c.stroke();
      page.y += 54;
    }

    const c = page.ctx;
    const y0 = page.y;
    const sevStyle = getSeverityStyles(entry.riskLevel);
    const opMeta = options.operationLabelsMap?.[entry.operationType];
    const opLabel = opMeta ? (isAr ? opMeta.ar : opMeta.en) : entry.operationType;

    // Card Background
    drawRoundedRect(c, MARGIN_X, y0, CONTENT_WIDTH, cardHeight, 12);
    c.fillStyle = '#ffffff';
    c.fill();
    c.strokeStyle = '#cbd5e1';
    c.lineWidth = 1.6;
    c.stroke();

    // Accent side stripe matching severity
    c.fillStyle = sevStyle.fg;
    const stripeX = isAr ? PAGE_PX_WIDTH - MARGIN_X - 6 : MARGIN_X;
    c.fillRect(stripeX, y0 + 10, 6, cardHeight - 20);

    const textAnchorX = isAr ? PAGE_PX_WIDTH - MARGIN_X - 24 : MARGIN_X + 24;
    const oppAnchorX = isAr ? MARGIN_X + 20 : PAGE_PX_WIDTH - MARGIN_X - 20;

    // Row 1: Index + Operation Name (+ Case) & Timestamp + Risk Pill
    c.direction = isAr ? 'rtl' : 'ltr';
    c.textAlign = isAr ? 'right' : 'left';
    c.font = `700 19px ${baseFont}`;
    c.fillStyle = '#047857';
    const rawHeaderTitle = `#${idx + 1} · ${opLabel}${entry.caseName ? `  [${entry.caseName}]` : ''}`;
    const headerTitle = wrapCanvasText(c, rawHeaderTitle, CONTENT_WIDTH - 340, 1)[0] || rawHeaderTitle;
    c.fillText(headerTitle, textAnchorX, y0 + 36);

    const formattedTs = (() => {
      try {
        const d = new Date(entry.timestamp);
        return `${toLocalYmd(d)} ${d.toLocaleTimeString('en-GB', { hour12: false })}`;
      } catch {
        return entry.timestamp;
      }
    })();

    const riskText = entry.riskLevel || 'INFO';
    c.save();
    c.direction = 'ltr';
    c.textAlign = isAr ? 'left' : 'right';
    c.font = `600 15px ${monoFont}`;
    c.fillStyle = '#64748b';
    c.fillText(`${riskText} · ${formattedTs}`, oppAnchorX, y0 + 36);
    c.restore();

    // Row 2: Target in monospace
    let curY = y0 + 70;
    c.save();
    c.direction = isAr ? 'rtl' : 'ltr';
    c.textAlign = isAr ? 'right' : 'left';
    c.font = `600 20px ${monoFont}`;
    c.fillStyle = '#0f172a';
    for (const line of targetLines) {
      c.fillText(line, textAnchorX, curY);
      curY += 28;
    }
    c.restore();

    // Row 3: Summary lines
    c.direction = isAr ? 'rtl' : 'ltr';
    c.textAlign = isAr ? 'right' : 'left';
    c.font = `400 18px ${baseFont}`;
    c.fillStyle = '#334155';
    for (const line of summaryLines) {
      c.fillText(line, textAnchorX, curY);
      curY += 26;
    }

    // Row 4: Tags if present
    if (hasTags && entry.tags) {
      curY += 4;
      c.font = `500 15px ${monoFont}`;
      c.fillStyle = '#475569';
      const tagLine = entry.tags
        .slice(0, 6)
        .map((t) => `[${t}]`)
        .join('  ');
      c.fillText(tagLine, textAnchorX, curY + 12);
    }

    page.y += cardHeight + 16;
  }

  // Stamp exact footers with total pages across all generated canvases
  const totalPages = canvases.length;
  for (let pIdx = 0; pIdx < totalPages; pIdx++) {
    const c = canvases[pIdx].getContext('2d')!;
    const footerY = PAGE_PX_HEIGHT - 40;
    c.strokeStyle = '#e2e8f0';
    c.lineWidth = 1.5;
    c.beginPath();
    c.moveTo(MARGIN_X, footerY - 22);
    c.lineTo(PAGE_PX_WIDTH - MARGIN_X, footerY - 22);
    c.stroke();

    c.direction = isAr ? 'rtl' : 'ltr';
    c.textAlign = isAr ? 'right' : 'left';
    c.font = `500 15px ${baseFont}`;
    c.fillStyle = '#64748b';
    c.fillText(
      isAr
        ? 'تم التصدير من منصة NEXUS OSINT — للاستخدام الاستخباري والتحليلي المصرح به'
        : 'Exported from NEXUS OSINT — Authorized Intelligence & Forensics Report',
      isAr ? PAGE_PX_WIDTH - MARGIN_X : MARGIN_X,
      footerY
    );

    c.save();
    c.direction = isAr ? 'rtl' : 'ltr';
    c.textAlign = isAr ? 'left' : 'right';
    c.font = `600 15px ${monoFont}`;
    c.fillStyle = '#334155';
    c.fillText(
      isAr ? `صفحة ${pIdx + 1} من ${totalPages}` : `Page ${pIdx + 1} of ${totalPages}`,
      isAr ? MARGIN_X : PAGE_PX_WIDTH - MARGIN_X,
      footerY
    );
    c.restore();
  }

  const encodedPages = canvases.map((cnv) => {
    const dataUrl = cnv.toDataURL('image/jpeg', 0.92);
    const b64 = dataUrl.split(',')[1] || '';
    return {
      bytes: base64ToUint8Array(b64),
      width: cnv.width,
      height: cnv.height,
    };
  });

  const pdfBytes = buildPdfFromJpegPages(encodedPages);
  const pdfBlob = new Blob([pdfBytes as any], { type: 'application/pdf' });
  const prefix = options.fileNamePrefix || 'nexus-investigation-log';
  triggerBlobDownload(pdfBlob, `${prefix}-${toLocalYmd(new Date())}.pdf`);
}

export function exportCasesJson(cases: InvestigationCase[]): void {
  const payload = {
    platform: 'NEXUS OSINT Intelligence Grid',
    reportType: 'Investigation Cases Dossier',
    exportedAt: new Date().toISOString(),
    totalCases: cases.length,
    cases,
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], {
    type: 'application/json;charset=utf-8',
  });
  triggerBlobDownload(blob, `nexus-cases-${toLocalYmd(new Date())}.json`);
}

export async function exportCasesPdf(cases: InvestigationCase[], lang: 'ar' | 'en'): Promise<void> {
  const pseudoEntries: InvestigationLogEntry[] = cases.map((c) => ({
    id: c.id,
    timestamp: c.createdAt,
    operationType: 'case_event',
    target: c.targetName ? `${c.caseName} (${c.targetName})` : c.caseName,
    summaryAr: `${c.description ? `${c.description} · ` : ''}تتبعات روابط: ${c.linkTraces.length} · فحوصات حسابات: ${c.usernameScans.length} · ملاحظات: ${c.notes.length}`,
    summaryEn: `${c.description ? `${c.description} · ` : ''}Link traces: ${c.linkTraces.length} · Username scans: ${c.usernameScans.length} · Notes: ${c.notes.length}`,
    moduleTab: 'log',
    riskLevel: c.status === 'ACTIVE' ? 'MEDIUM' : 'LOW',
    caseName: c.status,
    tags: [
      `Links:${c.linkTraces.length}`,
      `Handles:${c.usernameScans.length}`,
      `Status:${c.status}`,
    ],
  }));

  await exportInvestigationLogPdf(pseudoEntries, {
    lang,
    fileNamePrefix: 'nexus-cases-dossier',
    reportTitleAr: 'تقرير ملفات وقضايا التحقيق الاستخباري',
    reportTitleEn: 'Investigation Cases Dossier Report',
    operationLabelsMap: {
      case_event: { ar: 'ملف قضية', en: 'Investigation Case' },
    },
  });
}
