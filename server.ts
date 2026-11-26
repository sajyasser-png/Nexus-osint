import express, { Request, Response } from 'express';
import { createServer as createViteServer } from 'vite';
import { ThinkingLevel, Type } from '@google/genai';
import fs from 'fs';
import path from 'path';
import { URL } from 'url';
import dotenv from 'dotenv';
import { AgentToolId, assertSafePublicUrl, performDnsLookup, performSafeFetch } from './server/osintTools';
import { discoverAvailableCommands, executeCliRunCommand } from './server/cliToolkit';
import {
  ApiVersionId,
  createProbeGenAiClient,
  getErrorStatus,
  getGenAiClient,
  isAuthError,
  isQuotaOrRateLimitError,
  resolveThinkingLevelForModel,
  runUniversalAgentStream,
} from './server/modelAdapter';
import {
  clearSessionCookie,
  clearSessionCustomKey,
  extractSessionIdFromRequest,
  geminiKeyContextMiddleware,
  getActiveGeminiApiKey,
  getKeyCacheFingerprint,
  getSessionKeyStatus,
  registerKeyEvictionListener,
  setSessionCookie,
  setSessionCustomKey,
  validateApiKeyFormat,
} from './server/keyContext';
import {
  assertSecurityRequestOrigin,
  beginBiometricAuthentication,
  beginBiometricRegistration,
  clearLockPassword,
  clearLockSessionCookie,
  extractLockSessionId,
  finishBiometricAuthentication,
  finishBiometricRegistration,
  getLockSessionStatus,
  markSessionLocked,
  removeBiometricCredential,
  setLockSessionCookie,
  setOrUpdateLockPassword,
  validateLockPasswordFormat,
  verifyLockUnlock,
} from './server/sessionLock';
import {
  analyzeUrlSecurity,
  ENHANCED_PLATFORMS,
  extractAndAnalyzeIocs,
  extractHtmlRedirect,
  inspectSslCertificate,
  investigateDomainFull,
  investigateEmailFull,
  investigateIpFull,
  parseEmailHeaderDeterministic,
  queryShodanHostIntel,
  verifyPlatformAccount,
} from './server/osintIntel';
import {
  scanTyposquattingDomains,
  queryWaybackHistory,
  investigateCveIntel,
  fingerprintWebSurface,
  investigateCryptoWallet,
} from './server/advancedOsint';
import { fetchLiveThreatPulse, runAutoInvestigate360 } from './server/commandPulse';
import {
  aggregateEntityPublicDossier,
  auditCloudAndTakeover,
  auditPackageSupplyChain,
  huntOriginIpBehindCdn,
  mineJsAndApiEndpoints,
} from './server/powerOsint';
import {
  auditExposedPathsAndConfigs,
  analyzeCertTransparencyTimeline,
  auditEmailAuthAndDnssec,
  mapBgpAndPeeringNetwork,
  inspectBlockchainTxOrEns,
} from './server/expandedOsint';
import {
  getUploadedArtifact,
  saveUploadedArtifact,
  UploadedArtifactManifest,
} from './server/artifactForensics';
import {
  addAuthorizedLocalRoot,
  clearLocalAuditLog,
  getAuthorizedRoots,
  getDefaultWorkspaceRoot,
  getLocalAuditLog,
  getOsDistroLabel,
  getOsUser,
  getPendingPermissionCount,
  inspectLocalhostRequest,
  isRootProcess,
  LocalExecutionBridge,
  removeAuthorizedLocalRoot,
  resolveLocalPermissionRequest,
} from './server/localAgent';
import {
  beginServerStreamCheckpoint,
  clearWorkspaceSnapshotSection,
  flushWorkspaceSnapshotSync,
  getWorkspaceSnapshot,
  saveWorkspaceSnapshot,
  updateServerStreamCheckpoint,
} from './server/workspaceSnapshot';
import os from 'os';

dotenv.config();
if (fs.existsSync(path.resolve(process.cwd(), '.env.local'))) {
  dotenv.config({ path: path.resolve(process.cwd(), '.env.local'), override: true });
}

const app = express();

// Universal Artifact Upload Route (MUST be before express.json so .json/.har/.pcap/binary arrive as raw Buffer)
app.post(
  '/api/osint/upload',
  express.raw({ type: '*/*', limit: '28mb' }),
  (req: Request, res: Response) => {
    try {
      const buf = Buffer.isBuffer(req.body) ? req.body : Buffer.from([]);
      if (!buf || buf.length === 0) {
        res.status(400).json({ success: false, error: 'لم يتم استلام أي بيانات للملف المرفوع.' });
        return;
      }
      const rawNameHeader = String(req.headers['x-file-name'] || 'artifact.bin');
      let filename = rawNameHeader;
      try {
        filename = decodeURIComponent(rawNameHeader);
      } catch {
        filename = rawNameHeader;
      }
      const mimeType = String(req.headers['x-file-mime'] || req.headers['content-type'] || 'application/octet-stream');
      const manifest = saveUploadedArtifact({ filename, mimeType, buffer: buf });
      res.json({ success: true, artifact: manifest });
    } catch (err: any) {
      res.status(400).json({ success: false, error: err?.message || 'تعذر حفظ الملف المرفوع.' });
    }
  }
);

app.use(express.json({ limit: '10mb' }));
app.use('/api', geminiKeyContextMiddleware);

const DEFAULT_GEMINI_MODEL = 'gemini-4-hydrogen';
const DEFAULT_FALLBACK_MODELS = ['gemini-4-hydrogen', 'gemini-3.1-flash-lite'];

function isTransientServerError(err: any): boolean {
  const status = getErrorStatus(err);
  const msg = String(err?.message || '');
  return (
    status === 503 ||
    status === 500 ||
    msg.includes('503') ||
    msg.includes('UNAVAILABLE') ||
    msg.toLowerCase().includes('high demand') ||
    msg.toLowerCase().includes('overloaded')
  );
}

function isNotFoundOrUnsupportedModelError(err: any): boolean {
  const status = getErrorStatus(err);
  const msg = String(err?.message || '');
  return status === 404 || msg.includes('NOT_FOUND') || msg.includes('is not found');
}

function sanitizeConfigForModel(model: string, config?: Record<string, any>): Record<string, any> | undefined {
  const cleaned = config ? { ...config } : {};
  // Gemini 4 series models reject deprecated sampling parameters and default to HIGH thinking
  if (model.startsWith('gemini-4-')) {
    delete cleaned.temperature;
    delete cleaned.topP;
    delete cleaned.topK;
    delete cleaned.candidateCount;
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

/**
 * Robust Gemini API call with exponential backoff for transient errors and
 * automatic fallback to free-tier models when a model hits quota exhaustion (429) or 404.
 */
async function callGeminiWithRetry(params: {
  contents: any;
  config?: any;
  primaryModel?: string;
  fallbackModel?: string;
  maxRetries?: number;
  strictModel?: boolean;
}): Promise<{ text?: string; usedModel: string; [key: string]: any }> {
  const chosenModel = params.primaryModel || DEFAULT_GEMINI_MODEL;
  const strict = params.strictModel === true;
  const maxRetries = params.maxRetries || 2;

  const candidateModels = strict
    ? [chosenModel]
    : Array.from(
        new Set([
          chosenModel,
          ...(params.fallbackModel ? [params.fallbackModel] : []),
          ...DEFAULT_FALLBACK_MODELS,
        ])
      );

  let lastErr: any = null;

  for (const model of candidateModels) {
    const modelConfig = sanitizeConfigForModel(model, params.config);
    const apiVersions: ApiVersionId[] = ['v1beta', 'default', 'v1alpha'];

    for (const apiVer of apiVersions) {
      const client = getGenAiClient(apiVer);
      let modelNotFoundOnThisVer = false;

      for (let attempt = 1; attempt <= maxRetries; attempt++) {
        try {
          const response = await client.models.generateContent({
            model,
            contents: params.contents,
            config: modelConfig,
          });
          return {
            ...response,
            text: response.text,
            candidates: response.candidates,
            response,
            usedModel: model,
          };
        } catch (err: any) {
          lastErr = err;
          const msgLower = String(err?.message || '').toLowerCase();

          // Auth errors won't resolve with retries or fallback models
          if (isAuthError(err)) {
            throw err;
          }

          // If a model (e.g., Gemma) rejects systemInstruction, fold it into contents and retry on the exact same model
          if (
            modelConfig?.systemInstruction &&
            (msgLower.includes('developer instruction is not enabled') || msgLower.includes('system instruction'))
          ) {
            try {
              const foldedConfig = { ...modelConfig };
              const sysText = String(foldedConfig.systemInstruction);
              delete foldedConfig.systemInstruction;
              const foldedContents =
                typeof params.contents === 'string'
                  ? `[System Instructions]\n${sysText}\n\n${params.contents}`
                  : Array.isArray(params.contents)
                  ? [{ role: 'user', parts: [{ text: `[System Instructions]\n${sysText}` }] }, ...params.contents]
                  : params.contents;

              const retryResp = await client.models.generateContent({
                model,
                contents: foldedContents,
                config: Object.keys(foldedConfig).length > 0 ? foldedConfig : undefined,
              });
              return {
                ...retryResp,
                text: retryResp.text,
                candidates: retryResp.candidates,
                response: retryResp,
                usedModel: model,
              };
            } catch (foldErr: any) {
              lastErr = foldErr;
            }
          }

          // Model not found (404) on this API version: try next API version on the exact same model first!
          if (isNotFoundOrUnsupportedModelError(err)) {
            modelNotFoundOnThisVer = true;
            break;
          }

          // Quota exhaustion on a model: move immediately to fallback
          if (isQuotaOrRateLimitError(err)) {
            const isHardQuota = msgLower.includes('exceeded your current quota');
            if (!isHardQuota && attempt < maxRetries) {
              await new Promise((resolve) => setTimeout(resolve, Math.pow(2, attempt) * 400));
              continue;
            }
            break;
          }

          // Transient 503/500: retry with exponential backoff, then try fallback
          if (isTransientServerError(err)) {
            if (attempt < maxRetries) {
              await new Promise((resolve) => setTimeout(resolve, Math.pow(2, attempt) * 400));
              continue;
            }
            break;
          }

          // Other errors (e.g. 400 invalid argument / unsupported tool): propagate immediately
          throw err;
        }
      }

      if (!modelNotFoundOnThisVer) {
        break;
      }
    }
  }

  throw lastErr || new Error(`تعذر استدعاء النموذج: ${chosenModel}`);
}

interface RedirectHop {
  step: number;
  url: string;
  statusCode: number;
  statusText: string;
  server?: string;
  location?: string;
  ip?: string;
  headers?: Record<string, string>;
  responseTimeMs: number;
}

const TRACKER_KEYS = [
  'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
  'fbclid', 'gclid', 'gclsrc', 'dclid', 'msclkid', 'twclid', 'ttclid',
  'zanpid', 'aff_id', 'affiliate_id', 'ref', 'ref_src', 'mkt_tok', '_hsenc',
  '_hsmi', 'mc_cid', 'mc_eid', 'igshid', 's_kwcid'
];

// API Route: High-Precision SSRF-Guarded Link & Redirect Tracer + TLS + Security Headers Audit
app.post('/api/osint/link-trace', async (req: Request, res: Response) => {
  try {
    const { url: targetUrl, model } = req.body;
    if (!targetUrl || typeof targetUrl !== 'string' || targetUrl.trim().length > 2048) {
      res.status(400).json({ error: 'يرجى تزويد رابط صحيح للتتبع' });
      return;
    }

    let currentUrl = targetUrl.trim();
    if (!currentUrl.startsWith('http://') && !currentUrl.startsWith('https://')) {
      currentUrl = 'https://' + currentUrl;
    }

    // Strict SSRF check on initial URL before any network activity
    try {
      const initialSafe = await assertSafePublicUrl(currentUrl);
      currentUrl = initialSafe.url.toString();
    } catch (ssrfErr: any) {
      res.status(400).json({
        success: false,
        error: ssrfErr?.message || 'تم حظر الرابط لأسباب أمنية (SSRF Protection).',
      });
      return;
    }

    const hops: RedirectHop[] = [];
    let isFinished = false;
    let stepCount = 0;
    const maxHops = 10;
    let finalMetaData: { title?: string; ogTitle?: string; ogDescription?: string; ogImage?: string } = {};
    let finalHeaders: Record<string, string> = {};
    let finalHtmlBody = '';

    while (!isFinished && stepCount < maxHops) {
      stepCount++;
      const startTime = Date.now();

      try {
        const { url: safeUrl, resolvedIp } = await assertSafePublicUrl(currentUrl);
        currentUrl = safeUrl.toString();

        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 8000);

        const response = await fetch(currentUrl, {
          method: 'GET',
          redirect: 'manual',
          headers: {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'ar,en-US;q=0.9,en;q=0.8',
          },
          signal: controller.signal,
        });

        clearTimeout(timeoutId);
        const responseTimeMs = Date.now() - startTime;

        const headersObj: Record<string, string> = {};
        response.headers.forEach((val, key) => {
          headersObj[key.toLowerCase()] = val;
        });

        const serverHeader = headersObj['server'] || 'غير مصرح به';
        const locationHeader = headersObj['location'];

        hops.push({
          step: stepCount,
          url: currentUrl,
          statusCode: response.status,
          statusText: response.statusText,
          server: serverHeader,
          location: locationHeader,
          ip: resolvedIp,
          headers: headersObj,
          responseTimeMs,
        });

        if (response.status >= 300 && response.status < 400 && locationHeader) {
          currentUrl = new URL(locationHeader, currentUrl).toString();
        } else {
          finalHeaders = headersObj;
          const contentType = headersObj['content-type'] || '';
          if (contentType.includes('text/html')) {
            try {
              const htmlText = (await response.text()).slice(0, 120_000);
              finalHtmlBody = htmlText;

              // Detect hidden HTML meta-refresh or JS window.location redirects!
              const htmlRedirect = extractHtmlRedirect(htmlText, currentUrl);
              if (htmlRedirect && htmlRedirect !== currentUrl && stepCount < maxHops) {
                hops[hops.length - 1].location = `${htmlRedirect} (HTML/JS Redirect)`;
                currentUrl = htmlRedirect;
                continue;
              }

              const titleMatch = htmlText.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
              const ogTitleMatch = htmlText.match(/<meta[^>]*property=["']og:title["'][^>]*content=["']([^"']+)["']/i);
              const ogDescMatch = htmlText.match(/<meta[^>]*property=["']og:description["'][^>]*content=["']([^"']+)["']/i);
              const ogImgMatch = htmlText.match(/<meta[^>]*property=["']og:image["'][^>]*content=["']([^"']+)["']/i);

              finalMetaData = {
                title: titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim() : undefined,
                ogTitle: ogTitleMatch ? ogTitleMatch[1].trim() : undefined,
                ogDescription: ogDescMatch ? ogDescMatch[1].trim() : undefined,
                ogImage: ogImgMatch ? ogImgMatch[1].trim() : undefined,
              };
            } catch {
              // ignore body read errors
            }
          }
          isFinished = true;
        }
      } catch (err: any) {
        const responseTimeMs = Date.now() - startTime;
        hops.push({
          step: stepCount,
          url: currentUrl,
          statusCode: 0,
          statusText: `توقف الفحص: ${err.message || 'خطأ في الشبكة'}`,
          responseTimeMs,
        });
        isFinished = true;
      }
    }

    const originalParsed = new URL(targetUrl.startsWith('http') ? targetUrl : 'https://' + targetUrl);
    const finalParsed = new URL(currentUrl);

    const foundTrackers: Array<{ key: string; value: string; location: string }> = [];
    originalParsed.searchParams.forEach((val, key) => {
      if (TRACKER_KEYS.includes(key.toLowerCase()) || key.toLowerCase().startsWith('utm_')) {
        foundTrackers.push({ key, value: val, location: 'الرابط الأصلي' });
      }
    });
    finalParsed.searchParams.forEach((val, key) => {
      if (TRACKER_KEYS.includes(key.toLowerCase()) || key.toLowerCase().startsWith('utm_')) {
        if (!foundTrackers.some((t) => t.key === key)) {
          foundTrackers.push({ key, value: val, location: 'الرابط النهائي' });
        }
      }
    });

    const cleanFinalUrlObj = new URL(currentUrl);
    TRACKER_KEYS.forEach((tk) => cleanFinalUrlObj.searchParams.delete(tk));
    const cleanUrl = cleanFinalUrlObj.toString();

    // Deterministic Security Header Audit, Tech Stack, Phishing Signals + Live TLS Cert Inspection
    const securityAudit = analyzeUrlSecurity(currentUrl, finalHeaders, finalHtmlBody);
    const sslCertificate =
      finalParsed.protocol === 'https:'
        ? await inspectSslCertificate(finalParsed.hostname).catch(() => undefined)
        : undefined;

    // AI OSINT Threat Assessment grounded in real TLS + Security Headers + Redirect Chain
    let aiThreatReport = null;
    const now = new Date();
    try {
      const prompt = `أنت خبير استخبارات رقمية وأمن سيبراني (OSINT & Threat Intelligence Specialist).
قم بتحليل نتائج الفحص الحقيقي التالي بدقة بالغة:
- التوقيت (UTC): ${now.toISOString()}
- الرابط الأصلي: ${targetUrl}
- الرابط النهائي: ${currentUrl}
- عدد القفزات (Hops): ${hops.length}
- الاستجابة النهائية: ${hops[hops.length - 1]?.statusCode} ${hops[hops.length - 1]?.statusText}
- IP النهائي: ${hops[hops.length - 1]?.ip}
- تقييم ترويسات الأمان الحقيقي: ${securityAudit.grade} (${securityAudit.score}/100) | ناقصة: ${securityAudit.missing.join(', ')}
- التقنيات المكتشفة: ${securityAudit.technologies.join(', ') || 'غير محددة'}
- مؤشرات التصيد والخطورة المكتشفة: ${securityAudit.phishingSignals.join(' | ') || 'لا توجد'}
- شهادة TLS: ${sslCertificate?.available ? `صالحة (${sslCertificate.issuerOrg || sslCertificate.issuerCN}, متبقي ${sslCertificate.daysRemaining} يوم, ذاتية التوقيع=${sslCertificate.isSelfSigned})` : 'غير متوفرة'}
- معلمات التتبع: ${JSON.stringify(foundTrackers)}

أرجع JSON فقط:
{
  "threatLevel": "SECURE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL",
  "riskScore": number (0-100),
  "summaryAr": "ملخص استخباري دقيق بالعربية",
  "threatsFound": ["تهديد 1"],
  "securityHeadersRating": "${securityAudit.grade} (${securityAudit.score}/100)",
  "recommendationAr": "توصية عملية للمحقق"
}`;

      let usedModel = model || DEFAULT_GEMINI_MODEL;
      const aiRes = await callGeminiWithRetry({
        contents: prompt,
        primaryModel: usedModel,
        strictModel: false,
        config: {
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              threatLevel: { type: Type.STRING },
              riskScore: { type: Type.NUMBER },
              summaryAr: { type: Type.STRING },
              threatsFound: { type: Type.ARRAY, items: { type: Type.STRING } },
              securityHeadersRating: { type: Type.STRING },
              recommendationAr: { type: Type.STRING },
            },
            required: ['threatLevel', 'riskScore', 'summaryAr', 'threatsFound', 'recommendationAr'],
          },
        },
      });

      usedModel = aiRes.usedModel;
      if (aiRes?.text) {
        aiThreatReport = JSON.parse(aiRes.text);
      }
      res.locals.usedModel = usedModel;
    } catch {
      const riskScore = Math.min(
        100,
        (hops.length > 2 ? 25 : 5) +
          securityAudit.phishingSignals.length * 22 +
          (sslCertificate?.isExpired || sslCertificate?.isSelfSigned ? 35 : 0) +
          (securityAudit.score < 40 ? 18 : 0)
      );
      aiThreatReport = {
        threatLevel: riskScore >= 70 ? 'HIGH' : riskScore >= 35 ? 'MEDIUM' : 'LOW',
        riskScore,
        summaryAr: `تم تتبع الرابط عبر ${hops.length} محطة إلى النطاق ${finalParsed.hostname}. تقييم ترويسات الأمان ${securityAudit.grade} (${securityAudit.score}/100)، وتم رصد ${foundTrackers.length} معلمة تتبع و${securityAudit.phishingSignals.length} إشارة خطورة.`,
        threatsFound:
          securityAudit.phishingSignals.length > 0
            ? securityAudit.phishingSignals
            : foundTrackers.length > 0
            ? ['معلمات تتبع تسويقي في الرابط']
            : ['لم تُرصد مؤشرات تصيد مباشرة'],
        securityHeadersRating: `${securityAudit.grade} (${securityAudit.score}/100)`,
        recommendationAr: 'استخدم الرابط النظيف بعد إزالة التتبع، وراجع شهادة TLS وترويسات الأمان المفقودة قبل التفاعل.',
      };
    }

    res.json({
      success: true,
      originalUrl: targetUrl,
      finalUrl: currentUrl,
      cleanUrl,
      totalHops: hops.length,
      hops,
      trackers: foundTrackers,
      metaData: finalMetaData,
      securityAudit,
      sslCertificate,
      aiThreatReport,
      usedModel: res.locals.usedModel || model || DEFAULT_GEMINI_MODEL,
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message || 'حدث خطأ أثناء فحص وتتبع الرابط' });
  }
});

// API Route: High-Precision 36-Platform Username Footprint Correlator (API + Signature Verified)
app.post('/api/osint/username-investigate', async (req: Request, res: Response) => {
  try {
    const { username, model } = req.body;
    if (!username || typeof username !== 'string' || username.trim().length > 64) {
      res.status(400).json({ error: 'يرجى تقديم اسم مستخدم أو مقبض رقمي صالح (Username)' });
      return;
    }

    const cleanUsername = username.trim().replace(/^@/, '');
    if (!/^[a-zA-Z0-9._-]{1,64}$/.test(cleanUsername)) {
      res.status(400).json({ error: 'اسم المستخدم يحتوي على رموز غير صالحة.' });
      return;
    }

    const results = await Promise.all(
      ENHANCED_PLATFORMS.map((platform) => verifyPlatformAccount(platform, cleanUsername))
    );

    const foundItems = results.filter((r) => r.status === 'FOUND');
    const foundCount = foundItems.length;
    const highConfidenceCount = foundItems.filter((r) => r.confidence === 'HIGH').length;

    let aiPersonaAnalysis = null;
    const now = new Date();
    try {
      const prompt = `أنت خبير استخبارات رقمية (SOCMINT & Persona Analyst).
توقيت الفحص (UTC): ${now.toISOString()}
اسم المستخدم: "@${cleanUsername}"
عدد المنصات المفحوصة: ${ENHANCED_PLATFORMS.length} | المؤكدة: ${foundCount} (ثقة عالية عبر API/بصمة: ${highConfidenceCount})
الحسابات المؤكدة:
${JSON.stringify(foundItems.map((f) => ({ name: f.name, category: f.category, confidence: f.confidence, title: f.profileTitle, bio: f.bioSnippet })))}

أرجع تحليلاً استخبارياً بصيغة JSON فقط:
{
  "uniquenessScore": number (0-100),
  "digitalFootprintRating": "منخفض جداً" | "متوسط" | "واسع الانتشار" | "بصمة عالية للغاية",
  "probableArchetypeAr": "النمط الشخصي/المهني المرجح بالعربية",
  "footprintSummaryAr": "ملخص استخباري شامل ودقيق بالعربية اعتماداً على المنصات والنبذات المستخرجة",
  "investigationTipsAr": ["خطوة 1", "خطوة 2", "خطوة 3"]
}`;

      const aiRes = await callGeminiWithRetry({
        contents: prompt,
        primaryModel: model || DEFAULT_GEMINI_MODEL,
        strictModel: false,
        config: {
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              uniquenessScore: { type: Type.NUMBER },
              digitalFootprintRating: { type: Type.STRING },
              probableArchetypeAr: { type: Type.STRING },
              footprintSummaryAr: { type: Type.STRING },
              investigationTipsAr: { type: Type.ARRAY, items: { type: Type.STRING } },
            },
            required: ['uniquenessScore', 'digitalFootprintRating', 'probableArchetypeAr', 'footprintSummaryAr', 'investigationTipsAr'],
          },
        },
      });

      res.locals.usedModel = aiRes.usedModel;
      if (aiRes?.text) {
        aiPersonaAnalysis = JSON.parse(aiRes.text);
      }
    } catch {
      const foundPlats = foundItems.map((r) => r.name);
      const isDev = foundItems.some((r) => r.category === 'Dev');
      aiPersonaAnalysis = {
        uniquenessScore: Math.min(95, highConfidenceCount * 16 + foundCount * 6),
        digitalFootprintRating: foundCount >= 8 ? 'بصمة عالية للغاية' : foundCount >= 4 ? 'واسع الانتشار' : foundCount >= 2 ? 'متوسط' : 'منخفض جداً',
        probableArchetypeAr: isDev ? 'مطور برمجيات / تقني متخصص' : 'مستخدم منصات رقمية وتواصل اجتماعي',
        footprintSummaryAr: `تم التحقق من وجود "@${cleanUsername}" على ${foundCount} منصة من أصل ${ENHANCED_PLATFORMS.length} (${highConfidenceCount} بثقة عالية عبر APIs الرسمية): ${foundPlats.join('، ') || 'لا توجد حسابات مؤكدة'}.`,
        investigationTipsAr: [
          'قارن الصور الرمزية والروابط المرفقة في النبذة (Bio) عبر الحسابات عالية الثقة لتأكيد وحدة الهوية.',
          'افحص تواريخ إنشاء الحسابات ومساهمات GitHub/GitLab لاستخراج البريد الإلكتروني المرتبط بالـ commits.',
          'استخدم أداة تحري البريد الإلكتروني وملفات Gravatar لمطابقة أي بريد مكتشف.',
        ],
      };
    }

    res.json({
      success: true,
      username: cleanUsername,
      totalPlatformsChecked: ENHANCED_PLATFORMS.length,
      foundCount,
      highConfidenceCount,
      results,
      aiPersonaAnalysis,
      usedModel: res.locals.usedModel || model || DEFAULT_GEMINI_MODEL,
    });
  } catch (error: any) {
    res.status(500).json({ error: error.message || 'حدث خطأ أثناء تتبع الحسابات' });
  }
});

// API Route: Deterministic RFC 5322 Email Header Forensics + Live Domain SPF/DMARC Check
app.post('/api/osint/header-analyze', async (req: Request, res: Response) => {
  try {
    const { headerText, model } = req.body;
    if (!headerText || typeof headerText !== 'string' || headerText.trim().length > 100_000) {
      res.status(400).json({ error: 'يرجى تقديم نص الترويسة للتحليل' });
      return;
    }

    // 1. Deterministic RFC 5322 parser + live DNS SPF/DMARC verification
    const deterministic = await parseEmailHeaderDeterministic(headerText);

    // 2. AI forensic narrative grounded in verified deterministic facts
    let forensicSummaryAr = deterministic.isSpoofed
      ? `تم رصد مؤشرات انتحال/تزوير مؤكدة: ${deterministic.anomalies.join('؛ ') || 'فشل سجلات التوثيق'}.`
      : `اجتازت الترويسة الفحص الأساسي عبر ${deterministic.hops.length} خادم توجيه (SPF: ${deterministic.spfStatus}, DKIM: ${deterministic.dkimStatus}, DMARC: ${deterministic.dmarcStatus}).`;
    let confidenceScore = deterministic.hops.length > 0 ? 92 : 76;
    let resolvedModel = model || DEFAULT_GEMINI_MODEL;

    try {
      const prompt = `أنت خبير أدلة جنائية للبريد الإلكتروني (Email Forensics).
النتائج الجنائية المستخرجة برمجياً بدقة من الترويسة (لا تناقضها):
- المرسل (From): ${deterministic.senderEmail}
- Return-Path: ${deterministic.returnPath || 'غير موجود'}
- Reply-To: ${deterministic.replyTo || 'غير موجود'}
- IP المصدر: ${deterministic.originatingIp}
- SPF=${deterministic.spfStatus}, DKIM=${deterministic.dkimStatus}, DMARC=${deterministic.dmarcStatus}
- الشذوذات المكتشفة: ${JSON.stringify(deterministic.anomalies)}
- سياسة النطاق الحية عبر DNS: ${JSON.stringify(deterministic.liveDomainPolicy || {})}
- عدد القفزات (Hops): ${deterministic.hops.length}

اكتب ملخصاً جنائياً عربياً دقيقاً ومختصراً (3-4 جمل) يشرح مدى مصداقية الرسالة وما إذا كانت محاولة تصيد أو انتحال هوية، وأرجع JSON فقط:
{ "forensicSummaryAr": "...", "confidenceScore": number }`;

      const aiRes = await callGeminiWithRetry({
        contents: prompt,
        primaryModel: resolvedModel,
        strictModel: false,
        config: {
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              forensicSummaryAr: { type: Type.STRING },
              confidenceScore: { type: Type.NUMBER },
            },
            required: ['forensicSummaryAr', 'confidenceScore'],
          },
        },
      });

      resolvedModel = aiRes.usedModel;
      if (aiRes?.text) {
        const aiObj = JSON.parse(aiRes.text);
        if (aiObj?.forensicSummaryAr) forensicSummaryAr = aiObj.forensicSummaryAr;
        if (typeof aiObj?.confidenceScore === 'number') confidenceScore = aiObj.confidenceScore;
      }
    } catch {
      // Keep deterministic forensic summary
    }

    res.json({
      success: true,
      analysis: {
        ...deterministic,
        confidenceScore,
        forensicSummaryAr,
      },
      usedModel: resolvedModel,
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message || 'حدث خطأ أثناء تحليل الترويسات' });
  }
});

// API Route: Full Domain Recon Suite (DNS + SPF/DMARC + Live SSL/TLS + RDAP + CT Subdomains + Web Security Audit)
app.post('/api/osint/domain-recon', async (req: Request, res: Response) => {
  try {
    const { domain, model } = req.body || {};
    if (!domain || typeof domain !== 'string') {
      res.status(400).json({ error: 'يرجى إدخال اسم نطاق صالح للفحص' });
      return;
    }

    const recon = await investigateDomainFull(domain);

    let aiAssessment: any = undefined;
    let resolvedModel = model || DEFAULT_GEMINI_MODEL;

    try {
      const prompt = `أنت خبير استخبارات نطاقات وبنية تحتية سيبرانية (Infrastructure OSINT).
حلل بيانات المسح الحقيقي التالية للنطاق "${recon.domain}":
- DNS A: ${recon.dns.A.join(', ') || 'لا يوجد'} | NS: ${recon.dns.NS.join(', ') || 'لا يوجد'} | MX: ${recon.dns.MX.map((m) => m.exchange).join(', ') || 'لا يوجد'}
- أمان البريد: SPF=${recon.emailSecurity.hasSpf}, DMARC=${recon.emailSecurity.dmarcPolicy}
- شهادة TLS: ${recon.ssl.available ? `صالحة (${recon.ssl.issuerOrg || recon.ssl.issuerCN}, متبقي ${recon.ssl.daysRemaining} يوم, SANs=${recon.ssl.sanList.length})` : recon.ssl.error}
- RDAP: المسجّل=${recon.rdap.registrar || 'غير معروف'}, عمر النطاق=${recon.rdap.domainAgeDays ?? 'غير معروف'} يوم, مسجّل حديثاً=${recon.rdap.isNewlyRegistered}
- النطاقات الفرعية المكتشفة (crt.sh): ${recon.subdomains.count}
- تقييم ترويسات الأمان: ${recon.web.securityAudit ? `${recon.web.securityAudit.grade} (${recon.web.securityAudit.score}/100) | تقنيات: ${recon.web.securityAudit.technologies.join(', ')}` : 'غير متاح'}

أرجع JSON فقط:
{
  "postureGrade": "A" | "B" | "C" | "D" | "F",
  "summaryAr": "خلاصة استخبارية شاملة بالعربية (2-3 جمل)",
  "keyFindingsAr": ["ملاحظة 1", "ملاحظة 2", "ملاحظة 3"],
  "recommendationsAr": ["توصية 1", "توصية 2"]
}`;

      const aiRes = await callGeminiWithRetry({
        contents: prompt,
        primaryModel: resolvedModel,
        strictModel: false,
        config: {
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              postureGrade: { type: Type.STRING },
              summaryAr: { type: Type.STRING },
              keyFindingsAr: { type: Type.ARRAY, items: { type: Type.STRING } },
              recommendationsAr: { type: Type.ARRAY, items: { type: Type.STRING } },
            },
            required: ['postureGrade', 'summaryAr', 'keyFindingsAr', 'recommendationsAr'],
          },
        },
      });
      resolvedModel = aiRes.usedModel;
      if (aiRes?.text) {
        aiAssessment = JSON.parse(aiRes.text);
      }
    } catch {
      aiAssessment = {
        postureGrade: recon.web.securityAudit?.grade || 'B',
        summaryAr: `اكتمل المسح الشامل للنطاق ${recon.domain}: تم رصد ${recon.dns.A.length} عنوان IPv4 و${recon.subdomains.count} نطاقاً فرعياً في سجلات الشفافية، وسياسة DMARC هي (${recon.emailSecurity.dmarcPolicy}).`,
        keyFindingsAr: [
          recon.ssl.available
            ? `شهادة TLS صالحة من ${recon.ssl.issuerOrg || recon.ssl.issuerCN || 'CA'} وتنتهي خلال ${recon.ssl.daysRemaining} يوماً.`
            : 'لم يتم التحقق من شهادة TLS عبر المنفذ 443.',
          recon.rdap.available
            ? `المسجّل: ${recon.rdap.registrar || 'غير محدد'} | عمر النطاق: ${recon.rdap.domainAgeDays ?? '--'} يوماً.`
            : 'بيانات RDAP غير مكشوفة لهذا الامتداد.',
        ],
        recommendationsAr: [
          recon.emailSecurity.dmarcPolicy !== 'reject'
            ? 'تعزيز سياسة DMARC إلى p=reject لمنع انتحال البريد.'
            : 'سياسة DMARC مفعّلة بشكل صارم.',
          'مراجعة النطاقات الفرعية المكتشفة عبر crt.sh لرصد أي أصول منسية أو مكشوفة.',
        ],
      };
    }

    res.json({
      success: true,
      ...recon,
      aiAssessment,
      usedModel: resolvedModel,
    });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'فشل مسح النطاق' });
  }
});

// API Route: IP & Network Threat Intelligence (GeoIP + ASN + PTR + RDAP + DNSBL Reputation)
app.post('/api/osint/ip-intel', async (req: Request, res: Response) => {
  try {
    const { target, model } = req.body || {};
    if (!target || typeof target !== 'string') {
      res.status(400).json({ error: 'يرجى إدخال عنوان IP عام أو اسم نطاق' });
      return;
    }

    const intel = await investigateIpFull(target);
    let aiSummaryAr = `العنوان ${intel.ip} يتبع ${intel.geo?.org || intel.geo?.isp || 'شبكة غير محددة'} (${intel.geo?.asn || 'ASN غير معروف'}) في ${intel.geo?.country || 'موقع غير محدد'}. نتائج قوائم الحظر DNSBL: ${intel.listedCount} من ${intel.dnsbl.length}.`;
    let resolvedModel = model || DEFAULT_GEMINI_MODEL;

    try {
      const prompt = `بصفتك محلل استخبارات شبكات (Network Threat Intel)، اكتب ملخصاً عربياً من جملتين لهذا الفحص الحقيقي:
IP: ${intel.ip} | الدولة: ${intel.geo?.country || '--'} (${intel.geo?.city || '--'}) | ASN: ${intel.geo?.asn || '--'} | المنظمة: ${intel.geo?.org || intel.geo?.isp || '--'}
Reverse PTR: ${intel.reverseDns.join(', ') || 'لا يوجد'} | Hosting=${intel.geo?.isHosting} | Proxy/VPN=${intel.geo?.isProxy || intel.geo?.isVpn} | Tor=${intel.geo?.isTor}
قوائم الحظر DNSBL المدرج فيها: ${intel.listedCount}/${intel.dnsbl.length} | درجة الخطورة: ${intel.riskScore}/100`;

      const aiRes = await callGeminiWithRetry({
        contents: prompt,
        primaryModel: resolvedModel,
        strictModel: false,
      });
      resolvedModel = aiRes.usedModel;
      if (aiRes?.text) aiSummaryAr = aiRes.text.trim();
    } catch {
      // keep deterministic summary
    }

    res.json({
      success: true,
      ...intel,
      aiSummaryAr,
      usedModel: resolvedModel,
    });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر فحص عنوان IP' });
  }
});

// API Route: Shodan Device & Infrastructure Intelligence (InternetDB + Optional Shodan Host API)
app.post('/api/osint/shodan-ip', async (req: Request, res: Response) => {
  try {
    const { target } = req.body || {};
    if (!target || typeof target !== 'string') {
      res.status(400).json({ success: false, error: 'يرجى إدخال عنوان IP عام أو اسم نطاق لاستعلام Shodan' });
      return;
    }
    const shodan = await queryShodanHostIntel(target);
    res.json({ success: true, ...shodan });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر جلب بيانات Shodan لهذا العنوان' });
  }
});

// API Route: Email OSINT & Identity Verification (MX + SPF/DMARC/BIMI + Disposable + Gravatar + RDAP)
app.post('/api/osint/email-intel', async (req: Request, res: Response) => {
  try {
    const { email } = req.body || {};
    if (!email || typeof email !== 'string') {
      res.status(400).json({ error: 'يرجى إدخال بريد إلكتروني صالح' });
      return;
    }

    const intel = await investigateEmailFull(email);
    res.json({ success: true, ...intel });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر فحص البريد الإلكتروني' });
  }
});

// API Route: Brand Spoofing & Typosquatting Live DNS Hunter
app.post('/api/osint/typosquat-scan', async (req: Request, res: Response) => {
  try {
    const { domain } = req.body || {};
    if (!domain || typeof domain !== 'string' || domain.trim().length > 253) {
      res.status(400).json({ success: false, error: 'يرجى إدخال اسم نطاق صالح لفحص النطاقات الشبيهة' });
      return;
    }
    const result = await scanTyposquattingDomains(domain);
    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر مسح النطاقات الشبيهة' });
  }
});

// API Route: Wayback Machine Historical OSINT & Passive Archived Endpoints
app.post('/api/osint/wayback-history', async (req: Request, res: Response) => {
  try {
    const { domain } = req.body || {};
    if (!domain || typeof domain !== 'string' || domain.trim().length > 253) {
      res.status(400).json({ success: false, error: 'يرجى إدخال نطاق صالح لفحص الأرشيف الزمني' });
      return;
    }
    const result = await queryWaybackHistory(domain);
    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر جلب سجلات Wayback Machine' });
  }
});

// API Route: Live CVE + NIST NVD + MITRE + FIRST EPSS + CISA KEV Intelligence
app.post('/api/osint/cve-intel', async (req: Request, res: Response) => {
  try {
    const { query } = req.body || {};
    if (!query || typeof query !== 'string' || query.trim().length > 120) {
      res.status(400).json({ success: false, error: 'يرجى إدخال معرّف ثغرة CVE أو اسم منتج للبحث' });
      return;
    }
    const result = await investigateCveIntel(query);
    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر جلب استخبارات الثغرات' });
  }
});

// API Route: Deep Attack-Surface & Shodan Favicon / Owner Pivot-ID Fingerprinter (SSRF-Guarded)
app.post('/api/osint/surface-fingerprint', async (req: Request, res: Response) => {
  try {
    const { url } = req.body || {};
    if (!url || typeof url !== 'string' || url.trim().length > 2048) {
      res.status(400).json({ success: false, error: 'يرجى إدخال رابط أو نطاق عام صالح' });
      return;
    }
    const result = await fingerprintWebSurface(url);
    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر استخراج البصمة التقنية للموقع' });
  }
});

// API Route: Live Blockchain Wallet Forensics (Bitcoin Mempool.space + Ethereum Public RPC)
app.post('/api/osint/crypto-intel', async (req: Request, res: Response) => {
  try {
    const { address } = req.body || {};
    if (!address || typeof address !== 'string' || address.trim().length > 120) {
      res.status(400).json({ success: false, error: 'يرجى إدخال عنوان محفظة Bitcoin أو Ethereum صالح' });
      return;
    }
    const result = await investigateCryptoWallet(address);
    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر فحص المحفظة الرقمية' });
  }
});

// API Route: Live Global Threat & Infrastructure Outage Pulse (CISA KEV, CISA RSS, Feodo C2, NIST NVD+EPSS, Cloud Status)
app.get('/api/osint/live-pulse', async (req: Request, res: Response) => {
  try {
    const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';
    const pulse = await fetchLiveThreatPulse(forceRefresh);
    res.json(pulse);
  } catch (err: any) {
    res.status(500).json({ success: false, error: err?.message || 'تعذر جلب رادار التهديدات اللحظي' });
  }
});

// API Route: Unified 360° Smart Auto-Pivot Investigator (auto-classifies Domain, URL, IP, Email, CVE, BTC/ETH)
app.post('/api/osint/auto-investigate', async (req: Request, res: Response) => {
  try {
    const { target } = req.body || {};
    if (!target || typeof target !== 'string' || !target.trim() || target.trim().length > 500) {
      res.status(400).json({ success: false, error: 'يرجى إدخال هدف صالح للفحص التلقائي (نطاق، رابط، IP، بريد، CVE، أو محفظة)' });
      return;
    }
    const result = await runAutoInvestigate360(target.trim());
    res.json(result);
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر إتمام التحقيق التلقائي 360°' });
  }
});

// API Route: Deterministic IOC Extractor & Payload Decoder (IPs, URLs, Hashes, CVEs, Wallets, JWT, Base64)
app.post('/api/osint/ioc-extract', async (req: Request, res: Response) => {
  try {
    const { text } = req.body || {};
    if (!text || typeof text !== 'string' || !text.trim()) {
      res.status(400).json({ error: 'يرجى لصق النص أو السجلات لاستخراج المؤشرات' });
      return;
    }

    const extracted = extractAndAnalyzeIocs(text);
    res.json({ success: true, ...extracted });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر استخراج المؤشرات' });
  }
});

// API Routes: Power Recon Lab (JS/API/Secrets Miner, Cloud Tenant & Takeover, Origin-IP Hunter, Supply-Chain Audit, Entity Dossier)
app.post('/api/osint/js-miner', async (req: Request, res: Response) => {
  if (getLockSessionStatus(req).isLocked) {
    res.status(423).json({ success: false, error: 'الشاشة مقفلة حالياً.' });
    return;
  }
  try {
    const { url } = req.body || {};
    if (!url || typeof url !== 'string' || url.trim().length > 2048) {
      res.status(400).json({ success: false, error: 'يرجى إدخال رابط أو نطاق عام صالح للفحص.' });
      return;
    }
    const result = await mineJsAndApiEndpoints(url);
    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر استخراج مسارات JS والأسرار' });
  }
});

app.post('/api/osint/cloud-recon', async (req: Request, res: Response) => {
  if (getLockSessionStatus(req).isLocked) {
    res.status(423).json({ success: false, error: 'الشاشة مقفلة حالياً.' });
    return;
  }
  try {
    const { domain } = req.body || {};
    if (!domain || typeof domain !== 'string' || domain.trim().length > 253) {
      res.status(400).json({ success: false, error: 'يرجى إدخال اسم نطاق صالح لفحص السحابة و SPF و Takeover.' });
      return;
    }
    const result = await auditCloudAndTakeover(domain);
    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر فحص البنية السحابية للنطاق' });
  }
});

app.post('/api/osint/origin-hunter', async (req: Request, res: Response) => {
  if (getLockSessionStatus(req).isLocked) {
    res.status(423).json({ success: false, error: 'الشاشة مقفلة حالياً.' });
    return;
  }
  try {
    const { domain } = req.body || {};
    if (!domain || typeof domain !== 'string' || domain.trim().length > 253) {
      res.status(400).json({ success: false, error: 'يرجى إدخال اسم نطاق صالح لصيد خادم الأصل.' });
      return;
    }
    const result = await huntOriginIpBehindCdn(domain);
    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر صيد الخادم الأصلي' });
  }
});

app.post('/api/osint/package-audit', async (req: Request, res: Response) => {
  if (getLockSessionStatus(req).isLocked) {
    res.status(423).json({ success: false, error: 'الشاشة مقفلة حالياً.' });
    return;
  }
  try {
    const { target, ecosystem } = req.body || {};
    if (!target || typeof target !== 'string' || target.trim().length > 30_000) {
      res.status(400).json({ success: false, error: 'يرجى إدخال اسم حزمة أو محتوى package.json / requirements.txt.' });
      return;
    }
    const eco = ecosystem === 'npm' || ecosystem === 'PyPI' ? ecosystem : 'auto';
    const result = await auditPackageSupplyChain(target, eco);
    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر تدقيق سلسلة التوريد للحزمة' });
  }
});

app.post('/api/osint/entity-dossier', async (req: Request, res: Response) => {
  if (getLockSessionStatus(req).isLocked) {
    res.status(423).json({ success: false, error: 'الشاشة مقفلة حالياً.' });
    return;
  }
  try {
    const { query } = req.body || {};
    if (!query || typeof query !== 'string' || query.trim().length > 120) {
      res.status(400).json({ success: false, error: 'يرجى إدخال اسم مؤسسة أو مشروع أو نطاق للتحري.' });
      return;
    }
    const result = await aggregateEntityPublicDossier(query);
    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر بناء الملف الاستخباري المفتوح' });
  }
});

app.post('/api/osint/exposed-audit', async (req: Request, res: Response) => {
  if (getLockSessionStatus(req).isLocked) {
    res.status(423).json({ success: false, error: 'الشاشة مقفلة حالياً.' });
    return;
  }
  try {
    const { url } = req.body || {};
    if (!url || typeof url !== 'string' || url.trim().length > 2048) {
      res.status(400).json({ success: false, error: 'يرجى إدخال رابط أو نطاق عام صالح للفحص.' });
      return;
    }
    const result = await auditExposedPathsAndConfigs(url);
    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر فحص المسارات والملفات الحساسة' });
  }
});

app.post('/api/osint/ct-timeline', async (req: Request, res: Response) => {
  if (getLockSessionStatus(req).isLocked) {
    res.status(423).json({ success: false, error: 'الشاشة مقفلة حالياً.' });
    return;
  }
  try {
    const { domain } = req.body || {};
    if (!domain || typeof domain !== 'string' || domain.trim().length > 253) {
      res.status(400).json({ success: false, error: 'يرجى إدخال اسم نطاق صالح لفحص سجلات الشهادات.' });
      return;
    }
    const result = await analyzeCertTransparencyTimeline(domain);
    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر تحليل سجل شفافية الشهادات' });
  }
});

app.post('/api/osint/email-auth-audit', async (req: Request, res: Response) => {
  if (getLockSessionStatus(req).isLocked) {
    res.status(423).json({ success: false, error: 'الشاشة مقفلة حالياً.' });
    return;
  }
  try {
    const { domain } = req.body || {};
    if (!domain || typeof domain !== 'string' || domain.trim().length > 253) {
      res.status(400).json({ success: false, error: 'يرجى إدخال اسم نطاق صالح لتدقيق أمان البريد و DNSSEC.' });
      return;
    }
    const result = await auditEmailAuthAndDnssec(domain);
    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر تدقيق سياسات البريد و DNSSEC' });
  }
});

app.post('/api/osint/bgp-peering', async (req: Request, res: Response) => {
  if (getLockSessionStatus(req).isLocked) {
    res.status(423).json({ success: false, error: 'الشاشة مقفلة حالياً.' });
    return;
  }
  try {
    const { target } = req.body || {};
    if (!target || typeof target !== 'string' || target.trim().length > 253) {
      res.status(400).json({ success: false, error: 'يرجى إدخال رقم ASN أو IP أو نطاق صالح.' });
      return;
    }
    const result = await mapBgpAndPeeringNetwork(target);
    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر بناء خريطة BGP و PeeringDB' });
  }
});

app.post('/api/osint/blockchain-tx', async (req: Request, res: Response) => {
  if (getLockSessionStatus(req).isLocked) {
    res.status(423).json({ success: false, error: 'الشاشة مقفلة حالياً.' });
    return;
  }
  try {
    const { query } = req.body || {};
    if (!query || typeof query !== 'string' || query.trim().length > 200) {
      res.status(400).json({ success: false, error: 'يرجى إدخال معرف معاملة BTC/ETH أو اسم ENS (.eth).' });
      return;
    }
    const result = await inspectBlockchainTxOrEns(query);
    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر فحص المعاملة أو عنوان ENS' });
  }
});

interface RawGeminiModelEntry {
  id: string;
  name: string;
  displayName: string;
  description: string;
  supportedGenerationMethods: string[];
}

interface CachedModelsRecord {
  items: RawGeminiModelEntry[];
  lastUpdatedAt: string;
  expiresAt: number;
  apiVersionsQueried: string[];
}

interface ModelsCatalogResult {
  items: RawGeminiModelEntry[];
  lastUpdatedAt: string;
  nextRefreshAt: number;
  fromCache: boolean;
  newlyAddedIds: string[];
  refreshError?: string;
}

const DAILY_MODELS_CACHE_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours (daily auto-sync)
const MODELS_DISK_CACHE_DIR = path.resolve(process.cwd(), '.cache');
const MODELS_DISK_CACHE_FILE = path.join(MODELS_DISK_CACHE_DIR, 'gemini-models-catalog.json');

const rawModelsCache = new Map<string, CachedModelsRecord>();
const inFlightModelsFetch = new Map<string, Promise<ModelsCatalogResult>>();

function loadDiskModelsCache(): Record<string, CachedModelsRecord> {
  try {
    if (!fs.existsSync(MODELS_DISK_CACHE_FILE)) return {};
    const raw = fs.readFileSync(MODELS_DISK_CACHE_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function saveDiskModelsCache(fingerprint: string, record: CachedModelsRecord) {
  try {
    fs.mkdirSync(MODELS_DISK_CACHE_DIR, { recursive: true });
    const all = loadDiskModelsCache();
    // Cap stored fingerprints to avoid unbounded growth
    const keys = Object.keys(all);
    if (keys.length >= 12 && !all[fingerprint]) {
      delete all[keys[0]];
    }
    all[fingerprint] = record;
    const tmpFile = `${MODELS_DISK_CACHE_FILE}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(all, null, 2), 'utf8');
    fs.renameSync(tmpFile, MODELS_DISK_CACHE_FILE);
  } catch (err: any) {
    console.warn('[Models Cache] Failed persisting catalog snapshot:', err?.message);
  }
}

// Hydrate server in-memory cache from persisted daily snapshot on boot
(() => {
  const persisted = loadDiskModelsCache();
  for (const [fp, rec] of Object.entries(persisted)) {
    if (rec && Array.isArray(rec.items) && rec.items.length > 0 && typeof rec.expiresAt === 'number') {
      rawModelsCache.set(fp, rec);
    }
  }
})();

registerKeyEvictionListener((fingerprint) => {
  rawModelsCache.delete(fingerprint);
  inFlightModelsFetch.delete(fingerprint);
});

async function queryModelsAcrossApiVersions(): Promise<{
  items: RawGeminiModelEntry[];
  queriedVersions: string[];
  errorMsg?: string;
}> {
  const merged = new Map<string, RawGeminiModelEntry>();
  const queriedVersions: string[] = [];
  let lastErrMsg: string | undefined;

  // Query both v1beta and v1alpha so neither stable nor preview/canary models are missed
  for (const ver of ['v1beta', 'v1alpha'] as const) {
    try {
      const listRes = await Promise.race([
        getGenAiClient(ver).models.list(),
        new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error(`MODELS_LIST_TIMEOUT_${ver}`)), 12000)
        ),
      ]);
      queriedVersions.push(ver);
      for await (const m of listRes) {
        const rawName = m.name || '';
        const id = rawName.replace(/^models\//, '');
        if (!id) continue;
        const methods: string[] = (m as any).supportedGenerationMethods || ['generateContent'];
        const existing = merged.get(id);
        if (!existing) {
          merged.set(id, {
            id,
            name: rawName,
            displayName: m.displayName || id,
            description: m.description || 'نموذج رسمي من Google Gemini معتمد للاستخدام المباشر',
            supportedGenerationMethods: methods,
          });
        } else {
          merged.set(id, {
            ...existing,
            displayName: existing.displayName !== id ? existing.displayName : m.displayName || id,
            description: existing.description.length >= (m.description || '').length ? existing.description : (m.description || existing.description),
            supportedGenerationMethods: Array.from(new Set([...existing.supportedGenerationMethods, ...methods])),
          });
        }
      }
    } catch (err: any) {
      lastErrMsg = err?.message || String(err);
    }
  }

  // Fallback to 'default' client if both explicit versions failed
  if (merged.size === 0) {
    try {
      const listRes = await getGenAiClient('default').models.list();
      queriedVersions.push('default');
      for await (const m of listRes) {
        const rawName = m.name || '';
        const id = rawName.replace(/^models\//, '');
        if (!id) continue;
        merged.set(id, {
          id,
          name: rawName,
          displayName: m.displayName || id,
          description: m.description || 'نموذج رسمي من Google Gemini معتمد للاستخدام المباشر',
          supportedGenerationMethods: (m as any).supportedGenerationMethods || ['generateContent'],
        });
      }
    } catch (err: any) {
      lastErrMsg = err?.message || String(err);
    }
  }

  return {
    items: Array.from(merged.values()),
    queriedVersions,
    errorMsg: merged.size === 0 ? lastErrMsg : undefined,
  };
}

async function getCachedRawGeminiModelsWithMeta(forceRefresh = false): Promise<ModelsCatalogResult> {
  const fingerprint = getKeyCacheFingerprint(getActiveGeminiApiKey());
  const now = Date.now();
  const cached = rawModelsCache.get(fingerprint);

  if (!forceRefresh && cached && cached.expiresAt > now && cached.items.length > 0) {
    return {
      items: cached.items,
      lastUpdatedAt: cached.lastUpdatedAt,
      nextRefreshAt: cached.expiresAt,
      fromCache: true,
      newlyAddedIds: [],
    };
  }

  const existingInFlight = inFlightModelsFetch.get(fingerprint);
  if (existingInFlight) {
    return existingInFlight;
  }

  const previousIds = new Set((cached?.items || []).map((m) => m.id));

  const fetchPromise = (async (): Promise<ModelsCatalogResult> => {
    try {
      const { items, queriedVersions, errorMsg } = await queryModelsAcrossApiVersions();

      if (items.length > 0) {
        const lastUpdatedAt = new Date().toISOString();
        const expiresAt = Date.now() + DAILY_MODELS_CACHE_TTL_MS;
        const record: CachedModelsRecord = {
          items,
          lastUpdatedAt,
          expiresAt,
          apiVersionsQueried: queriedVersions,
        };
        rawModelsCache.set(fingerprint, record);
        saveDiskModelsCache(fingerprint, record);

        const newlyAddedIds =
          previousIds.size > 0
            ? items.filter((m) => !previousIds.has(m.id)).map((m) => m.id)
            : [];

        return {
          items,
          lastUpdatedAt,
          nextRefreshAt: expiresAt,
          fromCache: false,
          newlyAddedIds,
        };
      }

      // Preserve previously cached/saved snapshot if live fetch transiently failed
      if (cached && cached.items.length > 0) {
        return {
          items: cached.items,
          lastUpdatedAt: cached.lastUpdatedAt,
          nextRefreshAt: cached.expiresAt,
          fromCache: true,
          newlyAddedIds: [],
          refreshError: errorMsg || 'تعذر الاتصال بالخادم الحي — تم الإبقاء على آخر قائمة محفوظة.',
        };
      }

      return {
        items: [],
        lastUpdatedAt: new Date().toISOString(),
        nextRefreshAt: Date.now() + 60 * 60 * 1000,
        fromCache: false,
        newlyAddedIds: [],
        refreshError: errorMsg,
      };
    } catch (listErr: any) {
      console.warn('[Gemini API] Dynamic models.list query error:', listErr?.message);
      if (cached && cached.items.length > 0) {
        return {
          items: cached.items,
          lastUpdatedAt: cached.lastUpdatedAt,
          nextRefreshAt: cached.expiresAt,
          fromCache: true,
          newlyAddedIds: [],
          refreshError: listErr?.message,
        };
      }
      return {
        items: [],
        lastUpdatedAt: new Date().toISOString(),
        nextRefreshAt: Date.now() + 60 * 60 * 1000,
        fromCache: false,
        newlyAddedIds: [],
        refreshError: listErr?.message,
      };
    } finally {
      inFlightModelsFetch.delete(fingerprint);
    }
  })();

  inFlightModelsFetch.set(fingerprint, fetchPromise);
  return fetchPromise;
}

async function getCachedRawGeminiModels(forceRefresh = false): Promise<RawGeminiModelEntry[]> {
  const res = await getCachedRawGeminiModelsWithMeta(forceRefresh);
  return res.items;
}

// API Route: Dynamic List of All Available Gemini Engine Models from API Source without exception
app.get('/api/models', async (req: Request, res: Response) => {
  const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';
  const modelsMap = new Map<string, {
    id: string;
    name: string;
    displayName: string;
    description: string;
    speed?: string;
    tier?: string;
    supportedActions?: string[];
  }>();

  // 1. Fetch dynamically from Gemini API (24h persistent key-scoped cache + forceRefresh support)
  const catalog = await getCachedRawGeminiModelsWithMeta(forceRefresh);
  const rawModels = catalog.items;
  for (const m of rawModels) {
    modelsMap.set(m.id, {
      id: m.id,
      name: m.name,
      displayName: m.displayName,
      description: m.description,
      speed:
        m.id.includes('lite')
          ? 'فوري (Ultra Fast)'
          : m.id.includes('hydrogen') || m.id.includes('flash')
          ? 'فائق السرعة (Realtime)'
          : 'استدلال عميق (Reasoning)',
      tier:
        m.id.includes('neon') || m.id.includes('carbon') || m.id.includes('pro')
          ? 'استدلال متقدم (Pro)'
          : m.id.includes('hydrogen') || m.id.includes('flash')
          ? 'الجيل السريع (Flash)'
          : 'نموذج تخصصي',
      supportedActions: m.supportedGenerationMethods,
    });
  }

  // 2. Ensure core official Gemini 4 & fast-triage catalog entries are enriched cleanly
  const verifiedModels = [
    {
      id: 'gemini-4-hydrogen',
      name: 'models/gemini-4-hydrogen',
      displayName: 'Gemini 4 Hydrogen (افتراضي وموصى به)',
      description: 'النموذج الأحدث والأكثر توازناً للاستخبارات الرقمية وأدوات الفحص الحي مع دعم تفكير XHIGH.',
      speed: 'فائق السرعة (Realtime)',
      tier: 'الافتراضي الموصى به',
      supportedActions: ['generateContent'],
    },
    {
      id: 'gemini-4-neon',
      name: 'models/gemini-4-neon',
      displayName: 'Gemini 4 Neon (استدلال فائق XHIGH)',
      description: 'النموذج الرائد للتحقيقات المعقدة وربط الشبكات الجنائية والهندسة العكسية مع دعم تفكير XHIGH.',
      speed: 'استدلال عميق (Deep Reasoning)',
      tier: 'الجيل الرابع الاحترافي',
      supportedActions: ['generateContent'],
    },
    {
      id: 'gemini-4-carbon',
      name: 'models/gemini-4-carbon',
      displayName: 'Gemini 4 Carbon (تدقيق أمني عميق)',
      description: 'مخصص للتحليل الجنائي العميق، تدقيق الثغرات، وإثبات الفرضيات الاستخبارية المعقدة.',
      speed: 'استدلال معماري عميق',
      tier: 'تحليل جنائي عميق',
      supportedActions: ['generateContent'],
    },
    {
      id: 'gemini-4-argon',
      name: 'models/gemini-4-argon',
      displayName: 'Gemini 4 Argon',
      description: 'نموذج جيل رابع متوازن يجمع بين الدقة التحليلية وزمن الاستجابة السريع.',
      speed: 'متوازن عالي الدقة',
      tier: 'متوازن',
      supportedActions: ['generateContent'],
    },
    {
      id: 'gemini-3.1-flash-lite',
      name: 'models/gemini-3.1-flash-lite',
      displayName: 'Gemini 3.1 Flash Lite',
      description: 'نموذج فائق الخفة مخصص للاستجابات الفورية وفرز المؤشرات بسرعة قصوى.',
      speed: 'فوري (Ultra Fast)',
      tier: 'خفيف وسريع',
      supportedActions: ['generateContent'],
    },
    {
      id: 'gemini-3.5-transcribe',
      name: 'models/gemini-3.5-transcribe',
      displayName: 'Gemini 3.5 Transcribe',
      description: 'نموذج تفريغ واستخراج المحتوى الرقمي وفحص التسجيلات.',
      speed: 'معالجة وسائط',
      tier: 'تخصصي',
      supportedActions: ['generateContent'],
    },
  ];

  for (const vm of verifiedModels) {
    if (!modelsMap.has(vm.id)) {
      modelsMap.set(vm.id, vm);
    } else {
      const existing = modelsMap.get(vm.id)!;
      modelsMap.set(vm.id, { ...existing, ...vm });
    }
  }

  const allModels = Array.from(modelsMap.values());

  res.json({
    success: true,
    total: allModels.length,
    liveApiCount: rawModels.length,
    models: allModels,
    activeDefault: DEFAULT_GEMINI_MODEL,
    source: 'Google Gemini API Dynamic Source (24h Saved Catalog)',
    lastUpdatedAt: catalog.lastUpdatedAt,
    nextRefreshAt: catalog.nextRefreshAt,
    fromCache: catalog.fromCache,
    syncIntervalHours: 24,
    newlyAddedIds: catalog.newlyAddedIds,
    refreshError: catalog.refreshError,
    timestamp: new Date().toISOString(),
  });
});

// API Route: Server-Side Gemini Connectivity & Key Source Status
app.get('/api/gemini/status', (req: Request, res: Response) => {
  const keyStatus = getSessionKeyStatus(req);
  res.json({
    success: true,
    configured: keyStatus.configured,
    keySource: keyStatus.keySource,
    hasCustomKey: keyStatus.hasCustomKey,
    maskedCustomKey: keyStatus.maskedCustomKey,
    envKeyAvailable: keyStatus.envKeyAvailable,
    defaultModel: DEFAULT_GEMINI_MODEL,
    mode: 'server-side',
    timestamp: new Date().toISOString(),
  });
});

// API Route: Immediately activate a user-provided Gemini API key for the current session (server-side memory only)
app.post('/api/gemini/key', async (req: Request, res: Response) => {
  if (req.headers['x-requested-with'] !== 'nexus-osint') {
    res.status(403).json({
      success: false,
      error: 'طلب غير مصرح به (Missing CSRF header).',
    });
    return;
  }

  const validation = validateApiKeyFormat(req.body?.apiKey);
  if (!validation.ok) {
    res.status(400).json({
      success: false,
      error: validation.errorAr,
      errorEn: validation.errorEn,
    });
    return;
  }

  const candidateKey = validation.value;
  let verified = false;
  let verificationWarning: string | undefined;

  // Verify the key immediately against Google Gemini API before activating
  try {
    const probeClient = createProbeGenAiClient(candidateKey, 'default');
    await Promise.race([
      (async () => {
        const pager = await probeClient.models.list({ config: { pageSize: 1 } });
        for await (const _model of pager) {
          break;
        }
      })(),
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error('KEY_VERIFY_TIMEOUT')), 6500)
      ),
    ]);
    verified = true;
  } catch (err: any) {
    const msg = String(err?.message || '');
    const status = getErrorStatus(err);
    const isRejectedKey =
      status === 400 ||
      status === 401 ||
      status === 403 ||
      msg.includes('API_KEY_INVALID') ||
      msg.includes('API key not valid') ||
      msg.includes('PERMISSION_DENIED') ||
      msg.includes('UNAUTHENTICATED');

    if (isRejectedKey) {
      res.status(400).json({
        success: false,
        error: 'المفتاح المُدخل غير صالح أو مرفوض من Google Gemini API — لا يزال المفتاح السابق نشطاً.',
        errorEn: 'The entered API key was rejected by Google Gemini API — previous key remains active.',
      });
      return;
    }

    // Transient timeout/network hiccup: still activate the well-formed key with a soft warning
    verificationWarning = 'تم تفعيل المفتاح المخصص (تعذر التحقق الفوري بسبب بطء الشبكة).';
  }

  const existingSid = extractSessionIdFromRequest(req);
  const { sessionId, maskedKey } = setSessionCustomKey(existingSid, candidateKey);
  setSessionCookie(req, res, sessionId);

  const envKeyAvailable = Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY.trim().length > 0);
  res.json({
    success: true,
    configured: true,
    keySource: 'custom',
    hasCustomKey: true,
    maskedCustomKey: maskedKey,
    envKeyAvailable,
    verified,
    warning: verificationWarning,
    sessionToken: sessionId,
    timestamp: new Date().toISOString(),
  });
});

// API Route: Immediately cancel custom key and revert to built-in environment GEMINI_API_KEY
app.delete('/api/gemini/key', (req: Request, res: Response) => {
  if (req.headers['x-requested-with'] !== 'nexus-osint') {
    res.status(403).json({
      success: false,
      error: 'طلب غير مصرح به (Missing CSRF header).',
    });
    return;
  }

  const existingSid = extractSessionIdFromRequest(req);
  clearSessionCustomKey(existingSid);
  clearSessionCookie(req, res);

  const envKeyAvailable = Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY.trim().length > 0);
  res.json({
    success: true,
    configured: envKeyAvailable,
    keySource: envKeyAvailable ? 'environment' : 'none',
    hasCustomKey: false,
    maskedCustomKey: null,
    envKeyAvailable,
    timestamp: new Date().toISOString(),
  });
});

// Official Gemini TTS Models ordered Newest-to-Oldest
const GEMINI_TTS_NEWEST_TO_OLDEST = [
  'gemini-3.8-flash-lite-tts',
  'gemini-3.8-flash-tts',
  'gemini-2.5-flash-preview-tts',
  'gemini-2.5-pro-preview-tts',
];

const OFFICIAL_TTS_VOICES = [
  {
    id: 'Aoede',
    name: 'Aoede (أويدي)',
    gender: 'female' as const,
    toneAr: 'نبرة رصينة، واضحة ومخارج حروف دقيقة للاستخبارات والتحليلات الجنائية',
    description: 'نبرة تحليلية متزنة بالغة الوضوح في قراءة تقارير التهديدات',
  },
  {
    id: 'Charon',
    name: 'Charon (شارون)',
    gender: 'male' as const,
    toneAr: 'نبرة جهورية عميقة ذات طابع أمني واستراتيجي صارم',
    description: 'نبرة أمنية سيبرانية عميقة ملائمة للإنذارات ذات الخطورة العالية',
  },
  {
    id: 'Fenrir',
    name: 'Fenrir (فنرير)',
    gender: 'male' as const,
    toneAr: 'نبرة سريعة تكتيكية للمهام الميدانية والمسح السريع للروابط',
    description: 'نبرة عملياتية سريعة لقراءة المسارات والقفزات',
  },
  {
    id: 'Kore',
    name: 'Kore (كوري)',
    gender: 'female' as const,
    toneAr: 'نبرة هادئة ذكية للملخصات التقنية وفحص بصمات الحسابات',
    description: 'نبرة استطلاعية ذكية ومرنة لقراءة بصمات الهوية',
  },
  {
    id: 'Puck',
    name: 'Puck (باك)',
    gender: 'neutral' as const,
    toneAr: 'نبرة ديناميكية تفاعلية متوازنة للإجابات السريعة',
    description: 'نبرة تقنية محايدة متطورة',
  },
  {
    id: 'Zephyr',
    name: 'Zephyr (زيفير)',
    gender: 'female' as const,
    toneAr: 'نبرة مشرقة وسلسة للقراءة الطويلة والنشرات اليومية',
    description: 'نبرة سلسة ومريحة لنشرات الأخبار الأمنية الطويلة',
  },
];

function scoreTtsModelRecency(modelId: string): number {
  const lower = modelId.toLowerCase();
  const explicitIdx = GEMINI_TTS_NEWEST_TO_OLDEST.indexOf(lower);
  if (explicitIdx !== -1) return 1000 - explicitIdx * 10;
  if (lower.includes('tts')) {
    const verMatch = lower.match(/gemini-(\d+(?:\.\d+)?)/);
    const ver = verMatch ? parseFloat(verMatch[1]) : 2.0;
    const liteBonus = lower.includes('lite') ? 2 : 1;
    return 700 + ver * 20 + liteBonus;
  }
  if (lower.includes('native-audio') || lower.includes('audio')) return 500;
  if (lower.startsWith('gemini-4')) return 300;
  if (lower.startsWith('gemini-3')) return 200;
  return 100;
}

function wrapPcm16MonoToWav(buf: Buffer, sampleRate = 24000): Buffer {
  if (buf.length >= 4 && buf.subarray(0, 4).toString('ascii') === 'RIFF') {
    return buf;
  }
  const numChannels = 1;
  const bitsPerSample = 16;
  const byteRate = (sampleRate * numChannels * bitsPerSample) / 8;
  const blockAlign = (numChannels * bitsPerSample) / 8;
  const header = Buffer.alloc(44);
  header.write('RIFF', 0);
  header.writeUInt32LE(36 + buf.length, 4);
  header.write('WAVE', 8);
  header.write('fmt ', 12);
  header.writeUInt32LE(16, 16);
  header.writeUInt16LE(1, 20);
  header.writeUInt16LE(numChannels, 22);
  header.writeUInt32LE(sampleRate, 24);
  header.writeUInt32LE(byteRate, 28);
  header.writeUInt16LE(blockAlign, 32);
  header.writeUInt16LE(bitsPerSample, 34);
  header.write('data', 36);
  header.writeUInt32LE(buf.length, 40);
  return Buffer.concat([header, buf]);
}

function sanitizeTtsText(raw: string): string {
  return raw
    .replace(/```[\s\S]*?```/g, ' مقطع برمجي ')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/\*([^*]+)\*/g, '$1')
    .replace(/#{1,6}\s?/g, '')
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/https?:\/\/\S+/g, ' رابط ويب ')
    .replace(/[•\-\*]\s+/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 2200);
}

// API Route: Real Gemini TTS Audio Models List (Newest-to-Oldest, Zero Browser Synthesis)
app.get('/api/audio/models', async (req: Request, res: Response) => {
  const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';
  const audioModelsMap = new Map<string, any>();

  // 1. Reuse shared 24h persisted Google Gemini API models catalog
  const catalog = await getCachedRawGeminiModelsWithMeta(forceRefresh);
  const rawAudioModels = catalog.items;
  for (const m of rawAudioModels) {
    const id = m.id;
    const lower = id.toLowerCase();
    // Skip STT-only or embedding models in TTS audio selection
    if (lower.includes('transcribe') || lower.includes('embedding')) continue;
    const isAudioTuned = lower.includes('-tts') || lower.includes('native-audio');
    const latencyStr = lower.includes('lite')
      ? 'فائق السرعة (~150ms)'
      : lower.includes('flash')
      ? 'فوري (~250ms)'
      : 'جودة استوديو (~450ms)';

    audioModelsMap.set(id, {
      id,
      name: m.name,
      displayName: m.displayName,
      description:
        m.description ||
        `نموذج ${id} عبر Google Gemini API لتحويل النص إلى كلام`,
      provider: 'gemini',
      supportedVoices: OFFICIAL_TTS_VOICES,
      sampleRateHz: 24000,
      latency: latencyStr,
      isAudioTuned,
      supportedGenerationMethods: m.supportedGenerationMethods,
    });
  }

  // 2. Register verified Gemini TTS models (Newest-to-Oldest Cascade)
  const coreTtsModels = [
    {
      id: 'gemini-3.8-flash-lite-tts',
      name: 'models/gemini-3.8-flash-lite-tts',
      displayName: 'Gemini 3.8 Flash Lite TTS (الأحدث · موصى به)',
      description: 'أحدث محرك Gemini TTS فائق السرعة والاستقرار لقراءة التقارير العربية والإنجليزية بوضوح عالٍ.',
      provider: 'gemini',
      supportedVoices: OFFICIAL_TTS_VOICES,
      sampleRateHz: 24000,
      latency: 'فائق السرعة (~150ms)',
      isAudioTuned: true,
    },
    {
      id: 'gemini-3.8-flash-tts',
      name: 'models/gemini-3.8-flash-tts',
      displayName: 'Gemini 3.8 Flash TTS Studio',
      description: 'محرك الجيل الأحدث بنقاء صوتي استوديو وتحكم عميق في الأسلوب والنبرة.',
      provider: 'gemini',
      supportedVoices: OFFICIAL_TTS_VOICES,
      sampleRateHz: 24000,
      latency: 'فوري (~220ms)',
      isAudioTuned: true,
    },
    {
      id: 'gemini-2.5-flash-preview-tts',
      name: 'models/gemini-2.5-flash-preview-tts',
      displayName: 'Gemini 2.5 Flash Preview TTS',
      description: 'نموذج الجيل 2.5 السريع لتحويل النص إلى كلام (تراجع تلقائي موثوق).',
      provider: 'gemini',
      supportedVoices: OFFICIAL_TTS_VOICES,
      sampleRateHz: 24000,
      latency: 'فوري (~280ms)',
      isAudioTuned: true,
    },
    {
      id: 'gemini-2.5-pro-preview-tts',
      name: 'models/gemini-2.5-pro-preview-tts',
      displayName: 'Gemini 2.5 Pro Preview TTS',
      description: 'نموذج الجيل 2.5 الاحترافي للنطق الرصين والنشرات الاستخبارية المفصلة.',
      provider: 'gemini',
      supportedVoices: OFFICIAL_TTS_VOICES,
      sampleRateHz: 24000,
      latency: 'استوديو (~450ms)',
      isAudioTuned: true,
    },
  ];

  for (const cm of coreTtsModels) {
    if (!audioModelsMap.has(cm.id)) {
      audioModelsMap.set(cm.id, cm);
    } else {
      const existing = audioModelsMap.get(cm.id);
      audioModelsMap.set(cm.id, { ...existing, ...cm });
    }
  }

  const allAudioModels = Array.from(audioModelsMap.values()).sort(
    (a, b) => scoreTtsModelRecency(b.id) - scoreTtsModelRecency(a.id)
  );

  res.json({
    success: true,
    total: allAudioModels.length,
    liveApiCount: rawAudioModels.length,
    models: allAudioModels,
    voices: OFFICIAL_TTS_VOICES,
    activeDefaultModel: 'gemini-3.8-flash-lite-tts',
    activeDefaultVoice: 'Aoede',
    source: 'Google Gemini TTS API (Newest-to-Oldest · 24h Saved)',
    lastUpdatedAt: catalog.lastUpdatedAt,
    nextRefreshAt: catalog.nextRefreshAt,
    fromCache: catalog.fromCache,
    syncIntervalHours: 24,
    newlyAddedIds: catalog.newlyAddedIds,
    refreshError: catalog.refreshError,
    timestamp: new Date().toISOString(),
  });
});

// API Route: Real Server-Side Gemini Text-to-Speech (Newest-to-Oldest Fallback Cascade, No Browser Speech)
app.post('/api/audio/tts', async (req: Request, res: Response) => {
  try {
    const rawText = typeof req.body?.text === 'string' ? req.body.text : '';
    const cleanText = sanitizeTtsText(rawText);
    if (!cleanText) {
      res.status(400).json({ success: false, error: 'يرجى تزويد نص صالح للقراءة الصوتية.' });
      return;
    }

    const validVoices = new Set(OFFICIAL_TTS_VOICES.map((v) => v.id));
    const voiceName = validVoices.has(req.body?.voiceName) ? String(req.body.voiceName) : 'Aoede';
    const requestedRaw =
      typeof req.body?.model === 'string' && req.body.model.trim() && req.body.model !== 'system-neural-speech'
        ? req.body.model.trim()
        : 'gemini-3.8-flash-lite-tts';

    // Build newest-to-oldest cascade including any live -tts models from Gemini API
    const dynamicRaw = await getCachedRawGeminiModels(false).catch(() => []);
    const dynamicTts = dynamicRaw
      .map((m) => m.id)
      .filter((id) => id.toLowerCase().includes('-tts'))
      .sort((a, b) => scoreTtsModelRecency(b) - scoreTtsModelRecency(a));

    const cascadeModels = Array.from(
      new Set([requestedRaw, ...dynamicTts, ...GEMINI_TTS_NEWEST_TO_OLDEST])
    );

    const triedModels: Array<{ model: string; error: string }> = [];
    let lastError: any = null;

    for (const modelId of cascadeModels) {
      const apiVersions: ApiVersionId[] = ['v1beta', 'default', 'v1alpha'];
      let modelNotFoundEverywhere = true;

      for (const apiVer of apiVersions) {
        const client = getGenAiClient(apiVer);
        const supportsSpeechMeta = modelId.toLowerCase().startsWith('gemini-3.8');
        const attempts = supportsSpeechMeta ? [true, false] : [false];

        for (const useSpeechMeta of attempts) {
          try {
            const parts: any[] = useSpeechMeta
              ? [{ text: cleanText, speechMetadata: { style: 'نبرة تحليلية واضحة ودقيقة' } }]
              : [{ text: cleanText }];

            const response: any = await Promise.race([
              client.models.generateContent({
                model: modelId,
                contents: [{ role: 'user', parts }],
                config: {
                  responseModalities: ['AUDIO'],
                  speechConfig: {
                    voiceConfig: {
                      prebuiltVoiceConfig: { voiceName },
                    },
                  },
                },
              }),
              new Promise<never>((_, reject) =>
                setTimeout(() => reject(new Error('TTS_TIMEOUT')), 22000)
              ),
            ]);

            modelNotFoundEverywhere = false;

            const respParts = response?.candidates?.[0]?.content?.parts || [];
            const audioPart = respParts.find((p: any) => p?.inlineData?.data);
            if (!audioPart?.inlineData?.data) {
              throw new Error('لم يُرجع النموذج بيانات صوتية (inlineData.data فارغ).');
            }

            const rawMime = String(audioPart.inlineData.mimeType || 'audio/wav').toLowerCase();
            const rawBuf = Buffer.from(audioPart.inlineData.data, 'base64');

            let finalMime = rawMime;
            let finalBuf: Buffer = rawBuf;
            if (
              rawMime.includes('pcm') ||
              rawMime.includes('l16') ||
              rawMime.includes('wav') ||
              !rawMime.startsWith('audio/')
            ) {
              const rateMatch = rawMime.match(/rate=(\d+)/i);
              const sampleRate = rateMatch ? parseInt(rateMatch[1], 10) : 24000;
              finalBuf = wrapPcm16MonoToWav(rawBuf, sampleRate);
              finalMime = 'audio/wav';
            }

            const fallbackApplied = modelId !== requestedRaw;
            res.json({
              success: true,
              audioBase64: finalBuf.toString('base64'),
              mimeType: finalMime,
              requestedModel: requestedRaw,
              usedModel: modelId,
              apiVersion: apiVer,
              voiceName,
              fallbackApplied,
              fallbackReason: fallbackApplied
                ? `تم التراجع تلقائياً من (${requestedRaw}) إلى (${modelId})`
                : undefined,
            });
            return;
          } catch (err: any) {
            lastError = err;
            if (isAuthError(err)) {
              res.status(403).json({
                success: false,
                code: 'PERMISSION_DENIED',
                error: 'مفتاح Gemini API غير صالح أو مرفوض عند توليد الصوت.',
                triedModels,
              });
              return;
            }
            const status = getErrorStatus(err);
            const msgLower = String(err?.message || '').toLowerCase();
            const isNotFound = status === 404 || msgLower.includes('not_found') || msgLower.includes('is not found');
            if (!isNotFound) {
              modelNotFoundEverywhere = false;
            }
            // If speechMetadata caused 400, loop continues to attempt without speechMetadata
            if (useSpeechMeta && !isNotFound && !isQuotaOrRateLimitError(err)) {
              continue;
            }
            // If 404 on this apiVersion, try next apiVersion; otherwise move to next model in cascade
            if (isNotFound) {
              break;
            }
            triedModels.push({ model: modelId, error: String(err?.message || status || 'Error').slice(0, 120) });
            break;
          }
        }
        if (!modelNotFoundEverywhere) break;
      }

      if (modelNotFoundEverywhere) {
        triedModels.push({ model: modelId, error: '404 Not Found on current key/API' });
      }
    }

    const quotaHit = isQuotaOrRateLimitError(lastError);
    res.status(quotaHit ? 429 : 502).json({
      success: false,
      code: quotaHit ? 'RESOURCE_EXHAUSTED' : 'TTS_UNAVAILABLE',
      error: quotaHit
        ? 'تم تجاوز حصة نماذج Gemini TTS على المفتاح الحالي. أضف مفتاحك الخاص من إعدادات النماذج أو أعد المحاولة لاحقاً.'
        : `تعذر توليد الصوت عبر سلسلة نماذج Gemini TTS (من الأحدث للأقدم): ${lastError?.message || 'غير متاح'}`,
      triedModels,
    });
  } catch (err: any) {
    res.status(500).json({ success: false, error: err?.message || 'خطأ في محرك Gemini TTS' });
  }
});

// API Route: Real-Time System Clock and Live Web Connectivity Status
app.get('/api/system/time', (_req: Request, res: Response) => {
  const now = new Date();
  res.json({
    success: true,
    iso: now.toISOString(),
    utc: now.toUTCString(),
    timestamp: now.getTime(),
    year: now.getFullYear(),
    month: now.getMonth() + 1,
    day: now.getDate(),
    formattedAr: now.toLocaleString('ar-SA', {
      weekday: 'long',
      year: 'numeric',
      month: 'long',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      timeZone: 'UTC',
    }) + ' UTC',
    googleSearchGrounded: true,
    webOnline: true,
    platform: 'NEXUS OSINT Global Intelligence Grid',
  });
});

// API Route: AI OSINT Recon Assistant Chat with Google Search Grounding and Real-Time Awareness
app.post('/api/osint/ai-chat', async (req: Request, res: Response) => {
  try {
    const { message, history, model } = req.body;
    if (!message || typeof message !== 'string') {
      res.status(400).json({ error: 'يرجى إدخال سؤالك الاستخباري' });
      return;
    }

    const now = new Date();
    const currentTimestampISO = now.toISOString();
    const currentFormattedUtc = now.toUTCString();
    const currentFormattedLocal = now.toLocaleString('ar-SA', {
      weekday: 'long',
      year: 'numeric',
      month: 'long',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });

    const systemInstruction = `أنت "NEXUS AI Analyst" - مساعد استخبارات رقمية وأمن سيبراني (OSINT & Threat Intelligence Specialist) مدعوم بربط حي مباشر مع محرك بحث Google وشبكة الإنترنت العالمية في الوقت الفعلي.
إجاباتك دقيقة، عالية الاحترافية، منظمة، وتستعين بأساليب OSINT الحديثة المعتمدة عالمياً (مثل SOCMINT, GEOINT, Link Analysis, EXIF forensics, Threat Hunting).
تحدث باللغة العربية الفصحى الأنيقة مع الاحتفاظ بالمصطلحات التقنية بين قوسين باللغة الإنجليزية عند الحاجة.

[بيانات التوقيت الحقيقي والاتصال الفعلي بالويب / Real-Time Temporal & Live Google Grounding]:
- التاريخ والوقت الفعلي الحالي لحظة هذا الاستعلام: ${currentTimestampISO}
- توقيت غرينتش الفعلي (UTC): ${currentFormattedUtc}
- التوقيت المحلي للمنصة: ${currentFormattedLocal}
- السنة الحالية: ${now.getFullYear()}
- أنت متصل بشبكة الويب وبمحرك بحث Google الفعلي (Google Search Grounding) في الوقت الحقيقي؛ استخدم محرك البحث الحي للتحقق من أحدث الأخبار، التهديدات، سمعة الروابط، الحسابات الرقمية، والبيانات الآنية دون الاعتماد على بيانات قديمة.`;

    const chatContents = [];
    if (Array.isArray(history)) {
      for (const h of history) {
        chatContents.push({ role: h.role === 'user' ? 'user' : 'model', parts: [{ text: h.content }] });
      }
    }
    chatContents.push({ role: 'user', parts: [{ text: message }] });

    let replyText = '';
    let groundingSources: Array<{ title: string; url: string }> = [];
    let searchQueries: string[] = [];
    let liveWebConnected = false;
    const chosenModel = model || DEFAULT_GEMINI_MODEL;
    let resolvedModel = chosenModel;

    try {
      // First attempt with Google Search Grounding for live web connectivity
      const aiRes = await callGeminiWithRetry({
        contents: chatContents,
        primaryModel: chosenModel,
        strictModel: true,
        maxRetries: 1,
        config: {
          systemInstruction,
          tools: [{ googleSearch: {} }],
        },
      });

      resolvedModel = aiRes.usedModel;
      replyText = aiRes?.text || 'أعتذر، لم يتم توليد استجابة من النموذج.';
      liveWebConnected = true;

      // Extract Google Search Grounding metadata
      const candidate = aiRes?.candidates?.[0];
      const gMeta = candidate?.groundingMetadata;
      if (gMeta) {
        if (Array.isArray(gMeta.webSearchQueries)) {
          searchQueries = gMeta.webSearchQueries;
        }
        if (Array.isArray(gMeta.groundingChunks)) {
          for (const chunk of gMeta.groundingChunks) {
            if (chunk?.web?.uri) {
              groundingSources.push({
                title: chunk.web.title || chunk.web.uri,
                url: chunk.web.uri,
              });
            }
          }
        }
      }
    } catch (groundingErr: any) {
      if (isAuthError(groundingErr)) {
        res.status(403).json({
          success: false,
          code: 'PERMISSION_DENIED',
          error: 'تعذر التحقق من صلاحية مفتاح Gemini API. يرجى التحقق من المفتاح في Settings > Secrets.',
        });
        return;
      }

      // Google Search Grounding may have separate free-tier quota limits (429) or be unsupported on certain models.
      // Cleanly fall back to standard generation without the googleSearch tool (and with automatic model fallback).
      try {
        const aiRes = await callGeminiWithRetry({
          contents: chatContents,
          primaryModel: chosenModel,
          strictModel: false,
          config: {
            systemInstruction,
          },
        });
        resolvedModel = aiRes.usedModel;
        replyText = aiRes?.text || 'أعتذر، لم يتم توليد استجابة من النموذج.';
      } catch (aiErr: any) {
        if (isQuotaOrRateLimitError(aiErr)) {
          res.status(429).json({
            success: false,
            code: 'RESOURCE_EXHAUSTED',
            error:
              'تم تجاوز حصة الاستخدام الحالية لـ Gemini API (429). يرجى اختيار نموذج آخر أو استخدام مفتاح API مدفوع من Settings > Secrets.',
          });
          return;
        }
        if (isAuthError(aiErr)) {
          res.status(403).json({
            success: false,
            code: 'PERMISSION_DENIED',
            error: 'تعذر التحقق من صلاحية مفتاح Gemini API. يرجى التحقق من المفتاح في Settings > Secrets.',
          });
          return;
        }
        res.status(502).json({
          success: false,
          error: aiErr?.message || 'حدث خطأ أثناء الاتصال بنموذج الذكاء الاصطناعي.',
        });
        return;
      }
    }

    res.json({
      success: true,
      reply: replyText,
      usedModel: resolvedModel,
      liveWebConnected,
      grounding: {
        isGrounded: groundingSources.length > 0 || searchQueries.length > 0,
        searchQueries,
        sources: groundingSources,
      },
      currentTimestamp: currentTimestampISO,
    });
  } catch (err: any) {
    console.error('AI Chat Error:', err);
    res.status(500).json({ error: err.message || 'حدث خطأ في المساعد الذكي' });
  }
});

// API Route: Discover Installed & Available Read-Only Run-Command CLI Tools (grep, find, forensics, network, system)
app.get('/api/osint/cli-tools', (req: Request, res: Response) => {
  try {
    const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';
    const discovery = discoverAvailableCommands(forceRefresh);
    res.json({
      success: true,
      ...discovery,
    });
  } catch (err: any) {
    res.status(500).json({ success: false, error: err?.message || 'تعذر فحص أدوات سطر الأوامر المتاحة.' });
  }
});

// API Route: Execute Safe Read-Only Run-Command CLI Tool (grep, find, ls, strings, sha256sum, curl, whois, ss, ps, etc.)
app.post('/api/osint/run-command', async (req: Request, res: Response) => {
  try {
    const { command, args, cwd, stdin, artifactId } = req.body || {};
    if (!command || typeof command !== 'string' || !command.trim()) {
      res.status(400).json({ success: false, error: 'يرجى تحديد اسم الأمر المطلوب تنفيذه (مثل grep أو find).' });
      return;
    }

    const parsedArgs: string[] = Array.isArray(args)
      ? args.map((a) => String(a))
      : typeof args === 'string' && args.trim()
      ? (args.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g) || []).map((tok) => {
          if ((tok.startsWith('"') && tok.endsWith('"')) || (tok.startsWith("'") && tok.endsWith("'"))) {
            return tok.slice(1, -1);
          }
          return tok;
        })
      : [];

    const localInspection = inspectLocalhostRequest(req);
    const allowedRoots = localInspection.isLocalhost ? getAuthorizedRoots() : [getDefaultWorkspaceRoot()];

    const result = await executeCliRunCommand({
      command: command.trim(),
      args: parsedArgs,
      cwd: typeof cwd === 'string' && cwd.trim() ? cwd.trim() : undefined,
      stdin: typeof stdin === 'string' ? stdin : undefined,
      artifactId: typeof artifactId === 'string' && artifactId.trim() ? artifactId.trim() : undefined,
      allowedRoots,
      assertPublicUrl: assertSafePublicUrl,
      fetchPublicUrl: performSafeFetch,
      dnsLookupFn: performDnsLookup,
    });

    res.json({
      success: true,
      ...result,
    });
  } catch (err: any) {
    res.status(400).json({
      success: false,
      error: err?.message || 'تعذر تنفيذ الأمر.',
    });
  }
});

// API Route: Real-Time Streaming Agentic OSINT Chat (SSE) with Live Thoughts + Full Tool Suite + Universal Attachments
app.post('/api/osint/ai-chat-stream', async (req: Request, res: Response) => {
  const startedAt = Date.now();
  const {
    message,
    history,
    model,
    enabledTools,
    thinkingLevel,
    attachments,
    chatSessionId,
    userMessageId,
    assistantMessageId,
  } = req.body || {};

  const rawAttachments: any[] = Array.isArray(attachments) ? attachments : [];
  const resolvedAttachments: UploadedArtifactManifest[] = [];
  for (const item of rawAttachments.slice(0, 6)) {
    const id = typeof item?.artifactId === 'string' ? item.artifactId : '';
    if (!id) continue;
    const stored = getUploadedArtifact(id);
    if (stored) {
      resolvedAttachments.push({
        artifactId: stored.id,
        filename: stored.filename,
        mimeType: stored.mimeType,
        sizeBytes: stored.sizeBytes,
        category: stored.category,
        magicType: stored.magicType,
        sha256: stored.sha256,
        md5: stored.md5,
        entropy: stored.entropy,
        multimodalSupported: Boolean(item?.multimodalSupported),
      });
    }
  }

  const rawMsg = typeof message === 'string' ? message.trim() : '';
  const effectiveMessage =
    rawMsg ||
    (resolvedAttachments.length > 0
      ? 'قم بفحص وتحليل الملفات والحزم المرفقة تلقائياً باستخدام الأدوات المناسبة وقدّم تقريراً جنائياً واستخبارياً دقيقاً.'
      : '');

  if (!effectiveMessage) {
    res.status(400).json({ success: false, error: 'يرجى إدخال سؤالك الاستخباري أو إرفاق ملف للفحص' });
    return;
  }

  const streamSessionId =
    typeof chatSessionId === 'string' && chatSessionId.trim() ? chatSessionId.trim() : undefined;
  const streamUserMsgId =
    typeof userMessageId === 'string' && userMessageId.trim() ? userMessageId.trim() : undefined;
  const streamAssistantMsgId =
    typeof assistantMessageId === 'string' && assistantMessageId.trim()
      ? assistantMessageId.trim()
      : undefined;
  const chosenModelForCheckpoint =
    typeof model === 'string' && model.trim() ? model.trim() : DEFAULT_GEMINI_MODEL;

  if (streamSessionId) {
    beginServerStreamCheckpoint({
      sessionId: streamSessionId,
      userMessageId: streamUserMsgId,
      assistantMessageId: streamAssistantMsgId,
      userPrompt: rawMsg || effectiveMessage,
      model: chosenModelForCheckpoint,
      attachments: resolvedAttachments,
    });
  }

  // Configure SSE headers for immediate token-by-token streaming
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  if (typeof (res as any).flushHeaders === 'function') {
    (res as any).flushHeaders();
  }

  let clientClosed = false;
  let streamCompleted = false;
  res.on('close', () => {
    if (!res.writableEnded) {
      clientClosed = true;
      if (streamSessionId && !streamCompleted) {
        updateServerStreamCheckpoint({
          sessionId: streamSessionId,
          assistantMessageId: streamAssistantMsgId,
          interrupted: true,
        });
      }
    }
  });

  const sendEvent = (event: string, payload: Record<string, any>) => {
    if (streamSessionId) {
      if (event === 'meta') {
        updateServerStreamCheckpoint({
          sessionId: streamSessionId,
          assistantMessageId: streamAssistantMsgId,
          usedModel: payload.usedModel,
          protocol: payload.protocol,
          mode: payload.mode,
          fallbackReason: payload.fallbackApplied ? payload.fallbackReason : undefined,
        });
      } else if (event === 'thought' && typeof payload.delta === 'string') {
        updateServerStreamCheckpoint({
          sessionId: streamSessionId,
          assistantMessageId: streamAssistantMsgId,
          thoughtDelta: payload.delta,
        });
      } else if (event === 'text' && typeof payload.delta === 'string') {
        updateServerStreamCheckpoint({
          sessionId: streamSessionId,
          assistantMessageId: streamAssistantMsgId,
          textDelta: payload.delta,
        });
      } else if (event === 'tool_start') {
        updateServerStreamCheckpoint({
          sessionId: streamSessionId,
          assistantMessageId: streamAssistantMsgId,
          toolStart: {
            id: String(payload.id || ''),
            name: String(payload.name || ''),
            args: payload.args || {},
          },
        });
      } else if (event === 'tool_result') {
        updateServerStreamCheckpoint({
          sessionId: streamSessionId,
          assistantMessageId: streamAssistantMsgId,
          toolResult: {
            id: String(payload.id || ''),
            name: String(payload.name || ''),
            ok: Boolean(payload.ok),
            summary: String(payload.summary || ''),
            output: payload.output || {},
            durationMs: Number(payload.durationMs) || 0,
          },
        });
      } else if (event === 'grounding') {
        updateServerStreamCheckpoint({
          sessionId: streamSessionId,
          assistantMessageId: streamAssistantMsgId,
          grounding: payload as any,
        });
      } else if (event === 'done') {
        streamCompleted = true;
        updateServerStreamCheckpoint({
          sessionId: streamSessionId,
          assistantMessageId: streamAssistantMsgId,
          usedModel: payload.usedModel,
          protocol: payload.protocol,
          mode: payload.mode,
          fallbackReason: payload.fallbackApplied ? payload.fallbackReason : undefined,
          grounding: payload.grounding,
          finished: true,
        });
      } else if (event === 'error') {
        streamCompleted = true;
        updateServerStreamCheckpoint({
          sessionId: streamSessionId,
          assistantMessageId: streamAssistantMsgId,
          errorMessage: payload.message,
          finished: true,
        });
      }
    }
    if (clientClosed || res.writableEnded) return;
    res.write(`event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`);
  };

  // Flush initial SSE frame immediately so client opens live stream right away
  res.write(': stream-open\n\n');

  try {
    const localInspection = inspectLocalhostRequest(req);
    const requestedTools: AgentToolId[] = Array.isArray(enabledTools)
      ? enabledTools.filter((t): t is AgentToolId =>
          ['thought', 'search', 'fetch', 'read', 'shell', 'reflect', 'local'].includes(String(t))
        )
      : ['thought', 'search', 'fetch', 'read', 'shell', 'reflect', ...(localInspection.isLocalhost ? (['local'] as AgentToolId[]) : [])];
    const toolSet = new Set<AgentToolId>(requestedTools);

    // Enforce strict server-side boundary: never expose local device tools outside localhost
    if (!localInspection.isLocalhost) {
      toolSet.delete('local');
    }

    const localBridge: LocalExecutionBridge = {
      isLocalhost: localInspection.isLocalhost && toolSet.has('local'),
      sendEvent,
      isClosed: () => clientClosed || res.writableEnded,
    };

    const requestedLevelRaw = String(thinkingLevel || 'LOW').toUpperCase();
    const resolvedThinkingLevel: ThinkingLevel =
      requestedLevelRaw === 'XHIGH'
        ? ThinkingLevel.XHIGH
        : requestedLevelRaw === 'HIGH'
        ? ThinkingLevel.HIGH
        : requestedLevelRaw === 'MEDIUM'
        ? ThinkingLevel.MEDIUM
        : ThinkingLevel.LOW;

    const now = new Date();
    const currentTimestampISO = now.toISOString();
    const currentFormattedUtc = now.toUTCString();

    const activeCapabilitiesList: string[] = [];
    if (toolSet.has('thought')) activeCapabilitiesList.push('Thought / Deep Reasoning');
    if (toolSet.has('search')) activeCapabilitiesList.push('Google Search Grounding, live_threat_pulse, threat_feed_ioc, code_repo_osint, username_recon');
    if (toolSet.has('fetch')) activeCapabilitiesList.push('Fetch Web & Security Headers Audit (fetch_web, security_headers_audit)');
    if (toolSet.has('read')) activeCapabilitiesList.push('Artifact Forensics, IOC/Hash Malware Lookup, CVE/EPSS/KEV, Email, Crypto, GitHub OSINT & Username Recon');
    if (toolSet.has('shell')) activeCapabilitiesList.push('Run Command CLI Toolkit (run_command, grep_search, find_files, cli_available_tools, shell_exec), DNS/SSL/RDAP/Subdomains/IP, ASN/BGP, Reverse Pivot, Typosquatting, Wayback, Surface Fingerprint & 360° Auto-Investigate');
    if (toolSet.has('local') && localInspection.isLocalhost) {
      activeCapabilitiesList.push(
        `Localhost Device Tools (PER-TASK USER PERMISSION REQUIRED: local_device_info, local_fs_list_read, local_fs_write_edit, local_fs_manage, local_command_exec | Workspace: ${getDefaultWorkspaceRoot()})`
      );
    }
    if (toolSet.has('reflect')) activeCapabilitiesList.push('Self-Reflection & Verification (reflect_and_verify)');

    const attachmentContextBlock =
      resolvedAttachments.length > 0
        ? `\n\n[الملفات والحزم المرفقة بالطلب]:\n${resolvedAttachments
            .map(
              (a, idx) =>
                `${idx + 1}. artifactId="${a.artifactId}" | filename="${a.filename}" | magicType="${a.magicType}" | category="${a.category}" | mime="${a.mimeType}" | bytes=${a.sizeBytes} | entropy=${a.entropy} | sha256=${a.sha256} | md5=${a.md5}`
            )
            .join('\n')}\nتنبيه مهم للملفات المرفقة: استدعِ أداة \`inspect_uploaded_artifact\` فوراً باستخدام \`artifactId\` لاستخراج البيانات الجنائية (EXIF/GPS، حزم PCAP/HAR، ترويسات EML، سلاسل الباينري، الأسرار، ومؤشرات IOC)، وإذا ظهرت بصمات هاش أو عناوين IP أو نطاقات فاستدعِ تلقائياً الأدوات المكملة (\`hash_malware_lookup\`, \`threat_feed_ioc\`, \`ip_intel\`, \`ioc_extract\`) حسب طلب المستخدم.`
        : '';

    const localPermissionRuleBlock =
      localBridge.isLocalhost
        ? `\n\n[بروتوكول الصلاحيات الصارم على الجهاز المحلي localhost]:
- المنصة تعمل الآن محلياً على جهاز المستخدم، ويمكنك تنفيذ مهام أو تعديلات حقيقية على الجهاز عبر الأدوات المحلية (\`local_device_info\`, \`local_fs_list_read\`, \`local_fs_write_edit\`, \`local_fs_manage\`, \`local_command_exec\`).
- **قاعدة ملزمة:** عند استدعاء أي أداة تبدأ بـ \`local_\`، يتوقف النظام تلقائياً ويرسل طلب تصريح تفاعلي للمستخدم في الواجهة لتلك المهمة تحديداً.
- اكتب دائماً معامِل \`reason\` بدقة ووضوح يشرح للمستخدم ما الذي ستفعله ولماذا، وإذا رفض المستخدم الإذن (` +
          '`deniedByUser: true`' +
          `) فاحترم الرفض فوراً ولا تحاول الالتفاف أو تكرار التعديل بدون طلب صريح جديد.`
        : '';

    const isDirectNoTools = toolSet.size === 0 && resolvedAttachments.length === 0;
    const isSearchOnly = toolSet.size === 1 && toolSet.has('search') && resolvedAttachments.length === 0;

    let systemInstruction: string;
    if (isDirectNoTools) {
      systemInstruction = `أنت "NEXUS AI Analyst" — محلل استخبارات رقمية وأمن سيبراني.
التوقيت الحقيقي الحالي (UTC): ${currentFormattedUtc} (${currentTimestampISO}).
تحدث بلغة المستخدم (العربية الفصحى الدقيقة عند الكتابة بالعربية، أو الإنجليزية عند الكتابة بالإنجليزية).
وضع التشغيل الحالي: نموذج مباشر بدون أدوات خارجية وبدون مسار التفكير (0 Tools · Direct Response).
أجب المستخدم مباشرة بدقة ووضوح واختصار عملي دون كتابة وسوم <thought> أو <tool_call> أو محاولة استدعاء أدوات.`;
    } else if (isSearchOnly) {
      systemInstruction = `أنت "NEXUS AI Analyst" — محلل استخبارات رقمية وأمن سيبراني مدعوم بالبحث الحي عبر Google والويب.
التوقيت الحقيقي الحالي (UTC): ${currentFormattedUtc} (${currentTimestampISO}).
تحدث بلغة المستخدم (العربية الفصحى الدقيقة عند الكتابة بالعربية، أو الإنجليزية عند الكتابة بالإنجليزية).
الأدوات المتاحة فعلياً الآن: بحث Google والويب الحي فقط (Google Search Grounding / web_search / live_threat_pulse / threat_feed_ioc / code_repo_osint / username_recon).
استخدم البحث الحي عند الحاجة للأحداث الجارية أو الحقائق المحدثة، ولا تختلق نتائج أو روابط غير حقيقية، وقدّم إجابتك مباشرة دون مسار التفكير <thought>.`;
    } else {
      systemInstruction = `أنت "NEXUS AI Analyst" — محلل استخبارات رقمية وأمن سيبراني متقدم (OSINT & Threat Intelligence Agent).
التوقيت الحقيقي الحالي (UTC): ${currentFormattedUtc} (${currentTimestampISO}).
تحدث بلغة المستخدم (العربية الفصحى الدقيقة عند الكتابة بالعربية، أو الإنجليزية عند الكتابة بالإنجليزية) مع المصطلحات التقنية بين قوسين عند الحاجة.

الأدوات المتاحة لك فعلياً الآن:
${activeCapabilitiesList.map((c) => `- ${c}`).join('\n')}${attachmentContextBlock}${localPermissionRuleBlock}

إرشادات تشغيلية مهمة:
1. استخدم الأدوات الفعلية المفعّلة فقط كلما طلب المستخدم فحص أي هدف أو ملف مرفق أو البحث داخل الملفات أو تنفيذ أداة أو مهمة محلية (مثل \`run_command\`، \`grep_search\`، \`find_files\`، \`cli_available_tools\`، \`inspect_uploaded_artifact\`، \`auto_investigate\`، \`live_threat_pulse\`، \`asn_bgp_intel\`، \`threat_feed_ioc\`، \`code_repo_osint\`، \`username_recon\`، \`security_headers_audit\`، \`hash_malware_lookup\`، \`whois_reverse_pivot\`، \`dns_intel\`، \`ssl_inspect\`، \`rdap_lookup\`، \`subdomain_enum\`، \`ip_intel\`، \`typosquat_scan\`، \`wayback_history\`، \`surface_fingerprint\`، \`cve_intel\`، \`crypto_intel\`، \`email_osint\`، \`ioc_extract\`، \`fetch_web\`، \`web_search\`${localBridge.isLocalhost ? '، وأدوات الجهاز المحلي `local_device_info`, `local_fs_list_read`, `local_fs_write_edit`, `local_fs_manage`, `local_command_exec`' : ''}).
2. عندما يحتاج التحقيق عدة أدوات مستقلة في آنٍ واحد (مثل DNS + SSL + RDAP)، استدعها معاً في نفس الخطوة لتنفيذها بالتوازي بأقصى سرعة.
3. لا تختلق نتائج أدوات أو عناوين IP أو ترويسات أو تعديلات محلية؛ اعتمد فقط على المخرجات الحقيقية العائدة من الأدوات والمصادر الحية.
4. قدم إجابات واضحة ومنظمة ومباشرة دون حشو.`;
    }

    const chosenModel = typeof model === 'string' && model.trim() ? model.trim() : DEFAULT_GEMINI_MODEL;

    const result = await runUniversalAgentStream({
      requestedModel: chosenModel,
      message: effectiveMessage,
      history: Array.isArray(history) ? history : [],
      toolSet,
      thinkingLevel: resolvedThinkingLevel,
      systemInstruction,
      timestampISO: currentTimestampISO,
      attachments: resolvedAttachments,
      localBridge,
      emitter: {
        send: sendEvent,
        isClosed: () => clientClosed || res.writableEnded,
      },
    });

    sendEvent('done', {
      usedModel: result.usedModel,
      requestedModel: result.requestedModel,
      protocol: result.protocol,
      apiVersion: result.apiVersion,
      mode: result.mode,
      fallbackApplied: result.fallbackApplied,
      fallbackReason: result.fallbackReason,
      grounding: result.grounding,
      timestamp: currentTimestampISO,
      durationMs: Date.now() - startedAt,
    });
    res.end();
  } catch (err: any) {
    let friendly = err?.message || 'حدث خطأ أثناء البث اللحظي.';
    if (isAuthError(err)) {
      friendly = 'تعذر التحقق من صلاحية مفتاح Gemini API. يرجى التحقق من المفتاح في Settings > Secrets.';
    } else if (isQuotaOrRateLimitError(err)) {
      friendly = 'تم تجاوز حصة الاستخدام الحالية لـ Gemini API (429). يرجى اختيار نموذج آخر أو استخدام مفتاح API مدفوع من Settings > Secrets.';
    } else if (isTransientServerError(err)) {
      friendly = 'يشهد النموذج المختار ضغطاً مرتفعاً مؤقتاً على خوادم Google (503). يرجى إعادة المحاولة بعد لحظات أو اختيار نموذج آخر.';
    }
    sendEvent('error', { message: friendly });
    res.end();
  }
});

// Localhost Runtime Status & Per-Task Permission Endpoints (Strictly localhost-enforced for mutations)
app.get('/api/local/status', (req: Request, res: Response) => {
  const inspection = inspectLocalhostRequest(req);
  res.json({
    success: true,
    isLocalhost: inspection.isLocalhost,
    reason: inspection.reason,
    clientIp: inspection.clientIp,
    hostHeader: inspection.hostHeader,
    port: PORT,
    platform: os.platform(),
    arch: os.arch(),
    osDistro: inspection.isLocalhost ? getOsDistroLabel() : os.platform(),
    osUser: inspection.isLocalhost ? getOsUser() : 'remote',
    isRoot: inspection.isLocalhost ? isRootProcess() : false,
    hostname: inspection.isLocalhost ? os.hostname() : 'remote-sandbox',
    nodeVersion: process.version,
    defaultWorkspace: getDefaultWorkspaceRoot(),
    authorizedRoots: inspection.isLocalhost ? getAuthorizedRoots() : [],
    pendingPermissionsCount: getPendingPermissionCount(),
    auditLog: inspection.isLocalhost ? getLocalAuditLog() : [],
    envConfigured: Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'),
  });
});

app.post('/api/local/permissions/:id/respond', (req: Request, res: Response) => {
  const inspection = inspectLocalhostRequest(req);
  if (!inspection.isLocalhost) {
    res.status(403).json({
      success: false,
      error: 'تصاريح الجهاز المحلي متاحة حصراً عند الاتصال المباشر عبر localhost.',
    });
    return;
  }

  const permissionId = String(req.params.id || '').trim();
  const decisionRaw = String(req.body?.decision || '').toLowerCase();
  const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim() : undefined;

  if (decisionRaw !== 'approve' && decisionRaw !== 'deny') {
    res.status(400).json({ success: false, error: 'قرار التصريح يجب أن يكون approve أو deny.' });
    return;
  }

  const outcome = resolveLocalPermissionRequest(permissionId, decisionRaw, reason);
  if (!outcome.found) {
    res.status(404).json({
      success: false,
      error: 'لم يعد طلب الإذن معلقاً (ربما انتهت مهلتُه أو أُغلق البث).',
    });
    return;
  }

  res.json({
    success: true,
    permissionId,
    decision: decisionRaw,
  });
});

app.post('/api/local/roots', async (req: Request, res: Response) => {
  const inspection = inspectLocalhostRequest(req);
  if (!inspection.isLocalhost) {
    res.status(403).json({ success: false, error: 'متاح حصراً عند التشغيل المحلي على localhost.' });
    return;
  }
  try {
    const dirPath = String(req.body?.path || '').trim();
    const added = await addAuthorizedLocalRoot(dirPath);
    res.json({ success: true, added, authorizedRoots: getAuthorizedRoots() });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر إضافة المجلد المصرح به.' });
  }
});

app.delete('/api/local/roots', (req: Request, res: Response) => {
  const inspection = inspectLocalhostRequest(req);
  if (!inspection.isLocalhost) {
    res.status(403).json({ success: false, error: 'متاح حصراً عند التشغيل المحلي على localhost.' });
    return;
  }
  try {
    const dirPath = String(req.body?.path || '').trim();
    const removed = removeAuthorizedLocalRoot(dirPath);
    res.json({ success: true, removed, authorizedRoots: getAuthorizedRoots() });
  } catch (err: any) {
    res.status(400).json({ success: false, error: err?.message || 'تعذر إزالة المجلد.' });
  }
});

app.delete('/api/local/audit', (req: Request, res: Response) => {
  const inspection = inspectLocalhostRequest(req);
  if (!inspection.isLocalhost) {
    res.status(403).json({ success: false, error: 'متاح حصراً عند التشغيل المحلي على localhost.' });
    return;
  }
  clearLocalAuditLog();
  res.json({ success: true, auditLog: [] });
});

// Privacy Screen Auto-Lock Security Endpoints (Salted scrypt hashing + WebAuthn biometrics + HttpOnly session cookie + rate limit)
app.get('/api/security/lock-status', (req: Request, res: Response) => {
  const status = getLockSessionStatus(req);
  res.json({
    success: true,
    ...status,
  });
});

app.post('/api/security/lock', (req: Request, res: Response) => {
  if (!assertSecurityRequestOrigin(req)) {
    res.status(403).json({
      success: false,
      error: 'طلب غير مصرح به (Origin/CSRF check failed).',
    });
    return;
  }
  markSessionLocked(req);
  res.json({ success: true, isLocked: true });
});

app.post('/api/security/lock-password', (req: Request, res: Response) => {
  if (!assertSecurityRequestOrigin(req)) {
    res.status(403).json({
      success: false,
      error: 'طلب غير مصرح به (Missing CSRF header or origin mismatch).',
    });
    return;
  }

  const existingSid = extractLockSessionId(req);
  const { password, currentPassword, clear } = req.body || {};

  if (clear === true) {
    const result = clearLockPassword({
      existingSid,
      currentPassword: typeof currentPassword === 'string' ? currentPassword : undefined,
    });
    if (!result.ok) {
      res.status(result.status).json({
        success: false,
        error: result.errorAr,
        errorEn: result.errorEn,
        retryAfterMs: result.retryAfterMs || 0,
        failedAttempts: result.failedAttempts || 0,
      });
      return;
    }
    if (!result.sessionKept) {
      clearLockSessionCookie(req, res);
    }
    res.json({
      success: true,
      hasPassword: false,
      sessionKept: result.sessionKept,
      failedAttempts: 0,
      retryAfterMs: 0,
    });
    return;
  }

  const validation = validateLockPasswordFormat(password);
  if (!validation.ok) {
    res.status(400).json({
      success: false,
      error: validation.errorAr,
      errorEn: validation.errorEn,
    });
    return;
  }

  const outcome = setOrUpdateLockPassword({
    existingSid,
    newPassword: validation.value,
    currentPassword: typeof currentPassword === 'string' ? currentPassword : undefined,
  });

  if (!outcome.ok) {
    res.status(outcome.status).json({
      success: false,
      error: outcome.errorAr,
      errorEn: outcome.errorEn,
      retryAfterMs: outcome.retryAfterMs || 0,
      failedAttempts: outcome.failedAttempts || 0,
    });
    return;
  }

  setLockSessionCookie(req, res, outcome.sessionId);
  res.json({
    success: true,
    hasPassword: true,
    sessionToken: outcome.sessionId,
    failedAttempts: 0,
    retryAfterMs: 0,
  });
});

app.post('/api/security/unlock', (req: Request, res: Response) => {
  if (!assertSecurityRequestOrigin(req)) {
    res.status(403).json({
      success: false,
      error: 'طلب غير مصرح به (Missing CSRF header or origin mismatch).',
    });
    return;
  }

  const outcome = verifyLockUnlock(req, req.body?.password);
  if (!outcome.ok) {
    res.status(outcome.status).json({
      success: false,
      unlocked: false,
      error: outcome.errorAr,
      errorEn: outcome.errorEn,
      retryAfterMs: outcome.retryAfterMs || 0,
      failedAttempts: outcome.failedAttempts || 0,
      remainingAttempts: outcome.remainingAttempts ?? 0,
    });
    return;
  }

  res.json({
    success: true,
    unlocked: true,
    noPasswordConfigured: Boolean(outcome.noPasswordConfigured),
  });
});

// WebAuthn Biometric Unlock Registration & Assertion Verification
app.post('/api/security/biometric/register-options', (req: Request, res: Response) => {
  if (!assertSecurityRequestOrigin(req)) {
    res.status(403).json({
      success: false,
      error: 'طلب غير مصرح به (Missing CSRF header or origin mismatch).',
    });
    return;
  }

  const outcome = beginBiometricRegistration(req, req.body?.label);
  if (!outcome.ok) {
    res.status(outcome.status).json({
      success: false,
      error: outcome.errorAr,
      errorEn: outcome.errorEn,
    });
    return;
  }

  setLockSessionCookie(req, res, outcome.sessionId);
  res.json({
    success: true,
    options: outcome.options,
    sessionToken: outcome.isNewSession ? outcome.sessionId : undefined,
  });
});

app.post('/api/security/biometric/register-verify', (req: Request, res: Response) => {
  if (!assertSecurityRequestOrigin(req)) {
    res.status(403).json({
      success: false,
      error: 'طلب غير مصرح به (Missing CSRF header or origin mismatch).',
    });
    return;
  }

  const outcome = finishBiometricRegistration(req, req.body);
  if (!outcome.ok) {
    res.status(outcome.status).json({
      success: false,
      error: outcome.errorAr,
      errorEn: outcome.errorEn,
    });
    return;
  }

  res.json({
    success: true,
    hasBiometric: outcome.hasBiometric,
    biometricCount: outcome.biometricCount,
    credentials: outcome.credentials,
  });
});

app.delete('/api/security/biometric/credentials/:credentialId', (req: Request, res: Response) => {
  if (!assertSecurityRequestOrigin(req)) {
    res.status(403).json({
      success: false,
      error: 'طلب غير مصرح به (Missing CSRF header or origin mismatch).',
    });
    return;
  }

  const credId = String(req.params.credentialId || '').trim();
  if (!credId) {
    res.status(400).json({
      success: false,
      error: 'معرّف البصمة غير صالح.',
      errorEn: 'Invalid credential ID.',
    });
    return;
  }

  const outcome = removeBiometricCredential(req, credId);
  if (!outcome.ok) {
    res.status(outcome.status).json({
      success: false,
      error: outcome.errorAr,
      errorEn: outcome.errorEn,
    });
    return;
  }

  if (outcome.sessionDeleted) {
    clearLockSessionCookie(req, res);
  }

  res.json({
    success: true,
    hasBiometric: outcome.hasBiometric,
    biometricCount: outcome.biometricCount,
    credentials: outcome.credentials,
    sessionDeleted: outcome.sessionDeleted,
  });
});

app.post('/api/security/biometric/auth-options', (req: Request, res: Response) => {
  if (!assertSecurityRequestOrigin(req)) {
    res.status(403).json({
      success: false,
      error: 'طلب غير مصرح به (Missing CSRF header or origin mismatch).',
    });
    return;
  }

  const outcome = beginBiometricAuthentication(req);
  if (!outcome.ok) {
    res.status(outcome.status).json({
      success: false,
      error: outcome.errorAr,
      errorEn: outcome.errorEn,
      retryAfterMs: outcome.retryAfterMs || 0,
      failedAttempts: outcome.failedAttempts || 0,
    });
    return;
  }

  res.json({
    success: true,
    options: outcome.options,
  });
});

app.post('/api/security/biometric/auth-verify', (req: Request, res: Response) => {
  if (!assertSecurityRequestOrigin(req)) {
    res.status(403).json({
      success: false,
      error: 'طلب غير مصرح به (Missing CSRF header or origin mismatch).',
    });
    return;
  }

  const outcome = finishBiometricAuthentication(req, req.body);
  if (!outcome.ok) {
    res.status(outcome.status).json({
      success: false,
      unlocked: false,
      error: outcome.errorAr,
      errorEn: outcome.errorEn,
      retryAfterMs: outcome.retryAfterMs || 0,
      failedAttempts: outcome.failedAttempts || 0,
      remainingAttempts: outcome.remainingAttempts ?? 0,
    });
    return;
  }

  res.json({
    success: true,
    unlocked: true,
  });
});

// Workspace Snapshot Recovery & Persistence Endpoints (Atomic Disk Store)
app.get('/api/state/snapshot', (req: Request, res: Response) => {
  const lockStatus = getLockSessionStatus(req);
  if (lockStatus.isLocked) {
    res.status(423).json({
      success: false,
      error: 'الشاشة مقفلة حالياً. يرجى فك القفل لاستعادة الجلسة.',
      errorEn: 'Screen is locked. Unlock to restore workspace snapshot.',
    });
    return;
  }
  const snapshot = getWorkspaceSnapshot();
  res.json({
    success: true,
    snapshot,
  });
});

app.post('/api/state/snapshot', (req: Request, res: Response) => {
  if (!assertSecurityRequestOrigin(req)) {
    res.status(403).json({
      success: false,
      error: 'طلب غير مصرح به (Missing CSRF header or origin mismatch).',
    });
    return;
  }
  const lockStatus = getLockSessionStatus(req);
  if (lockStatus.isLocked) {
    res.status(423).json({
      success: false,
      error: 'الشاشة مقفلة حالياً.',
    });
    return;
  }
  const saved = saveWorkspaceSnapshot(req.body);
  res.json({
    success: true,
    updatedAt: saved.updatedAt,
  });
});

app.post('/api/state/clear', (req: Request, res: Response) => {
  if (!assertSecurityRequestOrigin(req)) {
    res.status(403).json({
      success: false,
      error: 'طلب غير مصرح به (Missing CSRF header or origin mismatch).',
    });
    return;
  }
  const lockStatus = getLockSessionStatus(req);
  if (lockStatus.isLocked) {
    res.status(423).json({
      success: false,
      error: 'الشاشة مقفلة حالياً.',
    });
    return;
  }
  const scopeRaw = String(req.body?.scope || '').trim();
  const allowedScopes = new Set(['logs', 'chats', 'single_chat', 'cases', 'all']);
  if (!allowedScopes.has(scopeRaw)) {
    res.status(400).json({ success: false, error: 'نطاق المسح غير صالح.' });
    return;
  }
  const chatId = typeof req.body?.chatId === 'string' ? req.body.chatId.trim() : undefined;
  const snapshot = clearWorkspaceSnapshotSection(scopeRaw as any, chatId);
  res.json({
    success: true,
    updatedAt: snapshot.updatedAt,
  });
});

// Setup Vite Development Server or Serve Production Static Files
const PORT = process.env.PORT ? parseInt(process.env.PORT, 10) : 3000;
const LISTEN_HOST = process.env.HOST?.trim() || '0.0.0.0';

async function startServer() {
  if (process.env.NODE_ENV === 'production') {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(
      express.static(distPath, {
        setHeaders: (res, filePath) => {
          if (filePath.endsWith('.webmanifest')) {
            res.setHeader('Content-Type', 'application/manifest+json; charset=utf-8');
            res.setHeader('Cache-Control', 'no-cache');
          } else if (filePath.endsWith('sw.js') || filePath.endsWith('registerSW.js')) {
            res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
            res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
            res.setHeader('Service-Worker-Allowed', '/');
          }
        },
      })
    );

    // SPA fallback for client navigation in production (excluding /api/*)
    app.get('*', (req: Request, res: Response, next) => {
      if (req.path.startsWith('/api/')) return next();
      res.sendFile(path.join(distPath, 'index.html'));
    });
  } else {
    const publicPath = path.resolve(process.cwd(), 'public');

    // Serve real classic Service Worker & Web App Manifest in dev/shared server mode for 100% browser PWA installability
    app.get('/manifest.webmanifest', (_req: Request, res: Response) => {
      res.setHeader('Content-Type', 'application/manifest+json; charset=utf-8');
      res.setHeader('Cache-Control', 'no-cache');
      res.sendFile(path.join(publicPath, 'manifest.webmanifest'));
    });

    app.get('/sw.js', (_req: Request, res: Response) => {
      res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
      res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
      res.setHeader('Service-Worker-Allowed', '/');
      res.sendFile(path.join(publicPath, 'dev-pwa-sw.js'));
    });

    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, LISTEN_HOST, () => {
    console.log(`[NEXUS OSINT Server] Operational on http://localhost:${PORT} (bind ${LISTEN_HOST})`);
    // Daily background model catalog sync (runs on boot if missing/expired, then checks hourly for 24h expiry)
    const runDailyCatalogCheck = () => {
      if (!getActiveGeminiApiKey()) return;
      getCachedRawGeminiModelsWithMeta(false)
        .then((res) => {
          if (!res.fromCache && res.items.length > 0) {
            console.log(`[Models Sync] Refreshed & saved ${res.items.length} API models (${res.lastUpdatedAt})`);
          }
        })
        .catch(() => {});
    };
    setTimeout(runDailyCatalogCheck, 1500);
    setInterval(runDailyCatalogCheck, 60 * 60 * 1000).unref();
  });
}

let shutdownFlushed = false;
const handleGracefulOrSuddenShutdown = (signal: string) => {
  if (!shutdownFlushed) {
    shutdownFlushed = true;
    flushWorkspaceSnapshotSync();
    console.log(`[Workspace Snapshot] Flushed final state on ${signal}.`);
  }
};

process.once('SIGINT', () => {
  handleGracefulOrSuddenShutdown('SIGINT');
  process.exit(0);
});
process.once('SIGTERM', () => {
  handleGracefulOrSuddenShutdown('SIGTERM');
  process.exit(0);
});
process.on('beforeExit', () => {
  handleGracefulOrSuddenShutdown('beforeExit');
});
process.on('uncaughtException', (err) => {
  console.error('[Server Uncaught Exception]', err);
  handleGracefulOrSuddenShutdown('uncaughtException');
  process.exit(1);
});

startServer();
