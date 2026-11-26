import React, { useState } from 'react';
import {
  Link2,
  ShieldCheck,
  ShieldAlert,
  ShieldX,
  RefreshCw,
  Layers,
  Sparkles,
  ExternalLink,
  Tag,
  Clock,
  AlertTriangle,
  BookmarkPlus,
  ChevronDown,
  ChevronUp,
  Check,
  Copy,
  Lock,
  Server,
} from 'lucide-react';
import { LinkTraceResponse } from '../types/osint';
import { ActionToolbar } from './ActionToolbar';
import { audioEngine } from '../services/audioEngine';
import { apiFetch } from '../services/geminiService';

interface LinkTracerModuleProps {
  onScanComplete: (res: LinkTraceResponse) => void;
  onSaveToCase?: (res: LinkTraceResponse) => void;
  lang: 'ar' | 'en';
  selectedModel?: string;
  autoReadOnComplete?: boolean;
}

const SAMPLE_LINKS = [
  { labelAr: 'bit.ly مختصر', labelEn: 'bit.ly shortener', url: 'https://bit.ly/3uN29xZ' },
  {
    labelAr: 'رابط تتبع UTM',
    labelEn: 'UTM tracker link',
    url: 'https://t.co/xP98zK21?utm_source=twitter&utm_medium=social&fbclid=IwAR2x_sample_tracker_id',
  },
  { labelAr: 'GitHub مباشر', labelEn: 'Direct GitHub', url: 'https://github.com/trending' },
];

export const LinkTracerModule: React.FC<LinkTracerModuleProps> = ({
  onScanComplete,
  onSaveToCase,
  lang,
  selectedModel = 'gemini-4-hydrogen',
  autoReadOnComplete = false,
}) => {
  const isAr = lang === 'ar';
  const [targetUrl, setTargetUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<LinkTraceResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copiedClean, setCopiedClean] = useState(false);
  const [savedCase, setSavedCase] = useState(false);
  const [panelOpenSummary, setPanelOpenSummary] = useState(true);
  const [panelOpenThreat, setPanelOpenThreat] = useState(true);
  const [panelOpenHops, setPanelOpenHops] = useState(true);
  const [panelOpenTrackers, setPanelOpenTrackers] = useState(true);

  const handleTrace = async (urlToTrace?: string) => {
    const inputUrl = urlToTrace || targetUrl;
    if (!inputUrl || !inputUrl.trim()) {
      setError(isAr ? 'يرجى إدخال رابط للتتبع' : 'Please enter a URL to trace');
      return;
    }

    setLoading(true);
    setError(null);
    setSavedCase(false);

    try {
      const resp = await apiFetch('/api/osint/link-trace', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: inputUrl.trim(), model: selectedModel }),
      });

      const data = await resp.json();
      if (!resp.ok || !data.success) {
        throw new Error(data.error || 'فشل في فحص وتتبع الرابط');
      }

      setResult(data);
      onScanComplete(data);

      if (autoReadOnComplete && data.aiThreatReport?.summaryAr) {
        audioEngine.speak(data.aiThreatReport.summaryAr, isAr ? 'ملخص فحص الرابط' : 'Link Safety Assessment');
      }
    } catch (err: any) {
      setError(err.message || 'حدث خطأ في الاتصال بالخادم');
    } finally {
      setLoading(false);
    }
  };

  const handleCopyClean = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedClean(true);
    setTimeout(() => setCopiedClean(false), 1800);
  };

  const renderThreatStatus = (level?: string) => {
    switch (level) {
      case 'SECURE':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400">
            <ShieldCheck className="w-3.5 h-3.5" />
            {isAr ? 'آمن وموثوق' : 'Secure'}
          </span>
        );
      case 'LOW':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-sky-400">
            <ShieldCheck className="w-3.5 h-3.5" />
            {isAr ? 'مخاطر منخفضة' : 'Low Risk'}
          </span>
        );
      case 'MEDIUM':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-400">
            <AlertTriangle className="w-3.5 h-3.5" />
            {isAr ? 'مخاطر متوسطة' : 'Medium Risk'}
          </span>
        );
      case 'HIGH':
      case 'CRITICAL':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-rose-400">
            <ShieldX className="w-3.5 h-3.5" />
            {isAr ? 'خطر مرتفع' : 'High Risk'}
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-300">
            <ShieldAlert className="w-3.5 h-3.5" />
            {isAr ? 'تم التحليل' : 'Analyzed'}
          </span>
        );
    }
  };

  return (
    <div className="h-full min-h-0 flex flex-col overflow-hidden bg-slate-950">
      {/* Compact Sticky Command Input Bar */}
      <div className="shrink-0 border-b border-slate-800/80 px-4 py-3 bg-slate-950">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleTrace();
          }}
          className="max-w-5xl mx-auto space-y-2"
        >
          <div className="flex items-center gap-2">
            <div className="relative flex-1 min-w-0">
              <Link2 className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                placeholder={
                  isAr
                    ? 'أدخل الرابط لتتبع التحويلات وإزالة معلمات التجسس (https://bit.ly/...)'
                    : 'Enter URL to trace redirect hops and strip trackers...'
                }
                className="w-full h-9 bg-slate-900/70 border border-slate-800 rounded-lg pr-3 pl-9 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-accent-500/50 font-mono transition-colors"
              />
            </div>

            <button
              type="submit"
              disabled={loading}
              className="h-9 px-3.5 bg-accent-500 hover:bg-accent-400 text-[var(--ui-accent-fg)] font-semibold text-xs rounded-lg transition-colors flex items-center gap-1.5 shrink-0 cursor-pointer disabled:opacity-50 whitespace-nowrap"
            >
              {loading ? (
                <>
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                  <span>{isAr ? 'جاري التتبع...' : 'Tracing...'}</span>
                </>
              ) : (
                <>
                  <Sparkles className="w-3.5 h-3.5" />
                  <span>{isAr ? 'تتبع الرابط' : 'Trace URL'}</span>
                </>
              )}
            </button>
          </div>

          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div className="flex items-center gap-1.5 flex-wrap text-[11px]">
              <span className="text-slate-500">{isAr ? 'أمثلة:' : 'Samples:'}</span>
              {SAMPLE_LINKS.map((sample, idx) => (
                <button
                  key={idx}
                  type="button"
                  onClick={() => {
                    setTargetUrl(sample.url);
                    handleTrace(sample.url);
                  }}
                  className="h-6 px-2 bg-slate-900/60 hover:bg-slate-800 text-slate-400 hover:text-emerald-300 rounded-md border border-slate-800 transition-colors font-mono text-[10px] cursor-pointer"
                >
                  {isAr ? sample.labelAr : sample.labelEn}
                </button>
              ))}
            </div>

            {error && (
              <span className="text-[11px] text-rose-400 inline-flex items-center gap-1">
                <AlertTriangle className="w-3 h-3 shrink-0" />
                {error}
              </span>
            )}
          </div>
        </form>
      </div>

      {/* Scrollable Results Viewport */}
      <div className="flex-1 min-h-0 overflow-y-auto px-4 py-4">
        <div className="max-w-5xl mx-auto">
          {!result ? (
            <div className="py-16 flex flex-col items-center justify-center text-center">
              <div className="w-10 h-10 rounded-xl bg-emerald-500/10 border border-emerald-500/25 flex items-center justify-center text-emerald-400 mb-3">
                <Link2 className="w-5 h-5" />
              </div>
              <h3 className="text-sm font-semibold text-slate-200">
                {isAr ? 'محرك تفكيك الروابط وتتبع التحويلات' : 'Deep Link & Redirect Unshortener'}
              </h3>
              <p className="text-xs text-slate-500 mt-1 max-w-md">
                {isAr
                  ? 'الصق أي رابط مختصر أو رابط تتبع بالأعلى لكشف سلسلة القفزات الكاملة، تنظيف معلمات التتبع، وتقييم مستوى الخطورة.'
                  : 'Paste any shortened or tracking URL above to inspect its full redirect chain, strip surveillance parameters, and score risk.'}
              </p>
            </div>
          ) : (
            <div className="space-y-4 pb-4">
              {/* Destination Summary Panel */}
              <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-4">
                <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center gap-2 text-xs font-mono flex-wrap">
                      {renderThreatStatus(result.aiThreatReport?.threatLevel)}
                      <span className="text-slate-700">·</span>
                      <span className="text-slate-400 tabular-nums">
                        {isAr ? `${result.totalHops} قفزات` : `${result.totalHops} hops`}
                      </span>
                      <span className="text-slate-700">·</span>
                      <span className="text-slate-500">{result.usedModel || selectedModel}</span>
                    </div>

                    <div className="flex items-center gap-1.5 font-mono text-xs md:text-sm font-medium text-emerald-400 break-all">
                      <span>{result.finalUrl}</span>
                      {/^https?:\/\//i.test(result.finalUrl) && (
                        <a
                          href={result.finalUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="p-1 text-slate-500 hover:text-emerald-400 rounded shrink-0"
                          title={isAr ? 'فتح في نافذة جديدة' : 'Open Link'}
                        >
                          <ExternalLink className="w-3.5 h-3.5" />
                        </a>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-1.5 shrink-0 flex-wrap">
                    <ActionToolbar
                      content={`${isAr ? 'تقرير تتبع الرابط' : 'Link Trace Report'}:\n${isAr ? 'الرابط المفحوص' : 'Source'}: ${result.originalUrl}\n${isAr ? 'الوجهة النهائية' : 'Final'}: ${result.finalUrl}\n${isAr ? 'الرابط النظيف' : 'Clean URL'}: ${result.cleanUrl}\n${isAr ? 'القفزات' : 'Hops'}: ${result.totalHops}\n${isAr ? 'مستوى التهديد' : 'Threat Level'}: ${result.aiThreatReport?.threatLevel || 'SECURE'}`}
                      title={isAr ? 'تتبع الرابط والوجهة النهائية' : 'Link Trace Dossier'}
                      lang={lang}
                      size="sm"
                    />

                    {onSaveToCase && (
                      <button
                        type="button"
                        onClick={() => {
                          onSaveToCase(result);
                          setSavedCase(true);
                        }}
                        disabled={savedCase}
                        className={`h-7 px-2.5 text-[11px] font-medium rounded-lg border transition-colors inline-flex items-center gap-1 cursor-pointer whitespace-nowrap ${
                          savedCase
                            ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
                            : 'bg-slate-900 hover:bg-slate-800 text-slate-300 border-slate-800'
                        }`}
                      >
                        <BookmarkPlus className="w-3 h-3" />
                        <span>{savedCase ? (isAr ? 'تم الحفظ' : 'Saved') : (isAr ? 'حفظ' : 'Save')}</span>
                      </button>
                    )}

                    <button
                      type="button"
                      onClick={() => setPanelOpenSummary(!panelOpenSummary)}
                      className="h-7 w-7 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-slate-200 flex items-center justify-center cursor-pointer"
                      title={panelOpenSummary ? (isAr ? 'طي' : 'Collapse') : (isAr ? 'توسيع' : 'Expand')}
                    >
                      {panelOpenSummary ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                </div>

                {panelOpenSummary && (
                  <div className="mt-3 pt-3 border-t border-slate-800/70 flex items-center justify-between gap-2 text-xs font-mono">
                    <div className="flex items-center gap-2 min-w-0">
                      <Tag className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                      <span className="text-slate-500 shrink-0">{isAr ? 'الرابط النظيف:' : 'Clean URL:'}</span>
                      <span className="text-slate-200 truncate">{result.cleanUrl}</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleCopyClean(result.cleanUrl)}
                      className="h-6 px-2 rounded-md text-[11px] text-emerald-400 hover:bg-emerald-500/10 inline-flex items-center gap-1 shrink-0 cursor-pointer"
                    >
                      {copiedClean ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                      <span>{copiedClean ? (isAr ? 'نُسخ' : 'Copied') : (isAr ? 'نسخ' : 'Copy')}</span>
                    </button>
                  </div>
                )}
              </div>

              {/* AI Threat Assessment */}
              {result.aiThreatReport && (
                <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-4">
                  <div className="flex items-center justify-between gap-2 mb-3">
                    <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
                      <Sparkles className="w-3.5 h-3.5 text-emerald-400" />
                      <span>{isAr ? 'تقييم التهديدات والاستخبارات' : 'AI Threat Assessment'}</span>
                    </div>

                    <div className="flex items-center gap-1.5">
                      <ActionToolbar
                        content={`${result.aiThreatReport.summaryAr}\n\n${isAr ? 'التوصية:' : 'Recommendation:'}\n${result.aiThreatReport.recommendationAr}`}
                        title={isAr ? 'تقرير التهديدات' : 'Threat Report'}
                        lang={lang}
                        size="sm"
                      />
                      <button
                        type="button"
                        onClick={() => setPanelOpenThreat(!panelOpenThreat)}
                        className="h-7 w-7 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-slate-200 flex items-center justify-center cursor-pointer"
                      >
                        {panelOpenThreat ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  </div>

                  {panelOpenThreat && (
                    <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
                      <div className="lg:col-span-2 space-y-2.5">
                        <p className="text-xs text-slate-300 leading-relaxed bg-slate-950/70 p-3 rounded-lg border border-slate-800/70">
                          {result.aiThreatReport.summaryAr}
                        </p>
                        <div className="bg-slate-950/50 p-3 rounded-lg border border-slate-800/60">
                          <div className="text-[11px] font-semibold text-emerald-400 mb-1">
                            {isAr ? 'التوصية:' : 'Recommendation:'}
                          </div>
                          <div className="text-xs text-slate-300 leading-relaxed">
                            {result.aiThreatReport.recommendationAr}
                          </div>
                        </div>
                      </div>

                      <div className="bg-slate-950/70 rounded-lg p-3.5 border border-slate-800/70 flex flex-col justify-between gap-3">
                        <div>
                          <div className="text-[11px] text-slate-500 font-mono mb-1">
                            {isAr ? 'مؤشر الخطورة' : 'Risk Score'}
                          </div>
                          <div className="flex items-baseline gap-1.5 mb-2">
                            <span className="text-2xl font-bold font-mono text-slate-100 tabular-nums">
                              {result.aiThreatReport.riskScore}
                            </span>
                            <span className="text-[11px] text-slate-500 font-mono">/ 100</span>
                          </div>
                          <div className="w-full bg-slate-800 rounded-full h-1.5 overflow-hidden">
                            <div
                              className={`h-full transition-all duration-300 ${
                                result.aiThreatReport.riskScore > 60
                                  ? 'bg-rose-500'
                                  : result.aiThreatReport.riskScore > 30
                                  ? 'bg-amber-500'
                                  : 'bg-emerald-500'
                              }`}
                              style={{ width: `${result.aiThreatReport.riskScore}%` }}
                            />
                          </div>
                        </div>

                        {result.aiThreatReport.threatsFound.length > 0 && (
                          <div>
                            <div className="text-[10px] text-slate-500 font-medium mb-1">
                              {isAr ? 'عوامل التهديد:' : 'Factors:'}
                            </div>
                            <div className="flex flex-wrap gap-1">
                              {result.aiThreatReport.threatsFound.map((t, idx) => (
                                <span
                                  key={idx}
                                  className="px-1.5 py-0.5 bg-slate-900 text-slate-300 text-[10px] rounded border border-slate-800"
                                >
                                  {t}
                                </span>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* Deterministic Security Headers Audit & Live TLS Inspection */}
              {(result.securityAudit || result.sslCertificate) && (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                  {result.securityAudit && (
                    <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-4 space-y-3">
                      <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-slate-800/70">
                        <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
                          <Server className="w-3.5 h-3.5 text-emerald-400" />
                          <span>{isAr ? 'تقييم ترويسات الأمان والتقنيات' : 'Security Headers & Stack'}</span>
                        </div>
                        <div className="flex items-center gap-2 font-mono text-xs">
                          <span
                            className={`font-bold ${
                              result.securityAudit.grade.startsWith('A')
                                ? 'text-emerald-400'
                                : result.securityAudit.grade === 'B'
                                ? 'text-sky-400'
                                : result.securityAudit.grade === 'C'
                                ? 'text-amber-400'
                                : 'text-rose-400'
                            }`}
                          >
                            {result.securityAudit.grade}
                          </span>
                          <span className="text-slate-500 tabular-nums">{result.securityAudit.score}/100</span>
                        </div>
                      </div>

                      {result.securityAudit.phishingSignals.length > 0 && (
                        <div className="p-2.5 bg-rose-500/10 border border-rose-500/30 rounded-lg space-y-1">
                          <div className="text-[11px] font-semibold text-rose-400 flex items-center gap-1.5">
                            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                            <span>{isAr ? 'مؤشرات تصيد أو تمويه محتملة:' : 'Phishing / Heuristic Signals:'}</span>
                          </div>
                          <ul className="space-y-0.5 text-[11px] text-rose-300 font-mono">
                            {result.securityAudit.phishingSignals.map((sig, i) => (
                              <li key={i}>• {sig}</li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {result.securityAudit.technologies.length > 0 && (
                        <div className="space-y-1">
                          <div className="text-[10px] text-slate-500 font-medium">
                            {isAr ? 'البنية التقنية المكتشفة:' : 'Detected Stack:'}
                          </div>
                          <div className="text-xs font-mono text-cyan-300">
                            {result.securityAudit.technologies.join(' · ')}
                          </div>
                        </div>
                      )}

                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px] font-mono">
                        <div className="p-2.5 bg-slate-950/70 rounded-lg border border-slate-800/70 space-y-1">
                          <div className="text-emerald-400 font-sans text-[10px] font-semibold">
                            {isAr
                              ? `مفعّلة (${result.securityAudit.present.length})`
                              : `Present (${result.securityAudit.present.length})`}
                          </div>
                          {result.securityAudit.present.length === 0 ? (
                            <div className="text-slate-500">{isAr ? 'لا توجد' : 'None'}</div>
                          ) : (
                            result.securityAudit.present.map((h, i) => (
                              <div key={i} className="text-slate-300 truncate" title={h.value}>
                                {h.header}
                              </div>
                            ))
                          )}
                        </div>

                        <div className="p-2.5 bg-slate-950/70 rounded-lg border border-slate-800/70 space-y-1">
                          <div className="text-amber-400 font-sans text-[10px] font-semibold">
                            {isAr
                              ? `مفقودة (${result.securityAudit.missing.length})`
                              : `Missing (${result.securityAudit.missing.length})`}
                          </div>
                          {result.securityAudit.missing.length === 0 ? (
                            <div className="text-emerald-400">{isAr ? 'مكتملة' : 'All present'}</div>
                          ) : (
                            result.securityAudit.missing.map((m, i) => (
                              <div key={i} className="text-slate-400 truncate">
                                {m}
                              </div>
                            ))
                          )}
                        </div>
                      </div>
                    </div>
                  )}

                  {result.sslCertificate && (
                    <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-4 space-y-3">
                      <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-slate-800/70">
                        <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
                          <Lock className="w-3.5 h-3.5 text-cyan-400" />
                          <span>{isAr ? 'شهادة التشفير SSL / TLS الحية' : 'Live SSL / TLS Certificate'}</span>
                        </div>
                        {result.sslCertificate.available ? (
                          <span
                            className={`text-[11px] font-mono font-semibold ${
                              result.sslCertificate.isExpired || result.sslCertificate.isSelfSigned
                                ? 'text-rose-400'
                                : 'text-emerald-400'
                            }`}
                          >
                            {result.sslCertificate.isExpired
                              ? isAr
                                ? 'منتهية'
                                : 'EXPIRED'
                              : result.sslCertificate.isSelfSigned
                              ? isAr
                                ? 'موقّعة ذاتياً'
                                : 'SELF-SIGNED'
                              : result.sslCertificate.protocol || 'TLS'}
                          </span>
                        ) : (
                          <span className="text-[11px] font-mono text-slate-500">
                            {isAr ? 'غير متاحة' : 'Unavailable'}
                          </span>
                        )}
                      </div>

                      {result.sslCertificate.available ? (
                        <div className="grid grid-cols-2 gap-2 text-xs font-mono">
                          <div className="p-2.5 bg-slate-950/70 rounded-lg border border-slate-800/70">
                            <div className="text-[10px] text-slate-500 font-sans">{isAr ? 'الجهة المصدرة' : 'Issuer'}</div>
                            <div className="text-slate-200 truncate mt-0.5">
                              {result.sslCertificate.issuerOrg || result.sslCertificate.issuerCN || 'N/A'}
                            </div>
                          </div>
                          <div className="p-2.5 bg-slate-950/70 rounded-lg border border-slate-800/70">
                            <div className="text-[10px] text-slate-500 font-sans">{isAr ? 'الأيام المتبقية' : 'Days Left'}</div>
                            <div
                              className={`font-semibold tabular-nums mt-0.5 ${
                                (result.sslCertificate.daysRemaining ?? 0) < 15
                                  ? 'text-rose-400'
                                  : (result.sslCertificate.daysRemaining ?? 0) < 45
                                  ? 'text-amber-400'
                                  : 'text-emerald-400'
                              }`}
                            >
                              {result.sslCertificate.daysRemaining ?? 'N/A'} {isAr ? 'يوم' : 'days'}
                            </div>
                          </div>
                          <div className="p-2.5 bg-slate-950/70 rounded-lg border border-slate-800/70">
                            <div className="text-[10px] text-slate-500 font-sans">{isAr ? 'النطاق (CN)' : 'Subject CN'}</div>
                            <div className="text-cyan-300 truncate mt-0.5">
                              {result.sslCertificate.subjectCN || result.sslCertificate.host}
                            </div>
                          </div>
                          <div className="p-2.5 bg-slate-950/70 rounded-lg border border-slate-800/70">
                            <div className="text-[10px] text-slate-500 font-sans">{isAr ? 'نطاقات SAN' : 'SAN Entries'}</div>
                            <div className="text-slate-300 tabular-nums mt-0.5">
                              {result.sslCertificate.sanList.length}
                            </div>
                          </div>
                        </div>
                      ) : (
                        <div className="p-3 bg-slate-950/70 rounded-lg border border-slate-800/70 text-xs text-slate-400">
                          {result.sslCertificate.error ||
                            (isAr ? 'لا تتوفر شهادة HTTPS على الوجهة النهائية.' : 'No HTTPS certificate available on final host.')}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}

              {/* Redirect Hops Chain */}
              <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-4">
                <div className="flex items-center justify-between mb-3">
                  <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
                    <Layers className="w-3.5 h-3.5 text-emerald-400" />
                    <span>{isAr ? 'سلسلة قفزات التحويل' : 'Redirect Hop Chain'}</span>
                    <span className="text-[11px] font-mono text-slate-500 tabular-nums">
                      ({result.hops.length})
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setPanelOpenHops(!panelOpenHops)}
                    className="h-7 w-7 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-slate-200 flex items-center justify-center cursor-pointer"
                  >
                    {panelOpenHops ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                  </button>
                </div>

                {panelOpenHops && (
                  <div className="space-y-2">
                    {result.hops.map((hop, index) => (
                      <div
                        key={index}
                        className="px-3 py-2.5 bg-slate-950/70 rounded-lg border border-slate-800/70 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                      >
                        <div className="min-w-0 space-y-1">
                          <div className="flex items-center gap-2 text-[11px] font-mono flex-wrap">
                            <span className="text-emerald-400 font-semibold tabular-nums">#{hop.step}</span>
                            <span className="text-slate-300">{hop.statusCode || 'N/A'} {hop.statusText}</span>
                            <span className="text-slate-600">·</span>
                            <span className="text-slate-400 inline-flex items-center gap-1 tabular-nums">
                              <Clock className="w-3 h-3" />
                              {hop.responseTimeMs}ms
                            </span>
                            {hop.ip && (
                              <>
                                <span className="text-slate-600">·</span>
                                <span className="text-slate-500">IP {hop.ip}</span>
                              </>
                            )}
                            {hop.server && (
                              <>
                                <span className="text-slate-600">·</span>
                                <span className="text-slate-500">{hop.server}</span>
                              </>
                            )}
                          </div>
                          <div className="font-mono text-xs text-slate-200 break-all">{hop.url}</div>
                        </div>

                        {hop.location && (
                          <span className="text-[10px] text-emerald-400 font-mono shrink-0">
                            {isAr ? 'تحويل ➔' : 'Redirect ➔'}
                          </span>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Trackers Breakdown */}
              {result.trackers.length > 0 && (
                <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-4">
                  <div className="flex items-center justify-between mb-3">
                    <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
                      <Tag className="w-3.5 h-3.5 text-cyan-400" />
                      <span>{isAr ? 'المتتبعات المكتشفة' : 'Detected Trackers'}</span>
                      <span className="text-[11px] font-mono text-slate-500 tabular-nums">
                        ({result.trackers.length})
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => setPanelOpenTrackers(!panelOpenTrackers)}
                      className="h-7 w-7 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-slate-200 flex items-center justify-center cursor-pointer"
                    >
                      {panelOpenTrackers ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                    </button>
                  </div>

                  {panelOpenTrackers && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                      {result.trackers.map((tr, idx) => (
                        <div
                          key={idx}
                          className="p-2.5 bg-slate-950/70 rounded-lg border border-slate-800/70 font-mono text-xs"
                        >
                          <div className="text-emerald-400 font-semibold">{tr.key}</div>
                          <div className="text-slate-400 truncate text-[11px]" title={tr.value}>
                            {tr.value}
                          </div>
                          <div className="text-[10px] text-slate-500 mt-0.5">{tr.location}</div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
