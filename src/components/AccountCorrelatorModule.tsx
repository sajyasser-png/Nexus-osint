import React, { useState } from 'react';
import {
  Users,
  Search,
  CheckCircle2,
  XCircle,
  ExternalLink,
  RefreshCw,
  Sparkles,
  BookmarkPlus,
  AlertCircle,
  Filter,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';
import { UsernameInvestigationResponse } from '../types/osint';
import { ActionToolbar } from './ActionToolbar';
import { audioEngine } from '../services/audioEngine';
import { apiFetch } from '../services/geminiService';

interface AccountCorrelatorModuleProps {
  onScanComplete: (res: UsernameInvestigationResponse) => void;
  onSaveToCase?: (res: UsernameInvestigationResponse) => void;
  lang: 'ar' | 'en';
  selectedModel?: string;
  autoReadOnComplete?: boolean;
}

const SAMPLE_USERNAMES = ['torvalds', 'octocat', 'gvanrossum', 'saj_recon'];

export const AccountCorrelatorModule: React.FC<AccountCorrelatorModuleProps> = ({
  onScanComplete,
  onSaveToCase,
  lang,
  selectedModel = 'gemini-4-hydrogen',
  autoReadOnComplete = false,
}) => {
  const isAr = lang === 'ar';
  const [username, setUsername] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<UsernameInvestigationResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filterCategory, setFilterCategory] = useState<string>('ALL');
  const [filterStatus, setFilterStatus] = useState<string>('ALL');
  const [savedCase, setSavedCase] = useState(false);
  const [isDossierOpen, setIsDossierOpen] = useState(true);
  const [isPlatformsOpen, setIsPlatformsOpen] = useState(true);

  const handleInvestigate = async (targetName?: string) => {
    const name = targetName || username;
    if (!name || !name.trim()) {
      setError(isAr ? 'يرجى إدخال اسم مستخدم للتتبع' : 'Please enter a handle');
      return;
    }

    setLoading(true);
    setError(null);
    setSavedCase(false);

    try {
      const resp = await apiFetch('/api/osint/username-investigate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: name.trim(), model: selectedModel }),
      });

      const data = await resp.json();
      if (!resp.ok || !data.success) {
        throw new Error(data.error || 'فشل في تقفي البصمة الرقمية');
      }

      setResult(data);
      onScanComplete(data);

      if (autoReadOnComplete && data.aiPersonaAnalysis?.footprintSummaryAr) {
        audioEngine.speak(
          data.aiPersonaAnalysis.footprintSummaryAr,
          isAr ? `ملخص بصمة @${name}` : `Target Footprint @${name}`
        );
      }
    } catch (err: any) {
      setError(err.message || 'حدث خطأ أثناء فحص الشبكات');
    } finally {
      setLoading(false);
    }
  };

  const categories = result
    ? ['ALL', ...Array.from(new Set(result.results.map((r) => r.category)))]
    : ['ALL', 'Dev', 'Social', 'Forum', 'Gaming', 'Design', 'Video', 'Tech', 'Security'];

  const filteredResults = result?.results.filter((item) => {
    const matchesCat = filterCategory === 'ALL' || item.category === filterCategory;
    const matchesStatus =
      filterStatus === 'ALL' ||
      (filterStatus === 'HIGH' && item.status === 'FOUND' && item.confidence === 'HIGH') ||
      (filterStatus === 'FOUND' && item.status === 'FOUND') ||
      (filterStatus === 'NOT_FOUND' && item.status === 'NOT_FOUND');
    return matchesCat && matchesStatus;
  });

  return (
    <div className="h-full min-h-0 flex flex-col overflow-hidden bg-slate-950">
      {/* Compact Sticky Search Bar */}
      <div className="shrink-0 border-b border-slate-800/80 px-4 py-3 bg-slate-950">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleInvestigate();
          }}
          className="max-w-5xl mx-auto space-y-2"
        >
          <div className="flex items-center gap-2">
            <div className="relative flex-1 min-w-0">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder={isAr ? 'أدخل اسم المستخدم لتتبع البصمة عبر +35 منصة (@username)' : 'Enter handle to correlate across 35+ platforms...'}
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
                  <span>{isAr ? 'جاري الفحص...' : 'Scanning...'}</span>
                </>
              ) : (
                <>
                  <Sparkles className="w-3.5 h-3.5" />
                  <span>{isAr ? 'فحص البصمة' : 'Scan Handle'}</span>
                </>
              )}
            </button>
          </div>

          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div className="flex items-center gap-1.5 flex-wrap text-[11px]">
              <span className="text-slate-500">{isAr ? 'أمثلة:' : 'Presets:'}</span>
              {SAMPLE_USERNAMES.map((sample, idx) => (
                <button
                  key={idx}
                  type="button"
                  onClick={() => {
                    setUsername(sample);
                    handleInvestigate(sample);
                  }}
                  className="h-6 px-2 bg-slate-900/60 hover:bg-slate-800 text-slate-400 hover:text-cyan-300 rounded-md border border-slate-800 transition-colors font-mono text-[10px] cursor-pointer"
                >
                  @{sample}
                </button>
              ))}
            </div>

            {error && (
              <span className="text-[11px] text-rose-400 inline-flex items-center gap-1">
                <AlertCircle className="w-3 h-3 shrink-0" />
                {error}
              </span>
            )}
          </div>
        </form>
      </div>

      {/* Scrollable Results Area */}
      <div className="flex-1 min-h-0 overflow-y-auto px-4 py-4">
        <div className="max-w-5xl mx-auto">
          {!result ? (
            <div className="py-16 flex flex-col items-center justify-center text-center">
              <div className="w-10 h-10 rounded-xl bg-cyan-500/10 border border-cyan-500/25 flex items-center justify-center text-cyan-400 mb-3">
                <Users className="w-5 h-5" />
              </div>
              <h3 className="text-sm font-semibold text-slate-200">
                {isAr ? 'تتبع الهوية والبصمة الرقمية المتقاطعة' : 'Cross-Platform Account Correlator'}
              </h3>
              <p className="text-xs text-slate-500 mt-1 max-w-md">
                {isAr
                  ? 'اكتب معرّف الهدف في الشريط العلوي للتحقق من وجوده عبر أكثر من 35 منصة وتحليل نمط الشخصية الرقمية.'
                  : 'Enter a target handle above to correlate presence across 35+ platforms and generate a persona brief.'}
              </p>
            </div>
          ) : (
            <div className="space-y-4 pb-4">
              {/* Target Dossier */}
              {result.aiPersonaAnalysis && (
                <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-4">
                  <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-3 border-b border-slate-800/70">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <h3 className="text-sm font-semibold text-slate-100 font-mono">@{result.username}</h3>
                        <span className="text-slate-700">·</span>
                        <span className="text-xs font-mono text-emerald-400 tabular-nums">
                          {result.foundCount} / {result.totalPlatformsChecked} {isAr ? 'منصة' : 'platforms'}
                        </span>
                        {typeof result.highConfidenceCount === 'number' && (
                          <>
                            <span className="text-slate-700">·</span>
                            <span className="text-xs font-mono text-cyan-400 tabular-nums">
                              {result.highConfidenceCount} {isAr ? 'ثقة عالية' : 'high-conf'}
                            </span>
                          </>
                        )}
                        <span className="text-slate-700">·</span>
                        <span className="text-[11px] font-mono text-slate-500">{result.usedModel || selectedModel}</span>
                      </div>
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0 flex-wrap">
                      <ActionToolbar
                        content={`${isAr ? 'ملف استخبارات الهدف' : 'Target Dossier'} @${result.username}:\n${result.aiPersonaAnalysis.footprintSummaryAr}\n\n${isAr ? 'النمط المرجح' : 'Target Archetype'}: ${result.aiPersonaAnalysis.probableArchetypeAr}\n${isAr ? 'المنصات المكتشفة' : 'Found Platforms'}: ${result.foundCount} / ${result.totalPlatformsChecked}\n${isAr ? 'مؤشر التميز' : 'Uniqueness Score'}: ${result.aiPersonaAnalysis.uniquenessScore}%`}
                        title={isAr ? `بصمة الهدف @${result.username}` : `Footprint @${result.username}`}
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
                        onClick={() => setIsDossierOpen(!isDossierOpen)}
                        className="h-7 w-7 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-slate-200 flex items-center justify-center cursor-pointer"
                      >
                        {isDossierOpen ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  </div>

                  {isDossierOpen && (
                    <div className="grid grid-cols-1 lg:grid-cols-3 gap-3 mt-3">
                      <div className="lg:col-span-2 space-y-2.5">
                        <div className="p-3 bg-slate-950/70 rounded-lg border border-slate-800/70">
                          <div className="text-[11px] font-semibold text-cyan-400 mb-1">
                            {isAr ? 'ملخص تحليل البصمة الرقمية:' : 'Footprint Summary:'}
                          </div>
                          <p className="text-xs text-slate-300 leading-relaxed">
                            {result.aiPersonaAnalysis.footprintSummaryAr}
                          </p>
                        </div>

                        <div className="p-3 bg-slate-950/50 rounded-lg border border-slate-800/60">
                          <div className="text-[11px] font-semibold text-emerald-400 mb-1.5">
                            {isAr ? 'خطوات التحري الموصى بها:' : 'Recommended Steps:'}
                          </div>
                          <ul className="space-y-1">
                            {result.aiPersonaAnalysis.investigationTipsAr.map((tip, idx) => (
                              <li key={idx} className="text-xs text-slate-300 flex items-start gap-2">
                                <span className="text-cyan-400">•</span>
                                <span>{tip}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      </div>

                      <div className="space-y-2.5">
                        <div className="p-3 bg-slate-950/70 rounded-lg border border-slate-800/70">
                          <div className="text-[11px] font-mono text-slate-500">
                            {isAr ? 'درجة تميّز المعرّف' : 'Handle Uniqueness'}
                          </div>
                          <div className="text-2xl font-bold font-mono text-cyan-400 tabular-nums mt-0.5">
                            {result.aiPersonaAnalysis.uniquenessScore}%
                          </div>
                        </div>

                        <div className="p-3 bg-slate-950/70 rounded-lg border border-slate-800/70">
                          <div className="text-[11px] font-mono text-slate-500">
                            {isAr ? 'النمط الشخصي المرجح' : 'Target Archetype'}
                          </div>
                          <div className="text-xs font-semibold text-slate-200 mt-1">
                            {result.aiPersonaAnalysis.probableArchetypeAr}
                          </div>
                          <div className="text-[10px] text-emerald-400 mt-1 font-mono">
                            {result.aiPersonaAnalysis.digitalFootprintRating}
                          </div>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* Platforms Grid */}
              <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-4">
                <div className="flex items-center justify-between gap-2 mb-3">
                  <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
                    <Filter className="w-3.5 h-3.5 text-cyan-400" />
                    <span>{isAr ? 'نتائج المنصات' : 'Platform Results'}</span>
                    <span className="text-[11px] font-mono text-slate-500 tabular-nums">
                      ({filteredResults?.length || 0})
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setIsPlatformsOpen(!isPlatformsOpen)}
                    className="h-7 w-7 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-slate-200 flex items-center justify-center cursor-pointer"
                  >
                    {isPlatformsOpen ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                  </button>
                </div>

                {isPlatformsOpen && (
                  <>
                    {/* Compact Status & Category Filters */}
                    <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                      <div className="inline-flex items-center gap-1 p-0.5 bg-slate-950 rounded-lg border border-slate-800">
                        {[
                          { id: 'ALL', label: isAr ? 'الكل' : 'All' },
                          { id: 'FOUND', label: isAr ? `موجود (${result.foundCount})` : `Found (${result.foundCount})` },
                          {
                            id: 'HIGH',
                            label: isAr
                              ? `ثقة عالية (${result.highConfidenceCount ?? 0})`
                              : `High Conf (${result.highConfidenceCount ?? 0})`,
                          },
                          { id: 'NOT_FOUND', label: isAr ? 'غير موجود' : 'Not Found' },
                        ].map((st) => (
                          <button
                            key={st.id}
                            type="button"
                            onClick={() => setFilterStatus(st.id)}
                            className={`h-6 px-2.5 text-[11px] font-medium rounded-md transition-colors cursor-pointer ${
                              filterStatus === st.id
                                ? 'bg-slate-800 text-slate-100'
                                : 'text-slate-400 hover:text-slate-200'
                            }`}
                          >
                            {st.label}
                          </button>
                        ))}
                      </div>

                      <div className="flex items-center gap-1 overflow-x-auto max-w-full">
                        {categories.map((cat) => (
                          <button
                            key={cat}
                            type="button"
                            onClick={() => setFilterCategory(cat)}
                            className={`h-6 px-2 text-[10px] font-mono rounded-md border transition-colors cursor-pointer whitespace-nowrap ${
                              filterCategory === cat
                                ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-300'
                                : 'bg-slate-950 border-slate-800/80 text-slate-400 hover:text-slate-200'
                            }`}
                          >
                            {cat}
                          </button>
                        ))}
                      </div>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-2">
                      {filteredResults?.map((item) => (
                        <div
                          key={item.id}
                          className={`p-2.5 rounded-lg border transition-colors flex flex-col justify-between gap-1.5 ${
                            item.status === 'FOUND'
                              ? item.confidence === 'HIGH'
                                ? 'bg-slate-950/90 border-emerald-500/40'
                                : 'bg-slate-950/90 border-amber-500/35'
                              : 'bg-slate-950/40 border-slate-800/60 opacity-60'
                          }`}
                        >
                          <div>
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-medium text-xs text-slate-200 truncate">{item.name}</span>
                              <span className="text-[10px] font-mono text-slate-500 shrink-0">{item.category}</span>
                            </div>

                            {item.status === 'FOUND' && (item.profileTitle || item.bioSnippet) && (
                              <div className="mt-1 space-y-0.5">
                                {item.profileTitle && (
                                  <div className="text-[11px] text-slate-300 truncate" title={item.profileTitle}>
                                    {item.profileTitle}
                                  </div>
                                )}
                                {item.bioSnippet && (
                                  <div className="text-[10px] text-slate-500 line-clamp-1" title={item.bioSnippet}>
                                    {item.bioSnippet}
                                  </div>
                                )}
                              </div>
                            )}
                          </div>

                          <div className="mt-1 flex items-center justify-between gap-1">
                            <div className="flex items-center gap-1.5 text-[11px] font-mono min-w-0">
                              {item.status === 'FOUND' ? (
                                <>
                                  <CheckCircle2
                                    className={`w-3 h-3 shrink-0 ${
                                      item.confidence === 'HIGH' ? 'text-emerald-400' : 'text-amber-400'
                                    }`}
                                  />
                                  <span
                                    className={`font-medium ${
                                      item.confidence === 'HIGH' ? 'text-emerald-400' : 'text-amber-400'
                                    }`}
                                  >
                                    {item.confidence === 'HIGH'
                                      ? isAr
                                        ? 'مؤكد'
                                        : 'High'
                                      : isAr
                                      ? 'محتمل'
                                      : 'Med'}
                                  </span>
                                  {typeof item.responseTimeMs === 'number' && (
                                    <span className="text-[10px] text-slate-600 tabular-nums">
                                      {item.responseTimeMs}ms
                                    </span>
                                  )}
                                </>
                              ) : (
                                <>
                                  <XCircle className="w-3 h-3 text-slate-600 shrink-0" />
                                  <span className="text-slate-500">{isAr ? 'غير متاح' : 'Not Found'}</span>
                                </>
                              )}
                            </div>

                            {item.status === 'FOUND' && /^https?:\/\//i.test(item.profileUrl) && (
                              <a
                                href={item.profileUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="p-1 text-slate-400 hover:text-cyan-400 hover:bg-slate-800 rounded transition-colors shrink-0"
                                title={isAr ? 'فتح الحساب' : 'Open Profile'}
                              >
                                <ExternalLink className="w-3 h-3" />
                              </a>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  </>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
