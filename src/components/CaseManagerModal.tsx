import React, { useMemo, useState } from 'react';
import {
  X,
  Folder,
  Plus,
  Download,
  Trash2,
  Search,
  Filter,
  Calendar,
  RotateCcw,
  History,
  FileText,
  FileJson,
  RefreshCw,
} from 'lucide-react';
import { InvestigationCase } from '../types/osint';
import { exportCasesJson, exportCasesPdf } from '../services/reportExporter';
import { ConfirmDialogModal } from './ConfirmDialogModal';

interface CaseManagerModalProps {
  isOpen: boolean;
  onClose: () => void;
  cases: InvestigationCase[];
  activeCaseId: string | null;
  onSelectCase: (id: string) => void;
  onCreateCase: (name: string, targetName: string, description: string) => void;
  onDeleteCase: (id: string) => void;
  onClearAllCases?: () => void;
  onOpenFullLog?: () => void;
  lang: 'ar' | 'en';
}

export const CaseManagerModal: React.FC<CaseManagerModalProps> = ({
  isOpen,
  onClose,
  cases,
  activeCaseId,
  onSelectCase,
  onCreateCase,
  onDeleteCase,
  onClearAllCases,
  onOpenFullLog,
  lang,
}) => {
  const isAr = lang === 'ar';
  const [isCreating, setIsCreating] = useState(false);
  const [caseName, setCaseName] = useState('');
  const [targetName, setTargetName] = useState('');
  const [description, setDescription] = useState('');

  // Advanced Search & Filter state for Cases
  const [searchQuery, setSearchQuery] = useState('');
  const [operationFilter, setOperationFilter] = useState<'all' | 'link_trace' | 'username_scan' | 'notes'>('all');
  const [fromDate, setFromDate] = useState('');
  const [toDate, setToDate] = useState('');
  const [pdfExporting, setPdfExporting] = useState(false);
  const [pendingDeleteCase, setPendingDeleteCase] = useState<InvestigationCase | null>(null);
  const [confirmClearAllCases, setConfirmClearAllCases] = useState(false);

  const filteredCases = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();

    let fromMs: number | null = null;
    if (fromDate) {
      const [y, m, d] = fromDate.split('-').map(Number);
      if (y && m && d) fromMs = new Date(y, m - 1, d, 0, 0, 0, 0).getTime();
    }

    let toMs: number | null = null;
    if (toDate) {
      const [y, m, d] = toDate.split('-').map(Number);
      if (y && m && d) toMs = new Date(y, m - 1, d, 23, 59, 59, 999).getTime();
    }

    return cases.filter((c) => {
      if (operationFilter === 'link_trace' && c.linkTraces.length === 0) return false;
      if (operationFilter === 'username_scan' && c.usernameScans.length === 0) return false;
      if (operationFilter === 'notes' && c.notes.length === 0) return false;

      if (fromMs !== null || toMs !== null) {
        const createdMs = new Date(c.createdAt).getTime();
        if (!Number.isFinite(createdMs)) return false;
        if (fromMs !== null && createdMs < fromMs) return false;
        if (toMs !== null && createdMs > toMs) return false;
      }

      if (q) {
        const traceText = c.linkTraces.map((lt) => `${lt.originalUrl} ${lt.finalUrl}`).join(' ');
        const scanText = c.usernameScans.map((us) => us.username).join(' ');
        const haystack = [
          c.caseName,
          c.targetName,
          c.description,
          traceText,
          scanText,
          ...c.notes,
        ]
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(q)) return false;
      }

      return true;
    });
  }, [cases, searchQuery, operationFilter, fromDate, toDate]);

  if (!isOpen) return null;

  const hasFilters = Boolean(searchQuery.trim() || operationFilter !== 'all' || fromDate || toDate);

  const handleResetFilters = () => {
    setSearchQuery('');
    setOperationFilter('all');
    setFromDate('');
    setToDate('');
  };

  const handleFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!caseName.trim()) return;

    onCreateCase(caseName.trim(), targetName.trim(), description.trim());
    setCaseName('');
    setTargetName('');
    setDescription('');
    setIsCreating(false);
  };

  const activeCase = cases.find((c) => c.id === activeCaseId);

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4"
      dir={isAr ? 'rtl' : 'ltr'}
      onClick={onClose}
    >
      <div
        className="bg-slate-900 border border-slate-800 rounded-xl w-full max-w-2xl max-h-[85vh] flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Compact Header */}
        <div className="shrink-0 px-4 py-3 border-b border-slate-800 bg-slate-950/60 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded-lg bg-accent-500/15 border border-accent-500/30 text-accent-400 flex items-center justify-center shrink-0">
              <Folder className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-slate-100 truncate">
                {isAr ? 'إدارة القضايا والأدلة' : 'Investigation Cases'}
              </h2>
              <p className="text-[11px] text-slate-400 truncate">
                {isAr ? 'تنظيم والبحث في نتائج التتبع والبصمات الرقمية' : 'Search & organize traces, dossiers, and evidence'}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            {onOpenFullLog && (
              <button
                type="button"
                onClick={() => {
                  onClose();
                  onOpenFullLog();
                }}
                className="h-7 px-2.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-accent-400 text-[11px] font-medium inline-flex items-center gap-1.5 cursor-pointer"
              >
                <History className="w-3.5 h-3.5" />
                <span>{isAr ? 'سجل التحقيقات' : 'Full Log'}</span>
              </button>
            )}

            <button
              type="button"
              onClick={onClose}
              className="h-7 w-7 text-slate-400 hover:text-slate-100 hover:bg-slate-800 rounded-lg flex items-center justify-center transition-colors cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 min-h-0 overflow-y-auto p-4">
          {!isCreating ? (
            <div className="space-y-4">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-slate-400 tabular-nums">
                  {hasFilters
                    ? isAr
                      ? `النتائج (${filteredCases.length} من ${cases.length})`
                      : `Results (${filteredCases.length} of ${cases.length})`
                    : isAr
                    ? `القضايا (${cases.length})`
                    : `Cases (${cases.length})`}
                </span>
                <div className="flex items-center gap-1.5">
                  {cases.length > 0 && onClearAllCases && (
                    <button
                      type="button"
                      onClick={() => setConfirmClearAllCases(true)}
                      className="h-7 px-2.5 bg-rose-500/10 hover:bg-rose-500/20 text-rose-300 border border-rose-500/30 font-medium text-xs rounded-lg transition-colors inline-flex items-center gap-1 cursor-pointer"
                    >
                      <Trash2 className="w-3 h-3" />
                      <span>{isAr ? 'مسح الكل' : 'Clear All'}</span>
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => setIsCreating(true)}
                    className="h-7 px-2.5 bg-accent-500 hover:bg-accent-400 text-[var(--ui-accent-fg)] font-semibold text-xs rounded-lg transition-colors inline-flex items-center gap-1 cursor-pointer"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>{isAr ? 'قضية جديدة' : 'New Case'}</span>
                  </button>
                </div>
              </div>

              {/* Advanced Case Search & Filter Bar */}
              {cases.length > 0 && (
                <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/80 space-y-2.5">
                  <div className="grid grid-cols-1 sm:grid-cols-12 gap-2 items-center">
                    <div className="sm:col-span-5 relative">
                      <Search className="w-3.5 h-3.5 text-slate-500 absolute top-1/2 -translate-y-1/2 start-2.5 pointer-events-none" />
                      <input
                        type="text"
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                        placeholder={isAr ? 'بحث باسم الهدف أو القضية...' : 'Search target or case name...'}
                        className="w-full h-8 ps-8 pe-7 rounded-lg bg-slate-900 border border-slate-800 focus:border-accent-500 focus:outline-none text-xs text-slate-100 placeholder:text-slate-500"
                      />
                      {searchQuery && (
                        <button
                          type="button"
                          onClick={() => setSearchQuery('')}
                          className="absolute inset-y-0 end-0 px-2 flex items-center text-slate-400 hover:text-slate-100 cursor-pointer"
                        >
                          <X className="w-3 h-3" />
                        </button>
                      )}
                    </div>

                    <div className="sm:col-span-3 relative">
                      <Filter className="w-3 h-3 text-slate-500 absolute top-1/2 -translate-y-1/2 start-2.5 pointer-events-none" />
                      <select
                        value={operationFilter}
                        onChange={(e) => setOperationFilter(e.target.value as any)}
                        className="w-full h-8 ps-7 pe-2 rounded-lg bg-slate-900 border border-slate-800 focus:border-accent-500 focus:outline-none text-[11px] text-slate-200 cursor-pointer"
                      >
                        <option value="all">{isAr ? 'كل أنواع العمليات' : 'All Operations'}</option>
                        <option value="link_trace">{isAr ? 'تتبع الروابط' : 'Link Traces'}</option>
                        <option value="username_scan">{isAr ? 'فحص الحسابات' : 'Username Scans'}</option>
                        <option value="notes">{isAr ? 'تحتوي ملاحظات' : 'Has Notes'}</option>
                      </select>
                    </div>

                    <div className="sm:col-span-2 relative">
                      <Calendar className="w-3 h-3 text-slate-500 absolute top-1/2 -translate-y-1/2 start-2 pointer-events-none" />
                      <input
                        type="date"
                        value={fromDate}
                        onChange={(e) => setFromDate(e.target.value)}
                        title={isAr ? 'من تاريخ' : 'From Date'}
                        className="w-full h-8 ps-6 pe-1.5 rounded-lg bg-slate-900 border border-slate-800 focus:border-accent-500 focus:outline-none text-[11px] font-mono text-slate-200"
                      />
                    </div>

                    <div className="sm:col-span-2 flex items-center gap-1">
                      <input
                        type="date"
                        value={toDate}
                        onChange={(e) => setToDate(e.target.value)}
                        title={isAr ? 'إلى تاريخ' : 'To Date'}
                        className="w-full h-8 px-1.5 rounded-lg bg-slate-900 border border-slate-800 focus:border-accent-500 focus:outline-none text-[11px] font-mono text-slate-200"
                      />
                      {hasFilters && (
                        <button
                          type="button"
                          onClick={handleResetFilters}
                          title={isAr ? 'إعادة ضبط' : 'Reset'}
                          className="h-8 w-8 shrink-0 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-slate-100 flex items-center justify-center cursor-pointer"
                        >
                          <RotateCcw className="w-3 h-3" />
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              )}

              {cases.length === 0 ? (
                <div className="py-10 text-center text-slate-500 text-xs border border-dashed border-slate-800 rounded-lg">
                  {isAr ? 'لا توجد قضايا محفوظة حالياً.' : 'No saved cases yet.'}
                </div>
              ) : filteredCases.length === 0 ? (
                <div className="py-8 text-center text-slate-500 text-xs border border-dashed border-slate-800 rounded-lg space-y-2">
                  <div>{isAr ? 'لا توجد قضايا مطابقة لخيارات التصفية.' : 'No cases match current filters.'}</div>
                  <button
                    type="button"
                    onClick={handleResetFilters}
                    className="text-accent-400 hover:underline cursor-pointer"
                  >
                    {isAr ? 'إعادة تعيين البحث' : 'Reset Filters'}
                  </button>
                </div>
              ) : (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  {filteredCases.map((c) => {
                    const isActive = c.id === activeCaseId;
                    const createdLabel = (() => {
                      try {
                        return new Date(c.createdAt).toLocaleDateString(isAr ? 'ar-SA' : 'en-US');
                      } catch {
                        return '';
                      }
                    })();
                    return (
                      <div
                        key={c.id}
                        className={`p-3 rounded-lg border transition-colors ${
                          isActive
                            ? 'bg-slate-950 border-accent-500/50'
                            : 'bg-slate-950/60 border-slate-800/80 hover:border-slate-700'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 mb-1">
                          <span className="text-xs font-semibold text-slate-100 truncate">{c.caseName}</span>
                          {isActive && (
                            <span className="text-[10px] font-mono text-accent-400 shrink-0">
                              {isAr ? 'نشطة' : 'Active'}
                            </span>
                          )}
                        </div>

                        {c.targetName && (
                          <div className="text-[11px] text-accent-400 font-mono truncate mb-1">
                            {c.targetName}
                          </div>
                        )}

                        <div className="text-[11px] text-slate-500 font-mono tabular-nums flex flex-wrap items-center gap-2 mb-2.5">
                          <span>{c.linkTraces.length} {isAr ? 'روابط' : 'links'}</span>
                          <span>·</span>
                          <span>{c.usernameScans.length} {isAr ? 'حسابات' : 'handles'}</span>
                          {createdLabel && (
                            <>
                              <span>·</span>
                              <span>{createdLabel}</span>
                            </>
                          )}
                        </div>

                        <div className="flex items-center justify-between pt-2 border-t border-slate-800/80">
                          <button
                            type="button"
                            onClick={() => onSelectCase(c.id)}
                            className="text-[11px] text-cyan-400 hover:underline font-medium cursor-pointer"
                          >
                            {isActive ? (isAr ? 'محددة حالياً' : 'Selected') : (isAr ? 'تفعيل القضية' : 'Set Active')}
                          </button>

                          <button
                            type="button"
                            onClick={() => setPendingDeleteCase(c)}
                            className="h-6 w-6 text-slate-500 hover:text-rose-400 rounded flex items-center justify-center cursor-pointer"
                            title={isAr ? 'حذف' : 'Delete'}
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}

              {(activeCase || filteredCases.length > 0) && (
                <div className="p-3 bg-slate-950/80 rounded-lg border border-slate-800 flex flex-wrap items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-[11px] text-slate-500">
                      {activeCase
                        ? isAr
                          ? 'القضية النشطة'
                          : 'Active Case'
                        : isAr
                        ? 'تصدير القضايا المعروضة'
                        : 'Export Displayed Cases'}
                    </div>
                    <div className="text-xs text-accent-400 font-semibold truncate">
                      {activeCase
                        ? activeCase.caseName
                        : isAr
                        ? `${filteredCases.length} قضايا مطابقة`
                        : `${filteredCases.length} matching cases`}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      disabled={filteredCases.length === 0 || pdfExporting}
                      onClick={async () => {
                        if (filteredCases.length === 0 || pdfExporting) return;
                        setPdfExporting(true);
                        try {
                          await exportCasesPdf(filteredCases, lang);
                        } finally {
                          setPdfExporting(false);
                        }
                      }}
                      className="h-8 px-3 bg-accent-500/15 hover:bg-accent-500/25 disabled:opacity-40 text-accent-400 text-xs font-semibold rounded-lg border border-accent-500/35 inline-flex items-center gap-1.5 cursor-pointer disabled:cursor-not-allowed"
                    >
                      {pdfExporting ? (
                        <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <FileText className="w-3.5 h-3.5" />
                      )}
                      <span>{isAr ? 'تصدير PDF' : 'Export PDF'}</span>
                    </button>

                    <button
                      type="button"
                      disabled={filteredCases.length === 0}
                      onClick={() => exportCasesJson(filteredCases)}
                      className="h-8 px-3 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200 text-xs font-medium rounded-lg border border-slate-700 inline-flex items-center gap-1.5 cursor-pointer disabled:cursor-not-allowed"
                    >
                      <FileJson className="w-3.5 h-3.5 text-cyan-400" />
                      <span>{isAr ? 'تصدير JSON' : 'Export JSON'}</span>
                    </button>
                  </div>
                </div>
              )}
            </div>
          ) : (
            <form onSubmit={handleFormSubmit} className="space-y-3 text-xs">
              <div>
                <label className="text-[11px] text-slate-400 mb-1 block">{isAr ? 'عنوان القضية' : 'Case Title'}</label>
                <input
                  type="text"
                  required
                  value={caseName}
                  onChange={(e) => setCaseName(e.target.value)}
                  placeholder={isAr ? 'قضية تتبع #104' : 'Investigation #104'}
                  className="w-full h-9 bg-slate-950 border border-slate-800 rounded-lg px-3 text-slate-100 focus:outline-none focus:border-accent-500/50"
                />
              </div>

              <div>
                <label className="text-[11px] text-slate-400 mb-1 block">
                  {isAr ? 'اسم المستهدف / الحساب' : 'Target Handle'}
                </label>
                <input
                  type="text"
                  value={targetName}
                  onChange={(e) => setTargetName(e.target.value)}
                  placeholder="@saj_recon"
                  className="w-full h-9 bg-slate-950 border border-slate-800 rounded-lg px-3 text-slate-100 focus:outline-none focus:border-accent-500/50 font-mono"
                />
              </div>

              <div>
                <label className="text-[11px] text-slate-400 mb-1 block">{isAr ? 'ملاحظات أولية' : 'Notes'}</label>
                <textarea
                  rows={3}
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder={isAr ? 'تفاصيل القضية...' : 'Initial case notes...'}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-3 text-slate-100 focus:outline-none focus:border-accent-500/50"
                />
              </div>

              <div className="flex items-center gap-2 pt-1">
                <button
                  type="submit"
                  className="flex-1 h-8 bg-accent-500 hover:bg-accent-400 text-[var(--ui-accent-fg)] font-semibold rounded-lg transition-colors cursor-pointer"
                >
                  {isAr ? 'إنشاء القضية' : 'Create Case'}
                </button>
                <button
                  type="button"
                  onClick={() => setIsCreating(false)}
                  className="h-8 px-3.5 bg-slate-800 hover:bg-slate-700 text-slate-300 font-medium rounded-lg transition-colors cursor-pointer"
                >
                  {isAr ? 'إلغاء' : 'Cancel'}
                </button>
              </div>
            </form>
          )}
        </div>
      </div>

      <ConfirmDialogModal
        isOpen={Boolean(pendingDeleteCase)}
        title={isAr ? 'تأكيد حذف القضية' : 'Confirm Delete Case'}
        message={
          isAr
            ? `هل أنت متأكد من حذف القضية "${pendingDeleteCase?.caseName || ''}"؟ سيتم مسح جميع الأدلة ونتائج التتبع المرتبطة بها.`
            : `Are you sure you want to delete case "${pendingDeleteCase?.caseName || ''}"? All associated traces and evidence will be removed.`
        }
        confirmLabel={isAr ? 'نعم، حذف القضية' : 'Yes, Delete Case'}
        cancelLabel={isAr ? 'إلغاء' : 'Cancel'}
        tone="danger"
        lang={lang}
        onConfirm={() => {
          if (pendingDeleteCase) {
            onDeleteCase(pendingDeleteCase.id);
          }
          setPendingDeleteCase(null);
        }}
        onCancel={() => setPendingDeleteCase(null)}
      />

      <ConfirmDialogModal
        isOpen={confirmClearAllCases}
        title={isAr ? 'تأكيد مسح جميع القضايا' : 'Confirm Clear All Cases'}
        message={
          isAr
            ? `هل أنت متأكد من حذف جميع القضايا المحفوظة (${cases.length} قضايا)؟ لا يمكن التراجع عن هذا الإجراء.`
            : `Are you sure you want to delete all ${cases.length} saved cases? This action cannot be undone.`
        }
        confirmLabel={isAr ? 'نعم، مسح جميع القضايا' : 'Yes, Clear All Cases'}
        cancelLabel={isAr ? 'إلغاء' : 'Cancel'}
        tone="danger"
        lang={lang}
        onConfirm={() => {
          onClearAllCases?.();
          setConfirmClearAllCases(false);
        }}
        onCancel={() => setConfirmClearAllCases(false)}
      />
    </div>
  );
};
