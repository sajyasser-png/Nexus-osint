import React, { useEffect } from 'react';
import { AlertTriangle, Trash2, X } from 'lucide-react';
import { audioEngine } from '../services/audioEngine';

interface ConfirmDialogModalProps {
  isOpen: boolean;
  title: string;
  message: string;
  detailItems?: string[];
  confirmLabel?: string;
  cancelLabel?: string;
  tone?: 'danger' | 'warning';
  lang: 'ar' | 'en';
  onConfirm: () => void;
  onCancel: () => void;
}

export const ConfirmDialogModal: React.FC<ConfirmDialogModalProps> = ({
  isOpen,
  title,
  message,
  detailItems,
  confirmLabel,
  cancelLabel,
  tone = 'danger',
  lang,
  onConfirm,
  onCancel,
}) => {
  const isAr = lang === 'ar';

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onCancel();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isOpen, onCancel]);

  if (!isOpen) return null;

  const isDanger = tone === 'danger';

  return (
    <div
      role="alertdialog"
      aria-modal="true"
      aria-labelledby="confirm-dialog-title"
      aria-describedby="confirm-dialog-desc"
      dir={isAr ? 'rtl' : 'ltr'}
      onClick={onCancel}
      className="fixed inset-0 z-[70] bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-md rounded-xl bg-slate-900 border border-slate-800 shadow-2xl overflow-hidden"
      >
        <div className="px-4 py-3 border-b border-slate-800 bg-slate-950/70 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div
              className={`w-8 h-8 rounded-lg border flex items-center justify-center shrink-0 ${
                isDanger
                  ? 'bg-rose-500/15 border-rose-500/35 text-rose-400'
                  : 'bg-amber-500/15 border-amber-500/35 text-amber-400'
              }`}
            >
              {isDanger ? <Trash2 className="w-4 h-4" /> : <AlertTriangle className="w-4 h-4" />}
            </div>
            <h3 id="confirm-dialog-title" className="text-sm font-semibold text-slate-100 truncate">
              {title}
            </h3>
          </div>

          <button
            type="button"
            onClick={onCancel}
            aria-label={isAr ? 'إغلاق' : 'Close'}
            className="h-7 w-7 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 flex items-center justify-center transition-colors cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-4 space-y-3 text-xs">
          <p id="confirm-dialog-desc" className="text-slate-200 leading-relaxed">
            {message}
          </p>

          {detailItems && detailItems.length > 0 && (
            <ul className="rounded-lg bg-slate-950/80 border border-slate-800/90 px-3 py-2.5 space-y-1 text-[11px] text-slate-400 list-disc list-inside">
              {detailItems.map((item, idx) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
          )}

          <div className="flex items-center justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => {
                audioEngine.playTacticalCue('click');
                onCancel();
              }}
              className="h-8 px-3.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 font-medium transition-colors cursor-pointer"
            >
              {cancelLabel || (isAr ? 'إلغاء' : 'Cancel')}
            </button>
            <button
              type="button"
              onClick={() => {
                audioEngine.playTacticalCue('alert');
                onConfirm();
              }}
              className={`h-8 px-4 rounded-lg font-semibold text-white transition-colors cursor-pointer inline-flex items-center gap-1.5 ${
                isDanger
                  ? 'bg-rose-500 hover:bg-rose-400'
                  : 'bg-amber-600 hover:bg-amber-500'
              }`}
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>{confirmLabel || (isAr ? 'نعم، تأكيد المسح' : 'Yes, Confirm Clear')}</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
