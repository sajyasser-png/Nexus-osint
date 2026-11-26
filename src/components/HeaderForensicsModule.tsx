import React, { useState } from 'react';
import {
  FileText,
  Camera,
  Mail,
  Upload,
  MapPin,
  RefreshCw,
  Layers,
  ChevronDown,
  ChevronUp,
  AlertTriangle,
  ShieldCheck,
  Clock,
} from 'lucide-react';
import exifr from 'exifr';
import { ExifDataResult, EmailHeaderAnalysis, InvestigationLogEntry } from '../types/osint';
import { ActionToolbar } from './ActionToolbar';
import { apiFetch } from '../services/geminiService';

interface HeaderForensicsModuleProps {
  lang: 'ar' | 'en';
  selectedModel?: string;
  onLogOperation?: (entry: Omit<InvestigationLogEntry, 'id' | 'timestamp'>) => void;
}

export const HeaderForensicsModule: React.FC<HeaderForensicsModuleProps> = ({
  lang,
  selectedModel = 'gemini-4-hydrogen',
  onLogOperation,
}) => {
  const isAr = lang === 'ar';
  const [activeSubTab, setActiveSubTab] = useState<'exif' | 'email'>('exif');

  // EXIF State
  const [exifResult, setExifResult] = useState<ExifDataResult | null>(null);
  const [exifLoading, setExifLoading] = useState(false);
  const [exifError, setExifError] = useState<string | null>(null);
  const [exifOpen, setExifOpen] = useState(true);

  // Email Header State
  const [emailText, setEmailText] = useState('');
  const [emailLoading, setEmailLoading] = useState(false);
  const [emailResult, setEmailResult] = useState<EmailHeaderAnalysis | null>(null);
  const [emailError, setEmailError] = useState<string | null>(null);
  const [emailOpen, setEmailOpen] = useState(true);

  const handleImageUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setExifLoading(true);
    setExifError(null);
    setExifResult(null);

    try {
      const parsedData = await exifr.parse(file, {
        tiff: true,
        exif: true,
        gps: true,
      });

      const res: ExifDataResult = {
        fileName: file.name,
        fileSize: file.size,
        mimeType: file.type,
        make: parsedData?.Make,
        model: parsedData?.Model,
        dateTimeOriginal: parsedData?.DateTimeOriginal
          ? new Date(parsedData.DateTimeOriginal).toISOString()
          : undefined,
        software: parsedData?.Software,
        latitude: parsedData?.latitude,
        longitude: parsedData?.longitude,
        fNumber: parsedData?.FNumber,
        iso: parsedData?.ISO,
        focalLength: parsedData?.FocalLength,
        rawExif: parsedData,
      };

      setExifResult(res);
      onLogOperation?.({
        operationType: 'forensics_exif',
        target: file.name,
        summaryAr: `EXIF: ${res.make || ''} ${res.model || 'ملف وسائط'}${res.latitude !== undefined ? ' · يحتوي إحداثيات GPS' : ''}`,
        summaryEn: `EXIF: ${res.make || ''} ${res.model || 'Media file'}${res.latitude !== undefined ? ' · Contains GPS coordinates' : ''}`,
        moduleTab: 'forensics',
        riskLevel: res.latitude !== undefined ? 'MEDIUM' : 'INFO',
        tags: ['EXIF', res.latitude !== undefined ? 'GPS' : 'Metadata'],
      });
    } catch {
      setExifError(isAr ? 'لم يتم العثور على بيانات EXIF أو الملف غير مدعوم' : 'Failed to extract EXIF data');
    } finally {
      setExifLoading(false);
    }
  };

  const handleEmailAnalyze = async () => {
    if (!emailText || !emailText.trim()) {
      setEmailError(isAr ? 'يرجى لصق نص ترويسة البريد الإلكتروني' : 'Please paste raw email headers');
      return;
    }

    setEmailLoading(true);
    setEmailError(null);

    try {
      const resp = await apiFetch('/api/osint/header-analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ headerText: emailText, model: selectedModel }),
      });

      const data = await resp.json();
      if (!resp.ok || !data.success) {
        throw new Error(data.error || 'فشل في تحليل ترويسة البريد');
      }

      const analysis = data.analysis as EmailHeaderAnalysis;
      setEmailResult(analysis);
      onLogOperation?.({
        operationType: 'email_header',
        target: analysis.senderEmail || analysis.originatingIp || 'Email Header',
        summaryAr: `SPF: ${analysis.spfStatus} · DMARC: ${analysis.dmarcStatus} · الانتحال: ${analysis.isSpoofed ? 'مرجّح' : 'سليم'} (${analysis.confidenceScore}%)`,
        summaryEn: `SPF: ${analysis.spfStatus} · DMARC: ${analysis.dmarcStatus} · Spoofed: ${analysis.isSpoofed ? 'Likely' : 'Clean'} (${analysis.confidenceScore}%)`,
        moduleTab: 'forensics',
        riskLevel: analysis.isSpoofed ? 'HIGH' : 'LOW',
        tags: ['Headers', analysis.originatingIp].filter(Boolean),
      });
    } catch (err: any) {
      setEmailError(err.message || 'حدث خطأ في معالجة الترويسة');
    } finally {
      setEmailLoading(false);
    }
  };

  return (
    <div className="h-full min-h-0 flex flex-col overflow-hidden bg-slate-950">
      {/* Slim Top Toolbar with Segmented Switch */}
      <div className="shrink-0 h-11 px-4 border-b border-slate-800/80 flex items-center justify-between gap-3 bg-slate-950">
        <div className="flex items-center gap-2 text-xs text-slate-200 font-medium min-w-0">
          <FileText className="w-3.5 h-3.5 text-amber-400 shrink-0" />
          <span className="truncate">{isAr ? 'البيانات الخفية والتحقيق الجنائي' : 'Metadata & Forensics'}</span>
        </div>

        <div className="inline-flex items-center gap-1 p-0.5 bg-slate-900 rounded-lg border border-slate-800 shrink-0">
          <button
            type="button"
            onClick={() => setActiveSubTab('exif')}
            className={`h-7 px-2.5 text-[11px] font-medium rounded-md transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap ${
              activeSubTab === 'exif'
                ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Camera className="w-3.5 h-3.5" />
            <span>{isAr ? 'بيانات الصور EXIF' : 'Image EXIF'}</span>
          </button>
          <button
            type="button"
            onClick={() => setActiveSubTab('email')}
            className={`h-7 px-2.5 text-[11px] font-medium rounded-md transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap ${
              activeSubTab === 'email'
                ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Mail className="w-3.5 h-3.5" />
            <span>{isAr ? 'ترويسة البريد' : 'Email Headers'}</span>
          </button>
        </div>
      </div>

      {/* Scrollable Forensics Workspace */}
      <div className="flex-1 min-h-0 overflow-y-auto px-4 py-4">
        <div className="max-w-4xl mx-auto space-y-4 pb-4">
          {activeSubTab === 'exif' && (
            <>
              <div className="bg-slate-900/40 border border-dashed border-slate-700 hover:border-amber-500/50 rounded-xl p-6 text-center transition-colors">
                <input
                  type="file"
                  accept="image/*"
                  onChange={handleImageUpload}
                  id="exif-upload"
                  className="hidden"
                />
                <label htmlFor="exif-upload" className="cursor-pointer space-y-2 block">
                  <div className="w-9 h-9 bg-amber-500/10 text-amber-400 rounded-lg mx-auto flex items-center justify-center border border-amber-500/25">
                    <Upload className="w-4 h-4" />
                  </div>
                  <div className="text-xs font-semibold text-slate-200">
                    {isAr ? 'انقر أو اسحب صورة لاستخراج بيانات EXIF وإحداثيات GPS' : 'Upload an image to inspect EXIF & GPS metadata'}
                  </div>
                  <div className="text-[11px] text-slate-500 font-mono">JPG · PNG · TIFF · WEBP (Max 15MB)</div>
                </label>
              </div>

              {exifLoading && (
                <div className="py-6 text-center text-slate-400 text-xs flex items-center justify-center gap-2 font-mono">
                  <RefreshCw className="w-3.5 h-3.5 animate-spin text-amber-400" />
                  <span>{isAr ? 'جاري استخراج ترويسات EXIF...' : 'Extracting EXIF tags...'}</span>
                </div>
              )}

              {exifError && (
                <div className="p-3 bg-rose-500/10 border border-rose-500/30 rounded-lg text-rose-400 text-xs">
                  {exifError}
                </div>
              )}

              {exifResult && (
                <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-4 space-y-3">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-slate-800/70">
                    <div className="flex items-center gap-2 min-w-0">
                      <Camera className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                      <h3 className="text-xs font-semibold text-slate-100 truncate">{exifResult.fileName}</h3>
                      <span className="text-[11px] font-mono text-slate-500 tabular-nums shrink-0">
                        {(exifResult.fileSize / 1024).toFixed(1)} KB
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <ActionToolbar
                        content={`${isAr ? 'تقرير البيانات الوصفية EXIF للملف' : 'EXIF Metadata Forensic Report'}: ${exifResult.fileName}\n${isAr ? 'الكاميرا' : 'Camera'}: ${exifResult.make || 'N/A'} ${exifResult.model || ''}\n${isAr ? 'التاريخ' : 'Date'}: ${exifResult.dateTimeOriginal || 'N/A'}\n${isAr ? 'البرنامج' : 'Software'}: ${exifResult.software || 'N/A'}${exifResult.latitude && exifResult.longitude ? `\nGPS: ${exifResult.latitude}, ${exifResult.longitude}` : ''}`}
                        title={isAr ? 'بيانات EXIF المستخرجة' : 'Extracted EXIF Data'}
                        lang={lang}
                        size="sm"
                      />
                      <button
                        type="button"
                        onClick={() => setExifOpen(!exifOpen)}
                        className="h-7 w-7 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-slate-200 flex items-center justify-center cursor-pointer"
                      >
                        {exifOpen ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  </div>

                  {exifOpen && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 font-mono text-xs">
                      <div className="p-3 bg-slate-950/70 rounded-lg border border-slate-800/70">
                        <div className="text-slate-500 text-[10px]">{isAr ? 'الكاميرا المصنعة' : 'Camera Make'}</div>
                        <div className="text-amber-400 font-semibold mt-0.5">{exifResult.make || (isAr ? 'غير متوفر' : 'N/A')}</div>
                      </div>
                      <div className="p-3 bg-slate-950/70 rounded-lg border border-slate-800/70">
                        <div className="text-slate-500 text-[10px]">{isAr ? 'موديل الجهاز' : 'Model'}</div>
                        <div className="text-amber-400 font-semibold mt-0.5">{exifResult.model || (isAr ? 'غير متوفر' : 'N/A')}</div>
                      </div>
                      <div className="p-3 bg-slate-950/70 rounded-lg border border-slate-800/70">
                        <div className="text-slate-500 text-[10px]">{isAr ? 'تاريخ الالتقاط' : 'Original Date'}</div>
                        <div className="text-slate-200 font-semibold mt-0.5">{exifResult.dateTimeOriginal || (isAr ? 'غير متوفر' : 'N/A')}</div>
                      </div>
                      <div className="p-3 bg-slate-950/70 rounded-lg border border-slate-800/70">
                        <div className="text-slate-500 text-[10px]">{isAr ? 'البرنامج' : 'Software'}</div>
                        <div className="text-slate-300 mt-0.5">{exifResult.software || (isAr ? 'غير متوفر' : 'N/A')}</div>
                      </div>

                      {exifResult.latitude && exifResult.longitude && (
                        <div className="p-3 bg-emerald-500/10 border border-emerald-500/30 rounded-lg col-span-1 sm:col-span-2 flex items-center justify-between gap-2">
                          <div className="flex items-center gap-2 min-w-0">
                            <MapPin className="w-4 h-4 text-emerald-400 shrink-0" />
                            <div className="min-w-0">
                              <div className="text-[11px] font-semibold text-emerald-400">
                                {isAr ? 'إحداثيات GPS' : 'GPS Coordinates'}
                              </div>
                              <div className="text-slate-300 font-mono text-xs truncate">
                                {exifResult.latitude}, {exifResult.longitude}
                              </div>
                            </div>
                          </div>
                          <a
                            href={`https://www.google.com/maps?q=${exifResult.latitude},${exifResult.longitude}`}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="h-7 px-2.5 bg-accent-500 hover:bg-accent-400 text-[var(--ui-accent-fg)] font-semibold rounded-md text-[11px] inline-flex items-center shrink-0 transition-colors"
                          >
                            {isAr ? 'الخريطة' : 'Map'}
                          </a>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </>
          )}

          {activeSubTab === 'email' && (
            <>
              <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-4 space-y-3">
                <label className="text-xs font-medium text-slate-300 block">
                  {isAr ? 'الصق الترويسة الخام للبريد الإلكتروني (Raw Email Header):' : 'Paste Raw Email Header:'}
                </label>
                <textarea
                  rows={7}
                  value={emailText}
                  onChange={(e) => setEmailText(e.target.value)}
                  placeholder="Received: from mail.example.com (mail.example.com [192.0.2.1])..."
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg p-3 text-xs text-slate-200 font-mono focus:outline-none focus:border-amber-500/50 resize-y"
                />

                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={handleEmailAnalyze}
                      disabled={emailLoading}
                      className="h-8 px-3.5 bg-accent-500 hover:bg-accent-400 text-[var(--ui-accent-fg)] font-semibold text-xs rounded-lg transition-colors inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                    >
                      {emailLoading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Layers className="w-3.5 h-3.5" />}
                      <span>{isAr ? 'تحليل الترويسة' : 'Analyze Header'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        setEmailText(
                          `Return-Path: <bounce@suspicious-mailer.xyz>\nReceived: from mx.google.com ([74.125.200.27]) by receiver.corp.local; Tue, 25 Nov 2026 14:22:18 +0000\nReceived: from unknown-relay.suspicious-mailer.xyz ([185.220.101.45]) by mx.google.com; Tue, 25 Nov 2026 14:21:05 +0000\nAuthentication-Results: mx.google.com; spf=fail (sender IP 185.220.101.45); dkim=none; dmarc=fail (p=REJECT)\nFrom: Security Support <security@github.com>\nReply-To: verify-account@gmail.com\nSubject: Urgent Account Verification Required\nDate: Tue, 25 Nov 2026 14:21:00 +0000`
                        )
                      }
                      className="h-8 px-2.5 bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-amber-300 text-[11px] rounded-lg transition-colors cursor-pointer"
                    >
                      {isAr ? 'تحميل مثال ترويسة منتحلة' : 'Load Spoofed Sample'}
                    </button>
                  </div>
                  {emailError && <span className="text-xs text-rose-400">{emailError}</span>}
                </div>
              </div>

              {emailResult && (
                <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-4 space-y-3 font-mono text-xs">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-slate-800/70 font-sans">
                    <div className="flex items-center gap-2 min-w-0">
                      <Mail className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                      <h3 className="text-xs font-semibold text-slate-100">
                        {isAr ? 'نتائج فحص الترويسة' : 'Email Forensic Results'}
                      </h3>
                      <span className="text-[11px] font-mono text-slate-500 truncate">{emailResult.senderEmail || 'N/A'}</span>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <ActionToolbar
                        content={`${isAr ? 'تقرير فحص ترويسة البريد' : 'Email Header Forensic Report'}:\n${isAr ? 'المرسل' : 'Sender'}: ${emailResult.senderEmail}\n${isAr ? 'IP المصدر' : 'Originating IP'}: ${emailResult.originatingIp}\nSPF/DKIM/DMARC: ${emailResult.spfStatus}/${emailResult.dkimStatus}/${emailResult.dmarcStatus}\n${isAr ? 'الانتحال' : 'Spoofed'}: ${emailResult.isSpoofed ? 'نعم' : 'لا'}\n\n${emailResult.forensicSummaryAr}`}
                        title={isAr ? 'تحليل ترويسة البريد' : 'Email Header Forensics'}
                        lang={lang}
                        size="sm"
                      />
                      <button
                        type="button"
                        onClick={() => setEmailOpen(!emailOpen)}
                        className="h-7 w-7 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-slate-200 flex items-center justify-center cursor-pointer"
                      >
                        {emailOpen ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  </div>

                  {emailOpen && (
                    <div className="space-y-3">
                      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
                        <div className="p-3 bg-slate-950/70 rounded-lg border border-slate-800/70">
                          <div className="text-slate-500 text-[10px]">{isAr ? 'المرسل' : 'Sender'}</div>
                          <div className="text-amber-400 font-semibold truncate mt-0.5">{emailResult.senderEmail || 'N/A'}</div>
                        </div>
                        <div className="p-3 bg-slate-950/70 rounded-lg border border-slate-800/70">
                          <div className="text-slate-500 text-[10px]">{isAr ? 'IP المصدر' : 'Originating IP'}</div>
                          <div className="text-cyan-400 font-semibold mt-0.5">{emailResult.originatingIp || 'N/A'}</div>
                        </div>
                        <div className="p-3 bg-slate-950/70 rounded-lg border border-slate-800/70">
                          <div className="text-slate-500 text-[10px]">SPF / DKIM / DMARC</div>
                          <div className="text-emerald-400 font-semibold mt-0.5">
                            {emailResult.spfStatus} / {emailResult.dkimStatus} / {emailResult.dmarcStatus}
                          </div>
                        </div>
                        <div className="p-3 bg-slate-950/70 rounded-lg border border-slate-800/70">
                          <div className="text-slate-500 text-[10px]">{isAr ? 'الانتحال' : 'Spoof Alert'}</div>
                          <div className={`font-semibold mt-0.5 ${emailResult.isSpoofed ? 'text-rose-400' : 'text-emerald-400'}`}>
                            {emailResult.isSpoofed ? (isAr ? 'انتحال محتمل' : 'Spoofed') : (isAr ? 'سليم' : 'Valid')}
                          </div>
                        </div>
                      </div>

                      {/* Spoofing & Mismatch Anomalies */}
                      {emailResult.anomalies && emailResult.anomalies.length > 0 && (
                        <div className="p-3 bg-rose-500/10 border border-rose-500/30 rounded-lg space-y-1.5 font-sans">
                          <div className="text-[11px] font-semibold text-rose-400 flex items-center gap-1.5">
                            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                            <span>
                              {isAr
                                ? `مؤشرات شذوذ أو انتحال مكتشفة (${emailResult.anomalies.length})`
                                : `Detected Spoofing / Header Anomalies (${emailResult.anomalies.length})`}
                            </span>
                          </div>
                          <ul className="space-y-1 text-xs text-rose-300">
                            {emailResult.anomalies.map((an, idx) => (
                              <li key={idx} className="flex items-start gap-1.5">
                                <span className="text-rose-400">•</span>
                                <span>{an}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {/* Return-Path / Reply-To / Subject Metadata */}
                      {(emailResult.returnPath || emailResult.replyTo || emailResult.subject) && (
                        <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                          {emailResult.returnPath && (
                            <div className="p-2.5 bg-slate-950/70 rounded-lg border border-slate-800/70">
                              <div className="text-slate-500 text-[10px]">Return-Path</div>
                              <div className="text-slate-200 truncate mt-0.5">{emailResult.returnPath}</div>
                            </div>
                          )}
                          {emailResult.replyTo && (
                            <div className="p-2.5 bg-slate-950/70 rounded-lg border border-slate-800/70">
                              <div className="text-slate-500 text-[10px]">Reply-To</div>
                              <div className="text-amber-300 truncate mt-0.5">{emailResult.replyTo}</div>
                            </div>
                          )}
                          {emailResult.subject && (
                            <div className="p-2.5 bg-slate-950/70 rounded-lg border border-slate-800/70">
                              <div className="text-slate-500 text-[10px]">{isAr ? 'الموضوع' : 'Subject'}</div>
                              <div className="text-slate-200 truncate mt-0.5 font-sans">{emailResult.subject}</div>
                            </div>
                          )}
                        </div>
                      )}

                      {/* Live DNS Sender Domain Policy */}
                      {emailResult.liveDomainPolicy && (
                        <div className="p-3 bg-slate-950/70 rounded-lg border border-slate-800/70 space-y-1.5">
                          <div className="text-[11px] font-semibold text-emerald-400 font-sans flex items-center gap-1.5">
                            <ShieldCheck className="w-3.5 h-3.5" />
                            <span>
                              {isAr
                                ? `فحص DNS الحي لسياسات نطاق المرسل (${emailResult.liveDomainPolicy.domain})`
                                : `Live DNS Policy Audit (${emailResult.liveDomainPolicy.domain})`}
                            </span>
                          </div>
                          <div className="space-y-1 text-[11px] font-mono">
                            <div className="text-slate-300 break-all">
                              <span className="text-slate-500">SPF: </span>
                              {emailResult.liveDomainPolicy.spf || (isAr ? 'غير موجود' : 'Not found')}
                            </div>
                            <div className="text-slate-300 break-all">
                              <span className="text-slate-500">DMARC: </span>
                              {emailResult.liveDomainPolicy.dmarc || (isAr ? 'غير موجود' : 'Not found')}
                            </div>
                          </div>
                        </div>
                      )}

                      {/* Chronological Received Hops */}
                      {emailResult.hops && emailResult.hops.length > 0 && (
                        <div className="p-3 bg-slate-950/70 rounded-lg border border-slate-800/70 space-y-2">
                          <div className="text-[11px] font-semibold text-cyan-400 font-sans">
                            {isAr
                              ? `مسار الخوادم الزمني (${emailResult.hops.length} قفزات)`
                              : `Chronological Routing Hops (${emailResult.hops.length})`}
                          </div>
                          <div className="space-y-1.5">
                            {emailResult.hops.map((hop, idx) => (
                              <div
                                key={idx}
                                className="p-2 bg-slate-900/60 rounded border border-slate-800/70 flex flex-col sm:flex-row sm:items-center justify-between gap-1.5 text-[11px]"
                              >
                                <div className="min-w-0 space-y-0.5">
                                  <div className="flex items-center gap-2 flex-wrap">
                                    <span className="text-amber-400 font-semibold tabular-nums">#{hop.step}</span>
                                    <span className="text-slate-200 truncate">{hop.from || 'unknown'}</span>
                                    <span className="text-slate-600">→</span>
                                    <span className="text-cyan-300 truncate">{hop.by || 'unknown'}</span>
                                    {hop.ip && <span className="text-emerald-400">[{hop.ip}]</span>}
                                  </div>
                                  {hop.timestamp && <div className="text-[10px] text-slate-500">{hop.timestamp}</div>}
                                </div>
                                {typeof hop.delaySeconds === 'number' && (
                                  <span
                                    className={`inline-flex items-center gap-1 shrink-0 tabular-nums text-[10px] ${
                                      hop.delaySeconds > 60 || hop.delaySeconds < 0
                                        ? 'text-amber-400'
                                        : 'text-slate-400'
                                    }`}
                                  >
                                    <Clock className="w-3 h-3" />
                                    {hop.delaySeconds >= 0 ? `+${hop.delaySeconds}s` : `${hop.delaySeconds}s`}
                                  </span>
                                )}
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                      <div className="p-3.5 bg-slate-950/70 rounded-lg border border-slate-800/70 space-y-1.5">
                        <div className="text-[11px] font-semibold text-amber-400 font-sans">
                          {isAr ? 'ملخص التحقيق الجنائي:' : 'Forensic Assessment:'}
                        </div>
                        <div className="text-slate-300 leading-relaxed font-sans text-xs">
                          {emailResult.forensicSummaryAr}
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
};
