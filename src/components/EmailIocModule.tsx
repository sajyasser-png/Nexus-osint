import React, { useState } from 'react';
import {
  Mail,
  FileCode2,
  Search,
  RefreshCw,
  ShieldCheck,
  AlertTriangle,
  Copy,
  Check,
  Network,
  KeyRound,
  Hash,
  Coins,
  Terminal,
  ExternalLink,
  ArrowDownLeft,
  ArrowUpRight,
} from 'lucide-react';
import {
  CryptoIntelResponse,
  EmailIntelResponse,
  GraphEdge,
  GraphNode,
  InvestigationLogEntry,
  IocExtractResponse,
} from '../types/osint';
import { ActionToolbar } from './ActionToolbar';
import { apiFetch } from '../services/geminiService';

interface EmailIocModuleProps {
  lang: 'ar' | 'en';
  onAddToGraph?: (nodes: GraphNode[], edges: GraphEdge[]) => void;
  onScanComplete?: () => void;
  onLogOperation?: (entry: Omit<InvestigationLogEntry, 'id' | 'timestamp'>) => void;
}

export const EmailIocModule: React.FC<EmailIocModuleProps> = ({
  lang,
  onAddToGraph,
  onScanComplete,
  onLogOperation,
}) => {
  const isAr = lang === 'ar';
  const [subTab, setSubTab] = useState<'email' | 'ioc' | 'crypto' | 'dorks'>('email');

  // Email OSINT state
  const [emailInput, setEmailInput] = useState('');
  const [emailLoading, setEmailLoading] = useState(false);
  const [emailError, setEmailError] = useState<string | null>(null);
  const [emailResult, setEmailResult] = useState<EmailIntelResponse | null>(null);

  // IOC Extractor state
  const [iocText, setIocText] = useState('');
  const [iocLoading, setIocLoading] = useState(false);
  const [iocError, setIocError] = useState<string | null>(null);
  const [iocResult, setIocResult] = useState<IocExtractResponse | null>(null);
  const [defangMode, setDefangMode] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [addedToGraph, setAddedToGraph] = useState(false);

  // Blockchain Wallet Forensics state
  const [walletInput, setWalletInput] = useState('');
  const [walletLoading, setWalletLoading] = useState(false);
  const [walletError, setWalletError] = useState<string | null>(null);
  const [walletResult, setWalletResult] = useState<CryptoIntelResponse | null>(null);
  const [walletAddedToGraph, setWalletAddedToGraph] = useState(false);

  // OSINT Dork Forge state
  const [dorkTarget, setDorkTarget] = useState('');
  const [dorkMode, setDorkMode] = useState<'domain' | 'identity' | 'infra'>('domain');

  const handleEmailScan = async (e?: React.FormEvent, preset?: string) => {
    if (e) e.preventDefault();
    const target = (preset ?? emailInput).trim();
    if (!target || emailLoading) return;
    if (preset) setEmailInput(preset);

    setEmailLoading(true);
    setEmailError(null);
    setAddedToGraph(false);
    try {
      const resp = await apiFetch('/api/osint/email-intel', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: target }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.success) {
        throw new Error(data.error || (isAr ? 'فشل فحص البريد' : 'Email OSINT failed'));
      }
      const emailTyped = data as EmailIntelResponse;
      setEmailResult(emailTyped);
      onScanComplete?.();
      onLogOperation?.({
        operationType: 'email_intel',
        target: emailTyped.email || target,
        summaryAr: `المزود: ${emailTyped.provider} · موثوقية: ${emailTyped.trustScore}/100 · مؤقت: ${emailTyped.isDisposable ? 'نعم' : 'لا'}`,
        summaryEn: `Provider: ${emailTyped.provider} · Trust: ${emailTyped.trustScore}/100 · Disposable: ${emailTyped.isDisposable ? 'Yes' : 'No'}`,
        moduleTab: 'ioclab',
        riskLevel: emailTyped.isDisposable ? 'HIGH' : emailTyped.trustScore < 50 ? 'MEDIUM' : 'LOW',
        tags: ['Email', emailTyped.provider],
      });
    } catch (err: any) {
      setEmailError(err?.message || 'Error');
    } finally {
      setEmailLoading(false);
    }
  };

  const handleIocExtract = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!iocText.trim() || iocLoading) return;

    setIocLoading(true);
    setIocError(null);
    setAddedToGraph(false);
    try {
      const resp = await apiFetch('/api/osint/ioc-extract', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text: iocText }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.success) {
        throw new Error(data.error || (isAr ? 'تعذر استخراج المؤشرات' : 'IOC extraction failed'));
      }
      const iocTyped = data as IocExtractResponse;
      setIocResult(iocTyped);
      onScanComplete?.();
      onLogOperation?.({
        operationType: 'ioc_extract',
        target: `${iocTyped.totalCount} IOCs (${iocTyped.ipv4.length} IP · ${iocTyped.domains.length} Dom · ${iocTyped.cves.length} CVE)`,
        summaryAr: `استخراج ${iocTyped.totalCount} مؤشر اختراق · هاشات: ${iocTyped.hashes.sha256.length + iocTyped.hashes.md5.length} · محافظ: ${iocTyped.wallets.btc.length + iocTyped.wallets.eth.length}`,
        summaryEn: `Extracted ${iocTyped.totalCount} IOCs · Hashes: ${iocTyped.hashes.sha256.length + iocTyped.hashes.md5.length} · Wallets: ${iocTyped.wallets.btc.length + iocTyped.wallets.eth.length}`,
        moduleTab: 'ioclab',
        riskLevel: iocTyped.totalCount > 0 ? 'MEDIUM' : 'INFO',
        tags: ['IOC', ...(iocTyped.cves.slice(0, 2) || [])],
      });
    } catch (err: any) {
      setIocError(err?.message || 'Error');
    } finally {
      setIocLoading(false);
    }
  };

  const handleCopy = (key: string, val: string) => {
    navigator.clipboard.writeText(val);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  const handleSendIocsToGraph = () => {
    if (!iocResult || !onAddToGraph) return;
    const rootId = `ioc_case_${Date.now()}`;
    const newNodes: GraphNode[] = [
      { id: rootId, label: isAr ? 'حزمة مؤشرات IOC' : 'IOC Bundle', type: 'TARGET', riskLevel: 'MEDIUM' },
    ];
    const newEdges: GraphEdge[] = [];

    iocResult.ipv4.slice(0, 6).forEach((ip) => {
      const id = `ip_${ip.value}_${Date.now()}`;
      newNodes.push({ id, label: ip.value, type: 'IP', riskLevel: ip.scope === 'public' ? 'MEDIUM' : 'LOW' });
      newEdges.push({ id: `e_${rootId}_${id}`, source: rootId, target: id, relation: 'IP IOC' });
    });
    iocResult.domains.slice(0, 6).forEach((d) => {
      const id = `dom_${d.value}_${Date.now()}`;
      newNodes.push({ id, label: d.value, type: 'DOMAIN', riskLevel: d.isPunycode ? 'HIGH' : 'LOW' });
      newEdges.push({ id: `e_${rootId}_${id}`, source: rootId, target: id, relation: 'Domain IOC' });
    });
    iocResult.emails.slice(0, 4).forEach((em) => {
      const id = `em_${em}_${Date.now()}`;
      newNodes.push({ id, label: em, type: 'EMAIL', riskLevel: 'LOW' });
      newEdges.push({ id: `e_${rootId}_${id}`, source: rootId, target: id, relation: 'Email IOC' });
    });
    [...iocResult.wallets.btc, ...iocResult.wallets.eth].slice(0, 4).forEach((w) => {
      const id = `wal_${w.slice(0, 10)}_${Date.now()}`;
      newNodes.push({ id, label: `${w.slice(0, 14)}...`, type: 'WALLET', riskLevel: 'HIGH', notes: w });
      newEdges.push({ id: `e_${rootId}_${id}`, source: rootId, target: id, relation: 'Crypto Wallet' });
    });

    onAddToGraph(newNodes, newEdges);
    setAddedToGraph(true);
  };

  const loadSampleIocPayload = () => {
    setIocText(
      `Alert: Suspicious phishing relay from 185[.]220[.]101[.]42 connecting to hxxps://login-verify-sec[.]xyz/auth?ref=99
Contact: billing-alert[@]xn--pypal-4ve[.]com | Affected: CVE-2024-3094, CVE-2025-21418
SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
Wallet ETH: 0x742d35Cc6634C0532925a3b844Bc454e4438f44e
JWT: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJvc2ludF90YXJnZXQiLCJyb2xlIjoiYWRtaW4iLCJpc3MiOiJuZXh1cy1sYWIifQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
Encoded Note: TkVYVVMgT1NJTlQgRGVjb2RlZCBTYW1wbGUgUGF5bG9hZA==`
    );
  };

  const handleWalletScan = async (e?: React.FormEvent, preset?: string) => {
    if (e) e.preventDefault();
    const target = (preset ?? walletInput).trim();
    if (!target || walletLoading) return;
    if (preset) setWalletInput(preset);

    setWalletLoading(true);
    setWalletError(null);
    setWalletAddedToGraph(false);
    try {
      const resp = await apiFetch('/api/osint/crypto-intel', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ address: target }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.success) {
        throw new Error(data.error || (isAr ? 'فشل فحص المحفظة الرقمية' : 'Crypto wallet lookup failed'));
      }
      const walletTyped = data as CryptoIntelResponse;
      setWalletResult(walletTyped);
      onScanComplete?.();
      onLogOperation?.({
        operationType: 'crypto_intel',
        target: `${walletTyped.network}:${walletTyped.address}`,
        summaryAr: `محفظة ${walletTyped.network} · الرصيد: ${walletTyped.balance} ${walletTyped.unit} · المعاملات: ${walletTyped.txCount}`,
        summaryEn: `${walletTyped.network} Wallet · Balance: ${walletTyped.balance} ${walletTyped.unit} · Txs: ${walletTyped.txCount}`,
        moduleTab: 'ioclab',
        riskLevel: 'INFO',
        tags: ['Crypto', walletTyped.network],
      });
    } catch (err: any) {
      setWalletError(err?.message || 'Error');
    } finally {
      setWalletLoading(false);
    }
  };

  const handleSendWalletToGraph = () => {
    if (!walletResult || !onAddToGraph) return;
    const ts = Date.now();
    const walletId = `wal_${walletResult.address.slice(0, 12)}_${ts}`;
    const nodesToAdd: GraphNode[] = [
      {
        id: walletId,
        label: `${walletResult.network}: ${walletResult.address.slice(0, 14)}...`,
        type: 'WALLET',
        riskLevel: walletResult.balance > 0 ? 'MEDIUM' : 'LOW',
        notes: `${walletResult.address} | Balance: ${walletResult.balance} ${walletResult.unit} | Tx: ${walletResult.txCount}`,
      },
    ];
    const edgesToAdd: GraphEdge[] = [];

    walletResult.recentTxs.slice(0, 5).forEach((tx, idx) => {
      const txNodeId = `tx_${idx}_${tx.txid.slice(0, 10)}_${ts}`;
      nodesToAdd.push({
        id: txNodeId,
        label: `TX ${tx.txid.slice(0, 10)}...`,
        type: 'LINK',
        riskLevel: 'LOW',
        notes: `${tx.direction} ${tx.netAmount} ${walletResult.unit} (${tx.timestamp || 'Unconfirmed'})`,
      });
      edgesToAdd.push({
        id: `e_${walletId}_${txNodeId}`,
        source: walletId,
        target: txNodeId,
        relation: `${tx.direction} ${tx.netAmount} ${walletResult.unit}`,
      });
    });

    onAddToGraph(nodesToAdd, edgesToAdd);
    setWalletAddedToGraph(true);
  };

  const buildForgedDorks = () => {
    const raw = dorkTarget.trim();
    if (!raw) return [];
    const safeDomain = raw.replace(/^https?:\/\//i, '').replace(/\/.*$/, '');

    if (dorkMode === 'domain') {
      return [
        {
          engine: 'Google',
          titleAr: 'ملفات حساسة وإعدادات مكشوفة (.env / .sql / .bak)',
          titleEn: 'Exposed Configs, Backups & SQL Dumps',
          query: `site:${safeDomain} (ext:env OR ext:sql OR ext:bak OR ext:log OR ext:yml OR ext:conf)`,
          url: `https://www.google.com/search?q=${encodeURIComponent(`site:${safeDomain} (ext:env OR ext:sql OR ext:bak OR ext:log OR ext:yml OR ext:conf)`)}`,
        },
        {
          engine: 'Google',
          titleAr: 'لوحات الإدارة وبوابات تسجيل الدخول',
          titleEn: 'Admin Panels & Login Portals',
          query: `site:${safeDomain} (inurl:admin OR inurl:login OR inurl:portal OR inurl:dashboard OR intitle:"index of")`,
          url: `https://www.google.com/search?q=${encodeURIComponent(`site:${safeDomain} (inurl:admin OR inurl:login OR inurl:portal OR inurl:dashboard OR intitle:"index of")`)}`,
        },
        {
          engine: 'Google',
          titleAr: 'مستندات داخلية وتقارير PDF / DOCX / XLSX',
          titleEn: 'Publicly Indexed Documents (PDF/DOCX/XLSX)',
          query: `site:${safeDomain} (filetype:pdf OR filetype:xlsx OR filetype:docx OR filetype:pptx)`,
          url: `https://www.google.com/search?q=${encodeURIComponent(`site:${safeDomain} (filetype:pdf OR filetype:xlsx OR filetype:docx OR filetype:pptx)`)}`,
        },
        {
          engine: 'Google',
          titleAr: 'تسريبات السحابة (S3 / Azure Blob / GCS)',
          titleEn: 'Cloud Storage Bucket Mentions',
          query: `(site:s3.amazonaws.com OR site:blob.core.windows.net OR site:storage.googleapis.com) "${safeDomain}"`,
          url: `https://www.google.com/search?q=${encodeURIComponent(`(site:s3.amazonaws.com OR site:blob.core.windows.net OR site:storage.googleapis.com) "${safeDomain}"`)}`,
        },
        {
          engine: 'GitHub',
          titleAr: 'مفاتيح وأسرار برمجية مرتبطة بالنطاق على GitHub',
          titleEn: 'GitHub Code & Secret Mentions',
          query: `"${safeDomain}" (password OR secret OR token OR api_key OR Authorization)`,
          url: `https://github.com/search?type=code&q=${encodeURIComponent(`"${safeDomain}" (password OR secret OR token OR api_key OR Authorization)`)}`,
        },
        {
          engine: 'Shodan',
          titleAr: 'الخوادم والمنافذ المفتوحة المرتبطة بالشهادة والنطاق',
          titleEn: 'Shodan Hostname & SSL Subject Pivot',
          query: `hostname:"${safeDomain}" OR ssl:"${safeDomain}"`,
          url: `https://www.shodan.io/search?query=${encodeURIComponent(`hostname:"${safeDomain}" OR ssl:"${safeDomain}"`)}`,
        },
        {
          engine: 'Censys',
          titleAr: 'مضيفو البنية التحتية في Censys',
          titleEn: 'Censys Host & TLS Certificate Pivot',
          query: `services.tls.certificates.leaf_data.names: "${safeDomain}"`,
          url: `https://search.censys.io/search?resource=hosts&q=${encodeURIComponent(`services.tls.certificates.leaf_data.names: "${safeDomain}"`)}`,
        },
      ];
    }

    if (dorkMode === 'identity') {
      return [
        {
          engine: 'Google',
          titleAr: 'البحث الدقيق عن الاسم أو البريد عبر الويب',
          titleEn: 'Exact Identity / Email Footprint',
          query: `"${raw}" -site:facebook.com`,
          url: `https://www.google.com/search?q=${encodeURIComponent(`"${raw}"`)}`,
        },
        {
          engine: 'Google',
          titleAr: 'التسريبات واللصقات العامة (Pastebin / Ghostbin / Gist)',
          titleEn: 'Paste & Leak Archives',
          query: `(site:pastebin.com OR site:gist.github.com OR site:rentry.co) "${raw}"`,
          url: `https://www.google.com/search?q=${encodeURIComponent(`(site:pastebin.com OR site:gist.github.com OR site:rentry.co) "${raw}"`)}`,
        },
        {
          engine: 'Google',
          titleAr: 'الملفات الشخصية المهنية ومنصات المطورين',
          titleEn: 'Professional & Developer Profiles',
          query: `(site:linkedin.com OR site:github.com OR site:x.com OR site:medium.com) "${raw}"`,
          url: `https://www.google.com/search?q=${encodeURIComponent(`(site:linkedin.com OR site:github.com OR site:x.com OR site:medium.com) "${raw}"`)}`,
        },
        {
          engine: 'GitHub',
          titleAr: 'البحث في الكود وسجلات الالتزامات (Commits)',
          titleEn: 'GitHub Code & Commit Search',
          query: `"${raw}"`,
          url: `https://github.com/search?type=code&q=${encodeURIComponent(`"${raw}"`)}`,
        },
      ];
    }

    // infra mode: Favicon hash, GA4/GTM ID, IP, or Org
    const isFaviconHash = /^-?\d+$/.test(raw);
    return [
      {
        engine: 'Shodan',
        titleAr: isFaviconHash ? 'مطابقة بصمة Favicon في Shodan' : 'بحث مباشر في Shodan عن المؤشر',
        titleEn: isFaviconHash ? 'Shodan Favicon Hash Pivot' : 'Shodan Infrastructure Pivot',
        query: isFaviconHash ? `http.favicon.hash:${raw}` : `"${raw}"`,
        url: `https://www.shodan.io/search?query=${encodeURIComponent(isFaviconHash ? `http.favicon.hash:${raw}` : `"${raw}"`)}`,
      },
      {
        engine: 'Shodan',
        titleAr: 'مطابقة ترويسات HTML ومعرفات التحليلات (GA/GTM)',
        titleEn: 'Shodan HTTP HTML Analytics Pivot',
        query: `http.html:"${raw}"`,
        url: `https://www.shodan.io/search?query=${encodeURIComponent(`http.html:"${raw}"`)}`,
      },
      {
        engine: 'Censys',
        titleAr: 'بحث البنية التحتية في Censys',
        titleEn: 'Censys Service Search',
        query: `"${raw}"`,
        url: `https://search.censys.io/search?resource=hosts&q=${encodeURIComponent(`"${raw}"`)}`,
      },
      {
        engine: 'Google',
        titleAr: 'تتبع نفس المعرّف عبر مواقع أخرى',
        titleEn: 'Cross-Site Pivot Search',
        query: `"${raw}"`,
        url: `https://www.google.com/search?q=${encodeURIComponent(`"${raw}"`)}`,
      },
    ];
  };

  const forgedDorks = buildForgedDorks();

  return (
    <div className="h-full min-h-0 flex flex-col overflow-hidden bg-slate-950">
      {/* Slim Header with Segmented Switcher */}
      <div className="shrink-0 min-h-10 px-3 sm:px-4 py-1.5 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0 text-xs">
          {subTab === 'crypto' ? (
            <Coins className="w-3.5 h-3.5 text-amber-400 shrink-0" />
          ) : subTab === 'dorks' ? (
            <Terminal className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          ) : (
            <Mail className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
          )}
          <span className="font-medium text-slate-200 truncate">
            {isAr ? 'مختبر البريد، المحافظ، IOC و Dorks' : 'Email, Crypto, IOC & Dork Forge'}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1 p-0.5 rounded-lg bg-slate-900 border border-slate-800">
          <button
            type="button"
            onClick={() => setSubTab('email')}
            className={`h-6 px-2 rounded-md text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap ${
              subTab === 'email' ? 'bg-slate-800 text-emerald-400' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {isAr ? 'البريد' : 'Email'}
          </button>
          <button
            type="button"
            onClick={() => setSubTab('ioc')}
            className={`h-6 px-2 rounded-md text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap ${
              subTab === 'ioc' ? 'bg-slate-800 text-emerald-400' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {isAr ? 'IOC و JWT' : 'IOC & JWT'}
          </button>
          <button
            type="button"
            onClick={() => setSubTab('crypto')}
            className={`h-6 px-2 rounded-md text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap ${
              subTab === 'crypto' ? 'bg-slate-800 text-emerald-400' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {isAr ? 'المحافظ (BTC/ETH)' : 'Crypto Wallets'}
          </button>
          <button
            type="button"
            onClick={() => setSubTab('dorks')}
            className={`h-6 px-2 rounded-md text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap ${
              subTab === 'dorks' ? 'bg-slate-800 text-emerald-400' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {isAr ? 'مولّد Dorks' : 'Dork Forge'}
          </button>
        </div>
      </div>

      {/* Scrollable Body */}
      <div className="flex-1 min-h-0 overflow-y-auto px-3 sm:px-4 py-4 pb-[max(1.25rem,env(safe-area-inset-bottom))]">
        <div className="max-w-5xl mx-auto space-y-4">
          {subTab === 'email' ? (
            <>
              <form onSubmit={(e) => handleEmailScan(e)} className="flex flex-col sm:flex-row gap-2">
                <div className="relative flex-1">
                  <Search className="w-4 h-4 text-slate-500 absolute top-1/2 -translate-y-1/2 start-3 pointer-events-none" />
                  <input
                    type="email"
                    value={emailInput}
                    onChange={(e) => setEmailInput(e.target.value)}
                    placeholder={isAr ? 'أدخل البريد الإلكتروني للتحقق الاستخباري (مثال: security@github.com)...' : 'Enter email address (e.g. security@github.com)...'}
                    dir="ltr"
                    className="w-full h-10 ps-9 pe-3 rounded-xl bg-slate-900/70 border border-slate-800 focus:border-accent-500/60 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-500"
                  />
                </div>
                <button
                  type="submit"
                  disabled={emailLoading || !emailInput.trim()}
                  className="h-10 px-5 rounded-xl bg-accent-500 hover:bg-accent-400 disabled:opacity-40 text-[var(--ui-accent-fg)] font-semibold text-xs inline-flex items-center justify-center gap-2 transition-colors cursor-pointer shrink-0"
                >
                  {emailLoading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Mail className="w-3.5 h-3.5" />}
                  <span>{emailLoading ? (isAr ? 'جاري الفحص...' : 'Checking...') : isAr ? 'فحص البريد' : 'Investigate'}</span>
                </button>
              </form>

              {!emailResult && !emailLoading && (
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
                  <span>{isAr ? 'أمثلة:' : 'Samples:'}</span>
                  {['security@github.com', 'test@mailinator.com', 'abuse@cloudflare.com'].map((em) => (
                    <button
                      key={em}
                      type="button"
                      onClick={() => handleEmailScan(undefined, em)}
                      className="px-2.5 py-1 rounded-lg bg-slate-900/60 hover:bg-slate-900 border border-slate-800 text-slate-300 hover:text-emerald-300 font-mono transition-colors cursor-pointer"
                    >
                      {em}
                    </button>
                  ))}
                </div>
              )}

              {emailError && (
                <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span>{emailError}</span>
                </div>
              )}

              {emailResult && (
                <div className="space-y-4">
                  <div className="rounded-xl border border-slate-800/90 bg-slate-900/40 p-4 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800/80">
                      <div>
                        <div className="text-sm font-mono font-semibold text-slate-100">{emailResult.email}</div>
                        <div className="text-[11px] text-slate-400 font-mono mt-0.5">
                          {emailResult.provider} · {emailResult.durationMs}ms
                        </div>
                      </div>
                      <ActionToolbar
                        content={`Email OSINT: ${emailResult.email}\nProvider: ${emailResult.provider}\nDisposable: ${emailResult.isDisposable}\nDMARC: ${emailResult.security.dmarcPolicy}\nTrust Score: ${emailResult.trustScore}/100`}
                        title={`Email OSINT - ${emailResult.email}`}
                        lang={lang}
                        size="sm"
                      />
                    </div>

                    <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                      <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                        <div className="text-[11px] text-slate-500">{isAr ? 'مؤشر الموثوقية' : 'Trust Score'}</div>
                        <div
                          className={`mt-1 text-base font-mono font-bold tabular-nums ${
                            emailResult.trustScore >= 70
                              ? 'text-emerald-400'
                              : emailResult.trustScore >= 40
                              ? 'text-amber-400'
                              : 'text-rose-400'
                          }`}
                        >
                          {emailResult.trustScore} / 100
                        </div>
                      </div>
                      <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                        <div className="text-[11px] text-slate-500">{isAr ? 'بريد مؤقت / وهمي؟' : 'Disposable?'}</div>
                        <div
                          className={`mt-1 text-sm font-semibold ${
                            emailResult.isDisposable ? 'text-rose-400' : 'text-emerald-400'
                          }`}
                        >
                          {emailResult.isDisposable ? (isAr ? 'نعم (مؤقت)' : 'YES (Burner)') : isAr ? 'لا (نطاق نظامي)' : 'No'}
                        </div>
                      </div>
                      <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                        <div className="text-[11px] text-slate-500">{isAr ? 'سياسة DMARC' : 'DMARC Policy'}</div>
                        <div className="mt-1 text-sm font-mono font-bold uppercase text-cyan-400">
                          {emailResult.security.dmarcPolicy}
                        </div>
                      </div>
                      <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                        <div className="text-[11px] text-slate-500">Gravatar OSINT</div>
                        <div className={`mt-1 text-sm font-semibold ${emailResult.gravatar.found ? 'text-emerald-400' : 'text-slate-500'}`}>
                          {emailResult.gravatar.found ? emailResult.gravatar.displayName || 'Found ✓' : isAr ? 'غير مرتبط' : 'Not linked'}
                        </div>
                      </div>
                    </div>

                    {/* Gravatar Linked Profile */}
                    {emailResult.gravatar.found && (
                      <div className="p-3 rounded-lg bg-slate-950/70 border border-emerald-500/25 flex items-center gap-3 text-xs">
                        {emailResult.gravatar.avatarUrl && (
                          <img
                            src={emailResult.gravatar.avatarUrl}
                            alt="Gravatar"
                            className="w-10 h-10 rounded-lg border border-slate-800 object-cover shrink-0"
                          />
                        )}
                        <div className="min-w-0 space-y-0.5">
                          <div className="font-semibold text-emerald-300">{emailResult.gravatar.displayName}</div>
                          {emailResult.gravatar.location && (
                            <div className="text-[11px] text-slate-400">{emailResult.gravatar.location}</div>
                          )}
                          {emailResult.gravatar.about && (
                            <div className="text-[11px] text-slate-300 line-clamp-2">{emailResult.gravatar.about}</div>
                          )}
                        </div>
                      </div>
                    )}

                    {/* Security & Hashes */}
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 font-mono text-[11px]">
                      <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/70 space-y-1.5">
                        <div className="text-slate-300 font-semibold flex items-center gap-1.5">
                          <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                          <span>SPF / DMARC / MX</span>
                        </div>
                        <div className="text-slate-400 break-all">
                          SPF: <span className="text-slate-200">{emailResult.security.spfRecord || '--'}</span>
                        </div>
                        <div className="text-slate-400 break-all">
                          DMARC: <span className="text-slate-200">{emailResult.security.dmarcRecord || '--'}</span>
                        </div>
                        <div className="text-slate-400">
                          MX:{' '}
                          <span className="text-cyan-300">
                            {emailResult.mxRecords.map((m) => `${m.exchange}(${m.priority})`).join(', ') || '--'}
                          </span>
                        </div>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/70 space-y-1.5">
                        <div className="text-slate-300 font-semibold flex items-center gap-1.5">
                          <Hash className="w-3.5 h-3.5 text-cyan-400" />
                          <span>{isAr ? 'بصمات البريد للمطابقة' : 'Lookup Hashes'}</span>
                        </div>
                        <div className="text-slate-400 break-all">
                          MD5: <span className="text-slate-200">{emailResult.hashes.md5}</span>
                        </div>
                        <div className="text-slate-400 break-all">
                          SHA256: <span className="text-slate-200">{emailResult.hashes.sha256}</span>
                        </div>
                        <div className="text-slate-400">
                          Role-based: {emailResult.isRoleBased ? 'Yes' : 'No'} · Plus-alias: {emailResult.hasPlusAlias ? 'Yes' : 'No'}
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </>
          ) : subTab === 'ioc' ? (
            /* Tab 2: IOC Extractor & JWT/Base64 Decoder */
            <>
              <form onSubmit={(e) => handleIocExtract(e)} className="space-y-2.5">
                <textarea
                  rows={5}
                  value={iocText}
                  onChange={(e) => setIocText(e.target.value)}
                  placeholder={
                    isAr
                      ? 'الصق أي سجل، ترويسة، تقرير تهديد، رمز JWT، أو نص مشفّر بـ Base64 لاستخراج وتفكيك كافة المؤشرات تلقائياً...'
                      : 'Paste raw logs, threat reports, defanged IOCs, JWT tokens, or Base64 payloads...'
                  }
                  dir="ltr"
                  className="w-full p-3 rounded-xl bg-slate-900/70 border border-slate-800 focus:border-accent-500/60 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-500 resize-y"
                />
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={loadSampleIocPayload}
                      className="h-8 px-3 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[11px] text-slate-300 transition-colors cursor-pointer"
                    >
                      {isAr ? 'تحميل عيّنة تجريبية' : 'Load Sample Payload'}
                    </button>
                    {iocResult && (
                      <button
                        type="button"
                        onClick={() => setDefangMode((v) => !v)}
                        className={`h-8 px-3 rounded-lg border text-[11px] font-mono transition-colors cursor-pointer ${
                          defangMode
                            ? 'bg-amber-500/15 border-amber-500/40 text-amber-300'
                            : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {defangMode ? 'Defanged [.] ON' : 'Defang [.] OFF'}
                      </button>
                    )}
                  </div>

                  <div className="flex items-center gap-2">
                    {iocResult && onAddToGraph && (
                      <button
                        type="button"
                        onClick={handleSendIocsToGraph}
                        className={`h-8 px-3 rounded-lg border text-[11px] inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                          addedToGraph
                            ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                            : 'bg-slate-900 border-slate-800 text-slate-300 hover:border-emerald-500/40 hover:text-emerald-300'
                        }`}
                      >
                        <Network className="w-3.5 h-3.5" />
                        <span>{addedToGraph ? (isAr ? 'أُضيف للشبكة' : 'Added') : isAr ? 'إرسال للشبكة' : 'To Graph'}</span>
                      </button>
                    )}

                    <button
                      type="submit"
                      disabled={iocLoading || !iocText.trim()}
                      className="h-8 px-4 rounded-lg bg-accent-500 hover:bg-accent-400 disabled:opacity-40 text-[var(--ui-accent-fg)] font-semibold text-xs inline-flex items-center gap-1.5 transition-colors cursor-pointer"
                    >
                      {iocLoading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <FileCode2 className="w-3.5 h-3.5" />}
                      <span>{isAr ? 'استخراج وتفكيك' : 'Extract & Decode'}</span>
                    </button>
                  </div>
                </div>
              </form>

              {iocError && (
                <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span>{iocError}</span>
                </div>
              )}

              {iocResult && (
                <div className="space-y-4">
                  <div className="text-xs text-slate-400 font-mono tabular-nums">
                    {isAr ? `إجمالي المؤشرات المستخرجة: ${iocResult.totalCount}` : `Total Extracted IOCs: ${iocResult.totalCount}`}
                    {' · '}
                    IPs: {iocResult.ipv4.length + iocResult.ipv6.length} · URLs: {iocResult.urls.length} · Domains:{' '}
                    {iocResult.domains.length} · CVEs: {iocResult.cves.length}
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono text-[11px]">
                    {/* IPv4 */}
                    {iocResult.ipv4.length > 0 && (
                      <div className="p-3 rounded-xl bg-slate-900/40 border border-slate-800/80 space-y-1.5">
                        <div className="flex items-center justify-between text-emerald-400 font-semibold">
                          <span>IPv4 ({iocResult.ipv4.length})</span>
                          <button
                            type="button"
                            onClick={() =>
                              handleCopy(
                                'ipv4',
                                iocResult.ipv4.map((i) => (defangMode ? i.defanged : i.value)).join('\n')
                              )
                            }
                            className="text-slate-400 hover:text-slate-200 cursor-pointer"
                          >
                            {copiedKey === 'ipv4' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                          </button>
                        </div>
                        {iocResult.ipv4.map((ip, idx) => (
                          <div key={idx} className="flex justify-between text-slate-200 tabular-nums">
                            <span>{defangMode ? ip.defanged : ip.value}</span>
                            <span className="text-slate-500">{ip.scope}</span>
                          </div>
                        ))}
                      </div>
                    )}

                    {/* URLs */}
                    {iocResult.urls.length > 0 && (
                      <div className="p-3 rounded-xl bg-slate-900/40 border border-slate-800/80 space-y-1.5">
                        <div className="flex items-center justify-between text-cyan-400 font-semibold">
                          <span>URLs ({iocResult.urls.length})</span>
                          <button
                            type="button"
                            onClick={() =>
                              handleCopy(
                                'urls',
                                iocResult.urls.map((u) => (defangMode ? u.defanged : u.value)).join('\n')
                              )
                            }
                            className="text-slate-400 hover:text-slate-200 cursor-pointer"
                          >
                            {copiedKey === 'urls' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                          </button>
                        </div>
                        {iocResult.urls.map((u, idx) => (
                          <div key={idx} className="text-slate-200 break-all">
                            {defangMode ? u.defanged : u.value}
                          </div>
                        ))}
                      </div>
                    )}

                    {/* Domains & Emails */}
                    {(iocResult.domains.length > 0 || iocResult.emails.length > 0) && (
                      <div className="p-3 rounded-xl bg-slate-900/40 border border-slate-800/80 space-y-1.5">
                        <div className="text-amber-400 font-semibold">
                          Domains ({iocResult.domains.length}) · Emails ({iocResult.emails.length})
                        </div>
                        {iocResult.domains.map((d, idx) => (
                          <div key={idx} className="flex justify-between text-slate-200">
                            <span>{defangMode ? d.defanged : d.value}</span>
                            {d.isPunycode && <span className="text-rose-400">PUNYCODE</span>}
                          </div>
                        ))}
                        {iocResult.emails.map((em, idx) => (
                          <div key={`e_${idx}`} className="text-cyan-300">
                            {em}
                          </div>
                        ))}
                      </div>
                    )}

                    {/* Hashes, CVEs, Wallets */}
                    {(iocResult.cves.length > 0 ||
                      iocResult.hashes.sha256.length > 0 ||
                      iocResult.hashes.sha1.length > 0 ||
                      iocResult.hashes.md5.length > 0 ||
                      iocResult.wallets.btc.length > 0 ||
                      iocResult.wallets.eth.length > 0) && (
                      <div className="p-3 rounded-xl bg-slate-900/40 border border-slate-800/80 space-y-1.5">
                        <div className="text-rose-400 font-semibold">CVEs · Hashes · Wallets</div>
                        {iocResult.cves.map((c) => (
                          <div key={c} className="text-amber-300">{c}</div>
                        ))}
                        {iocResult.hashes.sha256.map((h) => (
                          <div key={h} className="text-slate-300 break-all">SHA256: {h}</div>
                        ))}
                        {iocResult.hashes.sha1.map((h) => (
                          <div key={h} className="text-slate-300 break-all">SHA1: {h}</div>
                        ))}
                        {iocResult.hashes.md5.map((h) => (
                          <div key={h} className="text-slate-300 break-all">MD5: {h}</div>
                        ))}
                        {iocResult.wallets.eth.map((w) => (
                          <div key={w} className="text-cyan-300 break-all">ETH: {w}</div>
                        ))}
                        {iocResult.wallets.btc.map((w) => (
                          <div key={w} className="text-amber-300 break-all">BTC: {w}</div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Decoded JWTs & Base64 */}
                  {(iocResult.decodedJwts.length > 0 || iocResult.decodedBase64.length > 0) && (
                    <div className="rounded-xl border border-slate-800/80 bg-slate-900/35 p-4 space-y-3 text-xs">
                      <div className="flex items-center gap-2 font-semibold text-emerald-400">
                        <KeyRound className="w-3.5 h-3.5" />
                        <span>{isAr ? 'مفكك JWT و Base64 التلقائي' : 'Auto-Decoded JWT & Base64 Payloads'}</span>
                      </div>
                      {iocResult.decodedJwts.map((jwt, i) => (
                        <div key={i} className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px] space-y-1">
                          <div className="text-slate-500">JWT: {jwt.tokenPreview}</div>
                          <pre className="text-cyan-300 overflow-x-auto whitespace-pre-wrap">
                            {JSON.stringify({ header: jwt.header, payload: jwt.payload }, null, 2)}
                          </pre>
                        </div>
                      ))}
                      {iocResult.decodedBase64.map((b, i) => (
                        <div key={i} className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px] space-y-1">
                          <div className="text-slate-500 truncate">Base64: {b.encoded}</div>
                          <div className="text-emerald-300 break-all">{b.decoded}</div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </>
          ) : subTab === 'crypto' ? (
            /* Tab 3: Live Blockchain Wallet Forensics (BTC & ETH) */
            <>
              <form onSubmit={(e) => handleWalletScan(e)} className="flex flex-col sm:flex-row gap-2">
                <div className="relative flex-1">
                  <Search className="w-4 h-4 text-slate-500 absolute top-1/2 -translate-y-1/2 start-3 pointer-events-none" />
                  <input
                    type="text"
                    value={walletInput}
                    onChange={(e) => setWalletInput(e.target.value)}
                    placeholder={
                      isAr
                        ? 'أدخل عنوان محفظة Bitcoin (1../3../bc1..) أو Ethereum (0x...) للتحري المباشر على البلوكتشين...'
                        : 'Enter live Bitcoin (1../3../bc1..) or Ethereum (0x...) wallet address...'
                    }
                    dir="ltr"
                    className="w-full h-10 ps-9 pe-3 rounded-xl bg-slate-900/70 border border-slate-800 focus:border-accent-500/60 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-500"
                  />
                </div>
                <button
                  type="submit"
                  disabled={walletLoading || !walletInput.trim()}
                  className="h-10 px-5 rounded-xl bg-accent-500 hover:bg-accent-400 disabled:opacity-40 text-[var(--ui-accent-fg)] font-semibold text-xs inline-flex items-center justify-center gap-2 transition-colors cursor-pointer shrink-0"
                >
                  {walletLoading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Coins className="w-3.5 h-3.5" />}
                  <span>{walletLoading ? (isAr ? 'جاري الاستعلام الحي...' : 'Querying Chain...') : isAr ? 'فحص المحفظة' : 'Trace Wallet'}</span>
                </button>
              </form>

              {!walletResult && !walletLoading && (
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
                  <span>{isAr ? 'عناوين حية للتجربة:' : 'Live sample addresses:'}</span>
                  <button
                    type="button"
                    onClick={() => handleWalletScan(undefined, '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa')}
                    className="px-2.5 py-1 rounded-lg bg-slate-900/60 hover:bg-slate-900 border border-slate-800 text-amber-300 font-mono transition-colors cursor-pointer"
                  >
                    BTC: 1A1zP1eP5Q... (Genesis)
                  </button>
                  <button
                    type="button"
                    onClick={() => handleWalletScan(undefined, '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045')}
                    className="px-2.5 py-1 rounded-lg bg-slate-900/60 hover:bg-slate-900 border border-slate-800 text-cyan-300 font-mono transition-colors cursor-pointer"
                  >
                    ETH: 0xd8dA6BF269... (Vitalik)
                  </button>
                </div>
              )}

              {walletError && (
                <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span>{walletError}</span>
                </div>
              )}

              {walletResult && (
                <div className="space-y-4">
                  <div className="rounded-xl border border-slate-800/90 bg-slate-900/40 p-4 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800/80">
                      <div className="min-w-0">
                        <div className="text-sm font-mono font-semibold text-slate-100 break-all" dir="ltr">
                          {walletResult.address}
                        </div>
                        <div className="text-[11px] font-mono text-slate-400 tabular-nums mt-0.5">
                          {walletResult.network} · {walletResult.addressType} · {walletResult.durationMs}ms
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        {onAddToGraph && (
                          <button
                            type="button"
                            onClick={handleSendWalletToGraph}
                            className={`h-7 px-2.5 rounded-lg border text-[11px] inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                              walletAddedToGraph
                                ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                                : 'bg-slate-900 border-slate-800 text-slate-300 hover:border-emerald-500/40 hover:text-emerald-300'
                            }`}
                          >
                            <Network className="w-3.5 h-3.5" />
                            <span>{walletAddedToGraph ? (isAr ? 'أُضيفت للشبكة' : 'Added') : isAr ? 'إرسال للشبكة' : 'To Graph'}</span>
                          </button>
                        )}
                        <a
                          href={walletResult.explorerUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="h-7 px-2.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[11px] font-mono text-cyan-300 inline-flex items-center gap-1"
                        >
                          <span>Explorer</span>
                          <ExternalLink className="w-3 h-3" />
                        </a>
                        <ActionToolbar
                          content={`Crypto Forensics (${walletResult.network})\nAddress: ${walletResult.address}\nType: ${walletResult.addressType}\nBalance: ${walletResult.balance} ${walletResult.unit}\nTx Count: ${walletResult.txCount}${
                            walletResult.totalReceived !== undefined ? `\nTotal Received: ${walletResult.totalReceived} ${walletResult.unit}` : ''
                          }`}
                          title={`Wallet - ${walletResult.address.slice(0, 14)}`}
                          lang={lang}
                          size="sm"
                        />
                      </div>
                    </div>

                    <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                      <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                        <div className="text-[11px] text-slate-500">{isAr ? 'الرصيد المؤكّد' : 'Confirmed Balance'}</div>
                        <div className="mt-1 text-base font-mono font-bold tabular-nums text-emerald-400">
                          {walletResult.balance} {walletResult.unit}
                        </div>
                      </div>
                      <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                        <div className="text-[11px] text-slate-500">{isAr ? 'عدد المعاملات' : 'Transactions'}</div>
                        <div className="mt-1 text-base font-mono font-bold tabular-nums text-slate-100">
                          {walletResult.txCount.toLocaleString()}
                        </div>
                      </div>
                      {walletResult.network === 'BTC' ? (
                        <>
                          <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                            <div className="text-[11px] text-slate-500">{isAr ? 'إجمالي المستلم' : 'Total Received'}</div>
                            <div className="mt-1 text-sm font-mono font-bold tabular-nums text-cyan-400">
                              {walletResult.totalReceived ?? 0} BTC
                            </div>
                          </div>
                          <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                            <div className="text-[11px] text-slate-500">{isAr ? 'إجمالي المرسل' : 'Total Sent'}</div>
                            <div className="mt-1 text-sm font-mono font-bold tabular-nums text-amber-400">
                              {walletResult.totalSent ?? 0} BTC
                            </div>
                          </div>
                        </>
                      ) : (
                        <>
                          <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                            <div className="text-[11px] text-slate-500">{isAr ? 'نوع الحساب' : 'Account Class'}</div>
                            <div className={`mt-1 text-sm font-mono font-bold ${walletResult.isContract ? 'text-amber-400' : 'text-cyan-400'}`}>
                              {walletResult.isContract ? 'Smart Contract' : 'EOA Wallet'}
                            </div>
                          </div>
                          <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80">
                            <div className="text-[11px] text-slate-500">{isAr ? 'حجم الكود (Bytecode)' : 'Bytecode Size'}</div>
                            <div className="mt-1 text-sm font-mono font-bold tabular-nums text-slate-200">
                              {walletResult.bytecodeBytes ?? 0} B
                            </div>
                          </div>
                        </>
                      )}
                    </div>
                  </div>

                  {/* Recent BTC Transactions */}
                  {walletResult.recentTxs.length > 0 && (
                    <div className="rounded-xl border border-slate-800/90 bg-slate-900/35 overflow-hidden">
                      <div className="px-4 py-2.5 border-b border-slate-800/80 text-xs font-semibold text-slate-200">
                        {isAr ? `أحدث المعاملات على السلسلة (${walletResult.recentTxs.length})` : `Recent On-Chain Transactions (${walletResult.recentTxs.length})`}
                      </div>
                      <div className="divide-y divide-slate-800/70">
                        {walletResult.recentTxs.map((tx) => (
                          <div
                            key={tx.txid}
                            className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs font-mono hover:bg-slate-900/60"
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              {tx.direction === 'IN' ? (
                                <ArrowDownLeft className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                              ) : (
                                <ArrowUpRight className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                              )}
                              <div className="min-w-0">
                                <div className="text-slate-200 truncate max-w-[200px] sm:max-w-[340px]" dir="ltr">
                                  {tx.txid}
                                </div>
                                <div className="text-[10px] text-slate-500 tabular-nums">
                                  {tx.timestamp ? tx.timestamp.replace('T', ' ').slice(0, 19) + ' UTC' : isAr ? 'قيد التأكيد' : 'Unconfirmed'}
                                  {tx.blockHeight ? ` · Block #${tx.blockHeight}` : ''}
                                </div>
                              </div>
                            </div>
                            <div className="flex items-center gap-3 shrink-0">
                              <span
                                className={`font-bold tabular-nums ${
                                  tx.direction === 'IN' ? 'text-emerald-400' : 'text-rose-400'
                                }`}
                              >
                                {tx.direction === 'IN' ? '+' : '-'}
                                {tx.netAmount} {walletResult.unit}
                              </span>
                              <a
                                href={tx.explorerUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="text-cyan-400 hover:text-cyan-300"
                                title="Open on Explorer"
                              >
                                <ExternalLink className="w-3.5 h-3.5" />
                              </a>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </>
          ) : (
            /* Tab 4: Interactive OSINT Dork Forge */
            <>
              <div className="space-y-3">
                <div className="flex flex-wrap items-center gap-1.5">
                  {(
                    [
                      { id: 'domain', ar: 'نطاق / شركة (Domain)', en: 'Domain / Org' },
                      { id: 'identity', ar: 'بريد / اسم مستخدم (Identity)', en: 'Email / Handle' },
                      { id: 'infra', ar: 'بصمة Favicon / GA4 / IP', en: 'Favicon / GA4 / IP' },
                    ] as const
                  ).map((m) => (
                    <button
                      key={m.id}
                      type="button"
                      onClick={() => setDorkMode(m.id)}
                      className={`h-7 px-3 rounded-lg border text-[11px] font-medium transition-colors cursor-pointer ${
                        dorkMode === m.id
                          ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                          : 'bg-slate-900/60 border-slate-800 text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {isAr ? m.ar : m.en}
                    </button>
                  ))}
                </div>

                <div className="relative">
                  <Search className="w-4 h-4 text-slate-500 absolute top-1/2 -translate-y-1/2 start-3 pointer-events-none" />
                  <input
                    type="text"
                    value={dorkTarget}
                    onChange={(e) => setDorkTarget(e.target.value)}
                    placeholder={
                      dorkMode === 'domain'
                        ? isAr
                          ? 'أدخل النطاق المستهدف لتوليد استعلامات Google و Shodan و Censys و GitHub فوراً (مثال: example.com)...'
                          : 'Enter target domain to forge Google, Shodan, Censys & GitHub dorks...'
                        : dorkMode === 'identity'
                        ? isAr
                          ? 'أدخل اسماً مستعاراً أو بريداً إلكترونياً لتتبع التسريبات والحسابات...'
                          : 'Enter handle or email to forge leak & profile dorks...'
                        : isAr
                        ? 'أدخل MurmurHash3 للـ Favicon أو معرّف GTM/GA4 أو عنوان IP...'
                        : 'Enter Favicon MurmurHash3, GA4/GTM ID, or IP address...'
                    }
                    dir="ltr"
                    className="w-full h-10 ps-9 pe-3 rounded-xl bg-slate-900/70 border border-slate-800 focus:border-emerald-500/60 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-500"
                  />
                </div>

                {!dorkTarget.trim() && (
                  <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
                    <span>{isAr ? 'أمثلة:' : 'Examples:'}</span>
                    {(dorkMode === 'domain'
                      ? ['github.com', 'cloudflare.com']
                      : dorkMode === 'identity'
                      ? ['security@github.com', 'torvalds']
                      : ['116323821', 'G-XXXXXXXXXX']
                    ).map((sample) => (
                      <button
                        key={sample}
                        type="button"
                        onClick={() => setDorkTarget(sample)}
                        className="px-2.5 py-1 rounded-lg bg-slate-900/60 hover:bg-slate-900 border border-slate-800 text-slate-300 hover:text-emerald-300 font-mono transition-colors cursor-pointer"
                      >
                        {sample}
                      </button>
                    ))}
                  </div>
                )}

                {forgedDorks.length > 0 && (
                  <div className="grid grid-cols-1 gap-2.5">
                    {forgedDorks.map((dork, idx) => (
                      <div
                        key={idx}
                        className="p-3 rounded-xl bg-slate-900/40 border border-slate-800/80 space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2 text-xs">
                            <span className="font-mono text-[11px] font-bold text-emerald-400">{dork.engine}</span>
                            <span className="text-slate-700">·</span>
                            <span className="font-medium text-slate-200">{isAr ? dork.titleAr : dork.titleEn}</span>
                          </div>
                          <div className="flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => handleCopy(`dork_${idx}`, dork.query)}
                              className="h-6 px-2 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[11px] text-slate-300 inline-flex items-center gap-1 cursor-pointer"
                            >
                              {copiedKey === `dork_${idx}` ? (
                                <Check className="w-3 h-3 text-emerald-400" />
                              ) : (
                                <Copy className="w-3 h-3" />
                              )}
                              <span>{isAr ? 'نسخ' : 'Copy'}</span>
                            </button>
                            <a
                              href={dork.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="h-6 px-2 rounded-md bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-[11px] font-mono text-emerald-300 inline-flex items-center gap-1"
                            >
                              <span>{isAr ? 'تشغيل' : 'Launch'}</span>
                              <ExternalLink className="w-3 h-3" />
                            </a>
                          </div>
                        </div>
                        <div
                          className="p-2 rounded-lg bg-slate-950/90 border border-slate-800/70 font-mono text-[11px] text-cyan-300 break-all"
                          dir="ltr"
                        >
                          {dork.query}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
