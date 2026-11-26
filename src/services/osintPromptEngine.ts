export type PromptCategoryId =
  | 'all'
  | 'live'
  | 'recon'
  | 'network'
  | 'infra'
  | 'web'
  | 'email'
  | 'threats'
  | 'crypto'
  | 'identity'
  | 'files'
  | 'dorks';

export interface OsintPromptTemplate {
  id: string;
  category: Exclude<PromptCategoryId, 'all'>;
  labelAr: string;
  promptAr: string;
  labelEn: string;
  promptEn: string;
  toolsHint: string;
  keywords: string[];
}

export interface DetectedIntentAction {
  id: string;
  badgeAr: string;
  badgeEn: string;
  labelAr: string;
  labelEn: string;
  promptAr: string;
  promptEn: string;
}

export interface InputIntentAnalysis {
  detectedTypesAr: string[];
  detectedTypesEn: string[];
  actions: DetectedIntentAction[];
}

export const PROMPT_CATEGORIES: Array<{
  id: PromptCategoryId;
  ar: string;
  en: string;
}> = [
  { id: 'all', ar: 'الكل', en: 'All' },
  { id: 'live', ar: 'مباشر اليوم', en: 'Live Today' },
  { id: 'recon', ar: 'النطاقات وDNS', en: 'Domains & DNS' },
  { id: 'network', ar: 'الشبكة وIP', en: 'IP & Network' },
  { id: 'infra', ar: 'ASN و GitHub', en: 'ASN & GitHub' },
  { id: 'web', ar: 'الويب والأرشيف', en: 'Web & Archive' },
  { id: 'email', ar: 'البريد والتصيد', en: 'Email & Phishing' },
  { id: 'threats', ar: 'الثغرات وIOC', en: 'CVE, Hash & IOC' },
  { id: 'crypto', ar: 'المحافظ', en: 'Crypto' },
  { id: 'identity', ar: 'الهوية وSOCMINT', en: 'SOCMINT' },
  { id: 'files', ar: 'الملفات والحزم', en: 'Files & Packets' },
  { id: 'dorks', ar: 'Dorks والبحث', en: 'Dorks & Search' },
];

export const OSINT_PROMPT_CATALOG: OsintPromptTemplate[] = [
  // === ORIGINAL 4 STARTER PROMPTS (PRESERVED) ===
  {
    id: 'orig_dns_headers',
    category: 'web',
    labelAr: 'افحص سجلات DNS وترويسات github.com',
    promptAr:
      'استخدم أدوات الفحص (dns_intel و fetch_web) لفحص النطاق github.com وترويسات الأمان الخاصة به ثم قدّم ملخصاً مع مراجعة ذاتية.',
    labelEn: 'Inspect github.com DNS & headers',
    promptEn:
      'Use dns_intel and fetch_web to inspect github.com security headers and DNS records, then reflect and summarize.',
    toolsHint: 'dns_intel · fetch_web',
    keywords: ['dns', 'headers', 'ترويسات', 'نطاق', 'github', 'أمان'],
  },
  {
    id: 'orig_cyber_brief',
    category: 'live',
    labelAr: 'موجز التهديدات السيبرانية اليوم',
    promptAr:
      'ابحث حياً عبر Google عن أبرز التهديدات والثغرات السيبرانية اليوم وخلال آخر 24 ساعة وقدّم موجزاً استخبارياً بالمصادر.',
    labelEn: 'Live cyber threat brief (Today)',
    promptEn:
      'Search live via Google for today’s and the last 24 hours’ major cyber threats and vulnerabilities with citations.',
    toolsHint: 'web_search · live 24h',
    keywords: ['تهديدات', 'ثغرات', 'أخبار', 'اليوم', 'الآن', 'مباشر', 'موجز', 'threat', 'cyber', 'brief', 'today', 'live'],
  },
  {
    id: 'orig_fetch_read',
    category: 'web',
    labelAr: 'اقرأ واستخرج المؤشرات من رابط',
    promptAr:
      'اجلب واقرأ الصفحة https://example.com واستخرج ترويسات السيرفر والروابط الموجودة فيها.',
    labelEn: 'Fetch & read example.com',
    promptEn: 'Fetch and read https://example.com and inspect its HTTP headers and metadata.',
    toolsHint: 'fetch_web · read_resource',
    keywords: ['رابط', 'صفحة', 'جلب', 'قراءة', 'url', 'fetch', 'read', 'html'],
  },
  {
    id: 'orig_socmint_handles',
    category: 'identity',
    labelAr: 'تتبع الحسابات المستعارة (SOCMINT)',
    promptAr:
      'ما هي أحدث أساليب SOCMINT لتتبع الحسابات المستعارة وربط البصمة الرقمية بدقة؟',
    labelEn: 'SOCMINT handle tracing',
    promptEn:
      'What are the best SOCMINT methodologies for correlating anonymous handles accurately?',
    toolsHint: 'socmint · methodology',
    keywords: ['socmint', 'حساب', 'مستخدم', 'هوية', 'بصمة', 'handle', 'username', 'تتبع'],
  },

  // === LIVE TODAY / REAL-TIME SYNCHRONIZED INTELLIGENCE (LAST 24H & RIGHT NOW) ===
  {
    id: 'live_zeroday_24h',
    category: 'live',
    labelAr: 'ثغرات اليوم الحرجة و Zero-Day خلال آخر 24 ساعة',
    promptAr:
      'ابحث حياً عبر web_search عن أحدث ثغرات Zero-Day و CVEs الحرجة التي أُعلن عنها اليوم أو خلال آخر 24 ساعة، وافحص أبرز CVE منها عبر cve_intel مع المصادر.',
    labelEn: 'Breaking Zero-Days & critical CVEs (Last 24h)',
    promptEn:
      'Search live via web_search for newly disclosed Zero-Days and critical CVEs from today / last 24h, and correlate top CVE IDs via cve_intel with citations.',
    toolsHint: 'web_search · cve_intel · 24h',
    keywords: ['zero-day', '0day', 'ثغرات', 'اليوم', '24', 'عاجل', 'cve', 'الآن', 'زيرو داي', 'مباشر'],
  },
  {
    id: 'live_cisa_kev_now',
    category: 'live',
    labelAr: 'أحدث إضافات قائمة CISA KEV المستغلّة الآن',
    promptAr:
      'ابحث حياً عبر web_search عن أحدث الثغرات المضافة مؤخراً إلى كتالوج CISA KEV (المستغلّة فعلياً في البرية الآن) وافحص تفاصيلها عبر cve_intel مع مواعيد الترقيع الإلزامية.',
    labelEn: 'Latest CISA KEV active exploits added now',
    promptEn:
      'Search live via web_search for the newest CISA KEV additions actively exploited right now, then enrich with cve_intel and list remediation due dates.',
    toolsHint: 'web_search · cve_intel · KEV',
    keywords: ['cisa', 'kev', 'مستغلة', 'تحديثات', 'اليوم', 'الآن', 'قائمة', 'ترقيع', 'نشط'],
  },
  {
    id: 'live_breaches_today',
    category: 'live',
    labelAr: 'اختراقات وتسريبات البيانات المُعلنة اليوم',
    promptAr:
      'ابحث حياً عبر Google عن أحدث حوادث اختراق البيانات والتسريبات التي أُعلن عنها اليوم وخلال الساعات الأخيرة مع الجهات المتأثرة ونوع البيانات المسربة والمصادر.',
    labelEn: 'Data breaches & leaks announced today',
    promptEn:
      'Search live via Google for data breaches and leak disclosures announced today / last 24 hours, detailing affected organizations, exposed data, and citations.',
    toolsHint: 'web_search · live breaches',
    keywords: ['تسريب', 'تسريبات', 'اختراق', 'بيانات', 'اليوم', 'الآن', 'breach', 'leak', 'today', 'عاجل'],
  },
  {
    id: 'live_ransomware_24h',
    category: 'live',
    labelAr: 'نشاط عصابات الفدية (Ransomware) اليوم',
    promptAr:
      'ابحث حياً عبر Google عن أحدث هجمات الفدية (Ransomware) والضحايا الجدد الذين أُعلن عنهم اليوم خلال آخر 24 ساعة مع أسماء المجموعات والقطاعات المستهدفة.',
    labelEn: 'Active ransomware claims & attacks (Today)',
    promptEn:
      'Search live via Google for active ransomware attacks and newly claimed victims over the last 24 hours, including threat groups and targeted sectors.',
    toolsHint: 'web_search · ransomware 24h',
    keywords: ['فدية', 'ransomware', 'عصابات', 'هجمات', 'اليوم', '24', 'الآن', 'ضحايا'],
  },
  {
    id: 'live_outages_bgp_now',
    category: 'live',
    labelAr: 'انقطاعات الإنترنت والسحابة و BGP الجارية الآن',
    promptAr:
      'ابحث حياً عبر Google عن أي انقطاعات إنترنت عالمية أو أعطال سحابية (AWS, Cloudflare, Azure, Google Cloud) أو حوادث BGP/DNS جارية في هذه اللحظة أو اليوم.',
    labelEn: 'Live internet, Cloud & BGP outages right now',
    promptEn:
      'Search live via Google for any ongoing global internet disruptions, major cloud/CDN outages (AWS, Cloudflare, Azure, GCP), or BGP/DNS incidents happening right now or today.',
    toolsHint: 'web_search · outages live',
    keywords: ['انقطاع', 'عطل', 'سحابة', 'bgp', 'outage', 'aws', 'cloudflare', 'الآن', 'اليوم', 'اللحظة'],
  },
  {
    id: 'live_vendor_patches_today',
    category: 'live',
    labelAr: 'تحديثات الأمان الطارئة (Microsoft / Apple / Cisco / Fortinet)',
    promptAr:
      'ابحث حياً عبر Google عن أحدث التحديثات والنشرات الأمنية الطارئة الصادرة اليوم أو هذا الأسبوع من Microsoft و Apple و Google و Cisco و Fortinet و Palo Alto مع أرقام الثغرات.',
    labelEn: 'Emergency vendor security patches right now',
    promptEn:
      'Search live via Google for the latest emergency security patches and advisories released today/this week by Microsoft, Apple, Google, Cisco, Fortinet, and Palo Alto.',
    toolsHint: 'web_search · advisories',
    keywords: ['تحديثات', 'تصحيح', 'ترقيع', 'patch', 'advisory', 'microsoft', 'apple', 'cisco', 'fortinet', 'اليوم'],
  },
  {
    id: 'live_phishing_malware_today',
    category: 'live',
    labelAr: 'حملات التصيّد والبرمجيات الخبيثة النشطة الآن',
    promptAr:
      'ابحث حياً عبر Google عن أحدث حملات التصيّد الاحتيالي (Phishing) وبرمجيات سرقة البيانات (Infostealers) والتطبيقات الخبيثة المرصودة اليوم مع أساليب الاستدراج والوقاية.',
    labelEn: 'Active phishing & infostealer campaigns today',
    promptEn:
      'Search live via Google for active phishing campaigns, infostealers, and malware waves observed today, including lures, TTPs, and defensive detections.',
    toolsHint: 'web_search · active TTPs',
    keywords: ['تصيد', 'برمجيات خبيثة', 'phishing', 'malware', 'infostealer', 'حملات', 'اليوم', 'الآن', 'نشطة'],
  },
  {
    id: 'live_crypto_hacks_24h',
    category: 'live',
    labelAr: 'اختراقات العملات الرقمية و DeFi وسرقات المحافظ اليوم',
    promptAr:
      'ابحث حياً عبر Google عن أحدث اختراقات منصات العملات الرقمية وبروتوكولات DeFi وسرقات المحافظ التي حدثت اليوم أو خلال آخر 24-48 ساعة مع العناوين والمبالغ المعلنة.',
    labelEn: 'Crypto & DeFi exploits / wallet thefts (24h)',
    promptEn:
      'Search live via Google for the latest crypto exchange hacks, DeFi exploits, and major wallet thefts reported today / last 24-48 hours with attacker addresses if public.',
    toolsHint: 'web_search · crypto_intel',
    keywords: ['عملات', 'اختراق', 'defi', 'سرقة', 'محافظ', 'crypto', 'hack', 'اليوم', '24', 'الآن'],
  },
  {
    id: 'live_apt_geocyber_now',
    category: 'live',
    labelAr: 'التطورات السيبرانية وهجمات المجموعات المتقدمة (APT) اليوم',
    promptAr:
      'ابحث حياً عبر Google عن أحدث التقارير الاستخبارية الصادرة اليوم حول هجمات التجسس السيبراني ومجموعات APT والعمليات الهجومية المنسوبة لدول مع المصادر.',
    labelEn: 'Breaking APT & cyber espionage operations today',
    promptEn:
      'Search live via Google for today’s latest threat intelligence reports on APT groups, state-sponsored cyber espionage, and active intrusion campaigns with citations.',
    toolsHint: 'web_search · APT intel',
    keywords: ['apt', 'تجسس', 'صراع', 'سيبراني', 'دول', 'عمليات', 'اليوم', 'الآن', 'تطورات'],
  },
  {
    id: 'live_fresh_iocs_today',
    category: 'live',
    labelAr: 'أبرز مؤشرات الاختراق (IOCs) الجديدة المنشورة اليوم',
    promptAr:
      'ابحث حياً عبر Google عن أحدث مؤشرات الاختراق (IPs, Domains, Hashes, C2) المنشورة اليوم في تنبيهات CERT و ThreatFox وتقارير الباحثين، ثم لخّصها في جدول جاهز للحظر.',
    labelEn: 'Fresh IOCs, C2 IPs & malicious domains today',
    promptEn:
      'Search live via Google for freshly published IOCs (C2 IPs, malicious domains, file hashes) shared today by CERTs and threat researchers, formatted for SOC blocking.',
    toolsHint: 'web_search · fresh IOCs',
    keywords: ['ioc', 'c2', 'مؤشرات', 'حظر', 'جديدة', 'اليوم', 'cert', 'الآن', 'تحديث'],
  },
  {
    id: 'live_ai_security_today',
    category: 'live',
    labelAr: 'تحديثات أمن الذكاء الاصطناعي وثغرات النماذج اليوم',
    promptAr:
      'ابحث حياً عبر Google عن أحدث ثغرات وأخبار أمن الذكاء الاصطناعي (Prompt Injection, AI Agents, LLM Frameworks, MCP) المنشورة اليوم أو هذا الأسبوع بالمصادر.',
    labelEn: 'Breaking AI & LLM security advisories today',
    promptEn:
      'Search live via Google for today’s/this week’s breaking AI & LLM security vulnerabilities, agent/MCP advisories, and research disclosures with citations.',
    toolsHint: 'web_search · AI security',
    keywords: ['ذكاء اصطناعي', 'ai', 'llm', 'ثغرات', 'نماذج', 'اليوم', 'تحديثات', 'أخبار'],
  },
  {
    id: 'live_osint_breaking_now',
    category: 'live',
    labelAr: 'موجز الأحداث العاجلة والاستخبارات المفتوحة (OSINT) هذه اللحظة',
    promptAr:
      'ابحث حياً عبر Google وقدّم موجزاً استخبارياً مفتوح المصدر (OSINT Breaking Brief) لأبرز الأحداث التقنية والأمنية والجيوسياسية الرقمية الجارية في هذه اللحظة مع روابط التحقق.',
    labelEn: 'Breaking OSINT situational awareness right now',
    promptEn:
      'Search live via Google and compile a verified OSINT breaking situational brief covering major cyber, tech, and digital geopolitical events unfolding right now.',
    toolsHint: 'web_search · breaking OSINT',
    keywords: ['عاجل', 'اللحظة', 'أحداث', 'أخبار', 'مباشر', 'breaking', 'now', 'osint', 'موجز', 'فوري'],
  },
  {
    id: 'live_soc_daily_briefing',
    category: 'live',
    labelAr: 'النشرة الاستخبارية اليومية الشاملة لمركز العمليات (SOC 24h)',
    promptAr:
      'ابحث حياً عبر Google وأعدّ النشرة الاستخبارية اليومية الكاملة لآخر 24 ساعة (SOC Daily Briefing) منظّمة إلى: 1) ثغرات عاجلة 2) هجمات فدية وتسريبات 3) حملات تصيّد 4) أعطال وبنية تحتية 5) إجراءات فورية موصى بها.',
    labelEn: 'Complete 24-hour SOC Executive Daily Briefing',
    promptEn:
      'Search live via Google and generate a structured 24-hour SOC Daily Briefing covering: 1) Critical CVEs/Zero-Days 2) Breaches & Ransomware 3) Active Phishing/Malware 4) Cloud/Internet Outages 5) Immediate Defensive Actions.',
    toolsHint: 'web_search · SOC 24h brief',
    keywords: ['نشرة', 'يومية', 'يومي', 'soc', 'ملخص', 'تقرير', '24', 'اليوم', 'شامل', 'تحديثات', 'فورية'],
  },
  {
    id: 'live_critical_infra_today',
    category: 'live',
    labelAr: 'تنبيهات أمن البنية التحتية الحساسة (الطاقة/الاتصالات/المصارف) اليوم',
    promptAr:
      'ابحث حياً عبر Google عن أحدث التنبيهات والهجمات السيبرانية اليوم التي تستهدف البنية التحتية الحساسة (ICS/SCADA، الاتصالات، البنوك، الصحة، والطيران) مع المصادر الرسمية.',
    labelEn: 'Critical infrastructure cyber alerts today',
    promptEn:
      'Search live via Google for today’s cyber alerts and incidents targeting critical infrastructure (ICS/SCADA, telecom, finance, healthcare, aviation) with official sources.',
    toolsHint: 'web_search · ICS/Infra live',
    keywords: ['بنية تحتية', 'طاقة', 'اتصالات', 'مصارف', 'بنوك', 'ics', 'scada', 'تنبيهات', 'اليوم', 'الآن'],
  },

  // === DOMAIN & DNS RECON ===
  {
    id: 'recon_full_domain',
    category: 'recon',
    labelAr: 'تحقيق نطاق كامل (DNS + SSL + RDAP)',
    promptAr:
      'قم بتحقيق OSINT شامل للنطاق github.com باستخدام الأدوات المتاحة (dns_intel و ssl_inspect و rdap_lookup) وقدّم تقريراً أمنياً دقيقاً مع مراجعة ذاتية.',
    labelEn: 'Full domain recon (DNS + SSL + RDAP)',
    promptEn:
      'Run a full OSINT recon on github.com using dns_intel, ssl_inspect, and rdap_lookup, then reflect and summarize findings.',
    toolsHint: 'dns_intel · ssl_inspect · rdap_lookup',
    keywords: ['نطاق', 'domain', 'dns', 'ssl', 'rdap', 'whois', 'شامل', 'تحقيق'],
  },
  {
    id: 'recon_subdomains_ct',
    category: 'recon',
    labelAr: 'اكتشاف النطاقات الفرعية عبر الشهادات',
    promptAr:
      'استخدم أداة subdomain_enum لاكتشاف النطاقات الفرعية المسجلة في سجلات شفافية الشهادات للنطاق cloudflare.com.',
    labelEn: 'CT-log subdomain enumeration',
    promptEn:
      'Use subdomain_enum to passively enumerate subdomains of cloudflare.com from Certificate Transparency logs.',
    toolsHint: 'subdomain_enum',
    keywords: ['فرعية', 'نطاقات', 'subdomain', 'ct', 'شهادات', 'crt'],
  },
  {
    id: 'recon_typosquat_hunt',
    category: 'recon',
    labelAr: 'صيد النطاقات المنتحلة (Typosquatting)',
    promptAr:
      'استخدم أداة typosquat_scan لفحص النطاقات المشابهة والمنتحلة حيّاً للنطاق github.com وكشف النطاقات الجاهزة للتصيد البريدي (MX).',
    labelEn: 'Hunt live typosquatting lookalikes',
    promptEn:
      'Use typosquat_scan to hunt active lookalike and MX-ready phishing domains targeting github.com.',
    toolsHint: 'typosquat_scan',
    keywords: ['انتحال', 'تزوير', 'مشابهة', 'typosquat', 'lookalike', 'phishing', 'تصيد', 'mx'],
  },
  {
    id: 'recon_ssl_age',
    category: 'recon',
    labelAr: 'مقارنة شهادة SSL وعمر نطاق مشبوه',
    promptAr:
      'استخدم ssl_inspect و rdap_lookup لفحص النطاق cloudflare.com والتحقق من جهة الإصدار والأيام المتبقية وعمر تسجيل النطاق.',
    labelEn: 'Audit SSL certificate & domain age',
    promptEn:
      'Use ssl_inspect and rdap_lookup on cloudflare.com to verify certificate issuer, expiry, and registration age.',
    toolsHint: 'ssl_inspect · rdap_lookup',
    keywords: ['شهادة', 'ssl', 'tls', 'عمر', 'rdap', 'whois', 'مشبوه', 'تاريخ'],
  },
  {
    id: 'recon_dns_records_audit',
    category: 'recon',
    labelAr: 'تدقيق سجلات CAA و TXT و NS والتحقق السحابي',
    promptAr:
      'استخدم dns_intel لفحص كافة سجلات TXT و MX و NS و CAA للنطاق openai.com واستخراج رموز التحقق السحابية (Google/MS/AWS) ومزودي الخدمة.',
    labelEn: 'Audit TXT, MX, NS & cloud verification tokens',
    promptEn:
      'Use dns_intel on openai.com to extract TXT verification tokens, MX mail gateways, NS providers, and CAA records.',
    toolsHint: 'dns_intel',
    keywords: ['txt', 'caa', 'ns', 'mx', 'سجلات', 'سحابي', 'dns', 'verification'],
  },

  // === IP & NETWORK INTELLIGENCE ===
  {
    id: 'net_ip_dnsbl',
    category: 'network',
    labelAr: 'فحص IP والشبكة والقوائم السوداء (DNSBL)',
    promptAr:
      'استخدم أداة ip_intel لفحص العنوان 1.1.1.1 وتحليل ASN والموقع الجغرافي وحالة القوائم السوداء DNSBL.',
    labelEn: 'IP threat intel & DNSBL check',
    promptEn:
      'Use ip_intel to inspect 1.1.1.1 for ASN, GeoIP, PTR, RDAP, and DNSBL blacklist reputation.',
    toolsHint: 'ip_intel',
    keywords: ['ip', 'dnsbl', 'asn', 'شبكة', 'سوداء', 'سمعة', 'موقع', 'geo'],
  },
  {
    id: 'net_ip_tor_proxy',
    category: 'network',
    labelAr: 'كشف ما إذا كان IP تابعاً لـ VPN أو Tor أو Hosting',
    promptAr:
      'استخدم ip_intel و rdap_lookup لفحص العنوان 8.8.8.8 وتحديد هل هو خادم استضافة أو بروكسي أو VPN أو عقدة Tor مع تحليل نطاق CIDR والمالك.',
    labelEn: 'Detect VPN, Proxy, Tor & Hosting IP',
    promptEn:
      'Use ip_intel and rdap_lookup on 8.8.8.8 to determine hosting/VPN/proxy/Tor status, CIDR block, and network ownership.',
    toolsHint: 'ip_intel · rdap_lookup',
    keywords: ['vpn', 'tor', 'proxy', 'hosting', 'cidr', 'بروكسي', 'استضافة', 'ip'],
  },
  {
    id: 'net_shell_diag',
    category: 'network',
    labelAr: 'تشخيص مسار الشبكة و DNS عبر أوامر Shell الآمنة',
    promptAr:
      'استخدم أداة shell_exec لتنفيذ فحص DNS و HTTP headers مباشر للنطاق cloudflare.com ثم قارن النتائج مع ip_intel.',
    labelEn: 'Run safe shell DNS & HTTP diagnostics',
    promptEn:
      'Use shell_exec to run live DNS and HTTP header diagnostics on cloudflare.com and correlate with ip_intel.',
    toolsHint: 'shell_exec · ip_intel',
    keywords: ['shell', 'أمر', 'تشخيص', 'dig', 'curl', 'مسار', 'شبكة', 'headers'],
  },
  {
    id: 'net_infra_pivot',
    category: 'network',
    labelAr: 'ربط البنية التحتية بين النطاق وعنوان الـ IP والشهادة',
    promptAr:
      'ابدأ من النطاق github.com: استخرج عنوان IP عبر dns_intel ثم افحص ذلك الـ IP عبر ip_intel واطّلع على أسماء SAN في الشهادة عبر ssl_inspect لربط الأصول المشتركة.',
    labelEn: 'Pivot Domain -> IP -> SSL SAN assets',
    promptEn:
      'Start from github.com: resolve its IP via dns_intel, inspect the IP via ip_intel, and inspect SSL SAN names via ssl_inspect to map shared assets.',
    toolsHint: 'dns_intel · ip_intel · ssl_inspect',
    keywords: ['بنية', 'ربط', 'san', 'أصول', 'pivot', 'infrastructure', 'ip', 'شهادة'],
  },

  // === WEB, SURFACE FINGERPRINT & WAYBACK ARCHIVE ===
  {
    id: 'web_surface_shodan',
    category: 'web',
    labelAr: 'بصمة Shodan Favicon ومعرّفات الربط (Pivot IDs)',
    promptAr:
      'استخدم أداة surface_fingerprint لفحص https://github.com وحساب بصمة Shodan Favicon (MurmurHash3) وتدقيق ملفات الكوكيز و WAF.',
    labelEn: 'Shodan Favicon hash & surface audit',
    promptEn:
      'Use surface_fingerprint on https://github.com to compute its Shodan MurmurHash3 favicon hash, WAF, and cookie security audit.',
    toolsHint: 'surface_fingerprint',
    keywords: ['shodan', 'favicon', 'murmur', 'بصمة', 'سطح', 'كوكيز', 'waf', 'pivot', 'ga4', 'gtm'],
  },
  {
    id: 'web_wayback_time',
    category: 'web',
    labelAr: 'استرجاع تاريخ موقع ومساراته القديمة (Wayback)',
    promptAr:
      'استخدم أداة wayback_history لفحص أرشيف النطاق example.com وتحديد تاريخ أول وآخر أرشفة وأهم المسارات والصفحات المحفوظة زمنياً.',
    labelEn: 'Wayback Machine timeline & old endpoints',
    promptEn:
      'Use wayback_history on example.com to uncover first/last archive dates, yearly history, and archived endpoints.',
    toolsHint: 'wayback_history',
    keywords: ['wayback', 'أرشيف', 'قديم', 'تاريخ', 'لقطات', 'archive', 'زمن'],
  },
  {
    id: 'web_punycode_phishing',
    category: 'web',
    labelAr: 'كشف التصيد والروابط المموّهة (Punycode)',
    promptAr:
      'اشرح كيف نكشف هجمات الانتحال عبر نطاقات Punycode والتحويلات الخفية في HTML/JS، مع قائمة فحص عملية للتحري.',
    labelEn: 'Detect phishing & Punycode homographs',
    promptEn:
      'Explain how to detect Punycode homograph phishing and hidden HTML/JS redirects with an actionable OSINT checklist.',
    toolsHint: 'phishing · checklist',
    keywords: ['تصيد', 'punycode', 'homograph', 'تحويل', 'مموّه', 'phishing', 'redirect'],
  },
  {
    id: 'web_robots_security_txt',
    category: 'web',
    labelAr: 'تحليل robots.txt و security.txt وملفات الكوكيز',
    promptAr:
      'استخدم surface_fingerprint لفحص https://cloudflare.com واستخراج المسارات المخفية في robots.txt وبيانات security.txt وثغرات إعدادات الكوكيز.',
    labelEn: 'Audit robots.txt, security.txt & cookies',
    promptEn:
      'Use surface_fingerprint on https://cloudflare.com to extract robots.txt disallowed paths, security.txt contacts, and cookie flags.',
    toolsHint: 'surface_fingerprint',
    keywords: ['robots', 'security.txt', 'cookie', 'كوكيز', 'مسارات', 'مخفية', 'httponly'],
  },
  {
    id: 'web_third_party_trackers',
    category: 'web',
    labelAr: 'كشف سكربتات الأطراف الثالثة ومعرفات التتبع (GA/GTM)',
    promptAr:
      'استخدم surface_fingerprint و fetch_web لفحص موقع مستهدف واستخراج جميع نطاقات الأطراف الثالثة ومعرفات Google Analytics و GTM و AdSense لربط المواقع المملوكة لنفس الجهة.',
    labelEn: 'Map 3rd-party scripts & owner Pivot IDs',
    promptEn:
      'Use surface_fingerprint and fetch_web to extract third-party script domains and GA4/GTM/AdSense IDs for cross-site owner attribution.',
    toolsHint: 'surface_fingerprint · fetch_web',
    keywords: ['تتبع', 'analytics', 'ga4', 'gtm', 'adsense', 'طرف ثالث', 'سكربتات', 'مالك'],
  },

  // === EMAIL OSINT & PHISHING FORENSICS ===
  {
    id: 'email_dmarc_audit',
    category: 'email',
    labelAr: 'تحري بريد إلكتروني وسياسات DMARC',
    promptAr:
      'استخدم email_osint لفحص security@github.com والتحقق من مزود البريد وسجلات SPF و DMARC وعمر النطاق.',
    labelEn: 'Email OSINT & DMARC audit',
    promptEn:
      'Use email_osint to inspect security@github.com for mail provider, SPF/DMARC policies, and domain age.',
    toolsHint: 'email_osint',
    keywords: ['بريد', 'إيميل', 'email', 'dmarc', 'spf', 'mx', 'gravatar'],
  },
  {
    id: 'email_disposable_check',
    category: 'email',
    labelAr: 'كشف البريد المؤقت/الوهمي وبصمة Gravatar',
    promptAr:
      'استخدم email_osint لفحص test@mailinator.com وكشف هل النطاق مؤقت (Disposable/Burner) وحساب بصمات MD5/SHA256 ودرجة الموثوقية.',
    labelEn: 'Detect burner/disposable email & Gravatar',
    promptEn:
      'Use email_osint on test@mailinator.com to check disposable status, trust score, MD5/SHA256 lookup hashes, and Gravatar profile.',
    toolsHint: 'email_osint',
    keywords: ['مؤقت', 'وهمي', 'disposable', 'burner', 'gravatar', 'بريد', 'احتيال'],
  },
  {
    id: 'email_header_spoof',
    category: 'email',
    labelAr: 'تحليل ترويسات بريد خام لكشف الانتحال (Header Forensics)',
    promptAr:
      'اشرح خطوات التحليل الجنائي لترويسات البريد الإلكتروني (Received, SPF, DKIM, DMARC, Return-Path) لاكتشاف البريد المنتحل وتحديد IP المرسل الحقيقي.',
    labelEn: 'Email header spoofing forensics guide',
    promptEn:
      'Walk through forensic analysis of raw email headers (Received hops, SPF, DKIM, DMARC, Return-Path) to unmask spoofed senders and originating IPs.',
    toolsHint: 'forensics · dns_intel',
    keywords: ['ترويسة', 'header', 'dkim', 'spf', 'return-path', 'انتحال', 'جنائي', 'بريد'],
  },
  {
    id: 'email_brand_phish_combo',
    category: 'email',
    labelAr: 'تحقيق حماية علامة تجارية من انتحال البريد',
    promptAr:
      'استخدم dns_intel و typosquat_scan لفحص النطاق cloudflare.com والتحقق من قوة سياسة DMARC ورصد أي نطاقات شبيهة تمتلك سجلات MX جاهزة للتصيد.',
    labelEn: 'Brand email-spoofing defense audit',
    promptEn:
      'Use dns_intel and typosquat_scan on cloudflare.com to audit DMARC enforcement and spot MX-ready lookalike phishing domains.',
    toolsHint: 'dns_intel · typosquat_scan',
    keywords: ['علامة تجارية', 'انتحال', 'تصيد', 'dmarc', 'mx', 'brand', 'spoofing'],
  },

  // === CVE VULNERABILITIES & IOC TRIAGE ===
  {
    id: 'threat_cve_log4j',
    category: 'threats',
    labelAr: 'فحص ثغرة CVE مع EPSS و CISA KEV',
    promptAr:
      'استخدم أداة cve_intel لتحليل الثغرة CVE-2021-44228 وتحديد درجة CVSS واحتمالية الاستغلال EPSS وحالتها في قائمة CISA KEV.',
    labelEn: 'Correlate CVE with EPSS & CISA KEV',
    promptEn:
      'Use cve_intel to inspect CVE-2021-44228 for CVSS score, FIRST EPSS probability, and CISA KEV exploitation status.',
    toolsHint: 'cve_intel',
    keywords: ['cve', 'epss', 'kev', 'cisa', 'cvss', 'ثغرة', 'استغلال', 'log4j'],
  },
  {
    id: 'threat_cve_vendor',
    category: 'threats',
    labelAr: 'البحث عن أحدث ثغرات منتج/مورّد (Fortinet / OpenSSL)',
    promptAr:
      'استخدم أداة cve_intel للبحث عن ثغرات fortinet وفرز الثغرات المدرجة في قائمة CISA KEV المستغلة في هجمات الفدية مع أولويات الترقيع.',
    labelEn: 'Hunt vendor CVEs & KEV ransomware risks',
    promptEn:
      'Use cve_intel to search fortinet vulnerabilities, prioritize CISA KEV & ransomware-linked flaws, and summarize remediation deadlines.',
    toolsHint: 'cve_intel',
    keywords: ['منتج', 'مورد', 'fortinet', 'openssl', 'ivanti', 'فدية', 'ransomware', 'ثغرات'],
  },
  {
    id: 'threat_ioc_jwt_b64',
    category: 'threats',
    labelAr: 'استخراج مؤشرات IOC وفك JWT و Base64',
    promptAr:
      'استخدم أداة ioc_extract لتحليل هذا السجل واستخراج المؤشرات وفك الترميز: Alert 185[.]220[.]101[.]45 hxxps://verify-login[.]example[.]com CVE-2024-3094 aHR0cHM6Ly9leGFtcGxlLmNvbQ==',
    labelEn: 'Extract IOCs & decode Base64/JWT',
    promptEn:
      'Use ioc_extract to parse and decode this incident snippet: Alert 185[.]220[.]101[.]45 hxxps://verify-login[.]example[.]com CVE-2024-3094 aHR0cHM6Ly9leGFtcGxlLmNvbQ==',
    toolsHint: 'ioc_extract',
    keywords: ['ioc', 'jwt', 'base64', 'فك', 'ترميز', 'مؤشرات', 'سجل', 'اختراق', 'defang'],
  },
  {
    id: 'threat_incident_triage',
    category: 'threats',
    labelAr: 'فرز حادثة أمنية متكاملة (IOC + IP + CVE)',
    promptAr:
      'أجرِ فرزاً استخبارياً لحادثة أمنية: استخرج المؤشرات عبر ioc_extract ثم افحص الـ IP 185.220.101.42 عبر ip_intel والثغرة CVE-2024-3094 عبر cve_intel وقدّم خطة احتواء.',
    labelEn: 'Full incident triage (IOC + IP + CVE)',
    promptEn:
      'Run a correlated incident triage: check IP 185.220.101.42 via ip_intel and CVE-2024-3094 via cve_intel, then produce a containment brief.',
    toolsHint: 'ioc_extract · ip_intel · cve_intel',
    keywords: ['حادثة', 'فرز', 'احتواء', 'incident', 'triage', 'soc', 'استجابة'],
  },

  // === BLOCKCHAIN & CRYPTO FORENSICS ===
  {
    id: 'crypto_btc_live',
    category: 'crypto',
    labelAr: 'تحري محفظة بيتكوين حيّاً على السلسلة (BTC)',
    promptAr:
      'استخدم أداة crypto_intel لفحص المحفظة 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa وتقديم تقرير حي عن الرصيد والمعاملات.',
    labelEn: 'Live on-chain Bitcoin wallet trace',
    promptEn:
      'Use crypto_intel to inspect Bitcoin wallet 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa and report its live balance and recent transactions.',
    toolsHint: 'crypto_intel',
    keywords: ['بيتكوين', 'btc', 'bitcoin', 'محفظة', 'بلوكتشين', 'crypto', 'wallet', 'معاملات'],
  },
  {
    id: 'crypto_eth_contract',
    category: 'crypto',
    labelAr: 'فحص عنوان إيثيريوم وكشف العقود الذكية (ETH)',
    promptAr:
      'استخدم أداة crypto_intel لفحص عنوان الإيثيريوم 0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045 وتحديد الرصيد وعدد المعاملات وهل هو محفظة EOA أم عقد ذكي.',
    labelEn: 'Ethereum wallet & smart contract check',
    promptEn:
      'Use crypto_intel on Ethereum address 0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045 to report balance, nonce/tx count, and EOA vs smart contract status.',
    toolsHint: 'crypto_intel',
    keywords: ['إيثيريوم', 'eth', 'ethereum', 'عقد ذكي', 'smart contract', 'محفظة', '0x'],
  },
  {
    id: 'crypto_ransom_trace',
    category: 'crypto',
    labelAr: 'منهجية تتبع محافظ الفدية والاحتيال المالي',
    promptAr:
      'اشرح منهجية التحقيق المالي في البلوكتشين (UTXO Clustering, Peel Chains, Mixers, Exchange Attribution) وربط المحافظ المشبوهة بتسريبات الويب عبر OSINT.',
    labelEn: 'Ransomware & scam crypto tracing playbook',
    promptEn:
      'Explain blockchain forensics techniques (UTXO clustering, peel chains, mixers, exchange attribution) combined with open-source web correlation.',
    toolsHint: 'crypto_intel · web_search',
    keywords: ['فدية', 'احتيال', 'تتبع', 'غسيل', 'mixer', 'utxo', 'ransomware', 'محافظ'],
  },

  // === IDENTITY, SOCMINT & MEDIA FORENSICS ===
  {
    id: 'id_opsec_playbook',
    category: 'identity',
    labelAr: 'خطة تحقيق OSINT شاملة لهدف رقمي (OPSEC)',
    promptAr:
      'صمّم منهجية تحقيق OSINT احترافية خطوة بخطوة تبدأ من اسم مستخدم أو بريد إلكتروني وتصل إلى ربط البنية التحتية والنطاقات دون كشف الهوية (OPSEC).',
    labelEn: 'End-to-end OSINT & OPSEC playbook',
    promptEn:
      'Design a step-by-step OSINT & OPSEC investigation methodology from a single handle or email to linked infrastructure.',
    toolsHint: 'opsec · playbook',
    keywords: ['خطة', 'منهجية', 'opsec', 'osint', 'تحقيق', 'هدف', 'سرية'],
  },
  {
    id: 'id_exif_geo',
    category: 'identity',
    labelAr: 'تحليل الصور وبيانات EXIF و GEOINT وتحديد الموقع',
    promptAr:
      'اشرح منهجية GEOINT والتحليل الجنائي للصور: استخراج بيانات EXIF و GPS وكشف التلاعب بالصور وتحديد الموقع الجغرافي من الظلال واللافتات والمباني.',
    labelEn: 'Image forensics, EXIF & GEOINT verification',
    promptEn:
      'Outline a practical GEOINT and image forensics workflow covering EXIF/GPS extraction, manipulation signs, shadow chronolocation, and landmark triangulation.',
    toolsHint: 'geoint · exif',
    keywords: ['صورة', 'exif', 'gps', 'geoint', 'موقع', 'جغرافي', 'تلاعب', 'كاميرا'],
  },
  {
    id: 'id_org_recon',
    category: 'identity',
    labelAr: 'ملف استخباري مفتوح المصدر لشركة أو منظمة',
    promptAr:
      'ابحث حياً عبر Google واستخدم أدوات النطاق لبناء ملف استخباري مفتوح المصدر حول بنية شركة تقنية (النطاقات، الشهادات، التقنيات المستخدمة، الموردون، الأخبار الأمنية).',
    labelEn: 'Open-source company/org intelligence dossier',
    promptEn:
      'Combine live Google search with domain tools to compile an OSINT organizational dossier (domains, TLS assets, tech stack, vendors, security advisories).',
    toolsHint: 'web_search · dns_intel · surface_fingerprint',
    keywords: ['شركة', 'منظمة', 'ملف', 'تقرير', 'company', 'org', 'dossier', 'مؤسسة'],
  },

  // === DORKS & ADVANCED SEARCH ===
  {
    id: 'dork_google_exposed',
    category: 'dorks',
    labelAr: 'بناء استعلامات Google Dorks لكشف الملفات الحساسة',
    promptAr:
      'أنشئ حزمة استعلامات Google Dorks احترافية ومصنفة لاكتشاف الملفات المكشوفة (.env, .sql, .bak) ولوحات الإدارة ومخازن السحابة S3 لنطاق مستهدف مع شرح استخدام كل استعلام دفاعياً.',
    labelEn: 'Craft Google Dorks for exposed files & buckets',
    promptEn:
      'Generate a categorized Google Dork pack for defensive exposure auditing (configs, backups, admin portals, S3/GCS buckets) with safe usage guidance.',
    toolsHint: 'google dorks',
    keywords: ['dork', 'dorks', 'دورك', 'جوجل', 'google', 'ملفات', 'مكشوفة', 's3', 'env'],
  },
  {
    id: 'dork_shodan_censys',
    category: 'dorks',
    labelAr: 'استعلامات Shodan و Censys لتتبع البصمات والخوادم',
    promptAr:
      'قدّم مرجعاً عملياً لأقوى فلاتر Shodan و Censys للربط عبر http.favicon.hash و ssl.cert.subject و http.html و ASN لكشف الخوادم المخفية خلف CDN.',
    labelEn: 'Shodan & Censys origin-IP pivot queries',
    promptEn:
      'Provide an actionable reference of Shodan and Censys pivot queries (http.favicon.hash, ssl.cert, http.html, ASN) to uncover origin infrastructure behind CDNs.',
    toolsHint: 'shodan · censys',
    keywords: ['shodan', 'censys', 'شودان', 'favicon', 'cdn', 'origin', 'خوادم', 'فلاتر'],
  },
  {
    id: 'dork_github_leaks',
    category: 'dorks',
    labelAr: 'البحث عن التسريبات والمفاتيح البرمجية في GitHub',
    promptAr:
      'أنشئ قائمة استعلامات بحث متقدمة لـ GitHub Code Search و Gists لاكتشاف المفاتيح المسربة (API Keys, Tokens, .env) المرتبطة بنطاق مؤسسة معين وخطوات الاستجابة الفورية.',
    labelEn: 'GitHub secret & credential leak hunting',
    promptEn:
      'Build advanced GitHub Code Search and Gist queries to audit accidental secret/API-key exposure for an organization domain, plus immediate revocation steps.',
    toolsHint: 'github dorks',
    keywords: ['github', 'تسريب', 'مفاتيح', 'secrets', 'tokens', 'api', 'leak', 'كود'],
  },

  // === INFRASTRUCTURE, ASN, BGP & CODE REPO OSINT ===
  {
    id: 'infra_asn_bgp_13335',
    category: 'infra',
    labelAr: 'تحليل شبكة ذاتية ASN و BGP Prefixes والأقران (AS13335)',
    promptAr:
      'استخدم أداة asn_bgp_intel لفحص النظام المستقل AS13335 (Cloudflare) واستخراج نطاقات IPv4/IPv6 المعلنة عبر BGP والأقران Upstreams/Peers وتقييم البنية التحتية.',
    labelEn: 'ASN & BGP routing topology audit (AS13335)',
    promptEn:
      'Use asn_bgp_intel to inspect AS13335, listing announced IPv4/IPv6 BGP prefixes, peer/upstream relationships, and RIR registration metadata.',
    toolsHint: 'asn_bgp_intel',
    keywords: ['asn', 'bgp', 'prefixes', 'cidr', 'peers', 'توجيه', 'شبكة', 'as13335'],
  },
  {
    id: 'infra_reverse_san_pivot',
    category: 'infra',
    labelAr: 'تحليل البنية الشقيقة عبر TLS SAN و DNS العكسي',
    promptAr:
      'استخدم أداة whois_reverse_pivot لفحص النطاق cloudflare.com واكتشاف النطاقات الشقيقة عبر أسماء SAN في شهادة TLS وسجلات PTR المشتركة ونطاقات الشبكة.',
    labelEn: 'Reverse TLS SAN & shared IP sibling pivot',
    promptEn:
      'Use whois_reverse_pivot on cloudflare.com to uncover sibling domains sharing TLS SAN certificates, PTR hostnames, and colocated IP infrastructure.',
    toolsHint: 'whois_reverse_pivot',
    keywords: ['pivot', 'san', 'reverse', 'شقيق', 'نطاقات', 'tls', 'ptr', 'ربط'],
  },
  {
    id: 'infra_github_repo_osint',
    category: 'infra',
    labelAr: 'استخبارات مستودع ومطور GitHub وكشف بريد الـ Commits',
    promptAr:
      'استخدم أداة code_repo_osint لفحص المستودع torvalds/linux (أو أي حساب/مستودع GitHub) واستخراج بيانات المالك وبريد الـ Commits العام وآخر التحديثات.',
    labelEn: 'GitHub repo & developer OSINT + commit email pivot',
    promptEn:
      'Use code_repo_osint to profile GitHub repository torvalds/linux, extracting owner metadata, commit author emails, forks/stars, and recent activity.',
    toolsHint: 'code_repo_osint',
    keywords: ['github', 'repo', 'commit', 'developer', 'مطور', 'مستودع', 'بريد', 'كود'],
  },
  {
    id: 'infra_security_headers_deep',
    category: 'web',
    labelAr: 'تدقيق الترويسات الأمنية و TLS و WAF (تقييم A+ إلى F)',
    promptAr:
      'استخدم أداة security_headers_audit لفحص الموقع https://github.com وتقييم ترويسات HSTS/CSP/XFO وملفات الكوكيز وجودة TLS مع خطة إصلاح.',
    labelEn: 'Deep HTTP security headers & TLS posture audit',
    promptEn:
      'Use security_headers_audit on https://github.com to grade HSTS/CSP/XFO headers, cookie flags, WAF/CDN detection, and TLS posture from A+ to F.',
    toolsHint: 'security_headers_audit',
    keywords: ['headers', 'hsts', 'csp', 'waf', 'ترويسات', 'أمان', 'تقييم', 'tls'],
  },

  // === THREAT FEEDS, MALWARE HASHES & 360 AUTO-PIVOT ===
  {
    id: 'threat_feed_multi_ioc',
    category: 'threats',
    labelAr: 'فحص مؤشر في ThreatFox و Feodo C2 و Tor Exit Lists',
    promptAr:
      'استخدم أداة threat_feed_ioc لفحص المؤشر 185.220.101.42 عبر قواعد بيانات ThreatFox و Abuse.ch Feodo Tracker و Tor Project لتحديد علاقته بشبكات البوتنت أو عقد الخروج.',
    labelEn: 'Verify IOC in ThreatFox, Feodo C2 & Tor Exit feeds',
    promptEn:
      'Use threat_feed_ioc to check 185.220.101.42 against ThreatFox, Abuse.ch Feodo Tracker, and live Tor exit node feeds.',
    toolsHint: 'threat_feed_ioc',
    keywords: ['threatfox', 'feodo', 'tor', 'botnet', 'c2', 'مؤشر', 'بوتنت', 'سمعة'],
  },
  {
    id: 'threat_hash_malware_lookup',
    category: 'threats',
    labelAr: 'فحص بصمة ملف (MD5/SHA256) في MalwareBazaar و CIRCL NSRL',
    promptAr:
      'استخدم أداة hash_malware_lookup لفحص البصمة 44d88612fea8a8f36de82e1278abb02f وتحديد هل هي برمجية خبيثة معروفة أم ملف نظام نظيف عبر قواعد MalwareBazaar و ThreatFox و CIRCL.',
    labelEn: 'Lookup file hash in MalwareBazaar, ThreatFox & CIRCL',
    promptEn:
      'Use hash_malware_lookup on 44d88612fea8a8f36de82e1278abb02f to correlate against MalwareBazaar, ThreatFox, Team Cymru MHR, and CIRCL Haslookup.',
    toolsHint: 'hash_malware_lookup',
    keywords: ['hash', 'sha256', 'md5', 'malware', 'malwarebazaar', 'nsrl', 'بصمة', 'فيروس'],
  },
  {
    id: 'threat_auto_360_domain',
    category: 'recon',
    labelAr: 'تحقيق تلقائي 360° (تشغيل 5+ محركات معاً)',
    promptAr:
      'استخدم أداة auto_investigate لتنفيذ تحقيق استخباري موحد 360° للنطاق github.com مع استخراج درجة المخاطر والكيانات للرسم الشبكي.',
    labelEn: 'Run unified 360° auto_investigate pipeline',
    promptEn:
      'Use auto_investigate on github.com to correlate multiple live OSINT engines, risk scoring, and entity graphs automatically.',
    toolsHint: 'auto_investigate',
    keywords: ['360', 'شامل', 'تلقائي', 'auto', 'مخاطر', 'تحقيق', 'ربط'],
  },
  {
    id: 'live_command_pulse_feed',
    category: 'live',
    labelAr: 'رادار التهديدات اللحظي (CISA KEV + NVD + Feodo + السحابة)',
    promptAr:
      'استخدم أداة live_threat_pulse لسحب أحدث تغذيات CISA KEV و NVD CVEs و Feodo Botnet C2s وحالة مزودي السحابة في هذه اللحظة ثم قدّم تقييماً تنفيذياً.',
    labelEn: 'Pull live CISA KEV, NVD, Feodo C2 & Cloud Pulse feed',
    promptEn:
      'Use live_threat_pulse to fetch current CISA KEV additions, newest NVD CVEs, active Feodo C2s, and cloud outage statuses, then brief key risks.',
    toolsHint: 'live_threat_pulse',
    keywords: ['pulse', 'رادار', 'kev', 'feodo', 'nvd', 'اللحظة', 'مباشر', 'سحابة'],
  },

  // === IDENTITY RECON (LIVE 25+ PLATFORMS) ===
  {
    id: 'identity_username_live_recon',
    category: 'identity',
    labelAr: 'تحري اسم مستخدم حيّاً عبر 25+ منصة تقنية واجتماعية',
    promptAr:
      'استخدم أداة username_recon لفحص وجود المعرّف torvalds عبر المنصات التقنية والاجتماعية مع رصد الثقة وبيانات التعريف، ثم لخّص البصمة الرقمية.',
    labelEn: 'Live cross-platform handle recon (25+ sites)',
    promptEn:
      'Use username_recon to verify active registrations and profile metadata for handle torvalds across 25+ technical and social platforms.',
    toolsHint: 'username_recon',
    keywords: ['username', 'recon', 'حسابات', 'منصات', 'معرف', 'هوية', 'فحص حي'],
  },

  // === FILES, MEDIA, PACKETS & ARCHIVE FORENSICS ===
  {
    id: 'files_upload_forensics_triage',
    category: 'files',
    labelAr: 'تحليل جنائي شامل لأي ملف أو صورة أو حزمة مرفوعة',
    promptAr:
      'افحص المرفق الذي قمت برفعه باستخدام inspect_uploaded_artifact: استخرج نوع الملف الحقيقي (Magic Bytes) والهاشات ودرجة العشوائية (Entropy) ومؤشرات الاختراق (IOCs) والأسرار المكشوفة وافحص أي هاش أو عنوان مشبوه بالأدوات المناسبة.',
    labelEn: 'Full forensic triage of uploaded files/artifacts',
    promptEn:
      'Inspect my uploaded artifact using inspect_uploaded_artifact: report magic bytes, hashes, Shannon entropy, embedded IOCs/secrets, and follow up on suspicious hashes or endpoints.',
    toolsHint: 'inspect_uploaded_artifact · hash_malware_lookup',
    keywords: ['ملف', 'مرفق', 'تحليل جنائي', 'entropy', 'magic', 'upload', 'artifact', 'فحص ملف'],
  },
  {
    id: 'files_pcap_har_network',
    category: 'files',
    labelAr: 'تحليل حزم الشبكة (PCAP/PCAPNG) وسجلات المتصفح (HAR)',
    promptAr:
      'ارفع ملف .pcap أو .pcapng أو .har عبر زر المرفقات أسفل الشريط، ثم نفّذ inspect_uploaded_artifact لاستخراج عناوين IPs والـ HTTP Hosts و Endpoints والكوكيز الحساسة، ثم افحص الخوادم المستخرجة عبر ip_intel و threat_feed_ioc.',
    labelEn: 'Network packet capture (PCAP/HAR) forensic analysis',
    promptEn:
      'Analyze an uploaded .pcap, .pcapng, or .har capture with inspect_uploaded_artifact to extract endpoints, HTTP hosts, tokens/cookies, and correlate external IPs via ip_intel & threat_feed_ioc.',
    toolsHint: 'inspect_uploaded_artifact · ip_intel · threat_feed_ioc',
    keywords: ['pcap', 'pcapng', 'har', 'wireshark', 'حزم', 'شبكة', 'ترافيك', 'packets'],
  },
  {
    id: 'files_image_video_geoint',
    category: 'files',
    labelAr: 'استخراج EXIF و GPS والتحليل البصري للصور والفيديو',
    promptAr:
      'بعد رفع الصورة أو الفيديو عبر زر الإرفاق، استدعِ inspect_uploaded_artifact لاستخراج بيانات EXIF وإحداثيات GPS ونوع الكاميرا والبرمجيات المعدِّلة، مع دمج التحليل البصري المباشر (GEOINT) لتحديد المعالم والزمان.',
    labelEn: 'Image/Video EXIF, GPS & visual GEOINT analysis',
    promptEn:
      'Inspect the attached image or video using inspect_uploaded_artifact for EXIF/GPS metadata, camera/software artifacts, and combine with visual GEOINT inspection.',
    toolsHint: 'inspect_uploaded_artifact · multimodal vision',
    keywords: ['exif', 'gps', 'صورة', 'فيديو', 'كاميرا', 'geoint', 'ميتاداتا', 'إحداثيات'],
  },
  {
    id: 'files_eml_zip_malware_triage',
    category: 'files',
    labelAr: 'فرز رسائل .eml المشبوهة والأرشيفات المضغوطة والملفات التنفيذية',
    promptAr:
      'ارفع ملف .eml أو .zip أو ملفاً تنفيذياً/APK، ثم استخدم inspect_uploaded_artifact مع hash_malware_lookup و ioc_extract لفحص قفزات الترويسة والمرفقات الخطرة وسلاسل النصوص والروابط المضمّنة.',
    labelEn: 'EML phishing, ZIP archive & binary static triage',
    promptEn:
      'Analyze attached .eml email, .zip archive, or binary/APK via inspect_uploaded_artifact, hash_malware_lookup, and ioc_extract for spoofed hops, suspicious entries, and strings.',
    toolsHint: 'inspect_uploaded_artifact · hash_malware_lookup · ioc_extract',
    keywords: ['eml', 'zip', 'apk', 'exe', 'elf', 'بريد', 'أرشيف', 'ملف تنفيذي'],
  },
  {
    id: 'files_grep_workspace_search',
    category: 'files',
    labelAr: 'بحث Grep متقدم داخل ملفات المشروع أو المرفقات',
    promptAr:
      'استخدم أداة grep_search للبحث عن الأنماط أو الدوال أو مؤشرات IOC داخل مجلد src، واستخدم find_files لاستعراض بنية الملفات الموجودة.',
    labelEn: 'Advanced Grep & Find search across workspace files',
    promptEn:
      'Use grep_search to search patterns/functions inside src and find_files to map workspace structure.',
    toolsHint: 'grep_search · find_files',
    keywords: ['grep', 'find', 'search', 'بحث', 'ملفات', 'أنماط', 'regex', 'run_command'],
  },
  {
    id: 'files_cli_tools_inventory',
    category: 'files',
    labelAr: 'جرد وتشغيل كل أدوات run_command المتاحة (grep, strings, sha256sum...)',
    promptAr:
      'استدعِ أداة cli_available_tools لعرض جميع أدوات run_command المثبتة والمتاحة الآن على النظام (بدءاً من grep و find و strings و sha256sum و curl و ss و git)، ثم شغّل فحصاً سريعاً بـ run_command.',
    labelEn: 'Discover & run all available CLI tools (grep, strings, sha256sum)',
    promptEn:
      'Call cli_available_tools to list every installed read-only run_command utility (grep, find, strings, sha256sum, curl, ss, git), then run a live check with run_command.',
    toolsHint: 'cli_available_tools · run_command',
    keywords: ['cli', 'run_command', 'grep', 'strings', 'sha256sum', 'أدوات', 'أوامر', 'طرفية'],
  },
  {
    id: 'net_run_command_system_net',
    category: 'network',
    labelAr: 'فحص الشبكة والنظام عبر run_command (ss, ps, df, curl, whois)',
    promptAr:
      'استخدم run_command لتشغيل فحص سريع للمنافذ والعمليات والقرص وبيانات DNS/WHOIS عبر الأدوات المتاحة (مثل ss و uname و uptime و whois).',
    labelEn: 'Inspect live sockets, system & WHOIS via run_command',
    promptEn:
      'Use run_command to run live socket, system, and WHOIS diagnostics with installed CLI binaries (ss, uname, uptime, whois).',
    toolsHint: 'run_command · ss · whois',
    keywords: ['ss', 'ps', 'df', 'whois', 'curl', 'run_command', 'منافذ', 'شبكة', 'نظام'],
  },

  // === POWER OSINT LAB ENGINES ===
  {
    id: 'power_js_endpoint_miner',
    category: 'web',
    labelAr: 'تنقيب حزم JS ومسارات API و Source Maps والأسرار المكشوفة',
    promptAr:
      'استخدم أداة js_endpoint_miner لفحص https://github.com واستخراج مسارات API و GraphQL وأصول التخزين السحابي (S3/Firebase) وخرائط .js.map وأي مفاتيح أو توكنات مكشوفة.',
    labelEn: 'Mine JS bundles for APIs, cloud buckets & secrets',
    promptEn:
      'Use js_endpoint_miner on https://github.com to extract hidden API/GraphQL routes, S3/Firebase cloud assets, exposed .js.map source maps, and potential client-side secrets.',
    toolsHint: 'js_endpoint_miner',
    keywords: ['js', 'api', 'graphql', 'secrets', 'sourcemap', 's3', 'firebase', 'تنقيب', 'أسرار'],
  },
  {
    id: 'power_cloud_tenant_spf_takeover',
    category: 'recon',
    labelAr: 'كشف مستأجر Microsoft 365 وتدقيق SPF والاستحواذ على النطاقات',
    promptAr:
      'استخدم أداة cloud_tenant_recon لفحص النطاق microsoft.com واستخراج معرف مستأجر Entra/M365، إثباتات SaaS، عدّ استعلامات SPF حسب RFC 7208، وفحص الاستحواذ على النطاقات الفرعية (Dangling CNAME).',
    labelEn: 'Audit M365 Tenant, SPF tree & Subdomain Takeover',
    promptEn:
      'Use cloud_tenant_recon on microsoft.com to discover Entra/M365 Tenant ID, SaaS TXT verifications, recursive RFC 7208 SPF lookup counts, and dangling CNAME takeover risks.',
    toolsHint: 'cloud_tenant_recon',
    keywords: ['m365', 'tenant', 'entra', 'spf', 'takeover', 'cname', 'saas', 'سحابة', 'استحواذ'],
  },
  {
    id: 'power_origin_ip_hunter',
    category: 'network',
    labelAr: 'صيد عنوان الخادم الأصلي خلف Cloudflare و WAF/CDN',
    promptAr:
      'استخدم أداة origin_ip_hunter لفحص النطاق المستهدف والبحث عن عناوين IP المرشحة للخادم الأصلي عبر سجلات SPF و MX والنطاقات المباشرة ومقارنة عناوين الصفحات.',
    labelEn: 'Hunt origin server IPs behind CDN & WAF',
    promptEn:
      'Use origin_ip_hunter on a target domain to uncover candidate origin server IPs via SPF ip4 ranges, MX hosts, and direct subdomains with HTTP title correlation.',
    toolsHint: 'origin_ip_hunter',
    keywords: ['origin', 'cdn', 'cloudflare', 'waf', 'bypass', 'ip', 'خادم أصلي', 'صيد'],
  },
  {
    id: 'power_package_supply_chain',
    category: 'threats',
    labelAr: 'تدقيق سلسلة التوريد وثغرات OSV لحزم npm و PyPI',
    promptAr:
      'استخدم أداة package_supply_chain لفحص الحزمة npm:lodash@4.17.20 أو لصق ملف package.json / requirements.txt لكشف ثغرات OSV.dev وسكربتات التثبيت الخطرة (postinstall).',
    labelEn: 'Audit npm/PyPI supply chain & OSV.dev CVEs',
    promptEn:
      'Use package_supply_chain to audit npm:lodash@4.17.20 (or pasted package.json / requirements.txt) against OSV.dev advisories, deprecation flags, and install lifecycle scripts.',
    toolsHint: 'package_supply_chain · OSV.dev',
    keywords: ['npm', 'pypi', 'package', 'supply chain', 'osv', 'postinstall', 'حزم', 'سلسلة التوريد'],
  },
  {
    id: 'power_entity_public_dossier',
    category: 'identity',
    labelAr: 'تجميع ملف استخباري مفتوح لكيان أو شركة (Wiki + GitHub + HN)',
    promptAr:
      'استخدم أداة entity_public_dossier لتجميع ملف استخباري شامل حول Cloudflare (ملخص Wikipedia، منظمة ومستودعات GitHub، إشارات Hacker News، وبيانات RDAP).',
    labelEn: 'Build open-source entity dossier (Wiki + GitHub + HN)',
    promptEn:
      'Use entity_public_dossier for Cloudflare to aggregate live Wikipedia background, GitHub org/repo metrics, Hacker News discussions, and RDAP ownership.',
    toolsHint: 'entity_public_dossier',
    keywords: ['dossier', 'entity', 'wikipedia', 'github', 'hackernews', 'شركة', 'منظمة', 'ملف'],
  },
  {
    id: 'exp_exposed_env_audit',
    category: 'web',
    labelAr: 'كشف الملفات الحساسة ولوحات الإدارة (.env / .git / Swagger / wp-json)',
    promptAr:
      'استخدم أداة exposed_env_audit لفحص https://example.com والتحقق من وجود ملفات .env أو مستودعات .git أو مواصفات OpenAPI/Swagger أو نقاط Actuator/GraphQL مكشوفة.',
    labelEn: 'Probe sensitive paths & configs (.env, .git, Swagger, wp-json)',
    promptEn:
      'Use exposed_env_audit on https://example.com to verify whether .env, .git/HEAD, OpenAPI/Swagger specs, GraphQL, or Actuator endpoints are exposed.',
    toolsHint: 'exposed_env_audit',
    keywords: ['env', 'git', 'swagger', 'openapi', 'actuator', 'wp-json', 'ملفات حساسة', 'مكشوف'],
  },
  {
    id: 'exp_cert_transparency_timeline',
    category: 'recon',
    labelAr: 'الخط الزمني لشهادات CT ورصد النطاقات الفرعية الحساسة (staging/vpn)',
    promptAr:
      'استخدم أداة cert_transparency_timeline لفحص github.com واستخراج الخط الزمني لإصدار الشهادات وجهات الإصدار CAs ورصد أي نطاقات فرعية حساسة (staging/admin/vpn/dev).',
    labelEn: 'Certificate Transparency timeline & sensitive subdomain recon',
    promptEn:
      'Use cert_transparency_timeline on github.com to map historical cert issuance, CAs, wildcard certs, and sensitive staging/admin/vpn subdomains.',
    toolsHint: 'cert_transparency_timeline',
    keywords: ['ct', 'crt.sh', 'cert', 'شهادات', 'نطاقات فرعية', 'staging', 'admin', 'vpn'],
  },
  {
    id: 'exp_email_auth_deep_audit',
    category: 'email',
    labelAr: 'تدقيق عميق لأمان البريد: DKIM و MTA-STS و BIMI و CAA و DNSSEC',
    promptAr:
      'استخدم أداة email_auth_deep_audit لفحص النطاق google.com وتقييم SPF و DMARC وفحص 12 محدد DKIM وملف سياسة MTA-STS وسجلات BIMI و CAA وتوقيع DNSSEC.',
    labelEn: 'Deep email auth audit (DKIM, MTA-STS, BIMI, CAA & DNSSEC)',
    promptEn:
      'Use email_auth_deep_audit on google.com to score SPF, DMARC, 12 DKIM selectors, MTA-STS policy enforcement, TLS-RPT, BIMI, CAA, and DNSSEC.',
    toolsHint: 'email_auth_deep_audit',
    keywords: ['dkim', 'mta-sts', 'bimi', 'caa', 'dnssec', 'tls-rpt', 'بريد', 'تشفير'],
  },
  {
    id: 'exp_bgp_peering_network_map',
    category: 'infra',
    labelAr: 'خريطة الشبكة ونقاط التبادل IXPs عبر BGP و PeeringDB',
    promptAr:
      'استخدم أداة bgp_peering_network_map لتحليل الشبكة AS13335 (Cloudflare) وعرض السوابق المعلنة IPv4/IPv6 والأقران ومعلومات PeeringDB ونقاط التبادل IXPs.',
    labelEn: 'Map BGP topology, PeeringDB profile & IXPs for an ASN',
    promptEn:
      'Use bgp_peering_network_map on AS13335 to inspect announced IPv4/IPv6 prefixes, BGP neighbors, abuse contacts, PeeringDB policy, and connected IXPs.',
    toolsHint: 'bgp_peering_network_map',
    keywords: ['bgp', 'peeringdb', 'ixp', 'asn', 'أقران', 'شبكة', 'تبادل'],
  },
  {
    id: 'exp_blockchain_tx_explorer',
    category: 'crypto',
    labelAr: 'فحص معاملات Bitcoin/Ethereum الحية وحل أسماء ENS (.eth)',
    promptAr:
      'استخدم أداة blockchain_tx_explorer لفحص الاسم vitalik.eth أو تمرير معرف معاملة BTC/ETH لاستخراج المدخلات والمخرجات والرسوم والحالة الحية.',
    labelEn: 'Inspect live BTC/ETH transactions or resolve ENS (.eth) profiles',
    promptEn:
      'Use blockchain_tx_explorer on vitalik.eth (or a 64-hex BTC/ETH transaction hash) to inspect on-chain inputs, outputs, fees, status, and ENS balance.',
    toolsHint: 'blockchain_tx_explorer',
    keywords: ['tx', 'txid', 'ens', '.eth', 'معاملة', 'تحويل', 'بلوكتشين', 'mempool'],
  },
];

// Clean defanged IOCs like 1[.]1[.]1[.]1 or hxxps://example[.]com or user[@]domain[.]com
function refangSnippet(text: string): string {
  return text
    .replace(/hxxps?:\/\//gi, (m) => (m.toLowerCase().startsWith('hxxps') ? 'https://' : 'http://'))
    .replace(/\[\.\]/g, '.')
    .replace(/\(\.\)/g, '.')
    .replace(/\[@\]/g, '@')
    .replace(/\(@\)/g, '@');
}

export function detectInputIntents(rawInput: string): InputIntentAnalysis {
  const trimmed = rawInput.trim();
  if (!trimmed || trimmed.length < 2) {
    return { detectedTypesAr: [], detectedTypesEn: [], actions: [] };
  }

  const refanged = refangSnippet(trimmed);
  const lower = trimmed.toLowerCase();

  const detectedTypesAr: string[] = [];
  const detectedTypesEn: string[] = [];
  const actions: DetectedIntentAction[] = [];
  const seenActionIds = new Set<string>();

  const pushAction = (a: DetectedIntentAction) => {
    if (!seenActionIds.has(a.id)) {
      seenActionIds.add(a.id);
      actions.push(a);
    }
  };

  // 1. Extract concrete patterns
  const cveMatches = Array.from(new Set(refanged.match(/\bCVE-\d{4}-\d{4,7}\b/gi) || [])).map((c) =>
    c.toUpperCase()
  );
  const emailMatches = Array.from(
    new Set(refanged.match(/\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g) || [])
  );
  const urlMatches = Array.from(
    new Set(refanged.match(/https?:\/\/[^\s"'<>()]+/gi) || [])
  );
  const ipMatches = Array.from(
    new Set(
      (refanged.match(/\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g) || [])
    )
  );
  const ethMatches = Array.from(new Set(refanged.match(/\b0x[a-fA-F0-9]{40}\b/g) || []));
  const btcMatches = Array.from(
    new Set(
      (refanged.match(/\b(?:bc1[ac-hj-np-z02-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/g) || [])
    )
  );
  const jwtMatches = refanged.match(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b/g) || [];
  const hashMatches =
    refanged.match(/\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b/g)?.filter(
      (h) => !ethMatches.some((e) => e.slice(2).toLowerCase() === h.toLowerCase())
    ) || [];
  const handleMatches = Array.from(new Set(trimmed.match(/(?:^|\s)@([a-zA-Z0-9._-]{3,32})\b/g) || [])).map((h) =>
    h.trim()
  );
  const asnMatches = Array.from(new Set(refanged.match(/\bAS\d{2,10}\b/gi) || [])).map((a) =>
    a.toUpperCase()
  );
  const githubRepoMatches = Array.from(
    new Set(refanged.match(/github\.com\/([a-zA-Z0-9._-]+(?:\/[a-zA-Z0-9._-]+)?)/gi) || [])
  );
  const hasRawHeaders =
    /(?:^|\n)(?:Received:|Authentication-Results:|DKIM-Signature:|Return-Path:|Delivered-To:)/i.test(trimmed);

  // Extract standalone domain (excluding emails and IPs)
  const strippedForDomain = refanged
    .replace(/https?:\/\/[^\s"'<>()]+/gi, ' ')
    .replace(/\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g, ' ');
  const domainCandidates = Array.from(
    new Set(
      (
        strippedForDomain.match(
          /\b(?:xn--[a-z0-9-]+|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:xn--[a-z0-9-]+|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*\.(?:com|net|org|io|ai|dev|app|co|gov|edu|mil|xyz|info|biz|me|tv|cloud|tech|online|site|store|top|pro|uk|de|fr|sa|ae|eg|ma|dz|tn|jo|kw|qa|om|bh|jp|cn|ru|br|ca|au|nl|se|ch|eu)\b/gi
        ) || []
      ).map((d) => d.toLowerCase())
    )
  );
  // Also extract host from first URL if no standalone domain found
  let primaryDomain = domainCandidates[0] || '';
  if (!primaryDomain && urlMatches[0]) {
    try {
      primaryDomain = new URL(urlMatches[0]).hostname.toLowerCase();
    } catch {}
  }

  let entityFamilies = 0;

  // --- CVE PATTERN ---
  if (cveMatches.length > 0) {
    entityFamilies++;
    const cve = cveMatches[0];
    detectedTypesAr.push(`ثغرة (${cve})`);
    detectedTypesEn.push(`CVE (${cve})`);
    pushAction({
      id: `cve_correlate_${cve}`,
      badgeAr: 'CVE/KEV',
      badgeEn: 'CVE/KEV',
      labelAr: `ربط ${cve} مع CVSS و EPSS و CISA KEV`,
      labelEn: `Correlate ${cve} (CVSS · EPSS · KEV)`,
      promptAr: `استخدم أداة cve_intel لتحليل الثغرة ${cve} وتحديد درجة CVSS واحتمالية الاستغلال EPSS وحالتها في CISA KEV وهجمات الفدية مع خطوات الترقيع.`,
      promptEn: `Use cve_intel to inspect ${cve} for CVSS, FIRST EPSS probability, CISA KEV exploitation/ransomware status, and remediation.`,
    });
    pushAction({
      id: `cve_poc_${cve}`,
      badgeAr: 'بحث حي',
      badgeEn: 'Live Intel',
      labelAr: `بحث حي عن استغلالات PoC وتنبيهات ${cve}`,
      labelEn: `Search live PoCs & advisories for ${cve}`,
      promptAr: `ابحث حياً عبر web_search عن أحدث التنبيهات الأمنية واستغلالات PoC والتحليلات المرتبطة بالثغرة ${cve} مع المصادر.`,
      promptEn: `Use web_search to find the latest security advisories, PoC analyses, and mitigation guidance for ${cve}.`,
    });
  }

  // --- EMAIL PATTERN ---
  if (emailMatches.length > 0) {
    entityFamilies++;
    const em = emailMatches[0];
    const emDomain = em.split('@')[1];
    detectedTypesAr.push(`بريد (${em})`);
    detectedTypesEn.push(`Email (${em})`);
    pushAction({
      id: `email_osint_${em}`,
      badgeAr: 'بريد OSINT',
      badgeEn: 'Email OSINT',
      labelAr: `تحري البريد ${em} (DMARC + Gravatar + موثوقية)`,
      labelEn: `Investigate ${em} (DMARC · Gravatar · Trust)`,
      promptAr: `استخدم أداة email_osint لفحص البريد ${em} وتحديد المزود وهل هو مؤقت وسياسات SPF/DMARC وملف Gravatar وعمر النطاق ${emDomain}.`,
      promptEn: `Use email_osint to inspect ${em} for provider, disposable status, SPF/DMARC, Gravatar profile, and domain age of ${emDomain}.`,
    });
    pushAction({
      id: `email_leaks_${em}`,
      badgeAr: 'بحث تسريبات',
      badgeEn: 'Footprint',
      labelAr: `البحث الحي عن البصمة العامة لـ ${em}`,
      labelEn: `Search public footprint for ${em}`,
      promptAr: `استخدم web_search للبحث عن الظهور العام والملفات المرتبطة بالبريد ${em} مع فحص نطاقه ${emDomain} عبر dns_intel.`,
      promptEn: `Use web_search to check public appearances of ${em} and inspect ${emDomain} via dns_intel.`,
    });
  }

  // --- IP ADDRESS PATTERN ---
  if (ipMatches.length > 0) {
    entityFamilies++;
    const ip = ipMatches[0];
    detectedTypesAr.push(`IP (${ip})`);
    detectedTypesEn.push(`IP (${ip})`);
    pushAction({
      id: `ip_full_${ip}`,
      badgeAr: 'IP Intel',
      badgeEn: 'IP Intel',
      labelAr: `فحص ${ip} (ASN + GeoIP + DNSBL + RDAP)`,
      labelEn: `Inspect ${ip} (ASN · GeoIP · DNSBL · RDAP)`,
      promptAr: `استخدم أداة ip_intel و rdap_lookup لفحص العنوان ${ip} بالكامل: الموقع الجغرافي، ASN، سجل PTR، حالة Proxy/VPN/Tor، والقوائم السوداء DNSBL.`,
      promptEn: `Use ip_intel and rdap_lookup to thoroughly inspect ${ip}: GeoIP, ASN, PTR, Proxy/VPN/Tor flags, RDAP owner, and DNSBL blacklists.`,
    });
    pushAction({
      id: `ip_threat_${ip}`,
      badgeAr: 'ThreatFox/Tor',
      badgeEn: 'Threat Feeds',
      labelAr: `فحص ${ip} في ThreatFox و Feodo C2 و Tor`,
      labelEn: `Check ${ip} in ThreatFox, Feodo C2 & Tor`,
      promptAr: `استخدم threat_feed_ioc و asn_bgp_intel لفحص العنوان ${ip} عبر قواعد التهديدات الحيّة (ThreatFox / Feodo C2 / Tor Exit) ومعرفة الشبكة المستقلة BGP/ASN.`,
      promptEn: `Use threat_feed_ioc and asn_bgp_intel to check ${ip} against live threat feeds (ThreatFox, Feodo C2, Tor) and BGP/ASN routing ownership.`,
    });
  }

  // --- ASN / BGP PATTERN ---
  if (asnMatches.length > 0) {
    entityFamilies++;
    const asn = asnMatches[0];
    detectedTypesAr.push(`شبكة (${asn})`);
    detectedTypesEn.push(`ASN (${asn})`);
    pushAction({
      id: `asn_bgp_${asn}`,
      badgeAr: 'ASN & BGP',
      badgeEn: 'ASN & BGP',
      labelAr: `تحليل نطاقات IPv4/IPv6 والأقران للنظام ${asn}`,
      labelEn: `Inspect BGP prefixes & peers for ${asn}`,
      promptAr: `استخدم أداة asn_bgp_intel لتحليل ${asn}: استخرج جميع نطاقات IPv4/IPv6 المعلنة عبر BGP والأقران (Upstreams/Peers) وبيانات التسجيل RIR.`,
      promptEn: `Use asn_bgp_intel on ${asn} to list announced IPv4/IPv6 BGP prefixes, peer/upstream topology, and RIR metadata.`,
    });
  }

  // --- GITHUB REPO / PROFILE PATTERN ---
  if (githubRepoMatches.length > 0) {
    entityFamilies++;
    const ghTarget = githubRepoMatches[0].replace(/^github\.com\//i, '');
    detectedTypesAr.push(`GitHub (${ghTarget})`);
    detectedTypesEn.push(`GitHub (${ghTarget})`);
    pushAction({
      id: `gh_osint_${ghTarget}`,
      badgeAr: 'GitHub OSINT',
      badgeEn: 'Repo OSINT',
      labelAr: `فحص مستودع/حساب GitHub (${ghTarget}) وبريد Commits`,
      labelEn: `Profile GitHub (${ghTarget}) & commit emails`,
      promptAr: `استخدم أداة code_repo_osint لفحص github.com/${ghTarget} واستخراج بيانات المالك وبريد المبرمجين في الـ Commits وأحدث المستودعات والنشاط.`,
      promptEn: `Use code_repo_osint on github.com/${ghTarget} to inspect owner profile, commit author emails, and repository activity.`,
    });
  }

  // --- CRYPTO WALLET / TX / ENS PATTERN ---
  const ethTxMatches = Array.from(new Set(refanged.match(/\b0x[a-fA-F0-9]{64}\b/g) || []));
  const ensMatches = Array.from(new Set(refanged.match(/\b[a-zA-Z0-9-]{2,60}\.eth\b/gi) || []));
  if (ethTxMatches.length > 0 || ensMatches.length > 0) {
    entityFamilies++;
    const txOrEns = ethTxMatches[0] || ensMatches[0];
    detectedTypesAr.push(ethTxMatches[0] ? 'معاملة ETH' : `نطاق ENS (${txOrEns})`);
    detectedTypesEn.push(ethTxMatches[0] ? 'ETH TX' : `ENS (${txOrEns})`);
    pushAction({
      id: `chain_tx_${txOrEns.slice(0, 18)}`,
      badgeAr: 'Blockchain TX/ENS',
      badgeEn: 'TX / ENS',
      labelAr: `فحص ${txOrEns.slice(0, 18)}... على السلسلة الحية`,
      labelEn: `Inspect ${txOrEns.slice(0, 18)}... live on-chain`,
      promptAr: `استخدم أداة blockchain_tx_explorer لفحص ${txOrEns} واستخراج تفاصيل المعاملة أو العنوان المرتبط والرصيد والرسوم على السلسلة.`,
      promptEn: `Use blockchain_tx_explorer to inspect ${txOrEns} for live on-chain transaction details, fees, or resolved ENS balance.`,
    });
  }
  if (btcMatches.length > 0 || ethMatches.length > 0) {
    entityFamilies++;
    const addr = btcMatches[0] || ethMatches[0];
    const net = btcMatches[0] ? 'BTC' : 'ETH';
    detectedTypesAr.push(`محفظة ${net}`);
    detectedTypesEn.push(`${net} Wallet`);
    pushAction({
      id: `crypto_trace_${addr}`,
      badgeAr: `${net} حي`,
      badgeEn: `${net} Live`,
      labelAr: `تحري المحفظة ${addr.slice(0, 14)}... على السلسلة`,
      labelEn: `Trace ${net} wallet ${addr.slice(0, 14)}... on-chain`,
      promptAr: `استخدم أداة crypto_intel لفحص المحفظة ${addr} على شبكة ${net} واستخراج الرصيد وعدد المعاملات وتفاصيل العقد/التحويلات الحديثة، ثم ابحث عبر web_search عن أي بلاغات احتيال مرتبطة بها.`,
      promptEn: `Use crypto_intel to inspect ${net} wallet ${addr} for live balance, tx count, contract status, and recent transfers, then check web_search for scam/abuse mentions.`,
    });
  }

  // --- URL PATTERN ---
  if (urlMatches.length > 0) {
    entityFamilies++;
    const u = urlMatches[0];
    detectedTypesAr.push('رابط URL');
    detectedTypesEn.push('URL');
    pushAction({
      id: `url_surface_${u}`,
      badgeAr: 'Shodan/سطح',
      badgeEn: 'Surface',
      labelAr: `بصمة Shodan Favicon و WAF وكوكيز الرابط`,
      labelEn: `Shodan Favicon hash, WAF & Cookie audit`,
      promptAr: `استخدم أداة surface_fingerprint لفحص الرابط ${u} وحساب بصمة Shodan Favicon (MurmurHash3) واستخراج معرفات الربط GA4/GTM وملفات الكوكيز و robots.txt.`,
      promptEn: `Use surface_fingerprint on ${u} to compute its Shodan Favicon MurmurHash3 hash, extract GA4/GTM pivot IDs, audit cookies, and inspect robots.txt.`,
    });
    pushAction({
      id: `url_js_miner_${u}`,
      badgeAr: 'تنقيب JS',
      badgeEn: 'JS Miner',
      labelAr: `استخراج API والأسرار و Source Maps من JS`,
      labelEn: `Mine JS bundles for APIs, buckets & secrets`,
      promptAr: `استخدم أداة js_endpoint_miner لفحص الرابط ${u} واستخراج مسارات API و GraphQL وملفات .js.map وأي مفاتيح أو أصول سحابية مكشوفة.`,
      promptEn: `Use js_endpoint_miner on ${u} to mine JS bundles for hidden APIs, GraphQL routes, exposed .js.map source maps, cloud buckets, and secret leaks.`,
    });
    pushAction({
      id: `url_exposed_probe_${u}`,
      badgeAr: 'مسارات حساسة',
      badgeEn: 'Exposed Audit',
      labelAr: `فحص الملفات المكشوفة (.env / .git / Swagger / wp-json)`,
      labelEn: `Probe exposed configs (.env, .git, Swagger, wp-json)`,
      promptAr: `استخدم أداة exposed_env_audit لفحص الرابط ${u} والكشف عن وجود ملفات إعداد حساسة (.env, .git/HEAD, swagger.json, actuator) مع تصفية صفحات 404 الزائفة.`,
      promptEn: `Use exposed_env_audit on ${u} to verify exposed configs (.env, .git/HEAD, swagger.json, wp-json, actuator) with soft-404 filtering.`,
    });
    pushAction({
      id: `url_fetch_${u}`,
      badgeAr: 'جلب وتحليل',
      badgeEn: 'Fetch & Read',
      labelAr: `جلب وقراءة الرابط وتحليل ترويسات الأمان`,
      labelEn: `Fetch, read & audit security headers`,
      promptAr: `استخدم fetch_web و read_resource لفحص الرابط ${u} وتحليل محتواه وترويسات الأمان وأي مؤشرات تصيّد أو تحويلات مشبوهة.`,
      promptEn: `Use fetch_web and read_resource to inspect ${u} for content, security headers, and phishing/redirect indicators.`,
    });
  }

  // --- DOMAIN PATTERN ---
  if (primaryDomain) {
    if (urlMatches.length === 0) entityFamilies++;
    detectedTypesAr.push(`نطاق (${primaryDomain})`);
    detectedTypesEn.push(`Domain (${primaryDomain})`);
    pushAction({
      id: `dom_full_${primaryDomain}`,
      badgeAr: 'تحقيق شامل',
      badgeEn: 'Full Recon',
      labelAr: `تحقيق OSINT شامل لـ ${primaryDomain} (DNS+SSL+RDAP)`,
      labelEn: `Full OSINT recon for ${primaryDomain}`,
      promptAr: `قم بتحقيق OSINT شامل للنطاق ${primaryDomain} باستخدام dns_intel و ssl_inspect و rdap_lookup وقدّم تقريراً أمنياً دقيقاً مع مراجعة ذاتية.`,
      promptEn: `Run a full OSINT recon on ${primaryDomain} using dns_intel, ssl_inspect, and rdap_lookup, then reflect and summarize.`,
    });
    pushAction({
      id: `dom_typo_${primaryDomain}`,
      badgeAr: 'انتحال',
      badgeEn: 'Typosquat',
      labelAr: `صيد النطاقات المنتحلة لـ ${primaryDomain}`,
      labelEn: `Hunt lookalikes for ${primaryDomain}`,
      promptAr: `استخدم typosquat_scan لفحص النطاقات المشابهة والمنتحلة حيّاً للنطاق ${primaryDomain} وتحديد النطاقات الحرجة الجاهزة للتصيد (A + MX).`,
      promptEn: `Use typosquat_scan to hunt active typosquatting lookalikes and MX-ready phishing domains targeting ${primaryDomain}.`,
    });
    pushAction({
      id: `dom_sub_${primaryDomain}`,
      badgeAr: 'نطاقات فرعية',
      badgeEn: 'Subdomains',
      labelAr: `اكتشاف النطاقات الفرعية (CT Logs)`,
      labelEn: `Enumerate subdomains (CT Logs)`,
      promptAr: `استخدم subdomain_enum لاكتشاف النطاقات الفرعية النشطة والسابقة لـ ${primaryDomain} عبر سجلات شفافية الشهادات.`,
      promptEn: `Use subdomain_enum to discover subdomains of ${primaryDomain} from Certificate Transparency logs.`,
    });
    pushAction({
      id: `dom_wb_${primaryDomain}`,
      badgeAr: 'Wayback',
      badgeEn: 'Wayback',
      labelAr: `آلة الزمن الأرشيفية لـ ${primaryDomain}`,
      labelEn: `Wayback archive timeline for ${primaryDomain}`,
      promptAr: `استخدم wayback_history لاسترجاع تاريخ أرشفة النطاق ${primaryDomain} وأول وآخر ظهور وأي مسارات حساسة مؤرشفة.`,
      promptEn: `Use wayback_history to retrieve ${primaryDomain}'s historical archive timeline and interesting archived paths.`,
    });
    if (urlMatches.length === 0) {
      pushAction({
        id: `dom_surf_${primaryDomain}`,
        badgeAr: 'Shodan/بصمة',
        badgeEn: 'Surface',
        labelAr: `بصمة Shodan Favicon ومعرّفات الربط`,
        labelEn: `Shodan Favicon & Pivot IDs`,
        promptAr: `استخدم surface_fingerprint لفحص https://${primaryDomain} واستخراج بصمة Shodan Favicon ومعرفات GA4/GTM و WAF والكوكيز.`,
        promptEn: `Use surface_fingerprint on https://${primaryDomain} to compute its Shodan Favicon hash, Pivot IDs, WAF, and cookie security.`,
      });
    }
    pushAction({
      id: `dom_headers_${primaryDomain}`,
      badgeAr: 'تدقيق الأمان',
      badgeEn: 'Headers Audit',
      labelAr: `تقييم ترويسات الأمان و TLS لـ ${primaryDomain}`,
      labelEn: `Security headers & TLS audit for ${primaryDomain}`,
      promptAr: `استخدم أداة security_headers_audit لفحص https://${primaryDomain} وتحديد التقييم الأمني من A+ إلى F وفحص HSTS/CSP/Cookies/TLS.`,
      promptEn: `Use security_headers_audit on https://${primaryDomain} to grade HTTP security headers (A+ to F), cookies, and TLS posture.`,
    });
    pushAction({
      id: `dom_cloud_takeover_${primaryDomain}`,
      badgeAr: 'سحابة/SPF',
      badgeEn: 'Cloud & SPF',
      labelAr: `تدقيق M365 و SPF والاستحواذ على النطاقات لـ ${primaryDomain}`,
      labelEn: `Audit M365 Tenant, SPF & Takeover for ${primaryDomain}`,
      promptAr: `استخدم أداة cloud_tenant_recon لفحص ${primaryDomain} وكشف مستأجر Microsoft 365 وتدقيق حد 10 استعلامات SPF وفحص الاستحواذ عبر CNAME.`,
      promptEn: `Use cloud_tenant_recon on ${primaryDomain} to detect Microsoft 365 Tenant ID, audit RFC 7208 SPF lookups, and check dangling CNAME takeovers.`,
    });
    pushAction({
      id: `dom_origin_${primaryDomain}`,
      badgeAr: 'Origin IP',
      badgeEn: 'Origin IP',
      labelAr: `صيد الخادم الأصلي خلف CDN لـ ${primaryDomain}`,
      labelEn: `Hunt origin server IP behind CDN for ${primaryDomain}`,
      promptAr: `استخدم أداة origin_ip_hunter لفحص ${primaryDomain} والبحث عن عنوان الخادم الأصلي خلف CDN عبر SPF و MX والنطاقات المباشرة.`,
      promptEn: `Use origin_ip_hunter on ${primaryDomain} to uncover candidate origin IPs behind CDN/WAF using SPF, MX, and direct subdomains.`,
    });
    pushAction({
      id: `dom_pivot_${primaryDomain}`,
      badgeAr: 'أصول شقيقة',
      badgeEn: 'Reverse Pivot',
      labelAr: `اكتشاف النطاقات الشقيقة عبر SAN و IP العكسي`,
      labelEn: `Pivot sibling domains via TLS SAN & PTR`,
      promptAr: `استخدم whois_reverse_pivot و auto_investigate لفحص ${primaryDomain} واكتشاف النطاقات الشقيقة في شهادة TLS SAN والبنية المشتركة.`,
      promptEn: `Use whois_reverse_pivot and auto_investigate on ${primaryDomain} to discover sibling domains via TLS SAN and reverse IP infrastructure.`,
    });
    pushAction({
      id: `dom_email_auth_${primaryDomain}`,
      badgeAr: 'DKIM/DNSSEC',
      badgeEn: 'Email/DNSSEC',
      labelAr: `تدقيق DKIM و MTA-STS و CAA و DNSSEC لـ ${primaryDomain}`,
      labelEn: `Audit DKIM, MTA-STS, BIMI, CAA & DNSSEC for ${primaryDomain}`,
      promptAr: `استخدم أداة email_auth_deep_audit لفحص ${primaryDomain} وتقييم SPF و DMARC و 12 محدد DKIM و MTA-STS و CAA و DNSSEC.`,
      promptEn: `Use email_auth_deep_audit on ${primaryDomain} to grade SPF, DMARC, 12 DKIM selectors, MTA-STS, CAA, and DNSSEC.`,
    });
    pushAction({
      id: `dom_ct_timeline_${primaryDomain}`,
      badgeAr: 'سجل الشهادات',
      badgeEn: 'CT Timeline',
      labelAr: `تحليل الخط الزمني لشهادات CT ورصد النطاقات الحساسة`,
      labelEn: `Analyze CT timeline & sensitive hosts for ${primaryDomain}`,
      promptAr: `استخدم أداة cert_transparency_timeline لفحص ${primaryDomain} واستخراج الخط الزمني للشهادات والجهات المصدرة والنطاقات الفرعية الحساسة.`,
      promptEn: `Use cert_transparency_timeline on ${primaryDomain} to trace certificate history, issuers, and sensitive subdomains.`,
    });
  }

  // --- PACKAGE SUPPLY CHAIN PATTERN (npm: / pypi: / package.json / requirements.txt) ---
  if (/(?:\bnpm:|\bpypi:|"dependencies"\s*:|"devDependencies"\s*:|==\d+\.\d+\.\d+)/i.test(trimmed)) {
    entityFamilies++;
    detectedTypesAr.push('حزم برمجية (Supply Chain)');
    detectedTypesEn.push('Packages / Manifest');
    pushAction({
      id: 'pkg_supply_chain_audit',
      badgeAr: 'OSV.dev',
      badgeEn: 'Supply Chain',
      labelAr: 'فحص ثغرات OSV.dev وسلسلة التوريد لهذه الحزم',
      labelEn: 'Audit packages against OSV.dev & supply-chain risks',
      promptAr: `استخدم أداة package_supply_chain لفحص الحزم التالية والتحقق من ثغرات OSV.dev وسكربتات التثبيت الخطرة:\n\n${trimmed}`,
      promptEn: `Use package_supply_chain to audit the following packages against OSV.dev CVEs, deprecation flags, and install lifecycle scripts:\n\n${trimmed}`,
    });
  }

  // --- JWT / HASH / RAW HEADERS / MULTI-IOC ---
  if (jwtMatches.length > 0 || hashMatches.length > 0 || hasRawHeaders) {
    entityFamilies++;
    if (jwtMatches.length > 0) {
      detectedTypesAr.push('رمز JWT');
      detectedTypesEn.push('JWT Token');
    }
    if (hashMatches.length > 0) {
      const firstHash = hashMatches[0];
      detectedTypesAr.push('بصمة Hash');
      detectedTypesEn.push('File Hash');
      pushAction({
        id: `hash_malware_${firstHash.slice(0, 12)}`,
        badgeAr: 'Malware Hash',
        badgeEn: 'Hash Intel',
        labelAr: `فحص البصمة ${firstHash.slice(0, 14)}... في MalwareBazaar و ThreatFox`,
        labelEn: `Check hash ${firstHash.slice(0, 14)}... in MalwareBazaar & ThreatFox`,
        promptAr: `استخدم أداة hash_malware_lookup و threat_feed_ioc لفحص البصمة ${firstHash} وتحديد هل ترتبط ببرمجيات خبيثة أو ملفات نظام معروفة في CIRCL NSRL.`,
        promptEn: `Use hash_malware_lookup and threat_feed_ioc to check hash ${firstHash} against MalwareBazaar, ThreatFox, Team Cymru MHR, and CIRCL NSRL.`,
      });
    }
    if (hasRawHeaders) {
      detectedTypesAr.push('ترويسات بريد خام');
      detectedTypesEn.push('Raw Email Headers');
    }
    pushAction({
      id: 'ioc_extract_payload',
      badgeAr: 'استخراج وفك',
      badgeEn: 'IOC & Decode',
      labelAr: 'استخراج جميع مؤشرات IOC وفك JWT/Base64 تلقائياً',
      labelEn: 'Extract all IOCs & auto-decode JWT/Base64',
      promptAr: `استخدم أداة ioc_extract لتحليل النص التالي واستخراج كل المؤشرات وفك رموز JWT/Base64 وتقديم تقييم استخباري:\n\n${trimmed}`,
      promptEn: `Use ioc_extract to extract all IOCs and decode JWT/Base64 payloads from the following snippet, then assess findings:\n\n${trimmed}`,
    });
  }

  // --- HANDLE (@username) ---
  if (handleMatches.length > 0) {
    entityFamilies++;
    const handle = handleMatches[0];
    detectedTypesAr.push(`معرّف (${handle})`);
    detectedTypesEn.push(`Handle (${handle})`);
    pushAction({
      id: `handle_recon_${handle}`,
      badgeAr: 'فحص 25+ منصة',
      badgeEn: 'Username Recon',
      labelAr: `فحص وجود ${handle} حيّاً عبر 25+ منصة`,
      labelEn: `Verify ${handle} live across 25+ platforms`,
      promptAr: `استخدم أداة username_recon لفحص المعرّف ${handle.replace(/^@/, '')} حيّاً عبر المنصات الاجتماعية والتقنية، ثم وسّع البحث عبر web_search.`,
      promptEn: `Use username_recon to verify ${handle.replace(/^@/, '')} across 25+ live platforms, then correlate public mentions with web_search.`,
    });
    pushAction({
      id: `handle_socmint_${handle}`,
      badgeAr: 'SOCMINT',
      badgeEn: 'SOCMINT',
      labelAr: `تحري البصمة الرقمية للمعرّف ${handle}`,
      labelEn: `Investigate digital footprint for ${handle}`,
      promptAr: `ابحث حياً عبر web_search عن البصمة الرقمية والحسابات العامة والتسريبات المرتبطة بالمعرّف ${handle} وقدّم استعلامات Dorks دقيقة لتوسيع التحري.`,
      promptEn: `Use web_search to investigate public profiles and footprint for handle ${handle}, plus targeted OSINT Dorks to expand attribution.`,
    });
  }

  // --- REAL-TIME / SAME-DAY TEMPORAL INTENT DETECTION ---
  const liveTemporalRegex =
    /(?:اليوم|الآن|الان|حاليا|حالياً|اللحظة|عاجل|مباشر|فوري|فورية|تحديث|تحديثات|متزامن|متزامنة|آخر\s*24|اخر\s*24|موجز|أخبار|اخبار|نشرة|انقطاع|عطل|تسريب|اختراق|زيرو\s*داي|\btoday\b|\bnow\b|\blive\b|\bbreaking\b|\blatest\b|\b24h\b|\breal-?time\b|\boutage\b|\bzero-?day\b|\b0day\b|\bbreach\b|\bupdate(?:s)?\b)/i;

  if (liveTemporalRegex.test(trimmed)) {
    const todayIso = new Date().toISOString().slice(0, 10);
    detectedTypesAr.push(`تحديث لحظي (${todayIso})`);
    detectedTypesEn.push(`Live Today (${todayIso})`);
    pushAction({
      id: 'live_custom_query_now',
      badgeAr: 'بحث حي الآن',
      badgeEn: 'Live Now',
      labelAr: `موجز حي ومتزامن الآن حول: "${trimmed.slice(0, 34)}${trimmed.length > 34 ? '...' : ''}"`,
      labelEn: `Live breaking brief now on: "${trimmed.slice(0, 34)}${trimmed.length > 34 ? '...' : ''}"`,
      promptAr: `ابحث حياً ومباشرة عبر Google الآن (تاريخ اليوم ${todayIso} / آخر 24 ساعة) عن كل التحديثات الفورية والمتزامنة المتعلقة بـ: "${trimmed}"، وقدّم موجزاً استخبارياً دقيقاً وموثّقاً بالمصادر والتوقيت.`,
      promptEn: `Search live via Google right now (today ${todayIso} / last 24 hours) for all breaking real-time updates regarding: "${trimmed}", and provide a verified intelligence brief with timestamps and citations.`,
    });
    pushAction({
      id: 'live_soc_24h_quick',
      badgeAr: 'SOC اليوم',
      badgeEn: 'SOC 24h',
      labelAr: 'النشرة الاستخبارية الشاملة لآخر 24 ساعة',
      labelEn: 'Full 24-Hour SOC Daily Briefing',
      promptAr: `ابحث حياً عبر Google (تاريخ ${todayIso}) وأعدّ النشرة الاستخبارية اليومية الشاملة لآخر 24 ساعة: ثغرات عاجلة/Zero-Day، اختراقات وفدية، حملات تصيد، انقطاعات سحابية، وإجراءات فورية.`,
      promptEn: `Search live via Google (${todayIso}) and generate a full 24-hour SOC Daily Briefing: critical CVEs/Zero-Days, breaches & ransomware, active phishing, outages, and immediate mitigations.`,
    });
    pushAction({
      id: 'live_zeroday_quick',
      badgeAr: 'Zero-Day',
      badgeEn: 'Zero-Day',
      labelAr: 'ثغرات Zero-Day و CISA KEV المضافة اليوم',
      labelEn: 'Zero-Days & CISA KEV added today',
      promptAr: `ابحث حياً عبر web_search عن أحدث ثغرات Zero-Day وإضافات CISA KEV المنشورة اليوم (${todayIso}) وخلال آخر 24 ساعة وافحص أبرزها عبر cve_intel.`,
      promptEn: `Search live via web_search for Zero-Days and CISA KEV additions disclosed today (${todayIso}) / last 24h, and inspect top CVEs via cve_intel.`,
    });
  }

  // --- MULTI-ENTITY CORRELATED INVESTIGATION ---
  if (entityFamilies >= 2) {
    actions.unshift({
      id: 'multi_entity_correlate',
      badgeAr: 'تحقيق مركّب',
      badgeEn: 'Correlate All',
      labelAr: `تحقيق مترابط لجميع الأنماط المكتشفة (${entityFamilies} أنواع) دفعة واحدة`,
      labelEn: `Run correlated multi-tool investigation (${entityFamilies} types)`,
      promptAr: `تم تزويدك بعدة مؤشرات وأنماط معاً. استخرجها أولاً عبر ioc_extract ثم شغّل الأدوات المناسبة لكل مؤشر (dns_intel / ip_intel / email_osint / cve_intel / crypto_intel / surface_fingerprint) واربطها في تقرير استخباري موحّد مع مراجعة ذاتية:\n\n${trimmed}`,
      promptEn: `Multiple OSINT indicators detected. First parse via ioc_extract, then invoke the appropriate live tools (dns_intel / ip_intel / email_osint / cve_intel / crypto_intel / surface_fingerprint) and produce a unified correlated intelligence report with self-reflection:\n\n${trimmed}`,
    });
  }

  // --- NATURAL LANGUAGE KEYWORD INTENT MATCHING (if no concrete entities OR to supplement) ---
  if (actions.length < 4) {
    const tokens = lower.split(/[\s,،؛:.!?/\\()[\]{}"'`]+/).filter((t) => t.length >= 2);
    if (tokens.length > 0) {
      const scored = OSINT_PROMPT_CATALOG.map((item) => {
        let score = 0;
        const haystack = `${item.labelAr} ${item.labelEn} ${item.toolsHint} ${item.keywords.join(' ')}`.toLowerCase();
        for (const tok of tokens) {
          if (item.keywords.some((k) => k.toLowerCase() === tok)) score += 4;
          else if (item.keywords.some((k) => k.toLowerCase().includes(tok) || tok.includes(k.toLowerCase()))) score += 2;
          else if (haystack.includes(tok)) score += 1;
        }
        return { item, score };
      })
        .filter((s) => s.score > 0)
        .sort((a, b) => b.score - a.score)
        .slice(0, 5);

      if (scored.length > 0 && detectedTypesAr.length === 0) {
        detectedTypesAr.push('نية استخبارية مطابقة');
        detectedTypesEn.push('Matched OSINT Intent');
      }

      for (const { item } of scored) {
        pushAction({
          id: `kw_${item.id}`,
          badgeAr: item.toolsHint.split('·')[0].trim(),
          badgeEn: item.toolsHint.split('·')[0].trim(),
          labelAr: item.labelAr,
          labelEn: item.labelEn,
          promptAr: item.promptAr,
          promptEn: item.promptEn,
        });
      }
    }
  }

  // Keep output clean & concise (max 6 intent actions above composer)
  return {
    detectedTypesAr: Array.from(new Set(detectedTypesAr)).slice(0, 4),
    detectedTypesEn: Array.from(new Set(detectedTypesEn)).slice(0, 4),
    actions: actions.slice(0, 6),
  };
}
