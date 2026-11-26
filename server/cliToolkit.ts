import os from 'os';
import path from 'path';
import fs from 'fs/promises';
import { existsSync, constants as fsConstants, accessSync, realpathSync } from 'fs';
import { spawn } from 'child_process';
import dns from 'dns/promises';
import net from 'net';
import { URL } from 'url';
import { getUploadedArtifact } from './artifactForensics';

export type CliCategoryId = 'search' | 'files' | 'forensics' | 'text' | 'network' | 'system';

export interface CliCommandSpec {
  name: string;
  category: CliCategoryId;
  summaryAr: string;
  summaryEn: string;
  exampleArgs: string[];
  supportsStdin: boolean;
  hasNodeFallback?: boolean;
}

export interface DiscoveredCliCommand extends CliCommandSpec {
  available: boolean;
  executablePath: string | null;
}

export interface CliRunOptions {
  command: string;
  args?: string[];
  cwd?: string;
  stdin?: string;
  artifactId?: string;
  allowedRoots?: string[];
  timeoutMs?: number;
  assertPublicUrl?: (rawUrl: string) => Promise<{ url: URL; resolvedIp: string }>;
  fetchPublicUrl?: (rawUrl: string) => Promise<Record<string, any>>;
  dnsLookupFn?: (domain: string) => Promise<Record<string, any>>;
}

export interface CliRunResult {
  ok: boolean;
  command: string;
  binary: string;
  resolvedPath: string | null;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  mode: 'native-binary' | 'node-fallback' | 'ssrf-guarded-http';
  note?: string;
  durationMs: number;
}

const WORKSPACE_ROOT = path.resolve(process.cwd());
const MAX_STDOUT_CHARS = 12_000;
const MAX_STDERR_CHARS = 3_000;

export const CLI_COMMAND_CATALOG: CliCommandSpec[] = [
  // 1. Search & File Discovery (grep first!)
  {
    name: 'grep',
    category: 'search',
    summaryAr: 'البحث عن الأنماط والنصوص والتعابير النمطية داخل الملفات أو المخرجات',
    summaryEn: 'Search patterns & regex across files or piped input',
    exampleArgs: ['-rn', 'export', 'src'],
    supportsStdin: true,
    hasNodeFallback: true,
  },
  {
    name: 'egrep',
    category: 'search',
    summaryAr: 'بحث بالتعابير النمطية الموسّعة (grep -E)',
    summaryEn: 'Extended regular expression search (grep -E)',
    exampleArgs: ['-rn', 'fetch|axios', 'src'],
    supportsStdin: true,
    hasNodeFallback: true,
  },
  {
    name: 'fgrep',
    category: 'search',
    summaryAr: 'بحث نصي ثابت فائق السرعة بدون تعابير نمطية (grep -F)',
    summaryEn: 'Fixed-string literal search (grep -F)',
    exampleArgs: ['-rn', 'gemini-4-hydrogen', 'src'],
    supportsStdin: true,
    hasNodeFallback: true,
  },
  {
    name: 'rg',
    category: 'search',
    summaryAr: 'محرك Ripgrep فائق السرعة للبحث في المشاريع',
    summaryEn: 'Ripgrep fast recursive code search',
    exampleArgs: ['-n', 'TODO', 'src'],
    supportsStdin: true,
    hasNodeFallback: true,
  },
  {
    name: 'ack',
    category: 'search',
    summaryAr: 'أداة Ack للبحث البرمجي في الشيفرة المصدرية',
    summaryEn: 'Ack source code pattern search',
    exampleArgs: ['import', 'src'],
    supportsStdin: true,
  },
  {
    name: 'ag',
    category: 'search',
    summaryAr: 'محرك The Silver Searcher للبحث السريع',
    summaryEn: 'The Silver Searcher fast code grep',
    exampleArgs: ['export', 'src'],
    supportsStdin: true,
  },
  {
    name: 'find',
    category: 'search',
    summaryAr: 'استكشاف الملفات والمجلدات بالاسم والحجم والامتداد',
    summaryEn: 'Find files & directories by name, type, or depth (read-only)',
    exampleArgs: ['src', '-maxdepth', '2', '-type', 'f'],
    supportsStdin: false,
    hasNodeFallback: true,
  },
  {
    name: 'fd',
    category: 'search',
    summaryAr: 'بديل حديث وسريع لأمر find',
    summaryEn: 'Fast modern file finder',
    exampleArgs: ['.', 'src'],
    supportsStdin: false,
  },
  {
    name: 'locate',
    category: 'search',
    summaryAr: 'البحث المفهرس عن مسارات الملفات',
    summaryEn: 'Indexed filename search',
    exampleArgs: ['package.json'],
    supportsStdin: false,
  },

  // 2. Filesystem Inspection
  {
    name: 'ls',
    category: 'files',
    summaryAr: 'عرض محتويات المجلدات وتفاصيل الصلاحيات والأحجام',
    summaryEn: 'List directory entries with sizes and permissions',
    exampleArgs: ['-la', '.'],
    supportsStdin: false,
    hasNodeFallback: true,
  },
  {
    name: 'tree',
    category: 'files',
    summaryAr: 'عرض شجرة المجلدات والملفات بشكل هرمي',
    summaryEn: 'Display directory hierarchy tree',
    exampleArgs: ['-L', '2', 'src'],
    supportsStdin: false,
  },
  {
    name: 'stat',
    category: 'files',
    summaryAr: 'عرض البيانات الوصفية والطوابع الزمنية وحجم الملف',
    summaryEn: 'Display file metadata, timestamps, and inode stats',
    exampleArgs: ['package.json'],
    supportsStdin: false,
  },
  {
    name: 'du',
    category: 'files',
    summaryAr: 'قياس استهلاك المساحة للمجلدات والملفات',
    summaryEn: 'Summarize disk usage of files and directories',
    exampleArgs: ['-sh', 'src', 'server'],
    supportsStdin: false,
  },
  {
    name: 'df',
    category: 'files',
    summaryAr: 'عرض المساحة المتوفرة والمستخدمة على الأقراص',
    summaryEn: 'Report filesystem disk space usage',
    exampleArgs: ['-h'],
    supportsStdin: false,
  },

  // 3. Forensics, Binary, Encoding & Hashing
  {
    name: 'file',
    category: 'forensics',
    summaryAr: 'كشف النوع الحقيقي للملف عبر Magic Bytes',
    summaryEn: 'Identify file type via magic bytes',
    exampleArgs: ['package.json'],
    supportsStdin: true,
  },
  {
    name: 'strings',
    category: 'forensics',
    summaryAr: 'استخراج السلاسل النصية القابلة للقراءة من الملفات الثنائية',
    summaryEn: 'Extract printable strings from binaries or artifacts',
    exampleArgs: ['-n', '6', 'package.json'],
    supportsStdin: true,
  },
  {
    name: 'hexdump',
    category: 'forensics',
    summaryAr: 'عرض المحتوى الست عشري و ASCII للبايتات',
    summaryEn: 'Hexadecimal and ASCII byte inspector',
    exampleArgs: ['-C', '-n', '256', 'package.json'],
    supportsStdin: true,
  },
  {
    name: 'xxd',
    category: 'forensics',
    summaryAr: 'تحليل وعرض Hex Dump للملفات',
    summaryEn: 'Hex dump tool for binary analysis',
    exampleArgs: ['-l', '128', 'package.json'],
    supportsStdin: true,
  },
  {
    name: 'od',
    category: 'forensics',
    summaryAr: 'تفريغ البايتات بالنظام الثماني والست عشري',
    summaryEn: 'Octal and hex byte dumper',
    exampleArgs: ['-tx1', '-N', '64', 'package.json'],
    supportsStdin: true,
  },
  {
    name: 'head',
    category: 'forensics',
    summaryAr: 'قراءة الأسطر الأولى من ملف أو نص',
    summaryEn: 'Output the first lines of a file or stream',
    exampleArgs: ['-n', '30', 'package.json'],
    supportsStdin: true,
  },
  {
    name: 'tail',
    category: 'forensics',
    summaryAr: 'قراءة الأسطر الأخيرة من ملف أو سجل',
    summaryEn: 'Output the last lines of a file or log',
    exampleArgs: ['-n', '30', 'package.json'],
    supportsStdin: true,
  },
  {
    name: 'cat',
    category: 'forensics',
    summaryAr: 'قراءة وعرض محتوى ملف نصي',
    summaryEn: 'Read and output file contents',
    exampleArgs: ['package.json'],
    supportsStdin: true,
  },
  {
    name: 'tac',
    category: 'forensics',
    summaryAr: 'قراءة الملف معكوساً من آخر سطر للأول',
    summaryEn: 'Read file lines in reverse order',
    exampleArgs: ['package.json'],
    supportsStdin: true,
  },
  {
    name: 'nl',
    category: 'forensics',
    summaryAr: 'قراءة الملف مع ترقيم الأسطر',
    summaryEn: 'Display file with line numbers',
    exampleArgs: ['package.json'],
    supportsStdin: true,
  },
  {
    name: 'wc',
    category: 'forensics',
    summaryAr: 'حساب عدد الأسطر والكلمات والبايتات',
    summaryEn: 'Count lines, words, and bytes',
    exampleArgs: ['-l', '-w', '-c', 'package.json'],
    supportsStdin: true,
  },
  {
    name: 'base64',
    category: 'forensics',
    summaryAr: 'ترميز وفك تشفير Base64 للنصوص والملفات',
    summaryEn: 'Encode or decode Base64 streams',
    exampleArgs: ['-d'],
    supportsStdin: true,
  },
  {
    name: 'md5sum',
    category: 'forensics',
    summaryAr: 'حساب بصمة MD5 للملف أو النص',
    summaryEn: 'Compute MD5 digest checksum',
    exampleArgs: ['package.json'],
    supportsStdin: true,
  },
  {
    name: 'sha1sum',
    category: 'forensics',
    summaryAr: 'حساب بصمة SHA-1 للملف أو النص',
    summaryEn: 'Compute SHA-1 digest checksum',
    exampleArgs: ['package.json'],
    supportsStdin: true,
  },
  {
    name: 'sha256sum',
    category: 'forensics',
    summaryAr: 'حساب بصمة SHA-256 للملف أو النص',
    summaryEn: 'Compute SHA-256 digest checksum',
    exampleArgs: ['package.json'],
    supportsStdin: true,
  },
  {
    name: 'sha512sum',
    category: 'forensics',
    summaryAr: 'حساب بصمة SHA-512 للملف أو النص',
    summaryEn: 'Compute SHA-512 digest checksum',
    exampleArgs: ['package.json'],
    supportsStdin: true,
  },
  {
    name: 'cksum',
    category: 'forensics',
    summaryAr: 'حساب قيمة فحص CRC32 للملفات',
    summaryEn: 'Compute CRC32 checksum and byte count',
    exampleArgs: ['package.json'],
    supportsStdin: true,
  },
  {
    name: 'tar',
    category: 'forensics',
    summaryAr: 'استعراض محتويات أرشيف Tar للقراءة فقط (-tf)',
    summaryEn: 'Inspect tar archive contents (list-only)',
    exampleArgs: ['-tvf', 'archive.tar.gz'],
    supportsStdin: true,
  },
  {
    name: 'gzip',
    category: 'forensics',
    summaryAr: 'فحص معلومات وسلامة ملف مضغوط Gzip (-l / -t)',
    summaryEn: 'Inspect gzip archive ratio & integrity (-l/-t)',
    exampleArgs: ['-l', 'file.gz'],
    supportsStdin: true,
  },
  {
    name: 'zip',
    category: 'forensics',
    summaryAr: 'فحص أرشيف ZIP للقراءة فقط (-sf)',
    summaryEn: 'List zip archive entries (read-only -sf)',
    exampleArgs: ['-sf', 'archive.zip'],
    supportsStdin: false,
  },
  {
    name: 'unzip',
    category: 'forensics',
    summaryAr: 'عرض محتويات أرشيف ZIP بدون استخراج (-l)',
    summaryEn: 'List zip archive entries without extracting (-l)',
    exampleArgs: ['-l', 'archive.zip'],
    supportsStdin: false,
  },
  {
    name: 'jq',
    category: 'forensics',
    summaryAr: 'استعلام وتنسيق وتصفية بيانات JSON',
    summaryEn: 'Query, filter, and format JSON data',
    exampleArgs: ['.name', 'package.json'],
    supportsStdin: true,
    hasNodeFallback: true,
  },
  {
    name: 'xmllint',
    category: 'forensics',
    summaryAr: 'تحليل وتنسيق وفحص مستندات XML/HTML',
    summaryEn: 'Parse and inspect XML/HTML documents',
    exampleArgs: ['--format', 'index.html'],
    supportsStdin: true,
  },

  // 4. Text Processing & Diff
  {
    name: 'sed',
    category: 'text',
    summaryAr: 'معالجة وتصفية الأسطر والنصوص (قراءة فقط)',
    summaryEn: 'Stream text filter and transform (read-only)',
    exampleArgs: ['-n', '1,20p', 'package.json'],
    supportsStdin: true,
  },
  {
    name: 'awk',
    category: 'text',
    summaryAr: 'استخلاص الأعمدة والأنماط الإحصائية من السجلات',
    summaryEn: 'Column and pattern text scanner (read-only)',
    exampleArgs: ['{print $1}', 'package.json'],
    supportsStdin: true,
  },
  {
    name: 'gawk',
    category: 'text',
    summaryAr: 'إصدار GNU AWK لتحليل السجلات المهيكلة',
    summaryEn: 'GNU AWK log & field analyzer (read-only)',
    exampleArgs: ['{print $1}', 'package.json'],
    supportsStdin: true,
  },
  {
    name: 'cut',
    category: 'text',
    summaryAr: 'اقتطاع أعمدة أو حقول محددة من كل سطر',
    summaryEn: 'Extract columns or delimited fields',
    exampleArgs: ['-d:', '-f1'],
    supportsStdin: true,
  },
  {
    name: 'tr',
    category: 'text',
    summaryAr: 'تحويل أو إزالة أحرف محددة من النص',
    summaryEn: 'Translate or delete characters from stream',
    exampleArgs: ['a-z', 'A-Z'],
    supportsStdin: true,
  },
  {
    name: 'paste',
    category: 'text',
    summaryAr: 'دمج أسطر الملفات أو الجداول أفقياً',
    summaryEn: 'Merge lines of files horizontally',
    exampleArgs: ['-s'],
    supportsStdin: true,
  },
  {
    name: 'sort',
    category: 'text',
    summaryAr: 'ترتيب الأسطر أبجدياً أو رقمياً مع إمكانية منع التكرار',
    summaryEn: 'Sort text lines alphabetically or numerically',
    exampleArgs: ['-u'],
    supportsStdin: true,
  },
  {
    name: 'uniq',
    category: 'text',
    summaryAr: 'إزالة الأسطر المكررة أو عدّ تكرارها (-c)',
    summaryEn: 'Filter or count repeated lines (-c)',
    exampleArgs: ['-c'],
    supportsStdin: true,
  },
  {
    name: 'comm',
    category: 'text',
    summaryAr: 'مقارنة ملفين مرتبين سطراً بسطر',
    summaryEn: 'Compare two sorted files line by line',
    exampleArgs: ['file1', 'file2'],
    supportsStdin: false,
  },
  {
    name: 'diff',
    category: 'text',
    summaryAr: 'عرض الفروقات الدقيقة بين ملفين',
    summaryEn: 'Show line-by-line differences between two files',
    exampleArgs: ['-u', 'a.txt', 'b.txt'],
    supportsStdin: false,
  },

  // 5. Network & OSINT Diagnostics
  {
    name: 'dig',
    category: 'network',
    summaryAr: 'استعلام سجلات DNS المتقدم (مع محرك احتياطي مدمج)',
    summaryEn: 'DNS lookup utility (with built-in resolver fallback)',
    exampleArgs: ['+short', 'github.com', 'A'],
    supportsStdin: false,
    hasNodeFallback: true,
  },
  {
    name: 'nslookup',
    category: 'network',
    summaryAr: 'استعلام أسماء النطاقات وعناوين IP',
    summaryEn: 'Query DNS name servers',
    exampleArgs: ['github.com'],
    supportsStdin: false,
    hasNodeFallback: true,
  },
  {
    name: 'host',
    category: 'network',
    summaryAr: 'أداة سريعة لتحليل سجلات DNS',
    summaryEn: 'Simple DNS lookup utility',
    exampleArgs: ['github.com'],
    supportsStdin: false,
    hasNodeFallback: true,
  },
  {
    name: 'whois',
    category: 'network',
    summaryAr: 'استعلام تسجيل النطاقات وعناوين IP وجهات الاتصال',
    summaryEn: 'WHOIS domain & IP registration lookup',
    exampleArgs: ['github.com'],
    supportsStdin: false,
    hasNodeFallback: true,
  },
  {
    name: 'ping',
    category: 'network',
    summaryAr: 'اختبار الاستجابة والوصول لعنوان أو نطاق عام',
    summaryEn: 'ICMP reachability probe for public hosts',
    exampleArgs: ['1.1.1.1'],
    supportsStdin: false,
  },
  {
    name: 'curl',
    category: 'network',
    summaryAr: 'جلب وفحص ترويسات HTTP/HTTPS الآمن للروابط العامة',
    summaryEn: 'SSRF-guarded public HTTP/HTTPS header & page fetch',
    exampleArgs: ['https://example.com'],
    supportsStdin: false,
    hasNodeFallback: true,
  },
  {
    name: 'openssl',
    category: 'network',
    summaryAr: 'فحص شهادات TLS وتوليد البصمات المشفرة',
    summaryEn: 'Inspect TLS certificates & compute digests',
    exampleArgs: ['version'],
    supportsStdin: true,
  },
  {
    name: 'ss',
    category: 'network',
    summaryAr: 'فحص المنافذ المفتوحة والاتصالات النشطة (-tuln)',
    summaryEn: 'Inspect listening sockets and network ports',
    exampleArgs: ['-tuln'],
    supportsStdin: false,
  },
  {
    name: 'netstat',
    category: 'network',
    summaryAr: 'عرض الاتصالات الشبكية والمنافذ النشطة',
    summaryEn: 'Display active network sockets & ports',
    exampleArgs: ['-tuln'],
    supportsStdin: false,
  },
  {
    name: 'ip',
    category: 'network',
    summaryAr: 'عرض واجهات الشبكة وجداول التوجيه للقراءة فقط',
    summaryEn: 'Inspect network interfaces & routing (read-only)',
    exampleArgs: ['addr'],
    supportsStdin: false,
  },
  {
    name: 'lsof',
    category: 'network',
    summaryAr: 'عرض الملفات والمنافذ المفتوحة',
    summaryEn: 'List open files and network sockets',
    exampleArgs: ['-i'],
    supportsStdin: false,
  },
  {
    name: 'traceroute',
    category: 'network',
    summaryAr: 'تتبع مسار الحزم الشبكية إلى خادم عام',
    summaryEn: 'Trace packet route hops to a public host',
    exampleArgs: ['1.1.1.1'],
    supportsStdin: false,
  },

  // 6. System & Repository Diagnostics
  {
    name: 'git',
    category: 'system',
    summaryAr: 'فحص سجل التعديلات وحالة المستودع للقراءة فقط',
    summaryEn: 'Inspect repository status, log, and diff (read-only)',
    exampleArgs: ['status', '--short'],
    supportsStdin: false,
  },
  {
    name: 'ps',
    category: 'system',
    summaryAr: 'عرض قائمة العمليات الجارية حالياً',
    summaryEn: 'Snapshot of currently running processes',
    exampleArgs: ['-eo', 'pid,comm,%cpu,%mem'],
    supportsStdin: false,
  },
  {
    name: 'free',
    category: 'system',
    summaryAr: 'عرض استهلاك الذاكرة العشوائية RAM و Swap',
    summaryEn: 'Display system RAM and swap memory usage',
    exampleArgs: ['-m'],
    supportsStdin: false,
  },
  {
    name: 'uname',
    category: 'system',
    summaryAr: 'معلومات النواة ونظام التشغيل والمعمارية',
    summaryEn: 'Print kernel, OS, and CPU architecture',
    exampleArgs: ['-a'],
    supportsStdin: false,
  },
  {
    name: 'uptime',
    category: 'system',
    summaryAr: 'مدة تشغيل النظام ومتوسط الحمل',
    summaryEn: 'System uptime and load averages',
    exampleArgs: [],
    supportsStdin: false,
  },
  {
    name: 'date',
    category: 'system',
    summaryAr: 'التاريخ والوقت الحالي للنظام',
    summaryEn: 'Current system date and time',
    exampleArgs: ['-u'],
    supportsStdin: false,
  },
  {
    name: 'which',
    category: 'system',
    summaryAr: 'تحديد المسار التنفيذي لأي أداة مثبتة على النظام',
    summaryEn: 'Locate binary executable path in PATH',
    exampleArgs: ['grep', 'find', 'openssl', 'git'],
    supportsStdin: false,
    hasNodeFallback: true,
  },
  {
    name: 'node',
    category: 'system',
    summaryAr: 'عرض إصدار بيئة Node.js النشطة',
    summaryEn: 'Check active Node.js runtime version',
    exampleArgs: ['-v'],
    supportsStdin: false,
  },
  {
    name: 'npm',
    category: 'system',
    summaryAr: 'عرض إصدار npm أو قائمة الحزم المثبتة للقراءة فقط',
    summaryEn: 'Inspect npm version or installed package tree (read-only)',
    exampleArgs: ['--version'],
    supportsStdin: false,
  },
];

const CATALOG_BY_NAME = new Map<string, CliCommandSpec>(
  CLI_COMMAND_CATALOG.map((spec) => [spec.name, spec])
);

const SENSITIVE_BASENAMES = new Set([
  '.env',
  '.env.local',
  '.env.production',
  '.env.development',
  'id_rsa',
  'id_ed25519',
  'id_ecdsa',
]);

function isSensitiveRelativeOrFullPath(resolvedPath: string): boolean {
  const norm = resolvedPath.replace(/\\/g, '/').toLowerCase();
  const base = path.basename(norm);
  if (
    SENSITIVE_BASENAMES.has(base) ||
    base.startsWith('.env.') ||
    base.endsWith('.pem') ||
    base.endsWith('.key') ||
    base.endsWith('.p12') ||
    base.endsWith('.pfx')
  ) {
    return true;
  }
  if (
    norm.includes('/.ssh/') ||
    norm.includes('/.aws/') ||
    norm.includes('/.gnupg/') ||
    norm.includes('/node_modules/')
  ) {
    return true;
  }
  return false;
}

function getMergedSearchPathDirs(): string[] {
  const raw = process.env.PATH || '';
  const extraLinux =
    process.platform === 'linux'
      ? ['/usr/local/sbin', '/usr/local/bin', '/usr/sbin', '/usr/bin', '/sbin', '/bin']
      : process.platform === 'darwin'
      ? ['/opt/homebrew/bin', '/opt/homebrew/sbin', '/usr/local/bin', '/usr/bin', '/bin']
      : process.platform === 'android' || process.env.TERMUX_VERSION
      ? [`${process.env.PREFIX || '/data/data/com.termux/files/usr'}/bin`, '/usr/bin', '/bin']
      : [];

  const merged = [...raw.split(path.delimiter), ...extraLinux]
    .map((p) => p.trim())
    .filter(Boolean);
  return Array.from(new Set(merged));
}

export function resolveExecutableInPath(cmdName: string): string | null {
  const clean = cmdName.trim();
  if (!clean || !/^[a-zA-Z0-9._+-]+$/.test(clean)) return null;

  const pathDirs = getMergedSearchPathDirs();
  const isWin = process.platform === 'win32';
  const exts = isWin ? ['', '.exe', '.cmd', '.bat'] : [''];

  for (const dir of pathDirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, `${clean}${ext}`);
      try {
        if (existsSync(candidate)) {
          if (!isWin) {
            accessSync(candidate, fsConstants.X_OK);
          }
          return candidate;
        }
      } catch {
        // continue scanning
      }
    }
  }
  return null;
}

let cachedDiscovery: { ts: number; items: DiscoveredCliCommand[] } | null = null;

export function discoverAvailableCommands(forceRefresh = false): {
  platform: string;
  arch: string;
  totalCatalog: number;
  installedCount: number;
  usableWithFallbackCount: number;
  availableNames: string[];
  installedNames: string[];
  commands: DiscoveredCliCommand[];
} {
  if (!forceRefresh && cachedDiscovery && Date.now() - cachedDiscovery.ts < 60_000) {
    const items = cachedDiscovery.items;
    const installed = items.filter((i) => i.available).map((i) => i.name);
    const usable = items.filter((i) => i.available || i.hasNodeFallback).map((i) => i.name);
    return {
      platform: os.platform(),
      arch: os.arch(),
      totalCatalog: items.length,
      installedCount: installed.length,
      usableWithFallbackCount: usable.length,
      availableNames: usable,
      installedNames: installed,
      commands: items,
    };
  }

  const items: DiscoveredCliCommand[] = CLI_COMMAND_CATALOG.map((spec) => {
    const binPath = resolveExecutableInPath(spec.name);
    return {
      ...spec,
      available: Boolean(binPath),
      executablePath: binPath,
    };
  });

  cachedDiscovery = { ts: Date.now(), items };
  const installed = items.filter((i) => i.available).map((i) => i.name);
  const usable = items.filter((i) => i.available || i.hasNodeFallback).map((i) => i.name);

  return {
    platform: os.platform(),
    arch: os.arch(),
    totalCatalog: items.length,
    installedCount: installed.length,
    usableWithFallbackCount: usable.length,
    availableNames: usable,
    installedNames: installed,
    commands: items,
  };
}

function resolveConfinedPath(
  inputPath: string,
  baseDir: string,
  allowedRoots: string[]
): string {
  const raw = String(inputPath || '').trim();
  if (!raw || raw.includes('\0')) {
    throw new Error('مسار غير صالح.');
  }

  const candidate = path.isAbsolute(raw)
    ? path.resolve(raw)
    : path.resolve(baseDir, raw);

  if (isSensitiveRelativeOrFullPath(candidate)) {
    throw new Error(`الوصول إلى المسار "${path.basename(candidate)}" محظور لحماية الأسرار وملفات النظام.`);
  }

  const roots = allowedRoots.length > 0 ? allowedRoots : [WORKSPACE_ROOT];
  const isInsideAnyRoot = (targetPath: string) =>
    roots.some((root) => {
      const normRoot = path.resolve(root);
      const prefix = normRoot.endsWith(path.sep) ? normRoot : normRoot + path.sep;
      return targetPath === normRoot || targetPath.startsWith(prefix);
    });

  if (!isInsideAnyRoot(candidate)) {
    throw new Error(`المسار "${raw}" خارج نطاق مساحة العمل المسموحة.`);
  }

  // Symlink escape protection: verify canonical realpath (or closest existing ancestor) stays confined & non-sensitive
  let probe = candidate;
  while (probe && !existsSync(probe)) {
    const parent = path.dirname(probe);
    if (parent === probe) break;
    probe = parent;
  }
  if (probe && existsSync(probe)) {
    const realResolved = realpathSync(probe);
    const realRoots = roots.map((r) => {
      try {
        return existsSync(r) ? realpathSync(r) : path.resolve(r);
      } catch {
        return path.resolve(r);
      }
    });
    const realInside = realRoots.some((rr) => {
      const prefix = rr.endsWith(path.sep) ? rr : rr + path.sep;
      return realResolved === rr || realResolved.startsWith(prefix);
    });
    if (!realInside || isSensitiveRelativeOrFullPath(realResolved)) {
      throw new Error(`المسار "${raw}" يشير عبر رابط رمزي إلى موقع خارج مساحة العمل أو محظور.`);
    }
  }

  return candidate;
}

function spawnBinary(
  binPath: string,
  args: string[],
  cwd: string,
  stdinData?: Buffer | string,
  timeoutMs = 8500
): Promise<{ exitCode: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const mergedEnv: NodeJS.ProcessEnv = {
      PATH: getMergedSearchPathDirs().join(path.delimiter),
      LANG: 'C.UTF-8',
      LC_ALL: 'C.UTF-8',
      HOME: os.homedir(),
    };

    const child = spawn(binPath, args, {
      cwd,
      shell: false,
      env: mergedEnv,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        try {
          child.kill('SIGKILL');
        } catch {
          // ignore
        }
        reject(new Error(`تجاوز تنفيذ الأمر المهلة المحددة (${Math.round(timeoutMs / 1000)} ثوانٍ).`));
      }
    }, timeoutMs);

    child.stdout?.on('data', (chunk: Buffer) => {
      if (stdout.length < MAX_STDOUT_CHARS) {
        stdout += chunk.toString('utf8');
      }
    });

    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderr.length < MAX_STDERR_CHARS) {
        stderr += chunk.toString('utf8');
      }
    });

    child.on('error', (err) => {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        reject(err);
      }
    });

    child.on('close', (code) => {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        resolve({
          exitCode: code,
          stdout: stdout.slice(0, MAX_STDOUT_CHARS),
          stderr: stderr.slice(0, MAX_STDERR_CHARS),
        });
      }
    });

    if (stdinData !== undefined && stdinData !== null) {
      child.stdin?.write(stdinData);
    }
    child.stdin?.end();
  });
}

function isSafeNetworkTarget(val: string): boolean {
  if (!val || val.length > 253 || val.startsWith('-')) return false;
  if (!/^[a-zA-Z0-9.:_-]+$/.test(val)) return false;
  const lower = val.toLowerCase();
  if (
    lower === 'localhost' ||
    lower === 'localhost.localdomain' ||
    lower === 'metadata.google.internal' ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal')
  ) {
    return false;
  }
  if (net.isIP(val)) {
    const v = net.isIP(val);
    if (v === 4) {
      const [a, b] = val.split('.').map(Number);
      if (
        a === 10 ||
        a === 127 ||
        a === 0 ||
        (a === 169 && b === 254) ||
        (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) ||
        a >= 224
      ) {
        return false;
      }
    } else if (v === 6) {
      if (lower === '::1' || lower === '::' || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80')) {
        return false;
      }
    }
  }
  return true;
}

/**
 * Pure Node.js fallback for grep when native grep/rg is unavailable.
 */
async function runNodeGrepFallback(options: {
  pattern: string;
  targetPath?: string;
  stdinText?: string;
  caseInsensitive?: boolean;
  regex?: boolean;
  lineNumbers?: boolean;
  invertMatch?: boolean;
  maxResults?: number;
  cwd: string;
  allowedRoots: string[];
}): Promise<string> {
  const flags = options.caseInsensitive ? 'i' : '';
  const re = options.regex
    ? new RegExp(options.pattern, flags)
    : new RegExp(options.pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), flags);

  const matches: string[] = [];
  const limit = options.maxResults || 120;

  const scanText = (label: string | null, content: string) => {
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length && matches.length < limit; i++) {
      const line = lines[i];
      const hit = re.test(line);
      if (options.invertMatch ? !hit : hit) {
        const prefix = `${label ? `${label}:` : ''}${options.lineNumbers !== false ? `${i + 1}:` : ''}`;
        matches.push(`${prefix}${line.slice(0, 320)}`);
      }
    }
  };

  if (options.stdinText !== undefined) {
    scanText(null, options.stdinText);
    return matches.join('\n');
  }

  const resolved = resolveConfinedPath(options.targetPath || '.', options.cwd, options.allowedRoots);
  const st = await fs.stat(resolved);
  if (st.isFile()) {
    const raw = await fs.readFile(resolved, 'utf8');
    scanText(path.relative(WORKSPACE_ROOT, resolved) || path.basename(resolved), raw);
    return matches.join('\n');
  }

  const walk = async (dir: string) => {
    if (matches.length >= limit) return;
    const entries = await fs.readdir(dir, { withFileTypes: true });
    for (const ent of entries) {
      if (matches.length >= limit) break;
      if (ent.name === 'node_modules' || ent.name === '.git' || ent.name.startsWith('.env')) continue;
      const full = path.join(dir, ent.name);
      if (isSensitiveRelativeOrFullPath(full)) continue;
      if (ent.isDirectory()) {
        await walk(full);
      } else if (ent.isFile()) {
        try {
          const fst = await fs.stat(full);
          if (fst.size > 512 * 1024) continue;
          const raw = await fs.readFile(full, 'utf8');
          if (raw.includes('\0')) continue;
          scanText(path.relative(WORKSPACE_ROOT, full), raw);
        } catch {
          // ignore unreadable binary
        }
      }
    }
  };

  await walk(resolved);
  return matches.join('\n');
}

/**
 * High-precision grep search tool (uses native grep/egrep/fgrep/rg via execFile/spawn, with Node fallback).
 */
export async function executeGrepTool(params: {
  pattern: string;
  targetPath?: string;
  text?: string;
  artifactId?: string;
  caseInsensitive?: boolean;
  regex?: boolean;
  fixedStrings?: boolean;
  lineNumbers?: boolean;
  contextLines?: number;
  invertMatch?: boolean;
  countOnly?: boolean;
  includeGlob?: string;
  maxResults?: number;
  allowedRoots?: string[];
}): Promise<CliRunResult> {
  const startedAt = Date.now();
  const pattern = String(params.pattern ?? '');
  if (!pattern) {
    throw new Error('يرجى تحديد نص أو نمط البحث (pattern).');
  }

  const allowedRoots = params.allowedRoots?.length ? params.allowedRoots : [WORKSPACE_ROOT];
  const maxMatches = Math.min(250, Math.max(5, Number(params.maxResults || 120)));

  let stdinBuf: Buffer | string | undefined = undefined;
  if (params.artifactId) {
    const art = getUploadedArtifact(params.artifactId.trim());
    if (!art) throw new Error(`المرفق '${params.artifactId}' غير موجود أو انتهت صلاحيته.`);
    stdinBuf = art.buffer;
  } else if (typeof params.text === 'string') {
    stdinBuf = params.text;
  }

  const grepBin =
    resolveExecutableInPath('grep') ||
    resolveExecutableInPath('rg') ||
    resolveExecutableInPath('egrep');

  if (!grepBin) {
    const out = await runNodeGrepFallback({
      pattern,
      targetPath: params.targetPath,
      stdinText: typeof stdinBuf === 'string' ? stdinBuf : stdinBuf?.toString('utf8'),
      caseInsensitive: params.caseInsensitive,
      regex: params.regex !== false && !params.fixedStrings,
      lineNumbers: params.lineNumbers,
      invertMatch: params.invertMatch,
      maxResults: maxMatches,
      cwd: WORKSPACE_ROOT,
      allowedRoots,
    });
    return {
      ok: true,
      command: `grep ${pattern}`,
      binary: 'grep',
      resolvedPath: null,
      exitCode: out ? 0 : 1,
      stdout: out || '(0 matches)',
      stderr: '',
      mode: 'node-fallback',
      durationMs: Date.now() - startedAt,
    };
  }

  const isRg = path.basename(grepBin) === 'rg';
  const args: string[] = [];

  if (isRg) {
    if (params.caseInsensitive) args.push('-i');
    if (params.fixedStrings) args.push('-F');
    if (params.lineNumbers !== false) args.push('-n');
    if (params.invertMatch) args.push('-v');
    if (params.countOnly) args.push('-c');
    if (typeof params.contextLines === 'number' && params.contextLines > 0) {
      args.push('-C', String(Math.min(5, Math.floor(params.contextLines))));
    }
    if (params.includeGlob && /^[a-zA-Z0-9.*?_-]+$/.test(params.includeGlob)) {
      args.push('--glob', params.includeGlob);
    }
    args.push('--max-count', String(maxMatches));
    args.push('--glob', '!.env*', '--glob', '!*.pem', '--glob', '!*.key');
    args.push('--', pattern);
  } else {
    if (!stdinBuf) args.push('-r');
    if (params.caseInsensitive) args.push('-i');
    if (params.fixedStrings) {
      args.push('-F');
    } else if (params.regex !== false) {
      args.push('-E');
    }
    if (params.lineNumbers !== false) args.push('-n');
    if (params.invertMatch) args.push('-v');
    if (params.countOnly) args.push('-c');
    if (typeof params.contextLines === 'number' && params.contextLines > 0) {
      args.push('-C', String(Math.min(5, Math.floor(params.contextLines))));
    }
    args.push('-m', String(maxMatches));
    if (!stdinBuf) {
      args.push(
        '--exclude-dir=node_modules',
        '--exclude-dir=.git',
        '--exclude-dir=dist',
        '--exclude=.env',
        '--exclude=.env.*',
        '--exclude=*.pem',
        '--exclude=*.key'
      );
      if (params.includeGlob && /^[a-zA-Z0-9.*?_-]+$/.test(params.includeGlob)) {
        args.push(`--include=${params.includeGlob}`);
      }
    }
    args.push('-e', pattern);
  }

  let targetDisplay = 'stdin';
  if (!stdinBuf) {
    const resolvedTarget = resolveConfinedPath(params.targetPath || '.', WORKSPACE_ROOT, allowedRoots);
    const rel = path.relative(WORKSPACE_ROOT, resolvedTarget) || '.';
    args.push(rel);
    targetDisplay = rel;
  }

  const res = await spawnBinary(grepBin, args, WORKSPACE_ROOT, stdinBuf, 9000);
  const ok = res.exitCode === 0 || res.exitCode === 1;
  return {
    ok,
    command: `${path.basename(grepBin)} ${args.join(' ')} (${targetDisplay})`.trim(),
    binary: path.basename(grepBin),
    resolvedPath: grepBin,
    exitCode: res.exitCode,
    stdout: res.stdout || (res.exitCode === 1 ? '(0 matches)' : ''),
    stderr: res.stderr,
    mode: 'native-binary',
    durationMs: Date.now() - startedAt,
  };
}

/**
 * High-precision file & directory finder (`find` / `ls` / Node fallback).
 */
export async function executeFindTool(params: {
  directory?: string;
  namePattern?: string;
  type?: 'file' | 'dir' | 'all';
  maxDepth?: number;
  maxResults?: number;
  allowedRoots?: string[];
}): Promise<CliRunResult> {
  const startedAt = Date.now();
  const allowedRoots = params.allowedRoots?.length ? params.allowedRoots : [WORKSPACE_ROOT];
  const resolvedDir = resolveConfinedPath(params.directory || '.', WORKSPACE_ROOT, allowedRoots);
  const relDir = path.relative(WORKSPACE_ROOT, resolvedDir) || '.';
  const maxDepth = Math.min(8, Math.max(1, Number(params.maxDepth || 4)));
  const maxResults = Math.min(250, Math.max(10, Number(params.maxResults || 120)));

  const findBin = resolveExecutableInPath('find');
  if (findBin) {
    const args: string[] = [
      relDir,
      '-maxdepth',
      String(maxDepth),
      '(',
      '-name',
      'node_modules',
      '-o',
      '-name',
      '.git',
      '-o',
      '-name',
      '.env*',
      ')',
      '-prune',
      '-o',
    ];
    if (params.type === 'file') args.push('-type', 'f');
    else if (params.type === 'dir') args.push('-type', 'd');
    if (params.namePattern && /^[a-zA-Z0-9.*?_-]+$/.test(params.namePattern)) {
      args.push('-iname', params.namePattern);
    }
    args.push('-print');

    const res = await spawnBinary(findBin, args, WORKSPACE_ROOT, undefined, 8000);
    const lines = res.stdout.split(/\r?\n/).filter(Boolean).slice(0, maxResults);
    return {
      ok: res.exitCode === 0,
      command: `find ${args.join(' ')}`,
      binary: 'find',
      resolvedPath: findBin,
      exitCode: res.exitCode,
      stdout: lines.join('\n') || '(no matching files)',
      stderr: res.stderr,
      mode: 'native-binary',
      durationMs: Date.now() - startedAt,
    };
  }

  // Pure Node fallback
  const found: string[] = [];
  const nameRe = params.namePattern
    ? new RegExp(
        '^' +
          params.namePattern
            .replace(/[.+^${}()|[\]\\]/g, '\\$&')
            .replace(/\*/g, '.*')
            .replace(/\?/g, '.') +
          '$',
        'i'
      )
    : null;

  const walk = async (dir: string, depth: number) => {
    if (depth > maxDepth || found.length >= maxResults) return;
    const entries = await fs.readdir(dir, { withFileTypes: true });
    for (const ent of entries) {
      if (found.length >= maxResults) break;
      if (ent.name === 'node_modules' || ent.name === '.git' || ent.name.startsWith('.env')) continue;
      const full = path.join(dir, ent.name);
      const isDir = ent.isDirectory();
      const matchesType =
        !params.type ||
        params.type === 'all' ||
        (params.type === 'dir' && isDir) ||
        (params.type === 'file' && ent.isFile());
      if (matchesType && (!nameRe || nameRe.test(ent.name))) {
        found.push(path.relative(WORKSPACE_ROOT, full) || ent.name);
      }
      if (isDir) {
        await walk(full, depth + 1);
      }
    }
  };
  await walk(resolvedDir, 1);

  return {
    ok: true,
    command: `find ${relDir} -maxdepth ${maxDepth}`,
    binary: 'find',
    resolvedPath: null,
    exitCode: 0,
    stdout: found.join('\n') || '(no matching files)',
    stderr: '',
    mode: 'node-fallback',
    durationMs: Date.now() - startedAt,
  };
}

/**
 * Executes any allowlisted available CLI command strictly with `shell: false`,
 * path confinement, dangerous-flag filtering, and SSRF validation.
 */
export async function executeCliRunCommand(opts: CliRunOptions): Promise<CliRunResult> {
  const startedAt = Date.now();
  let cmd = String(opts.command || '').trim();
  let rawArgs = Array.isArray(opts.args) ? opts.args.map(String) : [];

  // If caller passed a single command line string like `grep -rn foo src` in `command`
  if (rawArgs.length === 0 && /\s/.test(cmd)) {
    const tokens = cmd.match(/"[^"]*"|'[^']*'|\S+/g) || [];
    cmd = (tokens[0] || '').replace(/^["']|["']$/g, '');
    rawArgs = tokens.slice(1).map((t) => t.replace(/^["']|["']$/g, ''));
  }

  const baseCmd = path.basename(cmd).toLowerCase();
  const spec = CATALOG_BY_NAME.get(baseCmd);
  if (!spec) {
    throw new Error(
      `الأمر '${cmd}' غير مدرج في قائمة أدوات run_command الآمنة المتاحة. الأوامر المدعومة: ${CLI_COMMAND_CATALOG.map((c) => c.name).join(', ')}`
    );
  }

  const allowedRoots = opts.allowedRoots?.length ? opts.allowedRoots : [WORKSPACE_ROOT];
  const cwdResolved = opts.cwd
    ? resolveConfinedPath(opts.cwd, WORKSPACE_ROOT, allowedRoots)
    : WORKSPACE_ROOT;

  let stdinBuf: Buffer | string | undefined = opts.stdin;
  if (!stdinBuf && opts.artifactId) {
    const art = getUploadedArtifact(opts.artifactId.trim());
    if (!art) {
      throw new Error(`المرفق '${opts.artifactId}' غير موجود أو انتهت صلاحيته.`);
    }
    stdinBuf = art.buffer;
  }

  const args = rawArgs.slice(0, 28);

  // Special SSRF-guarded HTTP handler for curl / wget (never spawns native curl/wget)
  if (baseCmd === 'curl' || baseCmd === 'wget') {
    const forbiddenNetFlags = [
      '-o',
      '--output',
      '--output-document',
      '-O',
      '-K',
      '--config',
      '-T',
      '--upload-file',
      '-d',
      '--data',
      '--data-binary',
      '-D',
      '--dump-header',
      '-b',
      '-c',
      '--cookie',
      '--cookie-jar',
    ];
    if (
      args.some(
        (a) =>
          forbiddenNetFlags.includes(a.split('=')[0]) ||
          /^-o.+/i.test(a) ||
          /^-K.+/.test(a) ||
          /^-D.+/.test(a)
      )
    ) {
      throw new Error(`الأمر ${baseCmd} مسموح للقراءة والفحص فقط (بدون كتابة ملفات أو إرسال بيانات).`);
    }
    const urlArg = args.find((a) => /^https?:\/\//i.test(a) || (!a.startsWith('-') && a.includes('.')));
    if (!urlArg) {
      throw new Error(`يرجى تزويد رابط http/https صالح لأمر ${baseCmd}.`);
    }
    if (!opts.fetchPublicUrl) {
      throw new Error(`فحص الروابط عبر ${baseCmd} غير مفعّل في هذا السياق.`);
    }
    const fetched = await opts.fetchPublicUrl(urlArg);
    return {
      ok: true,
      command: `${baseCmd} ${args.join(' ')}`.trim(),
      binary: baseCmd,
      resolvedPath: resolveExecutableInPath(baseCmd),
      exitCode: 0,
      stdout: JSON.stringify(fetched, null, 2).slice(0, MAX_STDOUT_CHARS),
      stderr: '',
      mode: 'ssrf-guarded-http',
      durationMs: Date.now() - startedAt,
    };
  }

  // Network hostname / IP validation for DNS / ping / traceroute / whois / openssl s_client
  if (['dig', 'nslookup', 'host', 'whois', 'ping', 'traceroute'].includes(baseCmd)) {
    const target = args.find((a) => !a.startsWith('-')) || '';
    if (!isSafeNetworkTarget(target)) {
      throw new Error(`الهدف الشبكي '${target}' غير صالح أو ينتمي لنطاق خاص/محلي محظور.`);
    }
    if (!net.isIP(target)) {
      const resolved = await dns.lookup(target, { all: true }).catch(() => []);
      if (!resolved.length || resolved.some((r) => !isSafeNetworkTarget(r.address))) {
        throw new Error('النطاق يشير إلى عنوان خاص أو محلي محظور.');
      }
    }

    const nativeBin = resolveExecutableInPath(baseCmd);
    if (!nativeBin && (baseCmd === 'dig' || baseCmd === 'nslookup' || baseCmd === 'host') && opts.dnsLookupFn) {
      const dnsData = await opts.dnsLookupFn(target);
      return {
        ok: true,
        command: `${baseCmd} ${args.join(' ')}`.trim(),
        binary: baseCmd,
        resolvedPath: null,
        exitCode: 0,
        stdout: JSON.stringify(dnsData, null, 2),
        stderr: '',
        mode: 'node-fallback',
        note: `تم التنفيذ عبر محرك DNS المدمج (الأداة ${baseCmd} غير مثبتة في النظام الحالي).`,
        durationMs: Date.now() - startedAt,
      };
    }

    if (!nativeBin) {
      throw new Error(`الأداة '${baseCmd}' غير مثبتة حالياً في هذا النظام.`);
    }

    const safeNetArgs =
      baseCmd === 'ping'
        ? ['-c', '3', '-W', '3', target]
        : baseCmd === 'traceroute'
        ? ['-m', '12', '-w', '2', target]
        : [target];

    const res = await spawnBinary(nativeBin, safeNetArgs, cwdResolved, undefined, 9000);
    return {
      ok: res.exitCode === 0,
      command: `${baseCmd} ${safeNetArgs.join(' ')}`,
      binary: baseCmd,
      resolvedPath: nativeBin,
      exitCode: res.exitCode,
      stdout: res.stdout,
      stderr: res.stderr,
      mode: 'native-binary',
      durationMs: Date.now() - startedAt,
    };
  }

  // Strictly read-only Git validation
  if (baseCmd === 'git') {
    const allowedGitSub = new Set([
      'status',
      'log',
      'show',
      'diff',
      'branch',
      'tag',
      'rev-parse',
      'ls-files',
      'shortlog',
      'describe',
      '--version',
      '-v',
    ]);
    const sub = args.find((a) => a !== '--no-pager') || 'status';
    if (!allowedGitSub.has(sub)) {
      throw new Error(`يُسمح فقط بأوامر Git للقراءة والاستعلام (${Array.from(allowedGitSub).join(', ')}).`);
    }
    if (args.some((a) => a === '-c' || a.startsWith('--exec') || a.startsWith('--upload-pack') || a.startsWith('--git-dir'))) {
      throw new Error('معاملات Git التنفيذية محظورة.');
    }
  }

  // Strictly read-only node / npm inspection
  if (baseCmd === 'node') {
    const allowedNodeFlags = new Set(['-v', '--version', '-p']);
    if (args.length === 0 || args.some((a) => !allowedNodeFlags.has(a)) || args.includes('-p')) {
      // Allow ONLY `-v` / `--version` safely on remote run_command
      if (!(args.length === 1 && (args[0] === '-v' || args[0] === '--version'))) {
        throw new Error('في run_command يُسمح فقط بفحص إصدار node (-v). لتشغيل السكربتات على جهازك استخدم local_command_exec.');
      }
    }
  }

  if (baseCmd === 'npm') {
    const allowedNpmSubs = new Set(['-v', '--version', 'ls', 'list', 'outdated', 'view', 'info']);
    const sub = args[0] || '--version';
    if (!allowedNpmSubs.has(sub)) {
      throw new Error('يُسمح فقط باستعلامات npm للقراءة فقط (--version, ls, outdated, view).');
    }
  }

  // Strictly read-only find validation
  if (baseCmd === 'find') {
    const forbiddenFindFlags = new Set([
      '-exec',
      '-execdir',
      '-ok',
      '-okdir',
      '-delete',
      '-fprint',
      '-fprint0',
      '-fprintf',
      '-fls',
      '-l',
      '-h',
      '-follow',
    ]);
    if (args.some((a) => forbiddenFindFlags.has(a.toLowerCase()))) {
      throw new Error('معاملات الحذف والتنفيذ وتتبع الروابط (-exec / -delete / -L) محظورة داخل find.');
    }
  }

  // Strictly read-only sed / awk validation
  if (baseCmd === 'sed') {
    if (
      args.some(
        (a) =>
          a === '-i' ||
          a.startsWith('-i') ||
          a.startsWith('--in-place') ||
          a === '-f' ||
          a.startsWith('-f') ||
          a.startsWith('--file')
      )
    ) {
      throw new Error('وضع تعديل الملفات (-i) أو (-f) محظور داخل sed.');
    }
    const sedScripts: string[] = [];
    for (let idx = 0; idx < args.length; idx++) {
      const a = args[idx];
      if ((a === '-e' || a === '--expression') && args[idx + 1]) {
        sedScripts.push(args[++idx]);
      } else if (a.startsWith('-e') && a.length > 2) {
        sedScripts.push(a.slice(2));
      } else if (a.startsWith('--expression=')) {
        sedScripts.push(a.slice('--expression='.length));
      } else if (!a.startsWith('-')) {
        sedScripts.push(a);
      }
    }
    if (
      sedScripts.some(
        (s) =>
          /(?:^|[;\s])(w|W|e)\b/.test(s) ||
          /\/[a-zA-Z0-9]*[eEwW][a-zA-Z0-9]*(?:$|;|\s)/.test(s) ||
          /s([^\w\s])[\s\S]*\1[\s\S]*\1[a-zA-Z0-9]*[eEwW]/.test(s)
      )
    ) {
      throw new Error('تعليمات الكتابة أو التنفيذ داخل sed محظورة.');
    }
  }

  if (baseCmd === 'sort' && args.some((a) => a === '-o' || a.startsWith('-o') || a.startsWith('--output'))) {
    throw new Error('معامل الإخراج إلى ملف (-o) محظور داخل sort.');
  }

  if (baseCmd === 'xmllint' && args.some((a) => a === '-o' || a.startsWith('-o') || a.startsWith('--output'))) {
    throw new Error('معامل الإخراج إلى ملف (--output) محظور داخل xmllint.');
  }

  if (
    (baseCmd === 'grep' || baseCmd === 'egrep' || baseCmd === 'fgrep' || baseCmd === 'rg' || baseCmd === 'ack' || baseCmd === 'ag') &&
    args.some(
      (a) =>
        /^-[^-]*f/.test(a) ||
        a.startsWith('--file') ||
        a.startsWith('--exclude-from') ||
        a.startsWith('--ignore-file') ||
        a.startsWith('--pre') ||
        a === '-L' ||
        a === '--follow'
    )
  ) {
    throw new Error('قراءة الأنماط من ملف خارجي أو أوامر ما قبل المعالجة أو تتبع الروابط محظورة.');
  }

  if (baseCmd === 'awk' || baseCmd === 'gawk') {
    if (
      args.some(
        (a) =>
          a === '-f' ||
          a.startsWith('-f') ||
          a.startsWith('--file') ||
          /(?:system\s*\(|getline|\|\s*"|(?:print|printf)[^>]*>>?\s*["'(a-zA-Z0-9_/.~-])/.test(a)
      )
    ) {
      throw new Error('استدعاءات system() أو getline أو إعادة توجيه الكتابة إلى ملفات محظورة داخل awk.');
    }
  }

  // Strictly list-only archive tools
  if (baseCmd === 'tar') {
    if (
      args.some(
        (a) =>
          a.startsWith('--use-compress-program') ||
          a.startsWith('--to-command') ||
          a.startsWith('--checkpoint-action') ||
          a.startsWith('--rsh-command') ||
          a === '-I' ||
          a.startsWith('-I') ||
          a.startsWith('--files-from') ||
          a.startsWith('--exclude-from')
      )
    ) {
      throw new Error('معاملات التنفيذ الخارجية محظورة داخل tar.');
    }
    const allowedTarFlags = new Set(['-t', '-v', '-z', '-j', '-J', '-f', '-tf', '-tvf', '-ztf', '-ztvf', '-jtf', '-jtvf', '-Jtf', '-Jtvf', '--list']);
    const flagArgs = args.filter((a) => a.startsWith('-'));
    const hasListFlag = flagArgs.some((a) => /^-[tvzjJ]*t[tvzjJf]*$/.test(a) || a === '--list');
    const invalidTarFlag = flagArgs.find((a) => !allowedTarFlags.has(a));
    if (!hasListFlag || invalidTarFlag) {
      throw new Error('يُسمح لأمر tar بعرض محتويات الأرشيف فقط (-tf / -tvf).');
    }
  }

  if (baseCmd === 'gzip') {
    if (!args.some((a) => a === '-l' || a === '-t' || a === '--list' || a === '--test')) {
      throw new Error('يُسمح لأمر gzip بفحص أو عرض معلومات الأرشيف فقط (-l / -t).');
    }
  }

  if (baseCmd === 'zip' || baseCmd === 'unzip') {
    if (!args.some((a) => a === '-l' || a === '-sf' || a === '-t')) {
      throw new Error(`يُسمح لأمر ${baseCmd} بعرض المحتويات أو الفحص فقط (-l / -sf / -t).`);
    }
  }

  // Validate openSSL strictly (no arbitrary private key dumping, library engines, or file output)
  if (baseCmd === 'openssl') {
    const sub = (args[0] || 'version').toLowerCase();
    const allowedOpenSsl = new Set(['version', 'x509', 'dgst', 's_client', 'ciphers']);
    if (!allowedOpenSsl.has(sub)) {
      throw new Error(`الأمر الفرعي '${sub}' غير مسموح في openssl؛ المتاح: version, x509, dgst, s_client, ciphers`);
    }
    const forbiddenSslFlags = new Set(['-out', '-keyout', '-passout', '-engine', '-keylogfile', '-sess_out', '-proxy']);
    if (args.some((a) => forbiddenSslFlags.has(a.split('=')[0].toLowerCase()))) {
      throw new Error('معاملات الكتابة إلى ملف أو تحميل المحركات محظورة داخل openssl.');
    }
    const inIdx = args.indexOf('-in');
    if (inIdx !== -1 && args[inIdx + 1]) {
      const confined = resolveConfinedPath(args[inIdx + 1], cwdResolved, allowedRoots);
      args[inIdx + 1] = path.relative(cwdResolved, confined) || '.';
    }
    if (sub === 's_client') {
      const connIdx = args.indexOf('-connect');
      const target = connIdx !== -1 ? (args[connIdx + 1] || '').split(':')[0] : '';
      if (!isSafeNetworkTarget(target)) {
        throw new Error('هدف s_client غير صالح أو داخلي محظور.');
      }
      if (!net.isIP(target)) {
        const resolved = await dns.lookup(target, { all: true }).catch(() => []);
        if (!resolved.length || resolved.some((r) => !isSafeNetworkTarget(r.address))) {
          throw new Error('النطاق يشير إلى عنوان خاص أو محلي محظور.');
        }
      }
    }
  }

  // Resolve and confine path-like arguments for filesystem/text tools
  const toolsWithPathArgs = new Set([
    'grep',
    'egrep',
    'fgrep',
    'rg',
    'ack',
    'ag',
    'find',
    'fd',
    'ls',
    'tree',
    'stat',
    'du',
    'file',
    'strings',
    'hexdump',
    'xxd',
    'od',
    'head',
    'tail',
    'cat',
    'tac',
    'nl',
    'wc',
    'base64',
    'md5sum',
    'sha1sum',
    'sha256sum',
    'sha512sum',
    'cksum',
    'tar',
    'gzip',
    'zip',
    'unzip',
    'jq',
    'xmllint',
    'sed',
    'awk',
    'gawk',
    'cut',
    'tr',
    'paste',
    'sort',
    'uniq',
    'comm',
    'diff',
  ]);

  const finalArgs: string[] = [];
  if (toolsWithPathArgs.has(baseCmd)) {
    const isPatternFirstTool = ['grep', 'egrep', 'fgrep', 'rg', 'ack', 'ag', 'sed', 'awk', 'gawk', 'jq'].includes(
      baseCmd
    );
    let patternConsumed = false;
    let skipNextValForFlag = false;
    const VALUE_FLAGS_BY_CMD: Record<string, Set<string>> = {
      grep: new Set(['-e', '--regexp', '-m', '--max-count', '-C', '-A', '-B', '--include', '--exclude', '--exclude-dir']),
      egrep: new Set(['-e', '--regexp', '-m', '--max-count', '-C', '-A', '-B', '--include', '--exclude', '--exclude-dir']),
      fgrep: new Set(['-e', '--regexp', '-m', '--max-count', '-C', '-A', '-B', '--include', '--exclude', '--exclude-dir']),
      rg: new Set(['-e', '--regexp', '-m', '--max-count', '-C', '-A', '-B', '--glob', '-g', '-t', '--type']),
      ack: new Set(['-C', '-A', '-B', '-m']),
      ag: new Set(['-C', '-A', '-B', '-m', '-G']),
      sed: new Set(['-e', '--expression']),
      awk: new Set(['-F', '-v']),
      gawk: new Set(['-F', '-v']),
      head: new Set(['-n', '-c', '--lines', '--bytes']),
      tail: new Set(['-n', '-c', '--lines', '--bytes']),
      strings: new Set(['-n', '-t', '-e']),
      od: new Set(['-N', '-j', '-t', '-w']),
      xxd: new Set(['-l', '-s', '-c', '-g']),
      hexdump: new Set(['-n', '-s']),
      find: new Set(['-maxdepth', '-mindepth', '-name', '-iname', '-type', '-size', '-perm']),
      tree: new Set(['-L', '-P', '-I']),
      cut: new Set(['-d', '-f', '-c', '-b']),
      sort: new Set(['-k', '-t']),
    };
    const cmdValueFlags = VALUE_FLAGS_BY_CMD[baseCmd];

    for (let i = 0; i < args.length; i++) {
      const tok = args[i];
      if (skipNextValForFlag) {
        finalArgs.push(tok);
        skipNextValForFlag = false;
        continue;
      }

      if (tok.startsWith('-')) {
        if (tok.includes('=')) {
          const eqIdx = tok.indexOf('=');
          const flagPart = tok.slice(0, eqIdx).toLowerCase();
          const safeEqFlags = new Set([
            '--color',
            '--include',
            '--exclude',
            '--exclude-dir',
            '--glob',
            '--type',
            '--format',
            '--sort',
            '--time-style',
            '--max-count',
            '--regexp',
            '--expression',
          ]);
          if (!safeEqFlags.has(flagPart)) {
            throw new Error(`المعامل '${flagPart}' غير مسموح به بهذه الصيغة.`);
          }
          if (flagPart === '--regexp' || flagPart === '--expression') {
            patternConsumed = true;
          }
        } else if (cmdValueFlags && cmdValueFlags.has(tok)) {
          if (tok === '-e' || tok === '--regexp' || tok === '--expression') {
            patternConsumed = true;
          }
          skipNextValForFlag = true;
        }
        finalArgs.push(tok);
        continue;
      }

      if (isPatternFirstTool && !patternConsumed) {
        patternConsumed = true;
        finalArgs.push(tok);
        continue;
      }

      if (baseCmd === 'tr') {
        finalArgs.push(tok);
        continue;
      }

      // Check sensitive paths & confine inside workspace/allowedRoots
      const confined = resolveConfinedPath(tok, cwdResolved, allowedRoots);
      finalArgs.push(path.relative(cwdResolved, confined) || '.');
    }

    // Automatically protect grep/egrep/fgrep against scanning node_modules/.git/.env when searching paths
    if ((baseCmd === 'grep' || baseCmd === 'egrep' || baseCmd === 'fgrep') && !stdinBuf) {
      finalArgs.unshift(
        '--exclude-dir=node_modules',
        '--exclude-dir=.git',
        '--exclude-dir=dist',
        '--exclude=.env',
        '--exclude=.env.*',
        '--exclude=*.pem',
        '--exclude=*.key'
      );
    }
  } else {
    finalArgs.push(...args);
  }

  // `which` implemented cleanly via resolveExecutableInPath
  if (baseCmd === 'which') {
    const targets = args.filter((a) => !a.startsWith('-'));
    const lines = targets.map((t) => {
      const p = resolveExecutableInPath(t);
      return p ? `${t}: ${p}` : `${t}: not found`;
    });
    return {
      ok: true,
      command: `which ${targets.join(' ')}`,
      binary: 'which',
      resolvedPath: resolveExecutableInPath('which'),
      exitCode: 0,
      stdout: lines.join('\n') || 'Usage: which <command>',
      stderr: '',
      mode: 'native-binary',
      durationMs: Date.now() - startedAt,
    };
  }

  const resolvedBin = resolveExecutableInPath(baseCmd);
  if (!resolvedBin) {
    // Graceful Node fallbacks for grep/find/ls/jq when missing
    if (baseCmd === 'grep' || baseCmd === 'egrep' || baseCmd === 'fgrep' || baseCmd === 'rg') {
      const pattern = finalArgs.find((a) => !a.startsWith('-')) || '';
      const pathCandidate = [...finalArgs].reverse().find((a) => !a.startsWith('-') && a !== pattern);
      const out = await runNodeGrepFallback({
        pattern,
        targetPath: pathCandidate,
        stdinText: typeof stdinBuf === 'string' ? stdinBuf : stdinBuf?.toString('utf8'),
        caseInsensitive: finalArgs.includes('-i'),
        regex: baseCmd !== 'fgrep' && !finalArgs.includes('-F'),
        cwd: cwdResolved,
        allowedRoots,
      });
      return {
        ok: true,
        command: `${baseCmd} ${finalArgs.join(' ')}`.trim(),
        binary: baseCmd,
        resolvedPath: null,
        exitCode: out ? 0 : 1,
        stdout: out || '(0 matches)',
        stderr: '',
        mode: 'node-fallback',
        durationMs: Date.now() - startedAt,
      };
    }

    if (baseCmd === 'find') {
      const dirArg = finalArgs.find((a) => !a.startsWith('-')) || '.';
      return executeFindTool({ directory: dirArg, allowedRoots });
    }

    if (baseCmd === 'ls') {
      const dirArg = finalArgs.find((a) => !a.startsWith('-')) || '.';
      const target = resolveConfinedPath(dirArg, cwdResolved, allowedRoots);
      const entries = await fs.readdir(target, { withFileTypes: true });
      const lines = entries
        .filter((e) => !e.name.startsWith('.env'))
        .slice(0, 150)
        .map((e) => `${e.isDirectory() ? '[DIR]' : '[FILE]'} ${e.name}`);
      return {
        ok: true,
        command: `ls ${finalArgs.join(' ')}`,
        binary: 'ls',
        resolvedPath: null,
        exitCode: 0,
        stdout: lines.join('\n'),
        stderr: '',
        mode: 'node-fallback',
        durationMs: Date.now() - startedAt,
      };
    }

    if (baseCmd === 'jq') {
      const query = finalArgs.find((a) => !a.startsWith('-')) || '.';
      const fileArg = [...finalArgs].reverse().find((a) => !a.startsWith('-') && a !== query);
      let rawJson = typeof stdinBuf === 'string' ? stdinBuf : stdinBuf ? stdinBuf.toString('utf8') : '';
      if (!rawJson && fileArg) {
        const confined = resolveConfinedPath(fileArg, cwdResolved, allowedRoots);
        rawJson = await fs.readFile(confined, 'utf8');
      }
      const parsed = JSON.parse(rawJson || '{}');
      let current: any = parsed;
      if (query && query !== '.') {
        const parts = query.replace(/^\./, '').split('.').filter(Boolean);
        for (const p of parts) {
          current = current && typeof current === 'object' ? current[p] : undefined;
        }
      }
      return {
        ok: true,
        command: `jq ${finalArgs.join(' ')}`,
        binary: 'jq',
        resolvedPath: null,
        exitCode: 0,
        stdout: JSON.stringify(current, null, 2)?.slice(0, MAX_STDOUT_CHARS) || 'null',
        stderr: '',
        mode: 'node-fallback',
        note: 'تم التنفيذ عبر محلل JSON المدمج (أداة jq غير مثبتة في النظام).',
        durationMs: Date.now() - startedAt,
      };
    }

    throw new Error(`الأداة '${baseCmd}' غير متوفرة حالياً في بيئة التشغيل هذه.`);
  }

  const timeoutMs = Math.min(15_000, Math.max(2_000, Number(opts.timeoutMs || 8500)));
  const res = await spawnBinary(resolvedBin, finalArgs, cwdResolved, stdinBuf, timeoutMs);

  const grepLike = ['grep', 'egrep', 'fgrep', 'rg', 'ack', 'ag', 'diff'].includes(baseCmd);
  const ok = grepLike ? res.exitCode === 0 || res.exitCode === 1 : res.exitCode === 0;

  return {
    ok,
    command: `${baseCmd} ${finalArgs.join(' ')}`.trim(),
    binary: baseCmd,
    resolvedPath: resolvedBin,
    exitCode: res.exitCode,
    stdout:
      res.stdout ||
      (grepLike && res.exitCode === 1
        ? baseCmd === 'diff'
          ? '(no differences)'
          : '(0 matches)'
        : ''),
    stderr: res.stderr,
    mode: 'native-binary',
    durationMs: Date.now() - startedAt,
  };
}
