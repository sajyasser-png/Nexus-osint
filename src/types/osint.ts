export interface RedirectHop {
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

export interface TrackerToken {
  key: string;
  value: string;
  location: string;
}

export interface MetaDataInfo {
  title?: string;
  ogTitle?: string;
  ogDescription?: string;
  ogImage?: string;
}

export interface AiLinkThreatReport {
  threatLevel: 'SECURE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  riskScore: number;
  summaryAr: string;
  threatsFound: string[];
  securityHeadersRating: string;
  recommendationAr: string;
}

export interface SecurityHeaderAudit {
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  score: number;
  present: Array<{ header: string; value: string }>;
  missing: string[];
  technologies: string[];
  phishingSignals: string[];
}

export interface SslCertReport {
  available: boolean;
  host: string;
  resolvedIp?: string;
  protocol?: string;
  cipher?: string;
  subjectCN?: string;
  subjectOrg?: string;
  issuerCN?: string;
  issuerOrg?: string;
  validFrom?: string;
  validTo?: string;
  daysRemaining?: number;
  isExpired?: boolean;
  isSelfSigned?: boolean;
  serialNumber?: string;
  fingerprint256?: string;
  sanList: string[];
  error?: string;
}

export interface RdapReport {
  available: boolean;
  target: string;
  type: 'domain' | 'ip';
  handle?: string;
  name?: string;
  registrar?: string;
  country?: string;
  createdAt?: string;
  updatedAt?: string;
  expiresAt?: string;
  domainAgeDays?: number;
  isNewlyRegistered?: boolean;
  status: string[];
  nameservers: string[];
  abuseContact?: string;
  networkCidr?: string;
  error?: string;
}

export interface LinkTraceResponse {
  success: boolean;
  originalUrl: string;
  finalUrl: string;
  cleanUrl: string;
  totalHops: number;
  hops: RedirectHop[];
  trackers: TrackerToken[];
  metaData: MetaDataInfo;
  securityAudit?: SecurityHeaderAudit;
  sslCertificate?: SslCertReport;
  aiThreatReport?: AiLinkThreatReport;
  usedModel?: string;
}

export interface GeminiModelInfo {
  id: string;
  name: string;
  displayName: string;
  description: string;
  speed?: string;
  tier?: string;
  supportedActions?: string[];
}

export interface ModelsSyncMeta {
  lastUpdatedAt: string;
  nextRefreshAt: number;
  fromCache: boolean;
  total: number;
  liveApiCount?: number;
  newlyAddedIds?: string[];
  refreshError?: string;
}

export interface PlatformCheckResult {
  id: string;
  name: string;
  category: string;
  profileUrl: string;
  status: 'FOUND' | 'NOT_FOUND' | 'UNKNOWN';
  statusCode: number;
  confidence?: 'HIGH' | 'MEDIUM' | 'LOW';
  profileTitle?: string;
  bioSnippet?: string;
  responseTimeMs?: number;
}

export interface AiPersonaAnalysis {
  uniquenessScore: number;
  digitalFootprintRating: string;
  probableArchetypeAr: string;
  footprintSummaryAr: string;
  investigationTipsAr: string[];
}

export interface UsernameInvestigationResponse {
  success: boolean;
  username: string;
  totalPlatformsChecked: number;
  foundCount: number;
  highConfidenceCount?: number;
  results: PlatformCheckResult[];
  aiPersonaAnalysis?: AiPersonaAnalysis;
  usedModel?: string;
}

export interface GraphNode {
  id: string;
  label: string;
  type: 'TARGET' | 'HANDLE' | 'LINK' | 'DOMAIN' | 'IP' | 'EMAIL' | 'WALLET' | 'DEVICE' | 'SERVICE' | 'CVE';
  platform?: string;
  riskLevel?: 'LOW' | 'MEDIUM' | 'HIGH';
  notes?: string;
  x?: number;
  y?: number;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relation: string;
}

export interface ExifDataResult {
  fileName: string;
  fileSize: number;
  mimeType: string;
  make?: string;
  model?: string;
  dateTimeOriginal?: string;
  software?: string;
  latitude?: number;
  longitude?: number;
  exposureTime?: string;
  fNumber?: number;
  iso?: number;
  focalLength?: number;
  rawExif?: Record<string, any>;
  aiImageVerification?: string;
}

export interface EmailHeaderAnalysis {
  senderEmail: string;
  returnPath?: string;
  replyTo?: string;
  subject?: string;
  originatingIp: string;
  spfStatus: string;
  dkimStatus: string;
  dmarcStatus: string;
  isSpoofed: boolean;
  confidenceScore: number;
  anomalies?: string[];
  liveDomainPolicy?: { domain: string; spf?: string; dmarc?: string };
  hops: Array<{ step: number; from: string; by: string; ip: string; timestamp: string; delaySeconds?: number }>;
  forensicSummaryAr: string;
  usedModel?: string;
}

export interface DomainReconResponse {
  success: boolean;
  domain: string;
  durationMs: number;
  dns: {
    A: string[];
    AAAA: string[];
    MX: Array<{ exchange: string; priority: number }>;
    NS: string[];
    CNAME: string[];
    TXT: string[];
    SOA?: any;
    CAA?: any[];
  };
  emailSecurity: {
    hasSpf: boolean;
    spfRecord: string | null;
    hasDmarc: boolean;
    dmarcRecord: string | null;
    dmarcPolicy: 'reject' | 'quarantine' | 'none' | 'missing';
    verificationTokens: string[];
  };
  ssl: SslCertReport;
  rdap: RdapReport;
  subdomains: {
    domain: string;
    count: number;
    subdomains: string[];
    source: string;
    error?: string;
  };
  web: {
    reachable: boolean;
    status?: number;
    finalUrl?: string;
    title?: string;
    server?: string;
    hasRobotsTxt?: boolean;
    hasSecurityTxt?: boolean;
    securityAudit?: SecurityHeaderAudit;
    error?: string;
  };
  aiAssessment?: {
    postureGrade: string;
    summaryAr: string;
    keyFindingsAr: string[];
    recommendationsAr: string[];
  };
  usedModel?: string;
}

export interface IpIntelResponse {
  success: boolean;
  ip: string;
  ipVersion: number;
  resolvedFromDomain?: string;
  durationMs: number;
  reverseDns: string[];
  geo: {
    source: string;
    country?: string;
    countryCode?: string;
    region?: string;
    city?: string;
    latitude?: number;
    longitude?: number;
    timezone?: string;
    asn?: string;
    org?: string;
    isp?: string;
    domain?: string;
    isProxy?: boolean;
    isVpn?: boolean;
    isTor?: boolean;
    isHosting?: boolean;
  } | null;
  rdap: RdapReport;
  dnsbl: Array<{ provider: string; listed: boolean; codes: string[] }>;
  listedCount: number;
  riskScore: number;
  riskLevel: 'LOW' | 'MEDIUM' | 'HIGH';
  aiSummaryAr?: string;
  usedModel?: string;
}

export interface ShodanPortService {
  port: number;
  transport: string;
  service: string;
  category: string;
  version?: string;
  httpTitle?: string;
  bannerSnippet?: string;
  risky: boolean;
}

export interface ShodanParsedTech {
  cpe: string;
  kind: 'os' | 'hardware' | 'app';
  vendor: string;
  product: string;
  version?: string;
}

export interface ShodanBannerService {
  port: number;
  transport: string;
  product?: string;
  version?: string;
  module?: string;
  httpTitle?: string;
  sslIssuer?: string;
  bannerSnippet?: string;
}

export interface ShodanIpIntelResponse {
  success: boolean;
  ip: string;
  resolvedFromDomain?: string;
  sourceMode: 'internetdb+api' | 'internetdb';
  hostUrl: string;
  ports: number[];
  portServices: ShodanPortService[];
  exposedRiskPorts: number[];
  hostnames: string[];
  cpes: string[];
  parsedTechnologies: ShodanParsedTech[];
  vulns: string[];
  tags: string[];
  banners: ShodanBannerService[];
  os?: string;
  org?: string;
  isp?: string;
  asn?: string;
  lastUpdate?: string;
  durationMs: number;
}

export interface EmailIntelResponse {
  success: boolean;
  email: string;
  localPart: string;
  domain: string;
  durationMs: number;
  deliverableDomain: boolean;
  provider: string;
  isDisposable: boolean;
  isRoleBased: boolean;
  hasPlusAlias: boolean;
  hashes: { md5: string; sha256: string };
  mxRecords: Array<{ exchange: string; priority: number }>;
  security: {
    hasSpf: boolean;
    spfRecord: string | null;
    hasDmarc: boolean;
    dmarcRecord: string | null;
    dmarcPolicy: string;
    hasBimi: boolean;
    bimiRecord: string | null;
  };
  gravatar: {
    found: boolean;
    displayName?: string;
    profileUrl?: string;
    avatarUrl?: string;
    location?: string;
    about?: string;
    accounts?: Array<{ name: string; url: string }>;
  };
  rdap: RdapReport;
  trustScore: number;
}

export interface IocExtractResponse {
  success: boolean;
  totalCount: number;
  ipv4: Array<{ value: string; scope: string; defanged: string }>;
  ipv6: string[];
  urls: Array<{ value: string; defanged: string }>;
  domains: Array<{ value: string; defanged: string; isPunycode: boolean }>;
  emails: string[];
  hashes: { sha256: string[]; sha1: string[]; md5: string[] };
  cves: string[];
  wallets: { btc: string[]; eth: string[] };
  decodedJwts: Array<{ tokenPreview: string; header?: any; payload?: any; error?: string }>;
  decodedBase64: Array<{ encoded: string; decoded: string }>;
}

export interface TyposquatCandidateResult {
  domain: string;
  technique: string;
  techniqueAr: string;
  registered: boolean;
  aRecords: string[];
  mxRecords: string[];
  nsRecords: string[];
  riskLevel: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'NONE';
  riskReasonAr?: string;
}

export interface TyposquatScanResponse {
  success: boolean;
  domain: string;
  durationMs: number;
  totalGenerated: number;
  activeCount: number;
  criticalCount: number;
  mxReadyCount: number;
  results: TyposquatCandidateResult[];
}

export interface WaybackSnapshotItem {
  timestamp: string;
  date: string;
  year: string;
  originalUrl: string;
  statusCode: string;
  mimeType: string;
  archiveUrl: string;
}

export interface WaybackHistoryResponse {
  success: boolean;
  domain: string;
  durationMs: number;
  totalSnapshotsSampled: number;
  totalArchivedUrlsSampled: number;
  firstSeen: string | null;
  lastSeen: string | null;
  yearlyDistribution: Array<{ year: string; count: number }>;
  recentSnapshots: WaybackSnapshotItem[];
  interestingUrls: WaybackSnapshotItem[];
  allDiscoveredUrls: WaybackSnapshotItem[];
}

export interface CveIntelItem {
  cveId: string;
  published?: string;
  lastModified?: string;
  description: string;
  cvssScore?: number;
  cvssSeverity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
  cvssVector?: string;
  cwes: string[];
  epssProbability?: number;
  epssPercentile?: number;
  inCisaKev: boolean;
  kevDetails?: {
    vendorProject: string;
    product: string;
    vulnerabilityName: string;
    dateAdded: string;
    dueDate: string;
    requiredAction: string;
    ransomwareUse: string;
  };
  references: string[];
}

export interface CveIntelResponse {
  success: boolean;
  query: string;
  mode: 'cve_id' | 'keyword';
  durationMs: number;
  totalFound: number;
  kevMatchesCount: number;
  items: CveIntelItem[];
}

export interface SurfaceFingerprintResponse {
  success: boolean;
  targetUrl: string;
  host: string;
  resolvedIp: string;
  status: number;
  title?: string;
  server?: string;
  poweredBy?: string;
  durationMs: number;
  favicon: {
    url: string;
    sizeBytes: number;
    contentType: string;
    shodanMmh3Hash: number;
    shodanQuery: string;
    sha256: string;
  } | null;
  pivotIds: {
    ga4Ids: string[];
    uaIds: string[];
    gtmIds: string[];
    adsenseIds: string[];
    metaVerification: string[];
  };
  wafAndCdn: string[];
  frameworks: string[];
  robots: {
    found: boolean;
    disallowedPaths: string[];
    sitemaps: string[];
  } | null;
  securityTxt: {
    found: boolean;
    fields: Record<string, string[]>;
  } | null;
  cookieAudit: Array<{
    name: string;
    httpOnly: boolean;
    secure: boolean;
    sameSite: string;
  }>;
  thirdPartyDomains: string[];
}

export interface CryptoIntelResponse {
  success: boolean;
  network: 'BTC' | 'ETH';
  address: string;
  addressType: string;
  balance: number;
  pendingBalance?: number;
  unit: string;
  totalReceived?: number;
  totalSent?: number;
  txCount: number;
  isContract: boolean;
  bytecodeBytes?: number;
  recentTxs: Array<{
    txid: string;
    confirmed: boolean;
    blockHeight?: number;
    timestamp?: string;
    direction: 'IN' | 'OUT';
    netAmount: number;
    feeSats: number;
    explorerUrl: string;
  }>;
  explorerUrl: string;
  durationMs: number;
}

export interface LiveThreatPulseResponse {
  success: boolean;
  fetchedAt: string;
  durationMs: number;
  fromCache: boolean;
  summary: {
    kevCatalogTotal: number;
    kevRansomwareTotal: number;
    advisoriesCount: number;
    activeBotnetC2Count: number;
    recentCvesCount: number;
    activeCloudIncidents: number;
  };
  kevItems: Array<{
    cveId: string;
    vendorProject: string;
    product: string;
    vulnerabilityName: string;
    dateAdded: string;
    dueDate: string;
    requiredAction: string;
    ransomwareUse: string;
  }>;
  advisories: Array<{
    title: string;
    link: string;
    pubDate: string;
    category: string;
    summary: string;
  }>;
  recentCves: Array<{
    cveId: string;
    published: string;
    description: string;
    cvssScore?: number;
    cvssSeverity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
    epssProbability?: number;
  }>;
  botnetC2s: Array<{
    ip: string;
    port: number;
    status: string;
    malware: string;
    firstSeen: string;
    lastOnline: string;
    asNumber: string;
    asName: string;
    country: string;
  }>;
  cloudStatus: Array<{
    provider: string;
    indicator: string;
    description: string;
    url: string;
    activeIncidents: Array<{ name: string; impact: string; status: string; updatedAt: string }>;
    updatedAt: string;
  }>;
}

export interface AutoInvestigate360Response {
  success: boolean;
  target: string;
  targetType: 'cve' | 'crypto' | 'email' | 'ip' | 'url' | 'domain';
  durationMs: number;
  riskScore: number;
  riskLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  enginesRun: string[];
  signalsAr: string[];
  signalsEn: string[];
  findings: Record<string, any>;
  graphEntities: {
    nodes: GraphNode[];
    edges: GraphEdge[];
  };
}

export interface InvestigationCase {
  id: string;
  caseName: string;
  createdAt: string;
  targetName: string;
  description: string;
  linkTraces: LinkTraceResponse[];
  usernameScans: UsernameInvestigationResponse[];
  notes: string[];
  status: 'ACTIVE' | 'ARCHIVED' | 'RESOLVED';
}

export type InvestigationOperationType =
  | 'domain_recon'
  | 'ip_intel'
  | 'shodan_intel'
  | 'link_trace'
  | 'username_recon'
  | 'email_intel'
  | 'ioc_extract'
  | 'crypto_intel'
  | 'typosquat_scan'
  | 'wayback_history'
  | 'cve_intel'
  | 'surface_fingerprint'
  | 'auto_360'
  | 'js_miner'
  | 'cloud_recon'
  | 'origin_hunter'
  | 'package_audit'
  | 'entity_dossier'
  | 'exposed_audit'
  | 'ct_timeline'
  | 'email_auth_audit'
  | 'bgp_peering'
  | 'blockchain_tx'
  | 'cli_command'
  | 'forensics_exif'
  | 'email_header'
  | 'ai_analyst'
  | 'case_event';

export interface InvestigationLogEntry {
  id: string;
  timestamp: string;
  operationType: InvestigationOperationType;
  target: string;
  summaryAr: string;
  summaryEn: string;
  moduleTab: string;
  riskLevel?: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | 'INFO';
  caseId?: string | null;
  caseName?: string;
  tags?: string[];
}

export interface AudioVoiceProfile {
  id: string;
  name: string;
  gender: 'neutral' | 'female' | 'male';
  toneAr: string;
  description: string;
}

export type ArtifactCategory =
  | 'image'
  | 'video'
  | 'audio'
  | 'packet'
  | 'email'
  | 'pdf'
  | 'archive_binary'
  | 'document_code';

export interface UploadedArtifactManifest {
  artifactId: string;
  filename: string;
  mimeType: string;
  sizeBytes: number;
  category: ArtifactCategory;
  magicType: string;
  sha256: string;
  md5: string;
  entropy: number;
  multimodalSupported: boolean;
}

export interface AudioModelInfo {
  id: string;
  name: string;
  displayName: string;
  description: string;
  provider: 'gemini' | 'hybrid';
  isAudioTuned?: boolean;
  supportedVoices: AudioVoiceProfile[];
  sampleRateHz?: number;
  latency?: string;
}

export type ThemeMode = 'auto' | 'dark' | 'light';
export type ColorThemeId = 'emerald' | 'midnight' | 'crimson' | 'amber' | 'violet';

export interface BiometricCredentialSummary {
  id: string;
  label: string;
  createdAt: number;
  lastUsedAt?: number;
}

export interface PlatformSettings {
  searchDepth: 'fast' | 'balanced' | 'deep';
  googleGroundingEnabled: boolean;
  soundEffectsEnabled: boolean;
  autoReadOnComplete: boolean;
  audioModelId: string;
  voiceProfileId: string;
  speechRate: number;
  speechPitch: number;
  themeDensity: 'compact' | 'standard';
  cyberGlow: boolean;
  themeMode: ThemeMode;
  colorTheme: ColorThemeId;
  autoLockEnabled: boolean;
  autoLockTimeoutMinutes: number;
  autoLockRequirePassword: boolean;
  autoLockBiometricEnabled: boolean;
}

export interface WindowVisibilityState {
  showHeroHUD: boolean;
  showLiveClock: boolean;
  showActionPresets: boolean;
  showNetworkGraphQuick: boolean;
  showAnalystQuickBar: boolean;
  fullscreenModule: string | null;
}

export type LocalActionType =
  | 'device_info'
  | 'fs_read'
  | 'fs_write'
  | 'fs_edit'
  | 'fs_mkdir'
  | 'fs_delete'
  | 'command_exec';

export type LocalRiskLevel = 'LOW' | 'MEDIUM' | 'HIGH';

export interface LocalPermissionRequest {
  permissionId: string;
  toolName: string;
  actionType: LocalActionType;
  riskLevel: LocalRiskLevel;
  isModification: boolean;
  titleAr: string;
  titleEn: string;
  targetPath?: string;
  commandPreview?: string;
  cwd?: string;
  diffPreview?: string;
  reason?: string;
  outsideDefaultWorkspace?: boolean;
  createdAt: string;
  expiresAt: number;
}

export interface LocalPermissionResolved {
  permissionId: string;
  approved: boolean;
  decision: 'approved' | 'denied' | 'timeout' | 'cancelled';
  reason?: string;
}

export interface LocalAuditEntry {
  id: string;
  timestamp: string;
  toolName: string;
  actionType: LocalActionType;
  riskLevel: LocalRiskLevel;
  isModification: boolean;
  target: string;
  decision: 'approved' | 'denied' | 'timeout' | 'cancelled' | 'blocked';
  executed: boolean;
  summary: string;
}

export interface LocalRuntimeStatus {
  success: boolean;
  isLocalhost: boolean;
  reason: string;
  clientIp: string;
  hostHeader: string;
  port: number;
  platform: string;
  arch: string;
  osDistro?: string;
  osUser?: string;
  isRoot?: boolean;
  hostname: string;
  nodeVersion: string;
  defaultWorkspace: string;
  authorizedRoots: string[];
  pendingPermissionsCount: number;
  auditLog: LocalAuditEntry[];
  envConfigured: boolean;
}

export type CliCategoryId = 'search' | 'files' | 'forensics' | 'text' | 'network' | 'system';

export interface DiscoveredCliCommand {
  name: string;
  category: CliCategoryId;
  summaryAr: string;
  summaryEn: string;
  exampleArgs: string[];
  supportsStdin: boolean;
  hasNodeFallback?: boolean;
  available: boolean;
  executablePath: string | null;
}

export interface CliToolsDiscoveryResponse {
  success: boolean;
  platform: string;
  arch: string;
  totalCatalog: number;
  installedCount: number;
  usableWithFallbackCount: number;
  availableNames: string[];
  installedNames: string[];
  commands: DiscoveredCliCommand[];
}

export interface CliRunResponse {
  success: boolean;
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

export interface ChatToolExecutionTrace {
  id: string;
  name: string;
  args: Record<string, any>;
  status: 'running' | 'done' | 'error';
  summary?: string;
  output?: Record<string, any>;
  durationMs?: number;
}

export interface ChatGroundingData {
  isGrounded: boolean;
  searchQueries: string[];
  sources: Array<{ title: string; url: string }>;
}

export interface ChatMessageRecord {
  id: string;
  role: 'user' | 'model';
  content: string;
  attachments?: UploadedArtifactManifest[];
  thought?: string;
  tools?: ChatToolExecutionTrace[];
  grounding?: ChatGroundingData;
  usedModel?: string;
  protocol?: string;
  mode?: string;
  fallbackReason?: string;
  timestamp?: string;
  isStreaming?: boolean;
  wasInterrupted?: boolean;
}

export interface ChatSessionRecord {
  id: string;
  title: string;
  createdAt: string;
  updatedAt: string;
  model?: string;
  messages: ChatMessageRecord[];
  draftInput?: string;
  wasInterrupted?: boolean;
}

export interface LastWorkspaceActivity {
  tab: string;
  actionAr: string;
  actionEn: string;
  target?: string;
  inProgress?: boolean;
  updatedAt: string;
}

export interface WorkspaceSnapshot {
  version: number;
  updatedAt: string;
  savedBy?: 'client' | 'server-stream' | 'server-shutdown';
  activeTab: string;
  lang: 'ar' | 'en';
  selectedModel: string;
  totalScans: number;
  activeCaseId: string | null;
  isSidebarCollapsed: boolean;
  isPureChatMode: boolean;
  visibility?: WindowVisibilityState;
  settings?: Partial<PlatformSettings>;
  cases: InvestigationCase[];
  investigationLogs: InvestigationLogEntry[];
  graphNodes: GraphNode[];
  graphEdges: GraphEdge[];
  activeChatId: string | null;
  chatSessions: ChatSessionRecord[];
  chatDraftInput: string;
  lastActivity?: LastWorkspaceActivity;
}

export interface JsEndpointMinerResponse {
  success: boolean;
  targetUrl: string;
  resolvedIp: string;
  status: number;
  durationMs: number;
  scriptsScanned: number;
  scriptUrls: string[];
  apiEndpoints: string[];
  graphqlEndpoints: string[];
  cloudAssets: Array<{ provider: string; url: string }>;
  webhooksAndIntegrations: string[];
  exposedSourceMaps: string[];
  potentialSecrets: Array<{
    kind: string;
    severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
    maskedPreview: string;
    sourceUrl: string;
  }>;
  externalDomains: string[];
  riskScore: number;
  riskLevel: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
}

export interface CloudTenantReconResponse {
  success: boolean;
  domain: string;
  durationMs: number;
  microsoft365: {
    usesMicrosoft365: boolean;
    tenantId?: string;
    federationBrandName?: string;
    nameSpaceType?: string;
    cloudInstance?: string;
    federationAuthUrl?: string;
  };
  mailProvider: string;
  saasVerifications: Array<{ vendor: string; rawToken: string }>;
  spfAudit: {
    hasSpf: boolean;
    rootRecord: string | null;
    totalDnsLookups: number;
    exceedsRfcLimit: boolean;
    allQualifier: string | null;
    authorizedVendors: string[];
    includeTree: Array<{ domain: string; depth: number; lookups: number; record?: string }>;
    warnings: string[];
  };
  takeoverFindings: Array<{
    subdomain: string;
    cname: string;
    provider: string;
    danglingNxdomain: boolean;
    claimableBodyMatch: boolean;
    severity: 'HIGH' | 'MEDIUM' | 'LOW';
  }>;
  checkedSubdomainsCount: number;
}

export interface OriginIpHunterResponse {
  success: boolean;
  domain: string;
  durationMs: number;
  edgeIps: string[];
  detectedWafCdn: string[];
  edgeHttpStatus?: number;
  edgeTitle?: string;
  candidateCount: number;
  candidates: Array<{
    ip: string;
    source: string;
    org?: string;
    asn?: string;
    country?: string;
    httpStatus?: number;
    httpTitle?: string;
    matchesEdgeTitle: boolean;
    confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  }>;
  conclusionAr: string;
  conclusionEn: string;
}

export interface PackageSupplyChainResponse {
  success: boolean;
  durationMs: number;
  totalAudited: number;
  vulnerablePackagesCount: number;
  packages: Array<{
    name: string;
    ecosystem: 'npm' | 'PyPI';
    versionQueried?: string;
    latestVersion?: string;
    description?: string;
    license?: string;
    homepage?: string;
    repository?: string;
    maintainersCount?: number;
    createdAt?: string;
    lastModified?: string;
    deprecated?: string;
    installScriptsRisk: string[];
    vulnerabilities: Array<{
      id: string;
      summary: string;
      severity?: string;
      fixedIn?: string;
    }>;
    riskSignals: string[];
    riskLevel: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  }>;
}

export interface EntityPublicDossierResponse {
  success: boolean;
  query: string;
  durationMs: number;
  wikipedia: {
    found: boolean;
    title?: string;
    description?: string;
    extract?: string;
    thumbnailUrl?: string;
    articleUrl?: string;
  };
  github: {
    found: boolean;
    login?: string;
    name?: string;
    type?: string;
    verifiedDomain?: string;
    email?: string;
    location?: string;
    publicRepos?: number;
    followers?: number;
    profileUrl?: string;
    topRepositories: Array<{
      fullName: string;
      stars: number;
      language?: string;
      description?: string;
      url: string;
    }>;
  };
  hackerNewsMentions: Array<{
    title: string;
    url: string;
    author: string;
    points: number;
    commentsCount: number;
    createdAt: string;
  }>;
  domainRdap?: {
    domain: string;
    registrar?: string;
    createdAt?: string;
    domainAgeDays?: number;
  };
}

export interface ExposedPathFinding {
  path: string;
  url: string;
  category: 'secret' | 'source' | 'api_spec' | 'admin' | 'recon';
  status: number;
  contentType: string;
  verifiedExposure: boolean;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  titleAr: string;
  titleEn: string;
  evidenceSnippet?: string;
}

export interface ExposedPathAuditResponse {
  success: boolean;
  targetOrigin: string;
  resolvedIp: string;
  durationMs: number;
  probedCount: number;
  exposedCount: number;
  criticalCount: number;
  findings: ExposedPathFinding[];
  riskScore: number;
  riskLevel: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
}

export interface CertTransparencyTimelineResponse {
  success: boolean;
  domain: string;
  source: string;
  durationMs: number;
  totalCertificatesSampled: number;
  uniqueSubdomainsCount: number;
  wildcardCount: number;
  earliestCertDate: string | null;
  latestCertDate: string | null;
  yearlyIssuance: Array<{ year: string; count: number }>;
  issuers: Array<{ name: string; count: number }>;
  sensitiveHosts: Array<{ hostname: string; tag: string }>;
  subdomains: string[];
  recentCertificates: Array<{
    id: string;
    commonName: string;
    issuerName: string;
    notBefore: string;
    notAfter: string;
  }>;
}

export interface EmailAuthDeepAuditResponse {
  success: boolean;
  domain: string;
  durationMs: number;
  score: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  spf: { present: boolean; record: string | null; policy: string | null };
  dmarc: {
    present: boolean;
    record: string | null;
    policy: string | null;
    subdomainPolicy: string | null;
    pct: number | null;
    rua: string[];
  };
  dkim: {
    probedSelectorsCount: number;
    foundSelectors: Array<{ selector: string; recordType: 'TXT' | 'CNAME'; preview: string }>;
  };
  mtaSts: {
    dnsPresent: boolean;
    dnsRecord: string | null;
    policyFetched: boolean;
    mode: string | null;
    maxAge: number | null;
    mxPatterns: string[];
  };
  tlsRpt: { present: boolean; record: string | null };
  bimi: { present: boolean; record: string | null; logoUrl: string | null };
  caa: { present: boolean; records: Array<{ flags: number; tag: string; value: string }> };
  dnssec: { signed: boolean; adFlag: boolean; dsCount: number };
  recommendationsAr: string[];
  recommendationsEn: string[];
}

export interface BgpPeeringNetworkResponse {
  success: boolean;
  query: string;
  asn: string;
  asnNumber: number;
  holder: string;
  resolvedIp?: string;
  durationMs: number;
  announcedPrefixesCount: number;
  ipv4Prefixes: string[];
  ipv6Prefixes: string[];
  upstreamsAndPeersCount: number;
  neighbours: Array<{ asn: string; type: string; power?: number }>;
  abuseContacts: string[];
  peeringDb: {
    found: boolean;
    orgName?: string;
    networkType?: string;
    website?: string;
    trafficRatio?: string;
    trafficLevels?: string;
    peeringPolicy?: string;
    ixpCount: number;
    ixps: Array<{ name: string; speedMbps?: number; ip4?: string; ip6?: string }>;
    facilitiesCount: number;
  };
}

export interface BlockchainTxInspectResponse {
  success: boolean;
  query: string;
  mode: 'BTC_TX' | 'ETH_TX' | 'ENS_PROFILE';
  network: 'BTC' | 'ETH';
  durationMs: number;
  explorerUrl: string;
  btcTx?: {
    txid: string;
    confirmed: boolean;
    blockHeight?: number;
    blockTime?: string;
    sizeBytes: number;
    feeSats: number;
    feeRateSatVb: number;
    totalInputBtc: number;
    totalOutputBtc: number;
    inputsCount: number;
    outputsCount: number;
    inputs: Array<{ address: string; valueBtc: number }>;
    outputs: Array<{ address: string; valueBtc: number; scriptType?: string }>;
  };
  ethTx?: {
    hash: string;
    status: string;
    blockNumber?: number;
    timestamp?: string;
    from: string;
    to: string | null;
    valueEth: number;
    feeEth?: number;
    gasLimit?: string;
    gasUsed?: string;
    methodName?: string;
    txTypes?: string[];
  };
  ensProfile?: {
    name: string;
    address: string | null;
    displayName?: string;
    avatar?: string;
    balanceEth?: number;
    txCount?: number;
    isContract?: boolean;
  };
}


