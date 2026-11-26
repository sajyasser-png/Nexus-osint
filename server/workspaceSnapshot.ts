import fs from 'fs';
import path from 'path';

export interface SnapshotToolTrace {
  id: string;
  name: string;
  args: Record<string, any>;
  status: 'running' | 'done' | 'error';
  summary?: string;
  output?: Record<string, any>;
  durationMs?: number;
}

export interface SnapshotGrounding {
  isGrounded: boolean;
  searchQueries: string[];
  sources: Array<{ title: string; url: string }>;
}

export interface SnapshotChatMessage {
  id: string;
  role: 'user' | 'model';
  content: string;
  attachments?: any[];
  thought?: string;
  tools?: SnapshotToolTrace[];
  grounding?: SnapshotGrounding;
  usedModel?: string;
  protocol?: string;
  mode?: string;
  fallbackReason?: string;
  timestamp?: string;
  isStreaming?: boolean;
  wasInterrupted?: boolean;
}

export interface SnapshotChatSession {
  id: string;
  title: string;
  createdAt: string;
  updatedAt: string;
  model?: string;
  messages: SnapshotChatMessage[];
  draftInput?: string;
  wasInterrupted?: boolean;
}

export interface SnapshotLastActivity {
  tab: string;
  actionAr: string;
  actionEn: string;
  target?: string;
  inProgress?: boolean;
  updatedAt: string;
}

export interface PersistedWorkspaceSnapshot {
  version: number;
  updatedAt: string;
  savedBy: 'client' | 'server-stream' | 'server-shutdown';
  activeTab: string;
  lang: 'ar' | 'en';
  selectedModel: string;
  totalScans: number;
  activeCaseId: string | null;
  isSidebarCollapsed: boolean;
  isPureChatMode: boolean;
  visibility?: Record<string, any>;
  settings?: Record<string, any>;
  cases: any[];
  investigationLogs: any[];
  graphNodes: any[];
  graphEdges: any[];
  activeChatId: string | null;
  chatSessions: SnapshotChatSession[];
  chatDraftInput: string;
  lastActivity?: SnapshotLastActivity;
}

const CACHE_DIR = path.resolve(process.cwd(), '.cache');
const SNAPSHOT_FILE = path.join(CACHE_DIR, 'nexus-workspace-snapshot.json');
const SNAPSHOT_BACKUP_FILE = path.join(CACHE_DIR, 'nexus-workspace-snapshot.bak.json');

const MAX_CHAT_SESSIONS = 60;
const MAX_MESSAGES_PER_SESSION = 200;
const MAX_LOGS = 500;
const MAX_CASES = 100;
const MAX_GRAPH_NODES = 500;
const MAX_GRAPH_EDGES = 1000;
const MAX_TEXT_LEN = 120_000;

let memorySnapshot: PersistedWorkspaceSnapshot | null = null;
let streamFlushTimer: NodeJS.Timeout | null = null;
let activeStreamIds = new Set<string>();

function createEmptySnapshot(): PersistedWorkspaceSnapshot {
  return {
    version: 1,
    updatedAt: new Date().toISOString(),
    savedBy: 'client',
    activeTab: 'analyst',
    lang: 'ar',
    selectedModel: 'gemini-4-hydrogen',
    totalScans: 0,
    activeCaseId: null,
    isSidebarCollapsed: false,
    isPureChatMode: false,
    cases: [],
    investigationLogs: [],
    graphNodes: [],
    graphEdges: [],
    activeChatId: null,
    chatSessions: [],
    chatDraftInput: '',
  };
}

function clampString(val: unknown, maxLen = 2048, fallback = ''): string {
  if (typeof val !== 'string') return fallback;
  return val.length > maxLen ? val.slice(0, maxLen) : val;
}

function sanitizePlainValue(val: unknown, depth = 0): any {
  if (depth > 8) return undefined;
  if (val === null || val === undefined) return val;
  if (typeof val === 'boolean' || typeof val === 'number') {
    return Number.isFinite(val) || typeof val === 'boolean' ? val : null;
  }
  if (typeof val === 'string') {
    return val.length > MAX_TEXT_LEN ? val.slice(0, MAX_TEXT_LEN) : val;
  }
  if (Array.isArray(val)) {
    return val.slice(0, 500).map((item) => sanitizePlainValue(item, depth + 1));
  }
  if (typeof val === 'object') {
    const out: Record<string, any> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      if (k.toLowerCase().includes('password') && k !== 'autoLockRequirePassword') continue;
      if (k.toLowerCase().includes('apikey') || k === 'customKeyDraft') continue;
      const cleaned = sanitizePlainValue(v, depth + 1);
      if (cleaned !== undefined) {
        out[k] = cleaned;
      }
    }
    return out;
  }
  return undefined;
}

function sanitizeChatMessage(raw: any, normalizeStreamingOnBoot = false): SnapshotChatMessage | null {
  if (!raw || typeof raw !== 'object') return null;
  const id = clampString(raw.id, 128);
  const role = raw.role === 'user' || raw.role === 'model' ? raw.role : null;
  if (!id || !role) return null;

  const wasStreamingNow = Boolean(raw.isStreaming);
  const isStreaming = normalizeStreamingOnBoot ? false : wasStreamingNow;
  const wasInterrupted = normalizeStreamingOnBoot
    ? Boolean(raw.wasInterrupted || wasStreamingNow)
    : Boolean(raw.wasInterrupted);

  const tools = Array.isArray(raw.tools)
    ? raw.tools.slice(0, 50).map((t: any) => ({
        id: clampString(t?.id, 128, `tool_${Math.random().toString(36).slice(2, 8)}`),
        name: clampString(t?.name, 100, 'tool'),
        args: sanitizePlainValue(t?.args && typeof t.args === 'object' ? t.args : {}) || {},
        status:
          normalizeStreamingOnBoot && t?.status === 'running'
            ? ('error' as const)
            : t?.status === 'done' || t?.status === 'error' || t?.status === 'running'
            ? t.status
            : ('done' as const),
        summary: typeof t?.summary === 'string' ? clampString(t.summary, 1000) : undefined,
        output: t?.output && typeof t.output === 'object' ? sanitizePlainValue(t.output) : undefined,
        durationMs: typeof t?.durationMs === 'number' ? t.durationMs : undefined,
      }))
    : undefined;

  return {
    id,
    role,
    content: clampString(raw.content, MAX_TEXT_LEN, ''),
    attachments: Array.isArray(raw.attachments)
      ? raw.attachments.slice(0, 10).map((a: any) => sanitizePlainValue(a))
      : undefined,
    thought: typeof raw.thought === 'string' ? clampString(raw.thought, MAX_TEXT_LEN) : undefined,
    tools,
    grounding:
      raw.grounding && typeof raw.grounding === 'object'
        ? {
            isGrounded: Boolean(raw.grounding.isGrounded),
            searchQueries: Array.isArray(raw.grounding.searchQueries)
              ? raw.grounding.searchQueries.slice(0, 30).map((q: any) => clampString(q, 300))
              : [],
            sources: Array.isArray(raw.grounding.sources)
              ? raw.grounding.sources.slice(0, 40).map((s: any) => ({
                  title: clampString(s?.title, 300),
                  url: clampString(s?.url, 2048),
                }))
              : [],
          }
        : undefined,
    usedModel: typeof raw.usedModel === 'string' ? clampString(raw.usedModel, 120) : undefined,
    protocol: typeof raw.protocol === 'string' ? clampString(raw.protocol, 64) : undefined,
    mode: typeof raw.mode === 'string' ? clampString(raw.mode, 64) : undefined,
    fallbackReason:
      typeof raw.fallbackReason === 'string' ? clampString(raw.fallbackReason, 400) : undefined,
    timestamp: typeof raw.timestamp === 'string' ? clampString(raw.timestamp, 64) : undefined,
    isStreaming,
    wasInterrupted,
  };
}

function sanitizeChatSession(raw: any, normalizeStreamingOnBoot = false): SnapshotChatSession | null {
  if (!raw || typeof raw !== 'object') return null;
  const id = clampString(raw.id, 128);
  if (!id) return null;
  const rawMessages: unknown[] = Array.isArray(raw.messages) ? raw.messages : [];
  const messages: SnapshotChatMessage[] = rawMessages
    .slice(-MAX_MESSAGES_PER_SESSION)
    .map((m) => sanitizeChatMessage(m, normalizeStreamingOnBoot))
    .filter((m: SnapshotChatMessage | null): m is SnapshotChatMessage => Boolean(m));

  const anyMessageInterrupted = messages.some((m: SnapshotChatMessage) => m.wasInterrupted);
  return {
    id,
    title: clampString(raw.title, 160, 'محادثة استخبارية'),
    createdAt: clampString(raw.createdAt, 64, new Date().toISOString()),
    updatedAt: clampString(raw.updatedAt, 64, new Date().toISOString()),
    model: typeof raw.model === 'string' ? clampString(raw.model, 120) : undefined,
    messages,
    draftInput: typeof raw.draftInput === 'string' ? clampString(raw.draftInput, 32_000) : undefined,
    wasInterrupted: Boolean(raw.wasInterrupted || (normalizeStreamingOnBoot && anyMessageInterrupted)),
  };
}

export function sanitizeSnapshotInput(
  raw: any,
  opts?: { normalizeStreamingOnBoot?: boolean; savedBy?: PersistedWorkspaceSnapshot['savedBy'] }
): PersistedWorkspaceSnapshot {
  const base = createEmptySnapshot();
  if (!raw || typeof raw !== 'object') return base;
  const normalizeBoot = Boolean(opts?.normalizeStreamingOnBoot);

  const rawSessions: unknown[] = Array.isArray(raw.chatSessions) ? raw.chatSessions : [];
  const chatSessions: SnapshotChatSession[] = rawSessions
    .slice(0, MAX_CHAT_SESSIONS)
    .map((s) => sanitizeChatSession(s, normalizeBoot))
    .filter((s: SnapshotChatSession | null): s is SnapshotChatSession => Boolean(s));

  const validTabs = new Set([
    'analyst',
    'livepulse',
    'powerlab',
    'domain',
    'ipintel',
    'spoofing',
    'threatlab',
    'tracer',
    'correlator',
    'ioclab',
    'forensics',
    'graph',
    'log',
  ]);
  const activeTab = typeof raw.activeTab === 'string' && validTabs.has(raw.activeTab) ? raw.activeTab : 'analyst';

  return {
    version: typeof raw.version === 'number' ? raw.version : 1,
    updatedAt: clampString(raw.updatedAt, 64, new Date().toISOString()),
    savedBy: opts?.savedBy || (raw.savedBy === 'server-stream' || raw.savedBy === 'server-shutdown' ? raw.savedBy : 'client'),
    activeTab,
    lang: raw.lang === 'en' ? 'en' : 'ar',
    selectedModel: clampString(raw.selectedModel, 120, 'gemini-4-hydrogen'),
    totalScans: typeof raw.totalScans === 'number' && Number.isFinite(raw.totalScans) ? Math.max(0, Math.floor(raw.totalScans)) : 0,
    activeCaseId: typeof raw.activeCaseId === 'string' ? clampString(raw.activeCaseId, 128) : null,
    isSidebarCollapsed: Boolean(raw.isSidebarCollapsed),
    isPureChatMode: Boolean(raw.isPureChatMode),
    visibility: raw.visibility && typeof raw.visibility === 'object' ? sanitizePlainValue(raw.visibility) : undefined,
    settings: raw.settings && typeof raw.settings === 'object' ? sanitizePlainValue(raw.settings) : undefined,
    cases: Array.isArray(raw.cases) ? raw.cases.slice(0, MAX_CASES).map((c: any) => sanitizePlainValue(c)) : [],
    investigationLogs: Array.isArray(raw.investigationLogs)
      ? raw.investigationLogs.slice(0, MAX_LOGS).map((l: any) => sanitizePlainValue(l))
      : [],
    graphNodes: Array.isArray(raw.graphNodes)
      ? raw.graphNodes.slice(0, MAX_GRAPH_NODES).map((n: any) => sanitizePlainValue(n))
      : [],
    graphEdges: Array.isArray(raw.graphEdges)
      ? raw.graphEdges.slice(0, MAX_GRAPH_EDGES).map((e: any) => sanitizePlainValue(e))
      : [],
    activeChatId: typeof raw.activeChatId === 'string' ? clampString(raw.activeChatId, 128) : null,
    chatSessions,
    chatDraftInput: clampString(raw.chatDraftInput, 32_000, ''),
    lastActivity:
      raw.lastActivity && typeof raw.lastActivity === 'object'
        ? {
            tab: clampString(raw.lastActivity.tab, 64, activeTab),
            actionAr: clampString(raw.lastActivity.actionAr, 300),
            actionEn: clampString(raw.lastActivity.actionEn, 300),
            target:
              typeof raw.lastActivity.target === 'string'
                ? clampString(raw.lastActivity.target, 300)
                : undefined,
            inProgress: Boolean(raw.lastActivity.inProgress),
            updatedAt: clampString(raw.lastActivity.updatedAt, 64, new Date().toISOString()),
          }
        : undefined,
  };
}

function writeSnapshotAtomically(snapshot: PersistedWorkspaceSnapshot): void {
  try {
    fs.mkdirSync(CACHE_DIR, { recursive: true });
    const serialized = JSON.stringify(snapshot);
    const tmpFile = `${SNAPSHOT_FILE}.tmp`;
    fs.writeFileSync(tmpFile, serialized, 'utf8');
    if (fs.existsSync(SNAPSHOT_FILE)) {
      try {
        fs.copyFileSync(SNAPSHOT_FILE, SNAPSHOT_BACKUP_FILE);
      } catch {
        // Best-effort backup copy
      }
    }
    fs.renameSync(tmpFile, SNAPSHOT_FILE);
  } catch (err: any) {
    console.warn('[Workspace Snapshot] Failed persisting state:', err?.message);
  }
}

function loadSnapshotFromDiskOnBoot(): PersistedWorkspaceSnapshot | null {
  const candidates = [SNAPSHOT_FILE, SNAPSHOT_BACKUP_FILE];
  for (const filePath of candidates) {
    try {
      if (!fs.existsSync(filePath)) continue;
      const raw = fs.readFileSync(filePath, 'utf8');
      if (!raw || !raw.trim()) continue;
      const parsed = JSON.parse(raw);
      return sanitizeSnapshotInput(parsed, { normalizeStreamingOnBoot: true });
    } catch {
      // Try backup file next
    }
  }
  return null;
}

// Hydrate snapshot on server boot
memorySnapshot = loadSnapshotFromDiskOnBoot();

export function getWorkspaceSnapshot(): PersistedWorkspaceSnapshot | null {
  if (!memorySnapshot) {
    memorySnapshot = loadSnapshotFromDiskOnBoot();
  }
  return memorySnapshot;
}

export function saveWorkspaceSnapshot(raw: any): PersistedWorkspaceSnapshot {
  const sanitized = sanitizeSnapshotInput(raw, { savedBy: 'client' });
  sanitized.updatedAt = new Date().toISOString();

  // Preserve any active server-stream messages if server is actively streaming that session
  if (memorySnapshot && activeStreamIds.size > 0 && sanitized.activeChatId && activeStreamIds.has(sanitized.activeChatId)) {
    const existingActive = memorySnapshot.chatSessions.find((s) => s.id === sanitized.activeChatId);
    const incomingActive = sanitized.chatSessions.find((s) => s.id === sanitized.activeChatId);
    if (existingActive && incomingActive && existingActive.messages.length >= incomingActive.messages.length) {
      incomingActive.messages = existingActive.messages;
    }
  }

  memorySnapshot = sanitized;
  writeSnapshotAtomically(memorySnapshot);
  return memorySnapshot;
}

function scheduleStreamFlush(): void {
  if (streamFlushTimer) return;
  streamFlushTimer = setTimeout(() => {
    streamFlushTimer = null;
    if (memorySnapshot) {
      writeSnapshotAtomically(memorySnapshot);
    }
  }, 900);
}

export function beginServerStreamCheckpoint(params: {
  sessionId?: string;
  userMessageId?: string;
  assistantMessageId?: string;
  userPrompt: string;
  model: string;
  attachments?: any[];
}): void {
  const sid = clampString(params.sessionId, 128) || `chat_${Date.now()}`;
  const userMsgId = clampString(params.userMessageId, 128) || `user_${Date.now()}`;
  const assistantMsgId = clampString(params.assistantMessageId, 128) || `model_${Date.now()}`;

  if (!memorySnapshot) {
    memorySnapshot = createEmptySnapshot();
  }

  const now = new Date().toISOString();
  let session = memorySnapshot.chatSessions.find((s) => s.id === sid);
  if (!session) {
    const cleanTitle = params.userPrompt.replace(/\s+/g, ' ').trim().slice(0, 68) || 'محادثة استخبارية';
    session = {
      id: sid,
      title: cleanTitle,
      createdAt: now,
      updatedAt: now,
      model: params.model,
      messages: [],
      wasInterrupted: false,
    };
    memorySnapshot.chatSessions.unshift(session);
    if (memorySnapshot.chatSessions.length > MAX_CHAT_SESSIONS) {
      memorySnapshot.chatSessions = memorySnapshot.chatSessions.slice(0, MAX_CHAT_SESSIONS);
    }
  }

  if (!session.messages.some((m) => m.id === userMsgId)) {
    session.messages.push({
      id: userMsgId,
      role: 'user',
      content: clampString(params.userPrompt, MAX_TEXT_LEN),
      attachments: Array.isArray(params.attachments) ? params.attachments : undefined,
      timestamp: now,
    });
  }

  if (!session.messages.some((m) => m.id === assistantMsgId)) {
    session.messages.push({
      id: assistantMsgId,
      role: 'model',
      content: '',
      thought: '',
      tools: [],
      usedModel: params.model,
      timestamp: now,
      isStreaming: true,
      wasInterrupted: false,
    });
  }

  session.updatedAt = now;
  session.model = params.model;
  session.wasInterrupted = false;
  memorySnapshot.activeTab = 'analyst';
  memorySnapshot.activeChatId = sid;
  memorySnapshot.savedBy = 'server-stream';
  memorySnapshot.updatedAt = now;
  memorySnapshot.lastActivity = {
    tab: 'analyst',
    actionAr: `تحليل استخباري جارٍ: ${params.userPrompt.slice(0, 70)}`,
    actionEn: `Running AI analysis: ${params.userPrompt.slice(0, 70)}`,
    target: params.userPrompt.slice(0, 100),
    inProgress: true,
    updatedAt: now,
  };

  activeStreamIds.add(sid);
  writeSnapshotAtomically(memorySnapshot);
}

export function updateServerStreamCheckpoint(params: {
  sessionId?: string;
  assistantMessageId?: string;
  thoughtDelta?: string;
  textDelta?: string;
  usedModel?: string;
  protocol?: string;
  mode?: string;
  fallbackReason?: string;
  toolStart?: { id: string; name: string; args: Record<string, any> };
  toolResult?: { id: string; name: string; ok: boolean; summary: string; output: Record<string, any>; durationMs: number };
  grounding?: SnapshotGrounding;
  finished?: boolean;
  interrupted?: boolean;
  errorMessage?: string;
}): void {
  if (!memorySnapshot) return;
  const sid = params.sessionId || memorySnapshot.activeChatId;
  if (!sid) return;
  const session = memorySnapshot.chatSessions.find((s) => s.id === sid);
  if (!session) return;

  const targetMsg = params.assistantMessageId
    ? session.messages.find((m) => m.id === params.assistantMessageId)
    : session.messages[session.messages.length - 1];
  if (!targetMsg || targetMsg.role !== 'model') return;

  const now = new Date().toISOString();

  if (typeof params.thoughtDelta === 'string') {
    targetMsg.thought = clampString((targetMsg.thought || '') + params.thoughtDelta, MAX_TEXT_LEN);
  }
  if (typeof params.textDelta === 'string') {
    targetMsg.content = clampString((targetMsg.content || '') + params.textDelta, MAX_TEXT_LEN);
  }
  if (params.usedModel) targetMsg.usedModel = params.usedModel;
  if (params.protocol) targetMsg.protocol = params.protocol;
  if (params.mode) targetMsg.mode = params.mode;
  if (params.fallbackReason) targetMsg.fallbackReason = params.fallbackReason;
  if (params.grounding) targetMsg.grounding = sanitizePlainValue(params.grounding);

  if (params.toolStart) {
    targetMsg.tools = targetMsg.tools || [];
    if (!targetMsg.tools.some((t) => t.id === params.toolStart!.id)) {
      targetMsg.tools.push({
        id: params.toolStart.id,
        name: params.toolStart.name,
        args: sanitizePlainValue(params.toolStart.args || {}),
        status: 'running',
      });
    }
  }

  if (params.toolResult && targetMsg.tools) {
    targetMsg.tools = targetMsg.tools.map((t) =>
      t.id === params.toolResult!.id
        ? {
            ...t,
            status: params.toolResult!.ok ? 'done' : 'error',
            summary: clampString(params.toolResult!.summary, 1000),
            output: sanitizePlainValue(params.toolResult!.output || {}),
            durationMs: params.toolResult!.durationMs,
          }
        : t
    );
  }

  if (params.errorMessage) {
    targetMsg.content = targetMsg.content
      ? `${targetMsg.content}\n\n[${params.errorMessage}]`
      : params.errorMessage;
  }

  if (params.finished) {
    targetMsg.isStreaming = false;
    targetMsg.wasInterrupted = false;
    targetMsg.timestamp = now;
    session.wasInterrupted = false;
    activeStreamIds.delete(sid);
    if (memorySnapshot.lastActivity) {
      memorySnapshot.lastActivity.inProgress = false;
      memorySnapshot.lastActivity.updatedAt = now;
    }
  } else if (params.interrupted) {
    targetMsg.isStreaming = false;
    targetMsg.wasInterrupted = true;
    session.wasInterrupted = true;
    activeStreamIds.delete(sid);
    if (memorySnapshot.lastActivity) {
      memorySnapshot.lastActivity.inProgress = true;
      memorySnapshot.lastActivity.updatedAt = now;
    }
  }

  session.updatedAt = now;
  memorySnapshot.updatedAt = now;
  memorySnapshot.savedBy = 'server-stream';

  if (params.finished || params.interrupted || params.toolStart || params.toolResult) {
    if (streamFlushTimer) {
      clearTimeout(streamFlushTimer);
      streamFlushTimer = null;
    }
    writeSnapshotAtomically(memorySnapshot);
  } else {
    scheduleStreamFlush();
  }
}

export function clearWorkspaceSnapshotSection(
  scope: 'logs' | 'chats' | 'single_chat' | 'cases' | 'all',
  chatId?: string
): PersistedWorkspaceSnapshot {
  if (!memorySnapshot) {
    memorySnapshot = createEmptySnapshot();
  }
  const now = new Date().toISOString();

  if (scope === 'logs') {
    memorySnapshot.investigationLogs = [];
  } else if (scope === 'chats') {
    memorySnapshot.chatSessions = [];
    memorySnapshot.activeChatId = null;
    memorySnapshot.chatDraftInput = '';
    activeStreamIds.clear();
  } else if (scope === 'single_chat' && chatId) {
    memorySnapshot.chatSessions = memorySnapshot.chatSessions.filter((s) => s.id !== chatId);
    if (memorySnapshot.activeChatId === chatId) {
      memorySnapshot.activeChatId = memorySnapshot.chatSessions[0]?.id || null;
      memorySnapshot.chatDraftInput = '';
    }
    activeStreamIds.delete(chatId);
  } else if (scope === 'cases') {
    memorySnapshot.cases = [];
    memorySnapshot.activeCaseId = null;
  } else if (scope === 'all') {
    memorySnapshot = {
      ...createEmptySnapshot(),
      lang: memorySnapshot.lang,
      selectedModel: memorySnapshot.selectedModel,
      settings: memorySnapshot.settings,
      visibility: memorySnapshot.visibility,
      updatedAt: now,
    };
    activeStreamIds.clear();
  }

  memorySnapshot.updatedAt = now;
  writeSnapshotAtomically(memorySnapshot);
  return memorySnapshot;
}

export function flushWorkspaceSnapshotSync(): void {
  if (streamFlushTimer) {
    clearTimeout(streamFlushTimer);
    streamFlushTimer = null;
  }
  if (!memorySnapshot) return;

  const now = new Date().toISOString();
  let hadStreaming = false;
  for (const session of memorySnapshot.chatSessions) {
    for (const msg of session.messages) {
      if (msg.isStreaming) {
        msg.isStreaming = false;
        msg.wasInterrupted = true;
        session.wasInterrupted = true;
        hadStreaming = true;
      }
      if (msg.tools) {
        for (const t of msg.tools) {
          if (t.status === 'running') {
            t.status = 'error';
            t.summary = t.summary || 'Interrupted on server shutdown';
          }
        }
      }
    }
  }

  if (hadStreaming && memorySnapshot.lastActivity) {
    memorySnapshot.lastActivity.inProgress = true;
  }
  memorySnapshot.savedBy = 'server-shutdown';
  memorySnapshot.updatedAt = now;
  activeStreamIds.clear();
  writeSnapshotAtomically(memorySnapshot);
}
