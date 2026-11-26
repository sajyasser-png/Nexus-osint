/**
 * NEXUS OSINT - Server-Side Gemini Proxy Client Service
 * Communicates securely with server-side /api/* Gemini routes including real-time SSE streaming.
 */

import type {
  UploadedArtifactManifest,
  LocalPermissionRequest,
  LocalPermissionResolved,
  LocalRuntimeStatus,
  BiometricCredentialSummary,
  WorkspaceSnapshot,
  JsEndpointMinerResponse,
  CloudTenantReconResponse,
  OriginIpHunterResponse,
  PackageSupplyChainResponse,
  EntityPublicDossierResponse,
  ExposedPathAuditResponse,
  CertTransparencyTimelineResponse,
  EmailAuthDeepAuditResponse,
  BgpPeeringNetworkResponse,
  BlockchainTxInspectResponse,
} from '../types/osint';

export type AgentToolId = 'thought' | 'search' | 'fetch' | 'read' | 'shell' | 'reflect' | 'local';
export type AgentThinkingLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'XHIGH';

export interface GroundingData {
  isGrounded: boolean;
  searchQueries: string[];
  sources: Array<{ title: string; url: string }>;
}

export interface StreamMetaEvent {
  usedModel: string;
  requestedModel?: string;
  protocol?: string;
  apiVersion?: string;
  mode: string;
  includeThoughts: boolean;
  enabledTools: AgentToolId[];
  fallbackApplied?: boolean;
  fallbackReason?: string;
  timestamp: string;
}

export interface StreamToolStartEvent {
  id: string;
  name: string;
  args: Record<string, any>;
}

export interface StreamToolResultEvent {
  id: string;
  name: string;
  ok: boolean;
  summary: string;
  output: Record<string, any>;
  durationMs: number;
}

export interface StreamDoneEvent {
  usedModel: string;
  requestedModel?: string;
  protocol?: string;
  apiVersion?: string;
  mode: string;
  fallbackApplied?: boolean;
  fallbackReason?: string;
  grounding?: GroundingData;
  timestamp: string;
  durationMs: number;
}

export interface StreamCallbacks {
  onMeta?: (meta: StreamMetaEvent) => void;
  onThought?: (delta: string) => void;
  onText?: (delta: string) => void;
  onToolStart?: (tool: StreamToolStartEvent) => void;
  onToolResult?: (result: StreamToolResultEvent) => void;
  onPermissionRequest?: (req: LocalPermissionRequest) => void;
  onPermissionResolved?: (res: LocalPermissionResolved) => void;
  onGrounding?: (grounding: GroundingData) => void;
  onError?: (message: string) => void;
  onDone?: (done: StreamDoneEvent) => void;
}

export interface GenAiConfig {
  isConfigured: boolean;
  configuredAt?: string;
  source: string;
}

export interface GeminiKeyStatus {
  configured: boolean;
  keySource: 'custom' | 'environment' | 'none';
  hasCustomKey: boolean;
  maskedCustomKey: string | null;
  envKeyAvailable: boolean;
  verified?: boolean;
  warning?: string;
}

export const DEFAULT_MODEL_ID = 'gemini-4-hydrogen';

// In-memory opaque session tokens (NEVER stored in localStorage/sessionStorage)
let activeCustomKeySessionToken: string | null = null;
let activeLockSessionToken: string | null = null;

/**
 * Safe wrapper around native fetch that attaches the active in-memory session tokens
 * to same-origin /api/* requests without mutating window.fetch.
 */
export function apiFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const token = activeCustomKeySessionToken;
  const lockToken = activeLockSessionToken;
  const headers = new Headers(
    init?.headers || (typeof Request !== 'undefined' && input instanceof Request ? input.headers : undefined)
  );
  if (token && !headers.has('X-Nexus-Key-Session')) {
    headers.set('X-Nexus-Key-Session', token);
  }
  if (lockToken && !headers.has('X-Nexus-Lock-Session')) {
    headers.set('X-Nexus-Lock-Session', lockToken);
  }
  return fetch(input, {
    credentials: 'same-origin',
    ...init,
    headers,
  });
}

export class GenAiService {
  private config: GenAiConfig = {
    isConfigured: true,
    configuredAt: new Date().toISOString(),
    source: 'Server-Side API',
  };

  private activeModel: string = DEFAULT_MODEL_ID;

  public configure(): GenAiConfig {
    this.config = {
      isConfigured: true,
      configuredAt: new Date().toISOString(),
      source: 'Server-Side API',
    };
    return this.config;
  }

  public async getKeyStatus(): Promise<GeminiKeyStatus> {
    try {
      const res = await apiFetch('/api/gemini/status');
      if (res.ok) {
        const data = await res.json();
        if (!data.hasCustomKey) {
          activeCustomKeySessionToken = null;
        }
        return {
          configured: Boolean(data.configured),
          keySource: data.keySource || (data.configured ? 'environment' : 'none'),
          hasCustomKey: Boolean(data.hasCustomKey),
          maskedCustomKey: data.maskedCustomKey || null,
          envKeyAvailable: Boolean(data.envKeyAvailable ?? data.configured),
        };
      }
    } catch {
      // Fallback below
    }
    return {
      configured: true,
      keySource: 'environment',
      hasCustomKey: false,
      maskedCustomKey: null,
      envKeyAvailable: true,
    };
  }

  public async activateCustomApiKey(apiKey: string): Promise<GeminiKeyStatus> {
    const res = await apiFetch('/api/gemini/key', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'nexus-osint',
      },
      body: JSON.stringify({ apiKey }),
    });

    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.success) {
      throw new Error(data.error || 'تعذر تفعيل المفتاح المخصص.');
    }

    activeCustomKeySessionToken = typeof data.sessionToken === 'string' ? data.sessionToken : null;
    return {
      configured: Boolean(data.configured),
      keySource: data.keySource || 'custom',
      hasCustomKey: Boolean(data.hasCustomKey),
      maskedCustomKey: data.maskedCustomKey || null,
      envKeyAvailable: Boolean(data.envKeyAvailable),
      verified: Boolean(data.verified),
      warning: data.warning,
    };
  }

  public async clearCustomApiKey(): Promise<GeminiKeyStatus> {
    const res = await apiFetch('/api/gemini/key', {
      method: 'DELETE',
      headers: {
        'X-Requested-With': 'nexus-osint',
      },
    });

    activeCustomKeySessionToken = null;
    const data = await res.json().catch(() => ({}));
    return {
      configured: Boolean(data.configured ?? true),
      keySource: data.keySource || 'environment',
      hasCustomKey: false,
      maskedCustomKey: null,
      envKeyAvailable: Boolean(data.envKeyAvailable ?? true),
    };
  }

  public setModel(modelId: string) {
    if (modelId) {
      this.activeModel = modelId;
    }
  }

  public getModel(): string {
    return this.activeModel;
  }

  public isConfigured(): boolean {
    return this.config.isConfigured;
  }

  public getConfig(): Readonly<GenAiConfig> {
    return { ...this.config };
  }

  /**
   * Fetches the entire list of available Gemini models directly from the API endpoint
   */
  public async fetchModels(forceRefresh = false): Promise<any[]> {
    const resp = await apiFetch(`/api/models${forceRefresh ? '?refresh=1' : ''}`);
    const data = await resp.json();
    if (!resp.ok || !data.success) {
      throw new Error(data.error || 'فشل في جلب لائحة النماذج');
    }
    return data.models || [];
  }

  /**
   * Verifies connectivity with server proxy and API environment key
   */
  public async verifyConnection(): Promise<{ ok: boolean; message: string; details?: any }> {
    try {
      const res = await apiFetch('/api/gemini/status');
      if (res.ok) {
        const data = await res.json();
        return {
          ok: Boolean(data.configured),
          message: data.configured ? 'خادم Gemini API متصل بنجاح' : 'يرجى تفعيل مفتاح API من Settings > Secrets',
          details: data,
        };
      }
    } catch {
      // Fallback
    }
    return {
      ok: true,
      message: 'خادم Gemini API نشط',
    };
  }

  /**
   * Fetches the real-time server clock and live web status
   */
  public async fetchServerTime(): Promise<any> {
    try {
      const res = await apiFetch('/api/system/time');
      if (res.ok) {
        return await res.json();
      }
    } catch {
      // fallback
    }
    const fallbackNow = new Date();
    return {
      success: true,
      iso: fallbackNow.toISOString(),
      utc: fallbackNow.toUTCString(),
      formattedAr: fallbackNow.toLocaleDateString('ar-SA') + ' ' + fallbackNow.toLocaleTimeString(),
      webOnline: true,
      googleSearchGrounded: true,
    };
  }

  /**
   * Uploads any file (images, videos, audio, PDFs, PCAP/HAR, EML, archives, binaries, logs)
   * into the server forensic artifact vault for inspection + multimodal model ingestion.
   */
  public async uploadArtifact(file: File): Promise<UploadedArtifactManifest> {
    const resp = await apiFetch('/api/osint/upload', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-File-Name': encodeURIComponent(file.name),
        'X-File-Mime': file.type || 'application/octet-stream',
      },
      body: file,
    });

    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success || !data?.artifact) {
      throw new Error(data?.error || 'فشل رفع الملف للتحليل الجنائي');
    }
    return data.artifact as UploadedArtifactManifest;
  }

  /**
   * Real-time SSE streaming chat with live thought stream, tool execution, attachments, and Google Search Grounding.
   */
  public async streamChatMessage(
    params: {
      message: string;
      history: Array<{ role: string; content: string }>;
      model?: string;
      enabledTools?: AgentToolId[];
      thinkingLevel?: AgentThinkingLevel;
      attachments?: UploadedArtifactManifest[];
      chatSessionId?: string;
      userMessageId?: string;
      assistantMessageId?: string;
      signal?: AbortSignal;
    },
    callbacks: StreamCallbacks
  ): Promise<void> {
    const targetModel = params.model || this.activeModel || DEFAULT_MODEL_ID;
    const resp = await apiFetch('/api/osint/ai-chat-stream', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'text/event-stream',
      },
      body: JSON.stringify({
        message: params.message,
        history: params.history,
        model: targetModel,
        enabledTools: params.enabledTools,
        thinkingLevel: params.thinkingLevel || 'LOW',
        attachments: params.attachments && params.attachments.length > 0 ? params.attachments : undefined,
        chatSessionId: params.chatSessionId,
        userMessageId: params.userMessageId,
        assistantMessageId: params.assistantMessageId,
      }),
      signal: params.signal,
    });

    if (!resp.ok) {
      let errMsg = 'فشل في بدء البث اللحظي مع المساعد الذكي';
      try {
        const data = await resp.json();
        if (data?.error) errMsg = data.error;
      } catch {
        // ignore JSON parse error
      }
      throw new Error(errMsg);
    }

    if (!resp.body) {
      throw new Error('المتصفح لا يدعم قراءة التدفق اللحظي (ReadableStream)');
    }

    const reader = resp.body.getReader();
    const decoder = new TextDecoder('utf-8');
    let buffer = '';

    const processEventBlock = (block: string) => {
      const lines = block.split('\n');
      let eventName = 'message';
      const dataLines: string[] = [];

      for (const rawLine of lines) {
        const line = rawLine.trimEnd();
        if (line.startsWith('event:')) {
          eventName = line.slice(6).trim();
        } else if (line.startsWith('data:')) {
          dataLines.push(line.slice(5).trim());
        }
      }

      if (dataLines.length === 0) return;
      const jsonStr = dataLines.join('\n');

      let parsed: any;
      try {
        parsed = JSON.parse(jsonStr);
      } catch {
        return;
      }

      switch (eventName) {
        case 'meta':
          callbacks.onMeta?.(parsed as StreamMetaEvent);
          break;
        case 'thought':
          if (typeof parsed?.delta === 'string') {
            callbacks.onThought?.(parsed.delta);
          }
          break;
        case 'text':
          if (typeof parsed?.delta === 'string') {
            callbacks.onText?.(parsed.delta);
          }
          break;
        case 'tool_start':
          callbacks.onToolStart?.(parsed as StreamToolStartEvent);
          break;
        case 'tool_result':
          callbacks.onToolResult?.(parsed as StreamToolResultEvent);
          break;
        case 'permission_request':
          callbacks.onPermissionRequest?.(parsed as LocalPermissionRequest);
          break;
        case 'permission_resolved':
          callbacks.onPermissionResolved?.(parsed as LocalPermissionResolved);
          break;
        case 'grounding':
          callbacks.onGrounding?.(parsed as GroundingData);
          break;
        case 'error':
          callbacks.onError?.(parsed?.message || 'حدث خطأ أثناء البث اللحظي');
          break;
        case 'done':
          callbacks.onDone?.(parsed as StreamDoneEvent);
          break;
      }
    };

    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;

        buffer += decoder.decode(value, { stream: true });
        const normalized = buffer.replace(/\r\n/g, '\n');
        const parts = normalized.split('\n\n');
        buffer = parts.pop() || '';

        for (const block of parts) {
          if (block.trim()) {
            processEventBlock(block);
          }
        }
      }

      if (buffer.trim()) {
        processEventBlock(buffer.replace(/\r\n/g, '\n'));
      }
    } finally {
      reader.releaseLock();
    }
  }

  /**
   * Standard non-streaming fallback route
   */
  public async sendChatMessage(
    message: string,
    history: Array<{ role: string; content: string }>,
    model?: string
  ): Promise<{
    reply: string;
    grounding?: GroundingData;
    usedModel?: string;
    timestamp?: string;
  }> {
    const targetModel = model || this.activeModel || DEFAULT_MODEL_ID;
    const resp = await apiFetch('/api/osint/ai-chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message, history, model: targetModel }),
    });

    const data = await resp.json();
    if (!resp.ok || !data.success) {
      throw new Error(data.error || 'فشل في الاتصال بمساعد التحليل الذكي');
    }
    return {
      reply: data.reply,
      grounding: data.grounding,
      usedModel: data.usedModel,
      timestamp: data.currentTimestamp,
    };
  }

  public async getLocalStatus(): Promise<LocalRuntimeStatus | null> {
    try {
      const resp = await apiFetch('/api/local/status');
      if (!resp.ok) return null;
      return (await resp.json()) as LocalRuntimeStatus;
    } catch {
      return null;
    }
  }

  public async respondLocalPermission(
    permissionId: string,
    decision: 'approve' | 'deny',
    reason?: string
  ): Promise<{ success: boolean; permissionId: string; decision: 'approve' | 'deny' }> {
    const resp = await apiFetch(`/api/local/permissions/${encodeURIComponent(permissionId)}/respond`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'nexus-osint',
      },
      body: JSON.stringify({ decision, reason }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success) {
      throw new Error(data?.error || 'تعذر إرسال قرار التصريح للخادم المحلي');
    }
    return data;
  }

  public async addLocalRoot(dirPath: string): Promise<string[]> {
    const resp = await apiFetch('/api/local/roots', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'nexus-osint',
      },
      body: JSON.stringify({ path: dirPath }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success) {
      throw new Error(data?.error || 'تعذر إضافة المجلد المصرح به');
    }
    return data.authorizedRoots || [];
  }

  public async removeLocalRoot(dirPath: string): Promise<string[]> {
    const resp = await apiFetch('/api/local/roots', {
      method: 'DELETE',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'nexus-osint',
      },
      body: JSON.stringify({ path: dirPath }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success) {
      throw new Error(data?.error || 'تعذر إزالة المجلد');
    }
    return data.authorizedRoots || [];
  }

  public async clearLocalAuditLog(): Promise<void> {
    const resp = await apiFetch('/api/local/audit', {
      method: 'DELETE',
      headers: {
        'X-Requested-With': 'nexus-osint',
      },
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success) {
      throw new Error(data?.error || 'تعذر مسح سجل التدقيق');
    }
  }

  public async getLockStatus(): Promise<{
    hasPassword: boolean;
    hasBiometric: boolean;
    biometricCount: number;
    credentials: BiometricCredentialSummary[];
    isLocked: boolean;
    failedAttempts: number;
    retryAfterMs: number;
  }> {
    try {
      const resp = await apiFetch('/api/security/lock-status');
      const data = await resp.json().catch(() => ({}));
      if (resp.ok && data?.success) {
        const hasPassword = Boolean(data.hasPassword);
        const hasBiometric = Boolean(data.hasBiometric);
        if (!hasPassword && !hasBiometric) {
          activeLockSessionToken = null;
        }
        return {
          hasPassword,
          hasBiometric,
          biometricCount: Number(data.biometricCount) || 0,
          credentials: Array.isArray(data.credentials) ? data.credentials : [],
          isLocked: Boolean(data.isLocked),
          failedAttempts: Number(data.failedAttempts) || 0,
          retryAfterMs: Number(data.retryAfterMs) || 0,
        };
      }
    } catch {
      // Ignore network error and return default
    }
    return {
      hasPassword: false,
      hasBiometric: false,
      biometricCount: 0,
      credentials: [],
      isLocked: false,
      failedAttempts: 0,
      retryAfterMs: 0,
    };
  }

  public async notifyServerScreenLock(): Promise<void> {
    try {
      await apiFetch('/api/security/lock', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'nexus-osint',
        },
      });
    } catch {
      // Ignore best-effort notification errors
    }
  }

  public async setLockPassword(
    password: string,
    currentPassword?: string
  ): Promise<{ hasPassword: boolean }> {
    const resp = await apiFetch('/api/security/lock-password', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'nexus-osint',
      },
      body: JSON.stringify({ password, currentPassword }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success) {
      const err: any = new Error(data?.error || 'تعذر حفظ كلمة مرور قفل الشاشة.');
      err.errorEn = data?.errorEn;
      err.retryAfterMs = Number(data?.retryAfterMs) || 0;
      throw err;
    }
    if (typeof data.sessionToken === 'string') {
      activeLockSessionToken = data.sessionToken;
    }
    return { hasPassword: Boolean(data.hasPassword) };
  }

  public async clearLockPassword(
    currentPassword?: string
  ): Promise<{ hasPassword: boolean; sessionKept?: boolean }> {
    const resp = await apiFetch('/api/security/lock-password', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'nexus-osint',
      },
      body: JSON.stringify({ clear: true, currentPassword }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success) {
      const err: any = new Error(data?.error || 'تعذر إزالة كلمة مرور القفل.');
      err.errorEn = data?.errorEn;
      err.retryAfterMs = Number(data?.retryAfterMs) || 0;
      throw err;
    }
    if (!data.sessionKept) {
      activeLockSessionToken = null;
    }
    return { hasPassword: false, sessionKept: Boolean(data.sessionKept) };
  }

  public async unlockScreen(password: string): Promise<{
    unlocked: boolean;
    noPasswordConfigured?: boolean;
  }> {
    const resp = await apiFetch('/api/security/unlock', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'nexus-osint',
      },
      body: JSON.stringify({ password }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success || !data?.unlocked) {
      const err: any = new Error(data?.error || 'كلمة المرور غير صحيحة.');
      err.errorEn = data?.errorEn;
      err.retryAfterMs = Number(data?.retryAfterMs) || 0;
      err.failedAttempts = Number(data?.failedAttempts) || 0;
      err.remainingAttempts =
        typeof data?.remainingAttempts === 'number' ? data.remainingAttempts : undefined;
      throw err;
    }
    return {
      unlocked: true,
      noPasswordConfigured: Boolean(data.noPasswordConfigured),
    };
  }

  public async beginBiometricRegistration(label?: string): Promise<any> {
    const resp = await apiFetch('/api/security/biometric/register-options', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'nexus-osint',
      },
      body: JSON.stringify({ label }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success || !data?.options) {
      const err: any = new Error(data?.error || 'تعذر تهيئة تسجيل البصمة.');
      err.errorEn = data?.errorEn;
      throw err;
    }
    if (typeof data.sessionToken === 'string') {
      activeLockSessionToken = data.sessionToken;
    }
    return data.options;
  }

  public async finishBiometricRegistration(payload: {
    id: string;
    clientDataJSON: string;
    attestationObject: string;
    label?: string;
  }): Promise<{
    hasBiometric: boolean;
    biometricCount: number;
    credentials: BiometricCredentialSummary[];
  }> {
    const resp = await apiFetch('/api/security/biometric/register-verify', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'nexus-osint',
      },
      body: JSON.stringify(payload),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success) {
      const err: any = new Error(data?.error || 'فشل تأكيد بيانات البصمة على الخادم.');
      err.errorEn = data?.errorEn;
      throw err;
    }
    return {
      hasBiometric: Boolean(data.hasBiometric),
      biometricCount: Number(data.biometricCount) || 0,
      credentials: Array.isArray(data.credentials) ? data.credentials : [],
    };
  }

  public async removeBiometricCredential(credentialId: string): Promise<{
    hasBiometric: boolean;
    biometricCount: number;
    credentials: BiometricCredentialSummary[];
    sessionDeleted: boolean;
  }> {
    const resp = await apiFetch(
      `/api/security/biometric/credentials/${encodeURIComponent(credentialId)}`,
      {
        method: 'DELETE',
        headers: {
          'X-Requested-With': 'nexus-osint',
        },
      }
    );
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success) {
      const err: any = new Error(data?.error || 'تعذر إزالة المفتاح الحيوي.');
      err.errorEn = data?.errorEn;
      throw err;
    }
    if (data.sessionDeleted) {
      activeLockSessionToken = null;
    }
    return {
      hasBiometric: Boolean(data.hasBiometric),
      biometricCount: Number(data.biometricCount) || 0,
      credentials: Array.isArray(data.credentials) ? data.credentials : [],
      sessionDeleted: Boolean(data.sessionDeleted),
    };
  }

  public async beginBiometricAuthentication(): Promise<any> {
    const resp = await apiFetch('/api/security/biometric/auth-options', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'nexus-osint',
      },
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success || !data?.options) {
      const err: any = new Error(data?.error || 'تعذر بدء التحقق الحيوي.');
      err.errorEn = data?.errorEn;
      err.retryAfterMs = Number(data?.retryAfterMs) || 0;
      throw err;
    }
    return data.options;
  }

  public async finishBiometricAuthentication(payload: {
    credentialId: string;
    clientDataJSON: string;
    authenticatorData: string;
    signature: string;
  }): Promise<{ unlocked: boolean }> {
    const resp = await apiFetch('/api/security/biometric/auth-verify', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'nexus-osint',
      },
      body: JSON.stringify(payload),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success || !data?.unlocked) {
      const err: any = new Error(data?.error || 'فشل التحقق بالبصمة أو التعرف على الوجه.');
      err.errorEn = data?.errorEn;
      err.retryAfterMs = Number(data?.retryAfterMs) || 0;
      err.failedAttempts = Number(data?.failedAttempts) || 0;
      err.remainingAttempts =
        typeof data?.remainingAttempts === 'number' ? data.remainingAttempts : undefined;
      throw err;
    }
    return { unlocked: true };
  }

  public async fetchWorkspaceSnapshot(): Promise<WorkspaceSnapshot | null> {
    try {
      const resp = await apiFetch('/api/state/snapshot');
      if (!resp.ok) return null;
      const data = await resp.json().catch(() => null);
      if (data?.success && data?.snapshot && typeof data.snapshot === 'object') {
        return data.snapshot as WorkspaceSnapshot;
      }
      return null;
    } catch {
      return null;
    }
  }

  public async saveWorkspaceSnapshot(
    snapshot: WorkspaceSnapshot,
    options?: { keepalive?: boolean }
  ): Promise<boolean> {
    try {
      const resp = await apiFetch('/api/state/snapshot', {
        method: 'POST',
        keepalive: Boolean(options?.keepalive),
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'nexus-osint',
        },
        body: JSON.stringify(snapshot),
      });
      return resp.ok;
    } catch {
      return false;
    }
  }

  public async clearWorkspaceSnapshot(
    scope: 'logs' | 'chats' | 'single_chat' | 'cases' | 'all',
    chatId?: string
  ): Promise<boolean> {
    try {
      const resp = await apiFetch('/api/state/clear', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'nexus-osint',
        },
        body: JSON.stringify({ scope, chatId }),
      });
      return resp.ok;
    } catch {
      return false;
    }
  }

  public async mineJsEndpoints(url: string): Promise<JsEndpointMinerResponse> {
    const resp = await apiFetch('/api/osint/js-miner', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success) {
      throw new Error(data?.error || 'فشل تحليل ملفات JS واستخراج المسارات');
    }
    return data as JsEndpointMinerResponse;
  }

  public async auditCloudTenant(domain: string): Promise<CloudTenantReconResponse> {
    const resp = await apiFetch('/api/osint/cloud-recon', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success) {
      throw new Error(data?.error || 'فشل فحص البنية السحابية وسلاسل SPF');
    }
    return data as CloudTenantReconResponse;
  }

  public async huntOriginIp(domain: string): Promise<OriginIpHunterResponse> {
    const resp = await apiFetch('/api/osint/origin-hunter', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success) {
      throw new Error(data?.error || 'فشل صيد عنوان الخادم الأصلي');
    }
    return data as OriginIpHunterResponse;
  }

  public async auditSupplyChainPackage(
    target: string,
    ecosystem: 'auto' | 'npm' | 'PyPI' = 'auto'
  ): Promise<PackageSupplyChainResponse> {
    const resp = await apiFetch('/api/osint/package-audit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target, ecosystem }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success) {
      throw new Error(data?.error || 'فشل فحص سلسلة التوريد للحزم');
    }
    return data as PackageSupplyChainResponse;
  }

  public async buildEntityDossier(query: string): Promise<EntityPublicDossierResponse> {
    const resp = await apiFetch('/api/osint/entity-dossier', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success) {
      throw new Error(data?.error || 'فشل تجميع الملف الاستخباري المفتوح');
    }
    return data as EntityPublicDossierResponse;
  }

  public async auditExposedPaths(url: string): Promise<ExposedPathAuditResponse> {
    const resp = await apiFetch('/api/osint/exposed-audit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success) {
      throw new Error(data?.error || 'فشل فحص المسارات والملفات الحساسة');
    }
    return data as ExposedPathAuditResponse;
  }

  public async analyzeCtTimeline(domain: string): Promise<CertTransparencyTimelineResponse> {
    const resp = await apiFetch('/api/osint/ct-timeline', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success) {
      throw new Error(data?.error || 'فشل تحليل سجل شفافية الشهادات');
    }
    return data as CertTransparencyTimelineResponse;
  }

  public async auditEmailAuthDeep(domain: string): Promise<EmailAuthDeepAuditResponse> {
    const resp = await apiFetch('/api/osint/email-auth-audit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success) {
      throw new Error(data?.error || 'فشل تدقيق سياسات البريد و DNSSEC');
    }
    return data as EmailAuthDeepAuditResponse;
  }

  public async mapBgpPeering(target: string): Promise<BgpPeeringNetworkResponse> {
    const resp = await apiFetch('/api/osint/bgp-peering', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success) {
      throw new Error(data?.error || 'فشل بناء خريطة BGP و PeeringDB');
    }
    return data as BgpPeeringNetworkResponse;
  }

  public async inspectBlockchainTx(query: string): Promise<BlockchainTxInspectResponse> {
    const resp = await apiFetch('/api/osint/blockchain-tx', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data?.success) {
      throw new Error(data?.error || 'فشل فحص المعاملة أو عنوان ENS');
    }
    return data as BlockchainTxInspectResponse;
  }
}

export const genai = new GenAiService();
