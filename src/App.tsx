import { useState, useEffect, useRef, useCallback, lazy, Suspense } from 'react';
import { RefreshCw, History, X, RotateCcw } from 'lucide-react';
import { TopBar } from './components/TopBar';
import { Sidebar } from './components/Sidebar';
import { HeroHUD } from './components/HeroHUD';
import { WindowVisibilityBar } from './components/WindowVisibilityBar';
import { AudioPlayerHUD } from './components/AudioPlayerHUD';
import { AiAnalystChatModule } from './components/AiAnalystChatModule';
import { EngineSelectorModal } from './components/EngineSelectorModal';
import { OfflineIndicator } from './components/PWAInstallButton';
import { AutoLockOverlay } from './components/AutoLockOverlay';

const AdvancedSettingsModal = lazy(() =>
  import('./components/AdvancedSettingsModal').then((m) => ({ default: m.AdvancedSettingsModal }))
);
const AudioEngineModal = lazy(() =>
  import('./components/AudioEngineModal').then((m) => ({ default: m.AudioEngineModal }))
);
const CaseManagerModal = lazy(() =>
  import('./components/CaseManagerModal').then((m) => ({ default: m.CaseManagerModal }))
);
const LocalhostModal = lazy(() =>
  import('./components/LocalhostModal').then((m) => ({ default: m.LocalhostModal }))
);
const LinkTracerModule = lazy(() =>
  import('./components/LinkTracerModule').then((m) => ({ default: m.LinkTracerModule }))
);
const AccountCorrelatorModule = lazy(() =>
  import('./components/AccountCorrelatorModule').then((m) => ({ default: m.AccountCorrelatorModule }))
);
const NetworkGraphModule = lazy(() =>
  import('./components/NetworkGraphModule').then((m) => ({ default: m.NetworkGraphModule }))
);
const HeaderForensicsModule = lazy(() =>
  import('./components/HeaderForensicsModule').then((m) => ({ default: m.HeaderForensicsModule }))
);
const DomainReconModule = lazy(() =>
  import('./components/DomainReconModule').then((m) => ({ default: m.DomainReconModule }))
);
const IpIntelModule = lazy(() =>
  import('./components/IpIntelModule').then((m) => ({ default: m.IpIntelModule }))
);
const EmailIocModule = lazy(() =>
  import('./components/EmailIocModule').then((m) => ({ default: m.EmailIocModule }))
);
const SpoofingArchiveModule = lazy(() =>
  import('./components/SpoofingArchiveModule').then((m) => ({ default: m.SpoofingArchiveModule }))
);
const ThreatSurfaceModule = lazy(() =>
  import('./components/ThreatSurfaceModule').then((m) => ({ default: m.ThreatSurfaceModule }))
);
const CommandPulseModule = lazy(() =>
  import('./components/CommandPulseModule').then((m) => ({ default: m.CommandPulseModule }))
);
const PowerOsintLabModule = lazy(() =>
  import('./components/PowerOsintLabModule').then((m) => ({ default: m.PowerOsintLabModule }))
);
const InvestigationLogModule = lazy(() =>
  import('./components/InvestigationLogModule').then((m) => ({ default: m.InvestigationLogModule }))
);
import {
  LinkTraceResponse,
  UsernameInvestigationResponse,
  GraphNode,
  GraphEdge,
  InvestigationCase,
  InvestigationLogEntry,
  GeminiModelInfo,
  PlatformSettings,
  WindowVisibilityState,
  AudioModelInfo,
  ModelsSyncMeta,
  LocalRuntimeStatus,
  ChatSessionRecord,
  LastWorkspaceActivity,
  WorkspaceSnapshot,
} from './types/osint';
import { genai, apiFetch, GeminiKeyStatus } from './services/geminiService';
import { audioEngine } from './services/audioEngine';

const MODELS_CACHE_KEY = 'nexus_cached_models_v2';
const AUDIO_MODELS_CACHE_KEY = 'nexus_cached_audio_models_v2';
const CHAT_SESSIONS_KEY = 'nexus_chat_sessions_v1';
const ACTIVE_CHAT_ID_KEY = 'nexus_active_chat_id_v1';
const CHAT_DRAFT_KEY = 'nexus_chat_draft_v1';
const LAST_ACTIVITY_KEY = 'nexus_last_activity_v1';
const DAILY_SYNC_MS = 24 * 60 * 60 * 1000;

interface StoredCatalogSnapshot<T> {
  models: T[];
  syncMeta: ModelsSyncMeta;
}

function readCachedCatalog<T>(storageKey: string): StoredCatalogSnapshot<T> | null {
  try {
    const raw = localStorage.getItem(storageKey);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || !Array.isArray(parsed.models) || parsed.models.length === 0) return null;
    if (!parsed.syncMeta || typeof parsed.syncMeta.nextRefreshAt !== 'number') return null;
    return parsed as StoredCatalogSnapshot<T>;
  } catch {
    return null;
  }
}

function writeCachedCatalog<T>(storageKey: string, snapshot: StoredCatalogSnapshot<T>): void {
  try {
    localStorage.setItem(storageKey, JSON.stringify(snapshot));
  } catch {}
}

export default function App() {
  const [activeTab, setActiveTab] = useState<string>('analyst');
  const [lang, setLang] = useState<'ar' | 'en'>('ar');
  const [totalScans, setTotalScans] = useState<number>(0);
  const [pendingAiPrompt, setPendingAiPrompt] = useState<string | null>(null);

  // Clean workspace chrome states
  const [isSidebarCollapsed, setIsSidebarCollapsed] = useState<boolean>(false);
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState<boolean>(false);
  const [showLayoutBar, setShowLayoutBar] = useState<boolean>(false);
  const [isPureChatMode, setIsPureChatMode] = useState<boolean>(false);

  // Platform Advanced Settings - persisted in storage
  const [settings, setSettings] = useState<PlatformSettings>(() => {
    const defaults: PlatformSettings = {
      searchDepth: 'balanced',
      googleGroundingEnabled: true,
      soundEffectsEnabled: true,
      autoReadOnComplete: false,
      audioModelId: 'gemini-3.8-flash-lite-tts',
      voiceProfileId: 'Aoede',
      speechRate: 1.0,
      speechPitch: 1.0,
      themeDensity: 'standard',
      cyberGlow: false,
      themeMode: 'auto',
      colorTheme: 'emerald',
      autoLockEnabled: false,
      autoLockTimeoutMinutes: 5,
      autoLockRequirePassword: false,
      autoLockBiometricEnabled: false,
    };
    try {
      const saved = localStorage.getItem('nexus_platform_settings');
      if (saved) {
        const parsed = JSON.parse(saved);
        if (parsed.audioModelId === 'system-neural-speech' || !parsed.audioModelId) {
          parsed.audioModelId = 'gemini-3.8-flash-lite-tts';
        }
        return { ...defaults, ...parsed };
      }
    } catch {}
    return defaults;
  });

  const [resolvedThemeMode, setResolvedThemeMode] = useState<'dark' | 'light'>(() => {
    if (typeof window === 'undefined') return 'dark';
    const mode = settings.themeMode || 'auto';
    if (mode === 'auto') {
      return window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    }
    return mode;
  });

  // Windows & Structures Visibility State - default clean & distraction-free
  const [visibility, setVisibility] = useState<WindowVisibilityState>(() => {
    try {
      const saved = localStorage.getItem('nexus_window_visibility_v2');
      if (saved) return JSON.parse(saved);
    } catch {}
    return {
      showHeroHUD: false,
      showLiveClock: true,
      showActionPresets: false,
      showNetworkGraphQuick: false,
      showAnalystQuickBar: false,
      fullscreenModule: null,
    };
  });

  // Active Engine Model State - persisted across sessions
  const [selectedModel, setSelectedModel] = useState<string>(() => {
    try {
      const saved = localStorage.getItem('nexus_selected_model');
      if (!saved || saved === 'gemini-flash-latest') return 'gemini-4-hydrogen';
      return saved;
    } catch {
      return 'gemini-4-hydrogen';
    }
  });
  const initialModelsSnapshot = useRef<StoredCatalogSnapshot<GeminiModelInfo> | null>(
    readCachedCatalog<GeminiModelInfo>(MODELS_CACHE_KEY)
  );
  const initialAudioSnapshot = useRef<StoredCatalogSnapshot<AudioModelInfo> | null>(
    readCachedCatalog<AudioModelInfo>(AUDIO_MODELS_CACHE_KEY)
  );

  const [availableModels, setAvailableModels] = useState<GeminiModelInfo[]>(
    () => initialModelsSnapshot.current?.models || []
  );
  const [modelsSyncMeta, setModelsSyncMeta] = useState<ModelsSyncMeta | null>(
    () => initialModelsSnapshot.current?.syncMeta || null
  );
  const [isModelsLoading, setIsModelsLoading] = useState<boolean>(
    () => !(initialModelsSnapshot.current?.models?.length)
  );
  const [isEngineModalOpen, setIsEngineModalOpen] = useState<boolean>(false);
  const [keyStatus, setKeyStatus] = useState<GeminiKeyStatus>({
    configured: true,
    keySource: 'environment',
    hasCustomKey: false,
    maskedCustomKey: null,
    envKeyAvailable: true,
  });
  const [customKeyDraft, setCustomKeyDraft] = useState<string>('');

  // Audio Models State - hydrated from local daily snapshot and synced with API
  const [audioModels, setAudioModels] = useState<AudioModelInfo[]>(
    () => initialAudioSnapshot.current?.models || []
  );
  const [audioSyncMeta, setAudioSyncMeta] = useState<ModelsSyncMeta | null>(
    () => initialAudioSnapshot.current?.syncMeta || null
  );
  const [isAudioLoading, setIsAudioLoading] = useState<boolean>(
    () => !(initialAudioSnapshot.current?.models?.length)
  );
  const [isAudioModalOpen, setIsAudioModalOpen] = useState<boolean>(false);
  const [isAdvancedSettingsOpen, setIsAdvancedSettingsOpen] = useState<boolean>(false);
  const [localStatus, setLocalStatus] = useState<LocalRuntimeStatus | null>(null);
  const [isLocalhostModalOpen, setIsLocalhostModalOpen] = useState<boolean>(false);

  // Auto-Lock Privacy Screen State (persisted across page reloads while locked)
  const [isScreenLocked, setIsScreenLocked] = useState<boolean>(() => {
    try {
      return (
        sessionStorage.getItem('nexus_screen_locked') === '1' ||
        localStorage.getItem('nexus_screen_locked') === '1'
      );
    } catch {
      return false;
    }
  });
  const [lockReason, setLockReason] = useState<'idle' | 'manual'>(() => {
    try {
      return localStorage.getItem('nexus_lock_reason') === 'manual' ? 'manual' : 'idle';
    } catch {
      return 'idle';
    }
  });
  const [lockedAt, setLockedAt] = useState<string>(() => {
    try {
      return localStorage.getItem('nexus_locked_at') || new Date().toISOString();
    } catch {
      return new Date().toISOString();
    }
  });
  const workspaceShellRef = useRef<HTMLDivElement | null>(null);
  const lastActivityAtRef = useRef<number>(Date.now());

  // Graph Data
  const [nodes, setNodes] = useState<GraphNode[]>([]);
  const [edges, setEdges] = useState<GraphEdge[]>([]);

  // Investigation Cases & Operations Log
  const [cases, setCases] = useState<InvestigationCase[]>([]);
  const [activeCaseId, setActiveCaseId] = useState<string | null>(null);
  const [isCaseModalOpen, setIsCaseModalOpen] = useState<boolean>(false);
  const [investigationLogs, setInvestigationLogs] = useState<InvestigationLogEntry[]>(() => {
    try {
      const saved = localStorage.getItem('nexus_investigation_log_v1');
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) return parsed;
      }
    } catch {}
    return [];
  });

  // Persistent Chat Conversations & Active Snapshot State
  const [chatSessions, setChatSessions] = useState<ChatSessionRecord[]>(() => {
    try {
      const saved = localStorage.getItem(CHAT_SESSIONS_KEY);
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) return parsed;
      }
    } catch {}
    return [];
  });
  const [activeChatId, setActiveChatId] = useState<string | null>(() => {
    try {
      return localStorage.getItem(ACTIVE_CHAT_ID_KEY) || null;
    } catch {
      return null;
    }
  });
  const [chatDraftInput, setChatDraftInput] = useState<string>(() => {
    try {
      return localStorage.getItem(CHAT_DRAFT_KEY) || '';
    } catch {
      return '';
    }
  });
  const [lastActivity, setLastActivity] = useState<LastWorkspaceActivity | undefined>(() => {
    try {
      const saved = localStorage.getItem(LAST_ACTIVITY_KEY);
      if (saved) return JSON.parse(saved) as LastWorkspaceActivity;
    } catch {}
    return undefined;
  });
  const [restoredNotice, setRestoredNotice] = useState<{
    updatedAt: string;
    tab: string;
    actionAr: string;
    actionEn: string;
    hadInterruption: boolean;
  } | null>(null);

  const hasHydratedSnapshotRef = useRef<boolean>(false);
  const pendingSnapshotAfterUnlockRef = useRef<boolean>(false);
  const latestSnapshotRef = useRef<WorkspaceSnapshot | null>(null);

  const modelsSyncMetaRef = useRef<ModelsSyncMeta | null>(modelsSyncMeta);
  const audioSyncMetaRef = useRef<ModelsSyncMeta | null>(audioSyncMeta);

  useEffect(() => {
    modelsSyncMetaRef.current = modelsSyncMeta;
  }, [modelsSyncMeta]);

  useEffect(() => {
    audioSyncMetaRef.current = audioSyncMeta;
  }, [audioSyncMeta]);

  const fetchModelsFromApi = useCallback(async (forceRefresh = false): Promise<ModelsSyncMeta | null> => {
    setIsModelsLoading(true);
    try {
      const resp = await apiFetch(`/api/models${forceRefresh ? '?refresh=1' : ''}`);
      const data = await resp.json();
      if (data.models && Array.isArray(data.models)) {
        const syncMeta: ModelsSyncMeta = {
          lastUpdatedAt:
            typeof data.lastUpdatedAt === 'string' ? data.lastUpdatedAt : new Date().toISOString(),
          nextRefreshAt:
            typeof data.nextRefreshAt === 'number' ? data.nextRefreshAt : Date.now() + DAILY_SYNC_MS,
          fromCache: Boolean(data.fromCache),
          total: data.models.length,
          liveApiCount: typeof data.liveApiCount === 'number' ? data.liveApiCount : undefined,
          newlyAddedIds: Array.isArray(data.newlyAddedIds) ? data.newlyAddedIds : [],
          refreshError: typeof data.refreshError === 'string' ? data.refreshError : undefined,
        };
        setAvailableModels(data.models);
        setModelsSyncMeta(syncMeta);
        modelsSyncMetaRef.current = syncMeta;
        writeCachedCatalog<GeminiModelInfo>(MODELS_CACHE_KEY, {
          models: data.models,
          syncMeta,
        });
        return syncMeta;
      }
      return null;
    } catch (err) {
      console.error('Error fetching models dynamically from API:', err);
      return null;
    } finally {
      setIsModelsLoading(false);
    }
  }, []);

  const fetchAudioModelsFromApi = useCallback(async (forceRefresh = false): Promise<ModelsSyncMeta | null> => {
    setIsAudioLoading(true);
    try {
      const resp = await apiFetch(`/api/audio/models${forceRefresh ? '?refresh=1' : ''}`);
      const data = await resp.json();
      if (data.models && Array.isArray(data.models)) {
        const syncMeta: ModelsSyncMeta = {
          lastUpdatedAt:
            typeof data.lastUpdatedAt === 'string' ? data.lastUpdatedAt : new Date().toISOString(),
          nextRefreshAt:
            typeof data.nextRefreshAt === 'number' ? data.nextRefreshAt : Date.now() + DAILY_SYNC_MS,
          fromCache: Boolean(data.fromCache),
          total: data.models.length,
          liveApiCount: typeof data.liveApiCount === 'number' ? data.liveApiCount : undefined,
          newlyAddedIds: Array.isArray(data.newlyAddedIds) ? data.newlyAddedIds : [],
          refreshError: typeof data.refreshError === 'string' ? data.refreshError : undefined,
        };
        setAudioModels(data.models);
        setAudioSyncMeta(syncMeta);
        audioSyncMetaRef.current = syncMeta;
        audioEngine.setAudioModels(data.models);
        writeCachedCatalog<AudioModelInfo>(AUDIO_MODELS_CACHE_KEY, {
          models: data.models,
          syncMeta,
        });
        return syncMeta;
      }
      return null;
    } catch (err) {
      console.error('Error fetching audio models dynamically from API:', err);
      return null;
    } finally {
      setIsAudioLoading(false);
    }
  }, []);

  const refreshLocalStatus = useCallback(async () => {
    const status = await genai.getLocalStatus();
    if (status) {
      setLocalStatus(status);
    }
  }, []);

  useEffect(() => {
    genai.configure();
    genai.setModel(selectedModel);
    audioEngine.updateSettings(settings);
    if (initialAudioSnapshot.current?.models?.length) {
      audioEngine.setAudioModels(initialAudioSnapshot.current.models);
    }
    genai.getKeyStatus().then(setKeyStatus).catch(() => {});
    void refreshLocalStatus();

    const now = Date.now();
    const shouldForceModels =
      !initialModelsSnapshot.current || now >= initialModelsSnapshot.current.syncMeta.nextRefreshAt;
    const shouldForceAudio =
      !initialAudioSnapshot.current || now >= initialAudioSnapshot.current.syncMeta.nextRefreshAt;

    void fetchModelsFromApi(shouldForceModels);
    void fetchAudioModelsFromApi(shouldForceAudio);
  }, [fetchModelsFromApi, fetchAudioModelsFromApi, refreshLocalStatus]);

  // Automatic 24-hour daily sync timer + visibility-resume re-check
  useEffect(() => {
    const checkDailyCatalogExpiry = () => {
      const now = Date.now();
      const modelsDue =
        !modelsSyncMetaRef.current || now >= modelsSyncMetaRef.current.nextRefreshAt;
      const audioDue =
        !audioSyncMetaRef.current || now >= audioSyncMetaRef.current.nextRefreshAt;

      if (modelsDue) {
        void fetchModelsFromApi(true);
      }
      if (audioDue) {
        void fetchAudioModelsFromApi(true);
      }
    };

    const intervalId = setInterval(checkDailyCatalogExpiry, 30 * 60 * 1000);
    const onVisibilityChange = () => {
      if (!document.hidden) {
        checkDailyCatalogExpiry();
      }
    };
    document.addEventListener('visibilitychange', onVisibilityChange);

    return () => {
      clearInterval(intervalId);
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, [fetchModelsFromApi, fetchAudioModelsFromApi]);

  const handleKeyStatusChange = (nextStatus: GeminiKeyStatus) => {
    const sourceChanged =
      nextStatus.keySource !== keyStatus.keySource ||
      nextStatus.maskedCustomKey !== keyStatus.maskedCustomKey;
    setKeyStatus(nextStatus);
    if (!nextStatus.hasCustomKey) {
      setCustomKeyDraft('');
    }
    if (sourceChanged) {
      void fetchModelsFromApi(true);
      void fetchAudioModelsFromApi(true);
    }
  };

  // Dynamically sync --app-height to the real visible viewport across mobile browsers, address bars & virtual keyboards
  useEffect(() => {
    const syncViewportHeight = () => {
      const vh = window.visualViewport?.height || window.innerHeight;
      if (vh > 0) {
        document.documentElement.style.setProperty('--app-height', `${Math.round(vh)}px`);
      }
    };

    syncViewportHeight();
    window.addEventListener('resize', syncViewportHeight);
    window.addEventListener('orientationchange', syncViewportHeight);
    window.visualViewport?.addEventListener('resize', syncViewportHeight);
    window.visualViewport?.addEventListener('scroll', syncViewportHeight);

    return () => {
      window.removeEventListener('resize', syncViewportHeight);
      window.removeEventListener('orientationchange', syncViewportHeight);
      window.visualViewport?.removeEventListener('resize', syncViewportHeight);
      window.visualViewport?.removeEventListener('scroll', syncViewportHeight);
    };
  }, []);

  useEffect(() => {
    try {
      localStorage.setItem('nexus_selected_model', selectedModel);
    } catch {}
    genai.setModel(selectedModel);
  }, [selectedModel]);

  useEffect(() => {
    try {
      const savedScans = localStorage.getItem('nexus_total_scans');
      if (savedScans) setTotalScans(parseInt(savedScans, 10));

      const savedCases = localStorage.getItem('nexus_cases');
      if (savedCases) {
        const parsedCases = JSON.parse(savedCases);
        setCases(parsedCases);
        if (parsedCases.length > 0) {
          setActiveCaseId(parsedCases[0].id);
        }
      }

      const savedGraphNodes = localStorage.getItem('nexus_graph_nodes');
      if (savedGraphNodes) setNodes(JSON.parse(savedGraphNodes));

      const savedGraphEdges = localStorage.getItem('nexus_graph_edges');
      if (savedGraphEdges) setEdges(JSON.parse(savedGraphEdges));
    } catch {}
  }, []);

  useEffect(() => {
    localStorage.setItem('nexus_total_scans', totalScans.toString());
  }, [totalScans]);

  useEffect(() => {
    localStorage.setItem('nexus_cases', JSON.stringify(cases));
  }, [cases]);

  useEffect(() => {
    try {
      localStorage.setItem('nexus_investigation_log_v1', JSON.stringify(investigationLogs.slice(0, 500)));
    } catch {}
  }, [investigationLogs]);

  useEffect(() => {
    localStorage.setItem('nexus_graph_nodes', JSON.stringify(nodes));
  }, [nodes]);

  useEffect(() => {
    localStorage.setItem('nexus_graph_edges', JSON.stringify(edges));
  }, [edges]);

  useEffect(() => {
    localStorage.setItem('nexus_platform_settings', JSON.stringify(settings));
    audioEngine.updateSettings(settings);
  }, [settings]);

  // Apply Appearance Mode (Dark / Light / Auto) & Color Palette Theme + live OS media listener
  useEffect(() => {
    const applyThemeToDom = () => {
      const media = window.matchMedia?.('(prefers-color-scheme: dark)');
      const mode = settings.themeMode || 'auto';
      const resolved: 'dark' | 'light' = mode === 'auto' ? (media?.matches ? 'dark' : 'light') : mode;
      const colorTheme = settings.colorTheme || 'emerald';

      setResolvedThemeMode(resolved);
      const root = document.documentElement;
      root.classList.toggle('dark', resolved === 'dark');
      root.classList.toggle('density-compact', settings.themeDensity === 'compact');
      root.classList.toggle('cyber-glow-active', Boolean(settings.cyberGlow));
      root.dataset.themeMode = resolved;
      root.dataset.colorTheme = colorTheme;

      const metaTheme = document.querySelector('meta[name="theme-color"]');
      if (metaTheme) {
        const darkMetaMap: Record<string, string> = {
          emerald: '#020617',
          midnight: '#040917',
          crimson: '#110509',
          amber: '#0c0a08',
          violet: '#080614',
        };
        const lightMetaMap: Record<string, string> = {
          emerald: '#f8fafc',
          midnight: '#f3f6fc',
          crimson: '#fdf7f8',
          amber: '#faf9f6',
          violet: '#f8f7fc',
        };
        metaTheme.setAttribute(
          'content',
          resolved === 'dark' ? darkMetaMap[colorTheme] || '#020617' : lightMetaMap[colorTheme] || '#f8fafc',
        );
      }
    };

    applyThemeToDom();
    const media = window.matchMedia?.('(prefers-color-scheme: dark)');
    if (!media) return;
    const handleSystemChange = () => {
      if ((settings.themeMode || 'auto') === 'auto') {
        applyThemeToDom();
      }
    };
    media.addEventListener?.('change', handleSystemChange);
    return () => media.removeEventListener?.('change', handleSystemChange);
  }, [settings.themeMode, settings.colorTheme, settings.themeDensity, settings.cyberGlow]);

  useEffect(() => {
    localStorage.setItem('nexus_window_visibility_v2', JSON.stringify(visibility));
  }, [visibility]);

  useEffect(() => {
    try {
      localStorage.setItem(CHAT_SESSIONS_KEY, JSON.stringify(chatSessions.slice(0, 60)));
    } catch {}
  }, [chatSessions]);

  useEffect(() => {
    try {
      if (activeChatId) {
        localStorage.setItem(ACTIVE_CHAT_ID_KEY, activeChatId);
      } else {
        localStorage.removeItem(ACTIVE_CHAT_ID_KEY);
      }
    } catch {}
  }, [activeChatId]);

  useEffect(() => {
    try {
      if (chatDraftInput) {
        localStorage.setItem(CHAT_DRAFT_KEY, chatDraftInput);
      } else {
        localStorage.removeItem(CHAT_DRAFT_KEY);
      }
    } catch {}
  }, [chatDraftInput]);

  useEffect(() => {
    try {
      if (lastActivity) {
        localStorage.setItem(LAST_ACTIVITY_KEY, JSON.stringify(lastActivity));
      } else {
        localStorage.removeItem(LAST_ACTIVITY_KEY);
      }
    } catch {}
  }, [lastActivity]);

  const applyServerSnapshot = useCallback((snap: WorkspaceSnapshot) => {
    if (snap.activeTab) setActiveTab(snap.activeTab);
    if (snap.lang === 'ar' || snap.lang === 'en') setLang(snap.lang);
    if (snap.selectedModel) setSelectedModel(snap.selectedModel);
    if (typeof snap.totalScans === 'number') setTotalScans(snap.totalScans);
    if (snap.activeCaseId !== undefined) setActiveCaseId(snap.activeCaseId);
    if (typeof snap.isSidebarCollapsed === 'boolean') setIsSidebarCollapsed(snap.isSidebarCollapsed);
    if (typeof snap.isPureChatMode === 'boolean') setIsPureChatMode(snap.isPureChatMode);
    if (snap.visibility) {
      setVisibility((prev) => ({ ...prev, ...snap.visibility }));
    }
    if (snap.settings) {
      setSettings((prev) => ({ ...prev, ...snap.settings }));
    }
    if (Array.isArray(snap.cases)) setCases(snap.cases);
    if (Array.isArray(snap.investigationLogs)) setInvestigationLogs(snap.investigationLogs);
    if (Array.isArray(snap.graphNodes)) setNodes(snap.graphNodes);
    if (Array.isArray(snap.graphEdges)) setEdges(snap.graphEdges);
    if (Array.isArray(snap.chatSessions)) setChatSessions(snap.chatSessions);
    if (snap.activeChatId !== undefined) setActiveChatId(snap.activeChatId);
    if (typeof snap.chatDraftInput === 'string') setChatDraftInput(snap.chatDraftInput);
    if (snap.lastActivity) setLastActivity(snap.lastActivity);

    const hasMeaningfulContent =
      (snap.cases?.length || 0) > 0 ||
      (snap.investigationLogs?.length || 0) > 0 ||
      (snap.chatSessions?.length || 0) > 0 ||
      Boolean(snap.chatDraftInput?.trim()) ||
      Boolean(snap.lastActivity);

    if (hasMeaningfulContent) {
      const hadInterruption =
        Boolean(snap.lastActivity?.inProgress) ||
        Boolean(snap.chatSessions?.some((s) => s.wasInterrupted));
      setRestoredNotice({
        updatedAt: snap.updatedAt,
        tab: snap.lastActivity?.tab || snap.activeTab || 'analyst',
        actionAr:
          snap.lastActivity?.actionAr ||
          (hadInterruption ? 'تمت استعادة الجلسة بعد انقطاع غير متوقع' : 'تمت استعادة آخر لقطة عمل تلقائياً'),
        actionEn:
          snap.lastActivity?.actionEn ||
          (hadInterruption ? 'Session restored after unexpected interruption' : 'Restored latest workspace snapshot'),
        hadInterruption,
      });
    }
  }, []);

  const hydrateFromServer = useCallback(async () => {
    const snap = await genai.fetchWorkspaceSnapshot();
    if (snap) {
      applyServerSnapshot(snap);
    }
    hasHydratedSnapshotRef.current = true;
    pendingSnapshotAfterUnlockRef.current = false;
  }, [applyServerSnapshot]);

  // Hydrate full workspace snapshot from disk-backed server endpoint on boot
  useEffect(() => {
    if (isScreenLocked) {
      pendingSnapshotAfterUnlockRef.current = true;
      return;
    }
    void hydrateFromServer();
  }, []); // Run once on mount; unlock handler handles locked-boot restoration

  const currentSnapshot: WorkspaceSnapshot = {
    version: 1,
    updatedAt: new Date().toISOString(),
    savedBy: 'client',
    activeTab,
    lang,
    selectedModel,
    totalScans,
    activeCaseId,
    isSidebarCollapsed,
    isPureChatMode,
    visibility,
    settings,
    cases,
    investigationLogs,
    graphNodes: nodes,
    graphEdges: edges,
    activeChatId,
    chatSessions,
    chatDraftInput,
    lastActivity,
  };

  useEffect(() => {
    latestSnapshotRef.current = currentSnapshot;
  });

  // Continuously persist latest user state to server (debounced 500ms)
  useEffect(() => {
    if (!hasHydratedSnapshotRef.current || isScreenLocked) return;
    const timer = window.setTimeout(() => {
      if (latestSnapshotRef.current) {
        void genai.saveWorkspaceSnapshot(latestSnapshotRef.current);
      }
    }, 500);
    return () => window.clearTimeout(timer);
  }, [
    activeTab,
    lang,
    selectedModel,
    totalScans,
    activeCaseId,
    isSidebarCollapsed,
    isPureChatMode,
    visibility,
    settings,
    cases,
    investigationLogs,
    nodes,
    edges,
    activeChatId,
    chatSessions,
    chatDraftInput,
    lastActivity,
    isScreenLocked,
  ]);

  // Immediate keepalive snapshot flush on unexpected tab close, reload, or hide
  useEffect(() => {
    const flushNow = () => {
      if (!hasHydratedSnapshotRef.current || isScreenLocked || !latestSnapshotRef.current) return;
      void genai.saveWorkspaceSnapshot(
        {
          ...latestSnapshotRef.current,
          updatedAt: new Date().toISOString(),
        },
        { keepalive: true }
      );
    };
    const onVisibilityHide = () => {
      if (document.visibilityState === 'hidden') {
        flushNow();
      }
    };
    window.addEventListener('pagehide', flushNow);
    window.addEventListener('beforeunload', flushNow);
    document.addEventListener('visibilitychange', onVisibilityHide);
    return () => {
      window.removeEventListener('pagehide', flushNow);
      window.removeEventListener('beforeunload', flushNow);
      document.removeEventListener('visibilitychange', onVisibilityHide);
    };
  }, [isScreenLocked]);

  const triggerScreenLock = useCallback((reason: 'idle' | 'manual') => {
    const timestamp = new Date().toISOString();
    audioEngine.stop();
    setLockReason(reason);
    setLockedAt(timestamp);
    setIsScreenLocked(true);
    genai.notifyServerScreenLock();
    try {
      sessionStorage.setItem('nexus_screen_locked', '1');
      localStorage.setItem('nexus_screen_locked', '1');
      localStorage.setItem('nexus_lock_reason', reason);
      localStorage.setItem('nexus_locked_at', timestamp);
    } catch {}
  }, []);

  const handleUnlockScreen = useCallback(() => {
    lastActivityAtRef.current = Date.now();
    setIsScreenLocked(false);
    try {
      sessionStorage.removeItem('nexus_screen_locked');
      localStorage.removeItem('nexus_screen_locked');
      localStorage.removeItem('nexus_lock_reason');
      localStorage.removeItem('nexus_locked_at');
    } catch {}
    if (pendingSnapshotAfterUnlockRef.current || !hasHydratedSnapshotRef.current) {
      void hydrateFromServer();
    }
  }, [hydrateFromServer]);

  // Prevent keyboard/focus interaction behind privacy lock overlay
  useEffect(() => {
    if (workspaceShellRef.current) {
      (workspaceShellRef.current as any).inert = isScreenLocked;
    }
  }, [isScreenLocked]);

  // Global Alt+L manual lock shortcut + Inactivity / background-tab Auto-Lock monitor
  useEffect(() => {
    const handleGlobalKeyDown = (e: KeyboardEvent) => {
      if (!isScreenLocked && e.altKey && !e.ctrlKey && !e.metaKey && e.key.toLowerCase() === 'l') {
        e.preventDefault();
        triggerScreenLock('manual');
      }
    };
    window.addEventListener('keydown', handleGlobalKeyDown);

    if (!settings.autoLockEnabled || isScreenLocked) {
      return () => {
        window.removeEventListener('keydown', handleGlobalKeyDown);
      };
    }

    const timeoutMs = Math.max(1, Number(settings.autoLockTimeoutMinutes) || 5) * 60 * 1000;
    lastActivityAtRef.current = Date.now();
    let lastTouchTick = 0;

    const recordActivity = () => {
      const now = Date.now();
      if (now - lastTouchTick >= 1000) {
        lastTouchTick = now;
        lastActivityAtRef.current = now;
      }
    };

    const checkIdle = () => {
      if (Date.now() - lastActivityAtRef.current >= timeoutMs) {
        triggerScreenLock('idle');
      }
    };

    const handleVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        checkIdle();
      }
    };

    const activityEvents: Array<keyof WindowEventMap> = [
      'mousemove',
      'mousedown',
      'keydown',
      'touchstart',
      'pointerdown',
    ];
    activityEvents.forEach((ev) => window.addEventListener(ev, recordActivity, { passive: true }));
    window.addEventListener('scroll', recordActivity, { passive: true, capture: true });
    document.addEventListener('visibilitychange', handleVisibilityChange);
    const interval = window.setInterval(checkIdle, 5000);

    return () => {
      window.removeEventListener('keydown', handleGlobalKeyDown);
      activityEvents.forEach((ev) => window.removeEventListener(ev, recordActivity));
      window.removeEventListener('scroll', recordActivity, { capture: true });
      document.removeEventListener('visibilitychange', handleVisibilityChange);
      window.clearInterval(interval);
    };
  }, [settings.autoLockEnabled, settings.autoLockTimeoutMinutes, isScreenLocked, triggerScreenLock]);

  const handleClearLogs = useCallback(() => {
    localStorage.removeItem('nexus_investigation_log_v1');
    setInvestigationLogs([]);
    void genai.clearWorkspaceSnapshot('logs');
  }, []);

  const handleClearAllChats = useCallback(() => {
    localStorage.removeItem(CHAT_SESSIONS_KEY);
    localStorage.removeItem(ACTIVE_CHAT_ID_KEY);
    localStorage.removeItem(CHAT_DRAFT_KEY);
    setChatSessions([]);
    setActiveChatId(null);
    setChatDraftInput('');
    void genai.clearWorkspaceSnapshot('chats');
  }, []);

  const handleDeleteChatSession = useCallback(
    (chatId: string) => {
      setChatSessions((prev) => prev.filter((s) => s.id !== chatId));
      setActiveChatId((prevId) => (prevId === chatId ? null : prevId));
      void genai.clearWorkspaceSnapshot('single_chat', chatId);
    },
    []
  );

  const handleClearAllCases = useCallback(() => {
    localStorage.removeItem('nexus_cases');
    setCases([]);
    setActiveCaseId(null);
    void genai.clearWorkspaceSnapshot('cases');
  }, []);

  const handleClearHistory = useCallback(() => {
    localStorage.removeItem('nexus_total_scans');
    localStorage.removeItem('nexus_cases');
    localStorage.removeItem('nexus_graph_nodes');
    localStorage.removeItem('nexus_graph_edges');
    localStorage.removeItem('nexus_investigation_log_v1');
    localStorage.removeItem(CHAT_SESSIONS_KEY);
    localStorage.removeItem(ACTIVE_CHAT_ID_KEY);
    localStorage.removeItem(CHAT_DRAFT_KEY);
    localStorage.removeItem(LAST_ACTIVITY_KEY);
    setTotalScans(0);
    setCases([]);
    setNodes([]);
    setEdges([]);
    setInvestigationLogs([]);
    setChatSessions([]);
    setActiveChatId(null);
    setChatDraftInput('');
    setLastActivity(undefined);
    setRestoredNotice(null);
    void genai.clearWorkspaceSnapshot('all');
  }, []);

  const appendInvestigationLog = useCallback(
    (entry: Omit<InvestigationLogEntry, 'id' | 'timestamp'>) => {
      const currentCase = cases.find((c) => c.id === activeCaseId);
      const timestamp = new Date().toISOString();
      const record: InvestigationLogEntry = {
        ...entry,
        id: `log_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
        timestamp,
        caseId: entry.caseId ?? activeCaseId ?? null,
        caseName: entry.caseName ?? currentCase?.caseName,
      };
      setInvestigationLogs((prev) => [record, ...prev].slice(0, 500));
      setLastActivity({
        tab: entry.moduleTab || activeTab,
        actionAr: entry.summaryAr,
        actionEn: entry.summaryEn,
        target: entry.target,
        inProgress: false,
        updatedAt: timestamp,
      });
    },
    [cases, activeCaseId, activeTab]
  );

  const handleAddGraphEntities = (newNodes: GraphNode[], newEdges: GraphEdge[]) => {
    setNodes((prev) => {
      const existingIds = new Set(prev.map((n) => n.id));
      const unique: GraphNode[] = [];
      for (const n of newNodes) {
        if (!existingIds.has(n.id)) {
          existingIds.add(n.id);
          unique.push(n);
        }
      }
      return [...prev, ...unique];
    });
    setEdges((prev) => {
      const existingIds = new Set(prev.map((e) => e.id));
      const unique: GraphEdge[] = [];
      for (const e of newEdges) {
        if (!existingIds.has(e.id)) {
          existingIds.add(e.id);
          unique.push(e);
        }
      }
      return [...prev, ...unique];
    });
  };

  const handleLaunchAiPrompt = (prompt: string) => {
    setPendingAiPrompt(prompt);
    setActiveTab('analyst');
  };

  const handleLinkTraceComplete = (res: LinkTraceResponse) => {
    setTotalScans((prev) => prev + 1);
    const origNodeId = 'node_link_' + Math.random().toString(36).substring(2, 7);
    const finalNodeId = 'node_link_' + Math.random().toString(36).substring(2, 7);

    const newNodes: GraphNode[] = [
      {
        id: origNodeId,
        label: res.originalUrl.length > 28 ? res.originalUrl.substring(0, 25) + '...' : res.originalUrl,
        type: 'LINK',
        riskLevel: 'LOW',
      },
      {
        id: finalNodeId,
        label: res.finalUrl.length > 28 ? res.finalUrl.substring(0, 25) + '...' : res.finalUrl,
        type: 'LINK',
        riskLevel: res.aiThreatReport?.threatLevel === 'HIGH' || res.aiThreatReport?.threatLevel === 'CRITICAL' ? 'HIGH' : 'LOW',
      },
    ];

    const newEdge: GraphEdge = {
      id: 'edge_' + Date.now(),
      source: origNodeId,
      target: finalNodeId,
      relation: `تحويل (${res.totalHops} قفزات)`,
    };

    setNodes((prev) => [...prev, ...newNodes]);
    setEdges((prev) => [...prev, newEdge]);
    appendInvestigationLog({
      operationType: 'link_trace',
      target: res.originalUrl,
      summaryAr: `القفزات: ${res.totalHops} · الوجهة: ${res.finalUrl} · متتبعات: ${res.trackers.length}`,
      summaryEn: `Hops: ${res.totalHops} · Final: ${res.finalUrl} · Trackers: ${res.trackers.length}`,
      moduleTab: 'tracer',
      riskLevel:
        res.aiThreatReport?.threatLevel === 'CRITICAL'
          ? 'CRITICAL'
          : res.aiThreatReport?.threatLevel === 'HIGH'
          ? 'HIGH'
          : res.aiThreatReport?.threatLevel === 'MEDIUM'
          ? 'MEDIUM'
          : 'LOW',
      tags: ['Link', res.securityAudit?.grade ? `SSL:${res.securityAudit.grade}` : ''].filter(Boolean),
    });
  };

  const handleUsernameScanComplete = (res: UsernameInvestigationResponse) => {
    setTotalScans((prev) => prev + 1);

    const targetNodeId = 'node_target_' + res.username;
    const targetNode: GraphNode = {
      id: targetNodeId,
      label: `@${res.username}`,
      type: 'TARGET',
      riskLevel: 'MEDIUM',
      notes: res.aiPersonaAnalysis?.probableArchetypeAr,
    };

    const foundNodes: GraphNode[] = [];
    const foundEdges: GraphEdge[] = [];

    res.results.filter((r) => r.status === 'FOUND').slice(0, 6).forEach((plat) => {
      const platNodeId = `node_plat_${plat.id}_${res.username}`;
      foundNodes.push({
        id: platNodeId,
        label: plat.name,
        type: 'HANDLE',
        riskLevel: 'LOW',
      });

      foundEdges.push({
        id: `edge_${targetNodeId}_${platNodeId}`,
        source: targetNodeId,
        target: platNodeId,
        relation: 'حساب مسجل',
      });
    });

    setNodes((prev) => {
      if (prev.some((n) => n.id === targetNodeId)) return prev;
      return [...prev, targetNode, ...foundNodes];
    });

    setEdges((prev) => [...prev, ...foundEdges]);
    appendInvestigationLog({
      operationType: 'username_recon',
      target: `@${res.username}`,
      summaryAr: `تطابقات مؤكدة: ${res.foundCount} من ${res.totalPlatformsChecked} منصة`,
      summaryEn: `Found on ${res.foundCount} of ${res.totalPlatformsChecked} platforms`,
      moduleTab: 'correlator',
      riskLevel: res.foundCount > 10 ? 'MEDIUM' : 'LOW',
      tags: ['OSINT', 'Handle'],
    });
  };

  const handleSaveLinkToCase = (res: LinkTraceResponse) => {
    if (!activeCaseId) {
      setIsCaseModalOpen(true);
      return;
    }

    setCases((prev) =>
      prev.map((c) => (c.id === activeCaseId ? { ...c, linkTraces: [...c.linkTraces, res] } : c))
    );
  };

  const handleSaveUsernameToCase = (res: UsernameInvestigationResponse) => {
    if (!activeCaseId) {
      setIsCaseModalOpen(true);
      return;
    }

    setCases((prev) =>
      prev.map((c) => (c.id === activeCaseId ? { ...c, usernameScans: [...c.usernameScans, res] } : c))
    );
  };

  const handleCreateCase = (caseName: string, targetName: string, description: string) => {
    const newCase: InvestigationCase = {
      id: 'case_' + Date.now(),
      caseName,
      createdAt: new Date().toISOString(),
      targetName,
      description,
      linkTraces: [],
      usernameScans: [],
      notes: [],
      status: 'ACTIVE',
    };

    setCases((prev) => [newCase, ...prev]);
    setActiveCaseId(newCase.id);
    appendInvestigationLog({
      operationType: 'case_event',
      target: targetName ? `${caseName} (${targetName})` : caseName,
      summaryAr: `إنشاء ملف قضية جديد${description ? `: ${description.slice(0, 80)}` : ''}`,
      summaryEn: `Created investigation case${description ? `: ${description.slice(0, 80)}` : ''}`,
      moduleTab: 'log',
      riskLevel: 'INFO',
      caseId: newCase.id,
      caseName: newCase.caseName,
      tags: ['Case'],
    });
  };

  const handleDeleteCase = (id: string) => {
    setCases((prev) => {
      const remaining = prev.filter((c) => c.id !== id);
      if (activeCaseId === id) {
        setActiveCaseId(remaining[0]?.id || null);
      }
      return remaining;
    });
  };

  const isFocusMode = visibility.fullscreenModule === 'focus';

  const handleToggleFocusMode = () => {
    if (isFocusMode) {
      setVisibility((prev) => ({ ...prev, fullscreenModule: null }));
      setIsSidebarCollapsed(false);
    } else {
      setVisibility((prev) => ({ ...prev, showHeroHUD: false, fullscreenModule: 'focus' }));
      setIsSidebarCollapsed(true);
      setShowLayoutBar(false);
    }
  };

  const activeCase = cases.find((c) => c.id === activeCaseId);

  const pureChatActive = isPureChatMode && activeTab === 'analyst';

  return (
    <>
    <div
      ref={workspaceShellRef}
      aria-hidden={isScreenLocked}
      className={`fixed inset-0 h-[var(--app-height,100dvh)] w-full max-w-full overflow-hidden flex flex-col bg-slate-950 text-slate-100 pt-[env(safe-area-inset-top)] pl-[env(safe-area-inset-left)] pr-[env(safe-area-inset-right)] ${
        lang === 'ar' ? 'font-["Readex_Pro",sans-serif]' : 'font-sans'
      } selection:bg-accent-500/30`}
      dir={lang === 'ar' ? 'rtl' : 'ltr'}
    >
      {/* Ultra-Slim Single-Row Top Bar (48px) - Hidden in Pure Chat Mode */}
      {!pureChatActive && (
        <TopBar
          activeTab={activeTab}
          lang={lang}
          setLang={setLang}
          onNewCaseClick={() => setIsCaseModalOpen(true)}
          activeCaseCount={cases.length}
          showLiveClock={visibility.showLiveClock && !isFocusMode}
          isSidebarCollapsed={isSidebarCollapsed}
          onToggleSidebar={() => setIsSidebarCollapsed((prev) => !prev)}
          onOpenMobileMenu={() => setIsMobileMenuOpen(true)}
          isFocusMode={isFocusMode}
          onToggleFocusMode={handleToggleFocusMode}
          showLayoutBar={showLayoutBar}
          onToggleLayoutBar={() => setShowLayoutBar((prev) => !prev)}
          onLockScreen={() => triggerScreenLock('manual')}
        />
      )}

      {/* Full-Viewport Workspace Shell: Collapsible Sidebar + Dedicated Main Canvas */}
      <div className="flex-1 min-h-0 flex overflow-hidden">
        {!isFocusMode && !pureChatActive && (
          <Sidebar
            activeTab={activeTab}
            setActiveTab={setActiveTab}
            lang={lang}
            isCollapsed={isSidebarCollapsed}
            isMobileOpen={isMobileMenuOpen}
            onCloseMobile={() => setIsMobileMenuOpen(false)}
            selectedModel={selectedModel}
            selectedVoice={settings.voiceProfileId}
            caseCount={cases.length}
            onOpenModelSelector={() => setIsEngineModalOpen(true)}
            onOpenAudioModal={() => setIsAudioModalOpen(true)}
            onOpenCases={() => setIsCaseModalOpen(true)}
            onOpenSettings={() => setIsAdvancedSettingsOpen(true)}
            onOpenLocalhostModal={() => {
              void refreshLocalStatus();
              setIsLocalhostModalOpen(true);
            }}
            isLocalhost={Boolean(localStatus?.isLocalhost)}
            logCount={investigationLogs.length}
          />
        )}

        {/* Main Viewport Column */}
        <main className="flex-1 min-w-0 min-h-0 flex flex-col overflow-hidden bg-slate-950">
          {/* Optional Toggleable Layout Control Bar */}
          {showLayoutBar && !isFocusMode && !pureChatActive && (
            <WindowVisibilityBar
              visibility={visibility}
              onChangeVisibility={setVisibility}
              onOpenAdvancedSettings={() => setIsAdvancedSettingsOpen(true)}
              onOpenAudioModal={() => setIsAudioModalOpen(true)}
              lang={lang}
            />
          )}

          {/* Optional Single-Row Session Overview Strip */}
          {visibility.showHeroHUD && !isFocusMode && !pureChatActive && (
            <HeroHUD
              totalScans={totalScans}
              activeCaseName={activeCase?.caseName}
              selectedModel={selectedModel}
              onDismiss={() => setVisibility((prev) => ({ ...prev, showHeroHUD: false }))}
              lang={lang}
            />
          )}

          {/* Restored Workspace Snapshot Notification Banner */}
          {restoredNotice && !pureChatActive && (
            <div className="shrink-0 px-3 sm:px-4 py-1.5 bg-accent-500/10 border-b border-accent-500/25 flex items-center justify-between gap-2 text-[11px]">
              <div className="flex items-center gap-2 min-w-0">
                {restoredNotice.hadInterruption ? (
                  <RotateCcw className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                ) : (
                  <History className="w-3.5 h-3.5 text-accent-400 shrink-0" />
                )}
                <span className="text-slate-200 truncate">
                  {lang === 'ar'
                    ? `تمت استعادة آخر لقطة جلسة (${new Date(restoredNotice.updatedAt).toLocaleTimeString('ar-SA', {
                        hour: '2-digit',
                        minute: '2-digit',
                      })}) · ${restoredNotice.actionAr}`
                    : `Restored session snapshot (${new Date(restoredNotice.updatedAt).toLocaleTimeString([], {
                        hour: '2-digit',
                        minute: '2-digit',
                      })}) · ${restoredNotice.actionEn}`}
                </span>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                {restoredNotice.tab && restoredNotice.tab !== activeTab && (
                  <button
                    type="button"
                    onClick={() => {
                      setActiveTab(restoredNotice.tab);
                      setRestoredNotice(null);
                    }}
                    className="h-6 px-2 rounded bg-accent-500 hover:bg-accent-400 text-[var(--ui-accent-fg)] font-semibold cursor-pointer"
                  >
                    {lang === 'ar' ? 'الانتقال لآخر وحدة' : 'Open Last Module'}
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setRestoredNotice(null)}
                  aria-label={lang === 'ar' ? 'إغلاق التنبيه' : 'Dismiss'}
                  className="h-6 w-6 rounded text-slate-400 hover:text-slate-100 hover:bg-slate-800/70 flex items-center justify-center cursor-pointer"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}

          {/* Active Workspace Module */}
          <div className="flex-1 min-h-0 overflow-hidden flex flex-col">
            {activeTab === 'analyst' && (
              <AiAnalystChatModule
                lang={lang}
                selectedModel={selectedModel}
                keySource={keyStatus.keySource}
                defaultThinkingLevel={
                  settings.searchDepth === 'deep'
                    ? 'HIGH'
                    : settings.searchDepth === 'balanced'
                    ? 'MEDIUM'
                    : 'LOW'
                }
                onOpenModelSelector={() => setIsEngineModalOpen(true)}
                initialPrompt={pendingAiPrompt}
                onConsumeInitialPrompt={() => setPendingAiPrompt(null)}
                isPureChatMode={isPureChatMode}
                onTogglePureChatMode={() => setIsPureChatMode((v) => !v)}
                localStatus={localStatus}
                onOpenLocalhostModal={() => {
                  void refreshLocalStatus();
                  setIsLocalhostModalOpen(true);
                }}
                onRefreshLocalStatus={refreshLocalStatus}
                onLogOperation={appendInvestigationLog}
                chatSessions={chatSessions}
                activeChatId={activeChatId}
                onUpdateChatSessions={setChatSessions}
                onSelectChatSession={setActiveChatId}
                draftInput={chatDraftInput}
                onChangeDraftInput={setChatDraftInput}
                onDeleteChatSession={handleDeleteChatSession}
                onClearAllChats={handleClearAllChats}
                onActivityUpdate={setLastActivity}
              />
            )}

            <Suspense
              fallback={
                <div className="flex-1 flex items-center justify-center gap-2 text-xs font-mono text-slate-400">
                  <RefreshCw className="w-4 h-4 animate-spin text-accent-400" />
                  <span>{lang === 'ar' ? 'جاري تحميل الوحدة...' : 'Loading module...'}</span>
                </div>
              }
            >

            {activeTab === 'livepulse' && (
              <CommandPulseModule
                lang={lang}
                onAddToGraph={handleAddGraphEntities}
                onLaunchAiPrompt={handleLaunchAiPrompt}
                onScanComplete={() => setTotalScans((prev) => prev + 1)}
                onLogOperation={appendInvestigationLog}
              />
            )}

            {activeTab === 'powerlab' && (
              <PowerOsintLabModule
                lang={lang}
                onAddToGraph={handleAddGraphEntities}
                onLaunchAiPrompt={handleLaunchAiPrompt}
                onScanComplete={() => setTotalScans((prev) => prev + 1)}
                onLogOperation={appendInvestigationLog}
              />
            )}

            {activeTab === 'domain' && (
              <DomainReconModule
                lang={lang}
                selectedModel={selectedModel}
                onAddToGraph={handleAddGraphEntities}
                onScanComplete={() => setTotalScans((prev) => prev + 1)}
                onLogOperation={appendInvestigationLog}
              />
            )}

            {activeTab === 'ipintel' && (
              <IpIntelModule
                lang={lang}
                selectedModel={selectedModel}
                onAddToGraph={handleAddGraphEntities}
                onScanComplete={() => setTotalScans((prev) => prev + 1)}
                onOpenGraph={() => setActiveTab('graph')}
                onLogOperation={appendInvestigationLog}
              />
            )}

            {activeTab === 'spoofing' && (
              <SpoofingArchiveModule
                lang={lang}
                onAddToGraph={handleAddGraphEntities}
                onScanComplete={() => setTotalScans((prev) => prev + 1)}
                onLogOperation={appendInvestigationLog}
              />
            )}

            {activeTab === 'threatlab' && (
              <ThreatSurfaceModule
                lang={lang}
                onAddToGraph={handleAddGraphEntities}
                onScanComplete={() => setTotalScans((prev) => prev + 1)}
                onLogOperation={appendInvestigationLog}
              />
            )}

            {activeTab === 'tracer' && (
              <LinkTracerModule
                onScanComplete={handleLinkTraceComplete}
                onSaveToCase={handleSaveLinkToCase}
                lang={lang}
                selectedModel={selectedModel}
                autoReadOnComplete={settings.autoReadOnComplete}
              />
            )}

            {activeTab === 'correlator' && (
              <AccountCorrelatorModule
                onScanComplete={handleUsernameScanComplete}
                onSaveToCase={handleSaveUsernameToCase}
                lang={lang}
                selectedModel={selectedModel}
                autoReadOnComplete={settings.autoReadOnComplete}
              />
            )}

            {activeTab === 'ioclab' && (
              <EmailIocModule
                lang={lang}
                onAddToGraph={handleAddGraphEntities}
                onScanComplete={() => setTotalScans((prev) => prev + 1)}
                onLogOperation={appendInvestigationLog}
              />
            )}

            {activeTab === 'forensics' && (
              <HeaderForensicsModule
                lang={lang}
                selectedModel={selectedModel}
                onLogOperation={appendInvestigationLog}
              />
            )}

            {activeTab === 'graph' && (
              <NetworkGraphModule
                nodes={nodes}
                edges={edges}
                onAddNode={(node) => setNodes((prev) => [...prev, node])}
                onAddEdge={(edge) => setEdges((prev) => [...prev, edge])}
                onClearGraph={() => {
                  setNodes([]);
                  setEdges([]);
                }}
                lang={lang}
              />
            )}

            {activeTab === 'log' && (
              <InvestigationLogModule
                logs={investigationLogs}
                lang={lang}
                onNavigateTab={(tabId) => setActiveTab(tabId)}
                onDeleteEntry={(id) =>
                  setInvestigationLogs((prev) => prev.filter((item) => item.id !== id))
                }
                onClearLogs={handleClearLogs}
              />
            )}
            </Suspense>
          </div>
        </main>
      </div>

      {/* Unobtrusive Corner Audio Player HUD */}
      <AudioPlayerHUD
        lang={lang}
        onOpenAudioSettings={() => setIsAudioModalOpen(true)}
        selectedVoiceId={settings.voiceProfileId}
        selectedModelId={settings.audioModelId}
      />

      {/* PWA Offline Connectivity Indicator */}
      <OfflineIndicator lang={lang} />

      {/* Modals */}
      <Suspense fallback={null}>
        {isCaseModalOpen && (
          <CaseManagerModal
            isOpen={isCaseModalOpen}
            onClose={() => setIsCaseModalOpen(false)}
            cases={cases}
            activeCaseId={activeCaseId}
            onSelectCase={setActiveCaseId}
            onCreateCase={handleCreateCase}
            onDeleteCase={handleDeleteCase}
            onClearAllCases={handleClearAllCases}
            onOpenFullLog={() => setActiveTab('log')}
            lang={lang}
          />
        )}
      </Suspense>

      <EngineSelectorModal
        isOpen={isEngineModalOpen}
        onClose={() => setIsEngineModalOpen(false)}
        models={availableModels}
        selectedModel={selectedModel}
        onSelectModel={(id) => {
          setSelectedModel(id);
          setIsEngineModalOpen(false);
        }}
        onRefreshModels={() => fetchModelsFromApi(true)}
        isLoading={isModelsLoading}
        syncMeta={modelsSyncMeta}
        lang={lang}
        keyStatus={keyStatus}
        customKeyDraft={customKeyDraft}
        onCustomKeyDraftChange={setCustomKeyDraft}
        onKeyStatusChange={handleKeyStatusChange}
      />

      <Suspense fallback={null}>
        {isAdvancedSettingsOpen && (
          <AdvancedSettingsModal
            isOpen={isAdvancedSettingsOpen}
            onClose={() => setIsAdvancedSettingsOpen(false)}
            settings={settings}
            onUpdateSettings={(up) => setSettings((prev) => ({ ...prev, ...up }))}
            visibility={visibility}
            onChangeVisibility={setVisibility}
            audioModels={audioModels}
            selectedModel={selectedModel}
            onOpenModelSelector={() => {
              setIsAdvancedSettingsOpen(false);
              setIsEngineModalOpen(true);
            }}
            onOpenAudioModal={() => {
              setIsAdvancedSettingsOpen(false);
              setIsAudioModalOpen(true);
            }}
            cases={cases}
            totalScans={totalScans}
            chatCount={chatSessions.length}
            logCount={investigationLogs.length}
            onClearHistory={handleClearHistory}
            onClearAllChats={handleClearAllChats}
            onClearLogs={handleClearLogs}
            resolvedThemeMode={resolvedThemeMode}
            onLockNow={() => triggerScreenLock('manual')}
            lang={lang}
          />
        )}

        {isAudioModalOpen && (
          <AudioEngineModal
            isOpen={isAudioModalOpen}
            onClose={() => setIsAudioModalOpen(false)}
            models={audioModels}
            selectedModelId={settings.audioModelId}
            selectedVoiceId={settings.voiceProfileId}
            onSelectModel={(id) => {
              setSettings((prev) => ({ ...prev, audioModelId: id }));
              audioEngine.updateSettings({ audioModelId: id });
            }}
            onSelectVoice={(id) => {
              setSettings((prev) => ({ ...prev, voiceProfileId: id }));
              audioEngine.updateSettings({ voiceProfileId: id });
            }}
            onRefreshModels={() => fetchAudioModelsFromApi(true)}
            isLoading={isAudioLoading}
            syncMeta={audioSyncMeta}
            settings={settings}
            onUpdateSettings={(up) => {
              setSettings((prev) => ({ ...prev, ...up }));
              audioEngine.updateSettings(up);
            }}
            lang={lang}
          />
        )}

        {isLocalhostModalOpen && (
          <LocalhostModal
            isOpen={isLocalhostModalOpen}
            onClose={() => setIsLocalhostModalOpen(false)}
            localStatus={localStatus}
            onRefreshStatus={refreshLocalStatus}
            lang={lang}
          />
        )}
      </Suspense>
    </div>

    <AutoLockOverlay
      isLocked={isScreenLocked}
      lockReason={lockReason}
      lockedAt={lockedAt}
      requirePassword={Boolean(settings.autoLockRequirePassword)}
      biometricEnabled={Boolean(settings.autoLockBiometricEnabled)}
      timeoutMinutes={settings.autoLockTimeoutMinutes || 5}
      lang={lang}
      onUnlock={handleUnlockScreen}
    />
    </>
  );
}
