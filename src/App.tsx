import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { CheckCircle2, Info, X } from 'lucide-react';
import { ArchitectureView } from './components/ArchitectureView';
import { InterstitialBlockModal } from './components/InterstitialBlockModal';
import { ScannerView } from './components/ScannerView';
import { ShieldAllowlistView } from './components/ShieldAllowlistView';
import { TopNav } from './components/TopNav';
import { XaiBreakdownView } from './components/XaiBreakdownView';
import {
  DEFAULT_SHIELD_CONFIG,
  INITIAL_ALLOWLIST,
  INITIAL_THREAT_LOGS,
  URL_PRESETS,
} from './data/presets';
import { analyzeUrl } from './engine/analyzer';
import {
  OnnxPrediction,
  predictWithOnnx,
  warmupOnnxModel,
} from './engine/onnxClassifier';
import {
  AllowlistEntry,
  AppView,
  ShieldConfig,
  ThreatAnalysisResult,
  ThreatLogEntry,
} from './types/threat';

const STORAGE_KEYS = {
  SHIELD: 'tanet_v2_shield_config',
  ALLOWLIST: 'tanet_v2_allowlist',
  LOGS: 'tanet_v2_threat_logs',
};

const CHROME_STORAGE_KEYS = {
  SHIELD: 'shieldConfig',
  ALLOWLIST: 'allowlist',
} as const;

function getBlockedUrlParam(): string | null {
  try {
    return new URLSearchParams(window.location.search).get('blockedUrl');
  } catch {
    return null;
  }
}

function getDomReasonParam(): string | null {
  try {
    return new URLSearchParams(window.location.search).get('domReason');
  } catch {
    return null;
  }
}

function loadFromStorage<T>(key: string, fallback: T): T {
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function formatDateTimeNow(): string {
  const now = new Date();
  const yyyy = now.getFullYear();
  const mm = String(now.getMonth() + 1).padStart(2, '0');
  const dd = String(now.getDate()).padStart(2, '0');
  const hh = String(now.getHours()).padStart(2, '0');
  const min = String(now.getMinutes()).padStart(2, '0');
  return `${yyyy}-${mm}-${dd} ${hh}:${min}`;
}

export default function App() {
  const initialBlockedUrl = useMemo(() => getBlockedUrlParam(), []);
  const initialDomReason = useMemo(() => getDomReasonParam(), []);
  const isChromeExtension =
    typeof chrome !== 'undefined' && Boolean(chrome.runtime?.id);
  const isPopupMode = isChromeExtension && !initialBlockedUrl;

  const [activeView, setActiveView] = useState<AppView>('scanner');
  const [shieldConfig, setShieldConfig] = useState<ShieldConfig>(() =>
    loadFromStorage(STORAGE_KEYS.SHIELD, DEFAULT_SHIELD_CONFIG)
  );
  const [allowlist, setAllowlist] = useState<AllowlistEntry[]>(() =>
    loadFromStorage(STORAGE_KEYS.ALLOWLIST, INITIAL_ALLOWLIST)
  );
  const [threatLogs, setThreatLogs] = useState<ThreatLogEntry[]>(() =>
    loadFromStorage(STORAGE_KEYS.LOGS, INITIAL_THREAT_LOGS)
  );
  const [sessionBypasses, setSessionBypasses] = useState<string[]>([]);
  const [onnxPredictions, setOnnxPredictions] = useState<Record<string, OnnxPrediction>>({});
  const chromeStorageHydrated = useRef<boolean>(false);

  // Default to blockedUrl when redirected by MV3 service worker, otherwise Homoglyph Phishing preset
  const initialUrl = initialBlockedUrl ?? URL_PRESETS[3].url;
  const [inputUrl, setInputUrl] = useState<string>(initialUrl);
  const [scannedUrl, setScannedUrl] = useState<string>(initialUrl);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [blockModalOpen, setBlockModalOpen] = useState<boolean>(Boolean(initialBlockedUrl));
  const [blockPreviewUrl, setBlockPreviewUrl] = useState<string | null>(initialBlockedUrl);
  const [toast, setToast] = useState<{ message: string; tone: 'emerald' | 'sky' } | null>(null);

  // Hydrate shieldConfig & allowlist from chrome.storage.local when running as extension
  useEffect(() => {
    if (typeof chrome !== 'undefined' && chrome.storage?.local) {
      chrome.storage.local
        .get([CHROME_STORAGE_KEYS.SHIELD, CHROME_STORAGE_KEYS.ALLOWLIST])
        .then((stored) => {
          if (stored[CHROME_STORAGE_KEYS.SHIELD]) {
            setShieldConfig(stored[CHROME_STORAGE_KEYS.SHIELD] as ShieldConfig);
          }
          if (Array.isArray(stored[CHROME_STORAGE_KEYS.ALLOWLIST])) {
            setAllowlist(stored[CHROME_STORAGE_KEYS.ALLOWLIST] as AllowlistEntry[]);
          }
          chromeStorageHydrated.current = true;
        })
        .catch(() => {
          chromeStorageHydrated.current = true;
        });
    } else {
      chromeStorageHydrated.current = true;
    }
  }, []);

  // Persist local state (both localStorage for web preview and chrome.storage.local for extension)
  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.SHIELD, JSON.stringify(shieldConfig));
    } catch {
      // Ignore storage quota errors
    }
    if (
      chromeStorageHydrated.current &&
      typeof chrome !== 'undefined' &&
      chrome.storage?.local
    ) {
      chrome.storage.local.set({ [CHROME_STORAGE_KEYS.SHIELD]: shieldConfig }).catch(() => {});
    }
  }, [shieldConfig]);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.ALLOWLIST, JSON.stringify(allowlist));
    } catch {
      // Ignore storage quota errors
    }
    if (
      chromeStorageHydrated.current &&
      typeof chrome !== 'undefined' &&
      chrome.storage?.local
    ) {
      chrome.storage.local.set({ [CHROME_STORAGE_KEYS.ALLOWLIST]: allowlist }).catch(() => {});
    }
  }, [allowlist]);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.LOGS, JSON.stringify(threatLogs.slice(0, 60)));
    } catch {
      // Ignore storage quota errors
    }
  }, [threatLogs]);

  const showToast = useCallback((message: string, tone: 'emerald' | 'sky' = 'emerald') => {
    setToast({ message, tone });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(null), 4000);
    return () => window.clearTimeout(timer);
  }, [toast]);

  // Warm up ONNX Runtime Web WASM session on mount
  useEffect(() => {
    void warmupOnnxModel();
  }, []);

  // Run real ONNX inference asynchronously for scannedUrl & blockPreviewUrl
  useEffect(() => {
    let cancelled = false;
    const targets = Array.from(
      new Set([scannedUrl, blockPreviewUrl].filter((u): u is string => Boolean(u)))
    );
    for (const url of targets) {
      if (onnxPredictions[url]) continue;
      void predictWithOnnx(url).then((pred) => {
        if (!cancelled && pred) {
          setOnnxPredictions((prev) => (prev[url] ? prev : { ...prev, [url]: pred }));
        }
      });
    }
    return () => {
      cancelled = true;
    };
  }, [scannedUrl, blockPreviewUrl, onnxPredictions]);

  // Live computed threat analysis for current scanned URL
  const analysis: ThreatAnalysisResult = useMemo(
    () =>
      analyzeUrl(
        scannedUrl,
        shieldConfig,
        allowlist,
        sessionBypasses,
        onnxPredictions[scannedUrl]
      ),
    [scannedUrl, shieldConfig, allowlist, sessionBypasses, onnxPredictions]
  );

  // Analysis used inside the full-screen Interstitial Block Modal
  const modalAnalysis: ThreatAnalysisResult = useMemo(() => {
    const targetUrl = blockPreviewUrl ?? scannedUrl;
    const base = analyzeUrl(
      targetUrl,
      shieldConfig,
      allowlist,
      sessionBypasses,
      onnxPredictions[targetUrl]
    );
    if (initialDomReason && targetUrl === initialBlockedUrl) {
      return {
        ...base,
        verdict: 'PHISHING_BLOCKED',
        riskScore: Math.max(base.riskScore, 94.2),
        primarySummary: initialDomReason,
        attributions: [
          {
            id: 'dom-phishing-guard',
            label: 'Content/DOM Phishing Guard',
            category: 'brand',
            weight: 0.94,
            rawValue: base.host,
            explanation: initialDomReason,
          },
          ...base.attributions,
        ],
      };
    }
    return base;
  }, [
    blockPreviewUrl,
    scannedUrl,
    shieldConfig,
    allowlist,
    sessionBypasses,
    onnxPredictions,
    initialDomReason,
    initialBlockedUrl,
  ]);

  const appendLog = useCallback((result: ThreatAnalysisResult) => {
    const entry: ThreatLogEntry = {
      id: `log-${Date.now()}-${Math.floor(Math.random() * 10000)}`,
      url: result.url,
      host: result.host,
      verdict: result.verdict,
      riskScore: result.riskScore,
      latencyMs: result.totalLatencyMs,
      primaryReason: result.primarySummary,
      layerResolved: result.layerResolved,
      timestamp: result.analyzedAt,
    };
    setThreatLogs((prev) => [entry, ...prev].slice(0, 50));
  }, []);

  const handleAnalyzeUrl = useCallback(
    (targetUrl: string) => {
      const cleaned = targetUrl.trim();
      if (!cleaned) return;
      setIsScanning(true);
      setInputUrl(cleaned);
      setScannedUrl(cleaned);
      const result = analyzeUrl(cleaned, shieldConfig, allowlist, sessionBypasses);
      appendLog(result);
      window.setTimeout(() => setIsScanning(false), 260);
    },
    [shieldConfig, allowlist, sessionBypasses, appendLog]
  );

  const handleToggleShield = useCallback(
    (key: keyof ShieldConfig) => {
      setShieldConfig((prev) => {
        const next = { ...prev, [key]: !prev[key] };
        const label =
          key === 'rfc1918'
            ? 'RFC 1918 Private Network Shield'
            : key === 'localhostMdns'
              ? 'Localhost / mDNS Shield'
              : 'Dev Tunnel / Preview Shield';
        showToast(`${label} ${next[key] ? 'enabled' : 'disabled'}`, 'sky');
        return next;
      });
    },
    [showToast]
  );

  const handleAddAllowlist = useCallback(
    (pattern: string, note: string, source: 'Manual' | 'Interstitial Trust' = 'Manual') => {
      const cleaned = pattern.trim().toLowerCase();
      if (!cleaned) return;
      setAllowlist((prev) => {
        if (prev.some((e) => e.pattern.toLowerCase() === cleaned)) return prev;
        return [
          {
            id: `al-${Date.now()}`,
            pattern: cleaned,
            note,
            source,
            addedAt: formatDateTimeNow(),
          },
          ...prev,
        ];
      });
      showToast(`Added "${cleaned}" to persistent local allowlist`, 'emerald');
    },
    [showToast]
  );

  const handleRemoveAllowlist = useCallback(
    (id: string) => {
      setAllowlist((prev) => {
        const target = prev.find((item) => item.id === id);
        if (target) {
          showToast(`Removed "${target.pattern}" from allowlist`, 'sky');
        }
        return prev.filter((item) => item.id !== id);
      });
    },
    [showToast]
  );

  const handleOpenBlockPreview = useCallback(() => {
    // If current URL is a threat/suspicious, preview it directly; otherwise showcase the flagship phishing URL
    const isCurrentThreat =
      analysis.verdict === 'PHISHING_BLOCKED' || analysis.verdict === 'SUSPICIOUS';
    setBlockPreviewUrl(isCurrentThreat ? analysis.url : URL_PRESETS[3].url);
    setBlockModalOpen(true);
  }, [analysis.url, analysis.verdict]);

  const handleInterstitialGoBack = useCallback(() => {
    setBlockModalOpen(false);
    setBlockPreviewUrl(null);
    const safePreset = URL_PRESETS[0].url;
    setInputUrl(safePreset);
    setScannedUrl(safePreset);
    showToast('Returned safely — malicious navigation terminated', 'emerald');
  }, [showToast]);

  const handleInterstitialTrustDomain = useCallback(() => {
    const targetHost = modalAnalysis.host;
    const newEntry: AllowlistEntry = {
      id: `al-${Date.now()}`,
      pattern: targetHost,
      note: 'Trusted from TANet v2 Interstitial Warning Page',
      source: 'Interstitial Trust',
      addedAt: formatDateTimeNow(),
    };
    handleAddAllowlist(targetHost, newEntry.note, 'Interstitial Trust');
    setInputUrl(modalAnalysis.url);
    setScannedUrl(modalAnalysis.url);
    setBlockModalOpen(false);
    setBlockPreviewUrl(null);

    const updated = analyzeUrl(
      modalAnalysis.url,
      shieldConfig,
      [newEntry, ...allowlist],
      sessionBypasses
    );
    appendLog(updated);

    if (typeof chrome !== 'undefined' && chrome.runtime?.sendMessage) {
      chrome.runtime
        .sendMessage({ type: 'ADD_ALLOWLIST_ENTRY', entry: newEntry })
        .then(() => {
          if (initialBlockedUrl) {
            window.location.href = modalAnalysis.url;
          }
        })
        .catch(() => {});
    }
  }, [modalAnalysis, handleAddAllowlist, shieldConfig, allowlist, sessionBypasses, appendLog, initialBlockedUrl]);

  const handleInterstitialProceedOnce = useCallback(() => {
    const targetHost = modalAnalysis.host;
    const nextBypasses = Array.from(new Set([...sessionBypasses, targetHost]));
    setSessionBypasses(nextBypasses);
    setInputUrl(modalAnalysis.url);
    setScannedUrl(modalAnalysis.url);
    setBlockModalOpen(false);
    setBlockPreviewUrl(null);

    const updated = analyzeUrl(modalAnalysis.url, shieldConfig, allowlist, nextBypasses);
    appendLog(updated);
    showToast(`One-time session bypass granted for "${targetHost}"`, 'sky');

    if (typeof chrome !== 'undefined' && chrome.runtime?.sendMessage) {
      chrome.runtime
        .sendMessage({ type: 'ADD_SESSION_BYPASS', host: targetHost })
        .then(() => {
          if (initialBlockedUrl) {
            window.location.href = modalAnalysis.url;
          }
        })
        .catch(() => {});
    }
  }, [modalAnalysis, sessionBypasses, shieldConfig, allowlist, appendLog, showToast, initialBlockedUrl]);

  const handleTrustCurrentDomain = useCallback(() => {
    handleAddAllowlist(
      analysis.host,
      'Trusted via TANet v2 scanner quick action',
      'Manual'
    );
  }, [analysis.host, handleAddAllowlist]);

  return (
    <div
      className={`min-h-screen bg-[#090B0F] text-[#F1F5F9] tanet-grid-bg flex flex-col ${
        isPopupMode ? 'w-[420px] min-w-[400px] max-w-[420px] overflow-x-hidden' : ''
      }`}
    >
      <TopNav
        activeView={activeView}
        onSelectView={setActiveView}
        onOpenBlockPreview={handleOpenBlockPreview}
      />

      <main className="mx-auto w-full max-w-[1360px] flex-1 px-4 py-5 sm:px-6 sm:py-8">
        {activeView === 'scanner' && (
          <ScannerView
            inputUrl={inputUrl}
            onInputUrlChange={setInputUrl}
            onAnalyzeUrl={handleAnalyzeUrl}
            analysis={analysis}
            isScanning={isScanning}
            shieldConfig={shieldConfig}
            onNavigateXai={() => setActiveView('xai')}
            onNavigateShield={() => setActiveView('shield')}
            onOpenBlockPreview={handleOpenBlockPreview}
            onTrustCurrentDomain={handleTrustCurrentDomain}
          />
        )}

        {activeView === 'xai' && (
          <XaiBreakdownView
            analysis={analysis}
            onSelectPresetUrl={(url) => handleAnalyzeUrl(url)}
            onOpenBlockPreview={handleOpenBlockPreview}
            onTrustCurrentDomain={handleTrustCurrentDomain}
          />
        )}

        {activeView === 'shield' && (
          <ShieldAllowlistView
            shieldConfig={shieldConfig}
            onToggleShield={handleToggleShield}
            allowlist={allowlist}
            onAddAllowlist={(pattern, note) => handleAddAllowlist(pattern, note, 'Manual')}
            onRemoveAllowlist={handleRemoveAllowlist}
            threatLogs={threatLogs}
            onClearLogs={() => {
              setThreatLogs([]);
              showToast('Local threat and shield log cleared', 'sky');
            }}
            onInspectUrl={(url) => {
              handleAnalyzeUrl(url);
              setActiveView('xai');
            }}
            onTestShieldUrl={(url) => {
              handleAnalyzeUrl(url);
              setActiveView('scanner');
            }}
          />
        )}

        {activeView === 'architecture' && (
          <ArchitectureView
            threatLogs={threatLogs}
            shieldConfig={shieldConfig}
            allowlistCount={allowlist.length}
          />
        )}
      </main>

      <footer className="border-t border-white/[0.06] py-5">
        <div className="mx-auto flex max-w-[1360px] flex-col gap-2 px-6 text-xs text-slate-500 sm:flex-row sm:items-center sm:justify-between">
          <span>TANet v2 — Threat Analysis Network</span>
          <span>Privacy-first on-device phishing detection simulator · All inspection runs locally in browser</span>
        </div>
      </footer>

      {/* Full-Screen TANet v2 Interstitial Warning Page */}
      <InterstitialBlockModal
        isOpen={blockModalOpen}
        analysis={modalAnalysis}
        onGoBackToSafety={handleInterstitialGoBack}
        onTrustDomain={handleInterstitialTrustDomain}
        onProceedOnce={handleInterstitialProceedOnce}
        onClose={() => {
          setBlockModalOpen(false);
          setBlockPreviewUrl(null);
        }}
      />

      {/* Ephemeral Action Feedback Toast */}
      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-6 right-6 z-40 flex items-center gap-3 rounded-lg border border-white/[0.12] bg-[#141923]/95 px-4 py-3 text-xs font-medium text-white shadow-xl backdrop-blur-md"
        >
          {toast.tone === 'emerald' ? (
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
          ) : (
            <Info className="h-4 w-4 shrink-0 text-sky-400" aria-hidden="true" />
          )}
          <span>{toast.message}</span>
          <button
            type="button"
            onClick={() => setToast(null)}
            aria-label="Dismiss notification"
            className="ml-1 text-slate-400 hover:text-white"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      )}
    </div>
  );
}
