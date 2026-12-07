import { DEFAULT_SHIELD_CONFIG, INITIAL_ALLOWLIST } from './data/presets';
import { analyzeUrl } from './engine/analyzer';
import type { OnnxPrediction } from './engine/onnxClassifier';
import { AllowlistEntry, ShieldConfig, VerdictType } from './types/threat';

const STORAGE_KEYS = {
  SHIELD: 'shieldConfig',
  ALLOWLIST: 'allowlist',
} as const;

const OFFSCREEN_DOCUMENT_PATH = 'offscreen.html';

const IGNORED_URL_PREFIXES = [
  'chrome://',
  'chrome-extension://',
  'edge://',
  'about:',
];

let cachedConfig: ShieldConfig = DEFAULT_SHIELD_CONFIG;
let cachedAllowlist: AllowlistEntry[] = INITIAL_ALLOWLIST;
let sessionBypasses: string[] = [];
let creatingOffscreen: Promise<void> | null = null;

const inFlightNavigations = new Set<string>();
const recentCheckedNavigations = new Map<string, number>();

function shouldInspectUrl(url: string | undefined): url is string {
  if (!url) return false;
  const lower = url.toLowerCase();
  if (IGNORED_URL_PREFIXES.some((prefix) => lower.startsWith(prefix))) {
    return false;
  }
  return lower.startsWith('http://') || lower.startsWith('https://');
}

function getBadgeStyle(verdict: VerdictType): { text: string; color: string } {
  if (verdict === 'PHISHING_BLOCKED') {
    return { text: '!', color: '#e11d48' };
  }
  if (verdict === 'SUSPICIOUS') {
    return { text: '?', color: '#f59e0b' };
  }
  return { text: 'OK', color: '#10b981' };
}

function updateTabBadge(tabId: number, verdict: VerdictType): void {
  const { text, color } = getBadgeStyle(verdict);
  chrome.action.setBadgeText({ text, tabId }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ color, tabId }).catch(() => {});
}

function setStartupBadge(): void {
  chrome.action.setBadgeText({ text: 'ON' }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ color: '#10b981' }).catch(() => {});
}

function redirectToInterstitial(
  tabId: number,
  targetUrl: string,
  domReason?: string
): void {
  updateTabBadge(tabId, 'PHISHING_BLOCKED');
  const reasonParam = domReason
    ? `&domReason=${encodeURIComponent(domReason)}`
    : '';
  const blockedPageUrl =
    chrome.runtime.getURL('index.html') +
    '?blockedUrl=' +
    encodeURIComponent(targetUrl) +
    reasonParam;
  chrome.tabs.update(tabId, { url: blockedPageUrl }).catch((err) => {
    console.error('[TANet v2] Failed to redirect tab:', err);
  });
}

async function getStoredConfigAndAllowlist(): Promise<{
  config: ShieldConfig;
  allowlist: AllowlistEntry[];
}> {
  try {
    const stored = await chrome.storage.local.get([
      STORAGE_KEYS.SHIELD,
      STORAGE_KEYS.ALLOWLIST,
    ]);
    cachedConfig =
      (stored[STORAGE_KEYS.SHIELD] as ShieldConfig | undefined) ?? DEFAULT_SHIELD_CONFIG;
    cachedAllowlist = Array.isArray(stored[STORAGE_KEYS.ALLOWLIST])
      ? (stored[STORAGE_KEYS.ALLOWLIST] as AllowlistEntry[])
      : INITIAL_ALLOWLIST;
  } catch {
    // Keep cached/default values on storage read error
  }
  return { config: cachedConfig, allowlist: cachedAllowlist };
}

async function ensureOffscreenDocument(): Promise<void> {
  if (!chrome.offscreen) return;

  const offscreenUrl = chrome.runtime.getURL(OFFSCREEN_DOCUMENT_PATH);
  if (typeof chrome.runtime.getContexts === 'function') {
    const existingContexts = await chrome.runtime.getContexts({
      contextTypes: [chrome.runtime.ContextType.OFFSCREEN_DOCUMENT],
      documentUrls: [offscreenUrl],
    });
    if (existingContexts.length > 0) {
      return;
    }
  }

  if (creatingOffscreen) {
    await creatingOffscreen;
    return;
  }

  creatingOffscreen = chrome.offscreen
    .createDocument({
      url: OFFSCREEN_DOCUMENT_PATH,
      reasons: [chrome.offscreen.Reason.WORKERS],
      justification:
        'Execute ONNX Runtime WebAssembly phishing classification off the MV3 service worker.',
    })
    .catch((err) => {
      // Ignore error if an offscreen document already exists
      if (!String(err).includes('Only a single offscreen')) {
        console.warn('[TANet v2] Failed to create offscreen document:', err);
      }
    })
    .finally(() => {
      creatingOffscreen = null;
    });

  await creatingOffscreen;
}

async function queryOffscreenOnnx(url: string): Promise<OnnxPrediction | null> {
  try {
    await ensureOffscreenDocument();
    const response = (await chrome.runtime.sendMessage({
      type: 'RUN_ONNX_INFERENCE',
      url,
    })) as { ok?: boolean; prediction?: OnnxPrediction | null } | undefined;
    if (response?.ok && response.prediction) {
      return {
        probability: response.prediction.probability,
        latencyMs: response.prediction.latencyMs,
        usedRealOnnx: true,
      };
    }
    return null;
  } catch {
    return null;
  }
}

function inspectAndMaybeBlockNavigation(tabId: number, url: string): void {
  if (tabId < 0 || !shouldInspectUrl(url)) return;

  const navKey = `${tabId}:${url}`;
  const now = Date.now();
  const lastChecked = recentCheckedNavigations.get(navKey);
  if (inFlightNavigations.has(navKey) || (lastChecked && now - lastChecked < 1500)) {
    return;
  }

  inFlightNavigations.add(navKey);
  recentCheckedNavigations.set(navKey, now);

  if (recentCheckedNavigations.size > 100) {
    for (const [k, ts] of recentCheckedNavigations.entries()) {
      if (now - ts > 5000) recentCheckedNavigations.delete(k);
    }
  }

  // 1. Instant 0ms synchronous pre-check (zero await delay)
  const syncResult = analyzeUrl(url, cachedConfig, cachedAllowlist, sessionBypasses);
  updateTabBadge(tabId, syncResult.verdict);

  if (syncResult.verdict === 'PHISHING_BLOCKED') {
    redirectToInterstitial(tabId, url);
    inFlightNavigations.delete(navKey);
    return;
  }

  // 2. Follow up via MV3 Offscreen Document ONNX Runtime Web inference
  void (async () => {
    try {
      const { config, allowlist } = await getStoredConfigAndAllowlist();
      const baseline = analyzeUrl(url, config, allowlist, sessionBypasses);

      if (baseline.verdict === 'PHISHING_BLOCKED') {
        redirectToInterstitial(tabId, url);
        return;
      }

      if (!baseline.onnxExecuted) {
        updateTabBadge(tabId, baseline.verdict);
        return;
      }

      const onnxPred = await queryOffscreenOnnx(url);
      const finalResult = onnxPred
        ? analyzeUrl(url, config, allowlist, sessionBypasses, onnxPred)
        : baseline;

      updateTabBadge(tabId, finalResult.verdict);

      if (finalResult.verdict === 'PHISHING_BLOCKED') {
        redirectToInterstitial(tabId, url);
      }
    } catch (err) {
      console.error('[TANet v2] Offscreen ONNX follow-up failed:', err);
    } finally {
      inFlightNavigations.delete(navKey);
    }
  })();
}

async function scanAllOpenTabs(): Promise<void> {
  try {
    await getStoredConfigAndAllowlist();
    await ensureOffscreenDocument();
    const tabs = await chrome.tabs.query({});
    for (const tab of tabs) {
      if (tab.id !== undefined && shouldInspectUrl(tab.url)) {
        inspectAndMaybeBlockNavigation(tab.id, tab.url);
      }
    }
  } catch (err) {
    console.warn('[TANet v2] Open-tab scan failed:', err);
  }
}

// --- Synchronously register all MV3 listeners at top level ---

chrome.runtime.onInstalled.addListener(() => {
  setStartupBadge();
  void scanAllOpenTabs();
});

chrome.runtime.onStartup.addListener(() => {
  setStartupBadge();
  void scanAllOpenTabs();
});

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== 'local') return;
  if (changes[STORAGE_KEYS.SHIELD]?.newValue) {
    cachedConfig = changes[STORAGE_KEYS.SHIELD].newValue as ShieldConfig;
  }
  if (Array.isArray(changes[STORAGE_KEYS.ALLOWLIST]?.newValue)) {
    cachedAllowlist = changes[STORAGE_KEYS.ALLOWLIST].newValue as AllowlistEntry[];
  }
});

// Hook 1: Standard top-level navigation pre-flight
chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0) return;
  inspectAndMaybeBlockNavigation(details.tabId, details.url);
});

// Hook 2: Omnibox navigations, prerendered tabs, and redirects
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  const targetUrl =
    changeInfo.url ?? (changeInfo.status === 'loading' ? tab.url : undefined);
  if (!targetUrl) return;
  inspectAndMaybeBlockNavigation(tabId, targetUrl);
});

interface RuntimeMessage {
  type: 'ADD_SESSION_BYPASS' | 'ADD_ALLOWLIST_ENTRY' | 'DOM_PHISHING_DETECTED';
  host?: string;
  entry?: AllowlistEntry;
  pattern?: string;
  note?: string;
  url?: string;
  reason?: string;
}

chrome.runtime.onMessage.addListener(
  (message: RuntimeMessage, sender, sendResponse) => {
    if (!message || typeof message !== 'object') {
      return false;
    }

    if (message.type === 'DOM_PHISHING_DETECTED') {
      const targetUrl = message.url ?? sender.tab?.url;
      const tabId = sender.tab?.id;
      if (!targetUrl || tabId === undefined) {
        sendResponse({ ok: false });
        return false;
      }

      (async () => {
        try {
          const { allowlist } = await getStoredConfigAndAllowlist();
          const host = new URL(targetUrl).hostname.toLowerCase();
          const isAllowed =
            sessionBypasses.includes(host) ||
            allowlist.some(
              (item) =>
                host === item.pattern.toLowerCase() ||
                host.endsWith(`.${item.pattern.toLowerCase()}`)
            );
          if (isAllowed) {
            sendResponse({ ok: true, bypassed: true });
            return;
          }

          redirectToInterstitial(tabId, targetUrl, message.reason);
          sendResponse({ ok: true });
        } catch (err) {
          console.error('[TANet v2] DOM phishing redirect failed:', err);
          sendResponse({ ok: false });
        }
      })();
      return true;
    }

    if (message.type === 'ADD_SESSION_BYPASS') {
      const host = message.host?.trim().toLowerCase();
      if (host && !sessionBypasses.includes(host)) {
        sessionBypasses = [...sessionBypasses, host];
      }
      sendResponse({ ok: true, sessionBypasses });
      return false;
    }

    if (message.type === 'ADD_ALLOWLIST_ENTRY') {
      (async () => {
        try {
          const { allowlist } = await getStoredConfigAndAllowlist();
          const newEntry: AllowlistEntry | null = message.entry
            ? message.entry
            : message.pattern
              ? {
                  id: `al-${Date.now()}`,
                  pattern: message.pattern.trim().toLowerCase(),
                  note: message.note ?? 'Trusted from TANet v2 Interstitial Warning Page',
                  source: 'Interstitial Trust',
                  addedAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
                }
              : null;

          if (
            newEntry &&
            !allowlist.some(
              (item) => item.pattern.toLowerCase() === newEntry.pattern.toLowerCase()
            )
          ) {
            const updated = [newEntry, ...allowlist];
            cachedAllowlist = updated;
            await chrome.storage.local.set({ [STORAGE_KEYS.ALLOWLIST]: updated });
            sendResponse({ ok: true, allowlist: updated });
          } else {
            sendResponse({ ok: true, allowlist });
          }
        } catch (err) {
          console.error('[TANet v2] Failed to add allowlist entry:', err);
          sendResponse({ ok: false });
        }
      })();
      return true;
    }

    return false;
  }
);

// Hydrate storage cache and warm up offscreen ONNX document on service worker wake
void getStoredConfigAndAllowlist();
void ensureOffscreenDocument();
