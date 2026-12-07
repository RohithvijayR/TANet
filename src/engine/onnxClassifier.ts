import * as ort from 'onnxruntime-web';

export interface OnnxPrediction {
  probability: number; // 0..1
  latencyMs: number;
  usedRealOnnx: boolean;
}

const PROTECTED_BRANDS = [
  'paypal',
  'google',
  'microsoft',
  'apple',
  'amazon',
  'github',
  'chase',
  'bankofamerica',
  'wellsfargo',
  'netflix',
  'dropbox',
  'coinbase',
  'binance',
  'okta',
  'slack',
  'stripe',
  'icloud',
  'outlook',
  'office365',
];

const RISKY_TLDS: Record<string, number> = {
  xyz: 1.0,
  top: 1.0,
  tk: 1.0,
  cfd: 1.0,
  gq: 0.95,
  ml: 0.95,
  cf: 0.95,
  ga: 0.95,
  buzz: 0.85,
  click: 0.85,
  work: 0.75,
  support: 0.75,
  info: 0.6,
  cc: 0.55,
  ru: 0.5,
};

const CREDENTIAL_KEYWORDS = [
  'login',
  'signin',
  'sign-in',
  'verify',
  'verification',
  'update',
  'account',
  'secure',
  'security',
  'auth',
  'authenticate',
  'password',
  'passwd',
  'credential',
  'session',
  'token',
  'confirm',
  'wallet',
  'billing',
  'suspend',
  'unlock',
  'recovery',
];

const IPV4_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;

function computeShannonEntropy(text: string): number {
  if (!text) return 0;
  const counts = new Map<string, number>();
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  const len = text.length;
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Extract the exact 15-feature deterministic URL vector matching ml/train_export_onnx.py.
 */
export function extractUrlFeatureVector(rawUrl: string): Float32Array {
  let trimmed = rawUrl.trim();
  if (!/^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(trimmed)) {
    trimmed = `http://${trimmed}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    parsed = new URL('http://invalid-url.example');
  }

  const host = parsed.hostname.toLowerCase();
  const path = parsed.pathname || '';
  const query = parsed.search ? parsed.search.slice(1) : '';

  const urlLength = trimmed.length;
  const hostnameLength = host.length;
  const pathLength = path.length;
  const queryLength = query.length;

  let dotCount = 0;
  let hyphenCount = 0;
  let digitCount = 0;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (ch === '.') dotCount++;
    else if (ch === '-') hyphenCount++;
    if (ch >= '0' && ch <= '9') digitCount++;
  }
  const digitRatio = digitCount / Math.max(1, trimmed.length);

  const isIpHost = IPV4_REGEX.test(host) ? 1 : 0;
  const parts = host.split('.').filter(Boolean);
  const subdomainDepth = isIpHost > 0.5 ? 0 : Math.max(0, parts.length - 2);

  const entropyVal = computeShannonEntropy(`${host}${path}`);
  const isHttps = parsed.protocol.toLowerCase() === 'https:' ? 1 : 0;
  const hasPunycode = host.includes('xn--') ? 1 : 0;

  let brandImpersonationScore = 0;
  if (isIpHost < 0.5 && parts.length >= 2) {
    const rootLabel = parts[parts.length - 2];
    const subdomainStr = parts.slice(0, -2).join('.');
    for (const brand of PROTECTED_BRANDS) {
      if (host.includes(brand) && rootLabel !== brand) {
        brandImpersonationScore =
          subdomainStr.includes(brand) || rootLabel.includes('-') ? 1.0 : 0.75;
        break;
      }
    }
  } else if (isIpHost > 0.5) {
    const lowerPathQ = `${path}?${query}`.toLowerCase();
    for (const brand of PROTECTED_BRANDS) {
      if (lowerPathQ.includes(brand)) {
        brandImpersonationScore = 0.9;
        break;
      }
    }
  }

  const tld = parts.length > 0 && isIpHost < 0.5 ? parts[parts.length - 1] : '';
  const suspiciousTldScore = RISKY_TLDS[tld] ?? 0;

  const lowerUrl = trimmed.toLowerCase();
  let credentialKeywordCount = 0;
  for (const kw of CREDENTIAL_KEYWORDS) {
    if (lowerUrl.includes(kw)) {
      credentialKeywordCount++;
    }
  }

  return new Float32Array([
    urlLength,
    hostnameLength,
    pathLength,
    queryLength,
    dotCount,
    hyphenCount,
    digitRatio,
    subdomainDepth,
    entropyVal,
    isHttps,
    isIpHost,
    hasPunycode,
    brandImpersonationScore,
    suspiciousTldScore,
    credentialKeywordCount,
  ]);
}

let sessionPromise: Promise<ort.InferenceSession | null> | null = null;
let cachedSession: ort.InferenceSession | null = null;

function resolveAssetUrl(relativePath: string): string {
  const clean = relativePath.replace(/^\/+/, '');
  if (typeof chrome !== 'undefined' && chrome.runtime?.getURL) {
    return chrome.runtime.getURL(clean);
  }
  return `/${clean}`;
}

function configureOrtEnv(): void {
  // Single-threaded WASM avoids SharedArrayBuffer / Worker / DOM issues in MV3 service workers
  try {
    if (typeof globalThis !== 'undefined' && !('window' in globalThis)) {
      (globalThis as Record<string, unknown>).window = globalThis;
    }
    ort.env.wasm.numThreads = 1;
    ort.env.wasm.proxy = false;
    ort.env.wasm.wasmPaths =
      typeof chrome !== 'undefined' && chrome.runtime?.getURL
        ? chrome.runtime.getURL('')
        : '/';
  } catch {
    // Ignore env config errors in constrained runtimes
  }
}

configureOrtEnv();

export async function warmupOnnxModel(): Promise<boolean> {
  if (cachedSession) return true;
  if (!sessionPromise) {
    sessionPromise = (async () => {
      try {
        configureOrtEnv();
        const modelUrl = resolveAssetUrl('models/tanet_phishing.onnx');
        const session = await ort.InferenceSession.create(modelUrl, {
          executionProviders: ['wasm'],
        });
        cachedSession = session;
        return session;
      } catch (err) {
        console.warn('[TANet v2] ONNX WASM session init failed, using fallback:', err);
        sessionPromise = null;
        return null;
      }
    })();
  }
  try {
    const sess = await sessionPromise;
    return sess !== null;
  } catch {
    return false;
  }
}

export async function predictWithOnnx(rawUrl: string): Promise<OnnxPrediction | null> {
  try {
    if (!cachedSession) {
      await warmupOnnxModel();
    }
    if (!cachedSession) {
      return null;
    }

    const t0 = performance.now();
    const features = extractUrlFeatureVector(rawUrl);
    const inputName = cachedSession.inputNames[0] ?? 'float_input';
    const tensor = new ort.Tensor('float32', features, [1, 15]);
    const outputs = await cachedSession.run({ [inputName]: tensor });

    // skl2onnx with zipmap=False outputs [labelTensor, probabilityTensor (N x 2)]
    const probOutputName =
      cachedSession.outputNames.find((n) => n.toLowerCase().includes('prob')) ??
      cachedSession.outputNames[1] ??
      cachedSession.outputNames[0];
    const probTensor = outputs[probOutputName];
    const data = probTensor.data as Float32Array | number[];
    const phishingProb = data.length >= 2 ? Number(data[1]) : Number(data[0]);
    const latencyMs = Number(Math.max(0.05, performance.now() - t0).toFixed(2));

    return {
      probability: Math.min(1, Math.max(0, phishingProb)),
      latencyMs,
      usedRealOnnx: true,
    };
  } catch (err) {
    console.warn('[TANet v2] ONNX inference failed, using fallback:', err);
    return null;
  }
}
