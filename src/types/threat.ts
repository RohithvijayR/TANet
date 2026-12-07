export type AppView = 'scanner' | 'xai' | 'shield' | 'architecture';

export type VerdictType =
  | 'SAFE_PUBLIC'
  | 'SAFE_PRIVATE_BYPASS'
  | 'ALLOWLISTED'
  | 'SESSION_BYPASS'
  | 'SUSPICIOUS'
  | 'PHISHING_BLOCKED';

export type SegmentRisk = 'threat' | 'warning' | 'safe_private' | 'safe_public' | 'neutral';

export type SegmentRole =
  | 'protocol'
  | 'subdomain'
  | 'root_domain'
  | 'tld'
  | 'ip_host'
  | 'port'
  | 'path'
  | 'query';

export interface UrlSegment {
  id: string;
  role: SegmentRole;
  label: string;
  value: string;
  risk: SegmentRisk;
  reason: string;
  detail: string;
  attributionWeight: number; // positive = risk, negative = protective
}

export interface FeatureAttribution {
  id: string;
  label: string;
  category: 'lexical' | 'structural' | 'brand' | 'gatekeeper' | 'entropy';
  weight: number; // -1.0 to +1.0
  rawValue: string;
  explanation: string;
}

export interface LayerStageResult {
  layer: 1 | 2 | 3;
  name: string;
  subtitle: string;
  status: 'passed' | 'bypassed' | 'flagged' | 'skipped' | 'completed';
  latencyMs: number;
  summary: string;
  metrics: Array<{ label: string; value: string }>;
}

export interface ShieldConfig {
  rfc1918: boolean;
  localhostMdns: boolean;
  devTunnels: boolean;
}

export interface AllowlistEntry {
  id: string;
  pattern: string;
  note: string;
  source: 'Manual' | 'Interstitial Trust';
  addedAt: string;
}

export interface ThreatLogEntry {
  id: string;
  url: string;
  host: string;
  verdict: VerdictType;
  riskScore: number;
  latencyMs: number;
  primaryReason: string;
  layerResolved: 1 | 2 | 3;
  timestamp: string;
}

export interface UrlPreset {
  id: string;
  label: string;
  category: 'safe_public' | 'safe_private' | 'phishing';
  shortNote: string;
  url: string;
}

export interface ThreatAnalysisResult {
  id: string;
  url: string;
  normalizedUrl: string;
  host: string;
  registrableDomain: string;
  verdict: VerdictType;
  riskScore: number; // 0 to 100
  confidence: number; // 0 to 100
  totalLatencyMs: number;
  layerResolved: 1 | 2 | 3;
  gatekeeperBypassReason: string | null;
  bloomFilterHit: boolean;
  bloomProbes: number[];
  bloomMatchedBits: number;
  bloomBitSize: number;
  bloomDomainCount: number;
  bloomLatencyMs: number;
  onnxExecuted: boolean;
  onnxUsedRealModel?: boolean;
  onnxProbability?: number;
  isTrustedCloudPreview: boolean;
  isPunycodeHomoglyph: boolean;
  charCnnScore: number;
  lexicalScore: number;
  hostEntropy: number;
  queryEntropy: number;
  subdomainDepth: number;
  isRawIp: boolean;
  isPrivateIp: boolean;
  isLocalhostOrMdns: boolean;
  isDevTunnel: boolean;
  primarySummary: string;
  topSignals: string[];
  stages: [LayerStageResult, LayerStageResult, LayerStageResult];
  segments: UrlSegment[];
  attributions: FeatureAttribution[];
  analyzedAt: string;
}
