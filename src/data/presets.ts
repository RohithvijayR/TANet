import { AllowlistEntry, ShieldConfig, ThreatLogEntry, UrlPreset } from '../types/threat';

export const URL_PRESETS: UrlPreset[] = [
  {
    id: 'safe-public',
    label: 'Safe Public',
    category: 'safe_public',
    shortNote: 'Tranco Top-100K Bloom Hit',
    url: 'https://github.com/RohithvijayR/TANet',
  },
  {
    id: 'safe-private-ip',
    label: 'Safe Private LAN',
    category: 'safe_private',
    shortNote: 'RFC 1918 False-Positive Test',
    url: 'http://192.168.1.45:8080/admin/dashboard',
  },
  {
    id: 'safe-localhost',
    label: 'Safe Localhost OAuth',
    category: 'safe_private',
    shortNote: 'Loopback High-Entropy Test',
    url: 'http://localhost:3000/auth/callback?code=eyJhbGciOiJIUzI1NiJ9',
  },
  {
    id: 'phishing-homoglyph',
    label: 'Phishing · Brand Spoof',
    category: 'phishing',
    shortNote: 'Subdomain + Risky TLD',
    url: 'http://secure-login-paypal.com.verify-account-update.xyz/signin',
  },
  {
    id: 'phishing-ip-entropy',
    label: 'Phishing · Raw IP',
    category: 'phishing',
    shortNote: 'Public IP + High Entropy',
    url: 'http://185.220.101.4/wp-admin/login.php?session=9f8a7d6c5e4b3a2f',
  },
];

export const DEFAULT_SHIELD_CONFIG: ShieldConfig = {
  rfc1918: true,
  localhostMdns: true,
  devTunnels: true,
};

export const INITIAL_ALLOWLIST: AllowlistEntry[] = [
  {
    id: 'al-1',
    pattern: 'intranet.corp.internal',
    note: 'Corporate SSO & HR portal on internal DNS',
    source: 'Manual',
    addedAt: '2026-11-28 09:14',
  },
  {
    id: 'al-2',
    pattern: '10.24.0.15',
    note: 'Grafana & Prometheus local telemetry host',
    source: 'Manual',
    addedAt: '2026-12-01 16:42',
  },
  {
    id: 'al-3',
    pattern: 'staging-auth.tanet-preview.vercel.app',
    note: 'QA OAuth verification preview build',
    source: 'Manual',
    addedAt: '2026-12-03 11:05',
  },
];

export const INITIAL_THREAT_LOGS: ThreatLogEntry[] = [
  {
    id: 'log-1',
    url: 'http://secure-login-paypal.com.verify-account-update.xyz/signin',
    host: 'secure-login-paypal.com.verify-account-update.xyz',
    verdict: 'PHISHING_BLOCKED',
    riskScore: 96.4,
    latencyMs: 5.82,
    primaryReason: 'Brand impersonation in subdomain ("paypal.com") + high-risk .xyz TLD',
    layerResolved: 2,
    timestamp: '10:42:18',
  },
  {
    id: 'log-2',
    url: 'http://185.220.101.4/wp-admin/login.php?session=9f8a7d6c5e4b3a2f',
    host: '185.220.101.4',
    verdict: 'PHISHING_BLOCKED',
    riskScore: 91.8,
    latencyMs: 5.34,
    primaryReason: 'Public raw IPv4 host with credential path & high-entropy session token',
    layerResolved: 2,
    timestamp: '10:39:04',
  },
  {
    id: 'log-3',
    url: 'http://192.168.1.45:8080/admin/dashboard',
    host: '192.168.1.45',
    verdict: 'SAFE_PRIVATE_BYPASS',
    riskScore: 1.4,
    latencyMs: 0.18,
    primaryReason: 'RFC 1918 private range (192.168.0.0/16) bypassed by Layer 1 Gatekeeper',
    layerResolved: 1,
    timestamp: '10:31:52',
  },
  {
    id: 'log-4',
    url: 'http://localhost:3000/auth/callback?code=eyJhbGciOiJIUzI1NiJ9',
    host: 'localhost',
    verdict: 'SAFE_PRIVATE_BYPASS',
    riskScore: 0.9,
    latencyMs: 0.14,
    primaryReason: 'Loopback developer host shielded from high-entropy OAuth false positive',
    layerResolved: 1,
    timestamp: '10:28:11',
  },
  {
    id: 'log-5',
    url: 'https://github.com/RohithvijayR/TANet',
    host: 'github.com',
    verdict: 'SAFE_PUBLIC',
    riskScore: 0.6,
    latencyMs: 0.24,
    primaryReason: 'Verified in local Tranco Top-100K Bloom filter (7/7 bit probes matched)',
    layerResolved: 1,
    timestamp: '10:15:47',
  },
];
