import React, { useMemo, useState } from 'react';
import {
  ArrowUpRight,
  Plus,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { getVerdictMeta } from '../engine/analyzer';
import { AllowlistEntry, ShieldConfig, ThreatLogEntry } from '../types/threat';

interface ShieldAllowlistViewProps {
  shieldConfig: ShieldConfig;
  onToggleShield: (key: keyof ShieldConfig) => void;
  allowlist: AllowlistEntry[];
  onAddAllowlist: (pattern: string, note: string) => void;
  onRemoveAllowlist: (id: string) => void;
  threatLogs: ThreatLogEntry[];
  onClearLogs: () => void;
  onInspectUrl: (url: string) => void;
  onTestShieldUrl: (url: string) => void;
}

interface PolicyCardSpec {
  key: keyof ShieldConfig;
  title: string;
  ranges: string;
  description: string;
  testUrl: string;
  testLabel: string;
  secondaryTestUrl?: string;
  secondaryTestLabel?: string;
}

const SHIELD_POLICIES: PolicyCardSpec[] = [
  {
    key: 'rfc1918',
    title: 'RFC 1918 Private Networks',
    ranges: '10.0.0.0/8 · 172.16.0.0/12 · 192.168.0.0/16',
    description:
      'Strict Layer 1 bypass for non-routable private LAN IPv4 addresses such as router consoles, NAS boxes, and corporate intranet dashboards.',
    testUrl: 'http://192.168.1.45:8080/admin/dashboard',
    testLabel: 'Test 192.168.1.45',
  },
  {
    key: 'localhostMdns',
    title: 'Localhost & mDNS Ranges',
    ranges: 'localhost · 127.0.0.0/8 · [::1] · 0.0.0.0 · *.local · *.internal · *.lan',
    description:
      'Strict Layer 1 bypass preventing false positives on local development servers, loopback interfaces, and OAuth/JWT callback URLs carrying high-entropy tokens.',
    testUrl: 'http://localhost:3000/auth/callback?code=eyJhbGciOiJIUzI1NiJ9',
    testLabel: 'Test localhost:3000',
  },
  {
    key: 'devTunnels',
    title: 'Dev Tunnels & Cloud Preview Guard (Layer 2)',
    ranges: '*.vercel.app · *.netlify.app · *.github.io · *.ngrok-free.app',
    description:
      'Never blindly bypassed in Layer 1. Passes isTrustedCloudPreview=true to Layer 2 to suppress URL length, entropy, and subdomain-depth false positives while STILL blocking explicit brand impersonation (e.g. paypal-login.vercel.app).',
    testUrl: 'https://tanet-preview-demo.vercel.app/dashboard?build=8f9a2c4e1b',
    testLabel: 'Test clean preview',
    secondaryTestUrl: 'https://paypal-login.vercel.app/signin',
    secondaryTestLabel: 'Test spoofed preview',
  },
];

type LogFilter = 'all' | 'blocked' | 'private' | 'allowlisted';

export function ShieldAllowlistView({
  shieldConfig,
  onToggleShield,
  allowlist,
  onAddAllowlist,
  onRemoveAllowlist,
  threatLogs,
  onClearLogs,
  onInspectUrl,
  onTestShieldUrl,
}: ShieldAllowlistViewProps) {
  const [newPattern, setNewPattern] = useState('');
  const [newNote, setNewNote] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [allowSearch, setAllowSearch] = useState('');
  const [logFilter, setLogFilter] = useState<LogFilter>('all');

  const handleAddSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = newPattern
      .trim()
      .replace(/^https?:\/\//i, '')
      .replace(/\/.*$/, '')
      .toLowerCase();

    if (!cleaned || cleaned.length < 3 || !/[a-z0-9]/.test(cleaned)) {
      setFormError('Enter a valid hostname, wildcard (e.g. *.corp.internal), or IPv4 address.');
      return;
    }

    if (allowlist.some((item) => item.pattern.toLowerCase() === cleaned)) {
      setFormError(`"${cleaned}" is already in your persistent allowlist.`);
      return;
    }

    onAddAllowlist(cleaned, newNote.trim() || 'Trusted internal destination');
    setNewPattern('');
    setNewNote('');
    setFormError(null);
  };

  const filteredAllowlist = useMemo(() => {
    const q = allowSearch.trim().toLowerCase();
    if (!q) return allowlist;
    return allowlist.filter(
      (entry) =>
        entry.pattern.toLowerCase().includes(q) || entry.note.toLowerCase().includes(q)
    );
  }, [allowlist, allowSearch]);

  const filteredLogs = useMemo(() => {
    return threatLogs.filter((entry) => {
      if (logFilter === 'blocked') {
        return entry.verdict === 'PHISHING_BLOCKED' || entry.verdict === 'SUSPICIOUS';
      }
      if (logFilter === 'private') {
        return entry.verdict === 'SAFE_PRIVATE_BYPASS';
      }
      if (logFilter === 'allowlisted') {
        return entry.verdict === 'ALLOWLISTED' || entry.verdict === 'SESSION_BYPASS';
      }
      return true;
    });
  }, [threatLogs, logFilter]);

  const activePolicyCount = Object.values(shieldConfig).filter(Boolean).length;

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
        <div className="max-w-2xl space-y-1.5">
          <p className="text-xs font-medium text-slate-400">
            Layer 1 Deterministic Gatekeeper · Local Policy &amp; Persistent Allowlist
          </p>
          <h1 className="text-2xl font-bold tracking-tight text-white sm:text-3xl">
            False-Positive Shield &amp; Allowlist Manager
          </h1>
        </div>
        <div className="flex items-center gap-3 text-xs font-mono tabular-nums text-slate-400">
          <span>
            Active Shields: <strong className="text-white">{activePolicyCount}/3</strong>
          </span>
          <span aria-hidden="true">·</span>
          <span>
            Allowlist Rules: <strong className="text-white">{allowlist.length}</strong>
          </span>
          <span aria-hidden="true">·</span>
          <span>
            Local Events: <strong className="text-white">{threatLogs.length}</strong>
          </span>
        </div>
      </div>

      {/* Section 1: Layer 1 Shield Policy Toggles */}
      <section
        aria-label="False-Positive Shield Policies"
        className="rounded-xl border border-white/[0.08] bg-[#11151E]/80 backdrop-blur-md"
      >
        <div className="border-b border-white/[0.07] px-6 py-4">
          <h2 className="text-base font-semibold text-white">
            Deterministic Bypass &amp; Cloud Preview Policies
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            True private networks bypass in Layer 1; public cloud previews always run Layer 2 brand-impersonation checks with false-positive dampening.
          </p>
        </div>

        <div className="divide-y divide-white/[0.07]">
          {SHIELD_POLICIES.map((policy) => {
            const enabled = shieldConfig[policy.key];
            return (
              <div
                key={policy.key}
                className="flex flex-col gap-4 px-6 py-5 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="space-y-1.5 max-w-3xl">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <h3 className="text-sm font-semibold text-white">{policy.title}</h3>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span
                      className={`text-xs font-medium ${
                        enabled ? 'text-emerald-400' : 'text-amber-400'
                      }`}
                    >
                      {enabled
                        ? policy.key === 'devTunnels'
                          ? 'Layer 2 Guard Active'
                          : 'Layer 1 Bypass Active'
                        : 'Disabled (Strict Scoring)'}
                    </span>
                  </div>
                  <p className="font-mono text-xs text-sky-300/90">{policy.ranges}</p>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    {policy.description}
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-4 shrink-0">
                  <button
                    type="button"
                    onClick={() => onTestShieldUrl(policy.testUrl)}
                    className="inline-flex items-center gap-1 text-xs font-medium text-slate-300 transition-colors hover:text-white whitespace-nowrap"
                  >
                    <span>{policy.testLabel}</span>
                    <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>

                  {policy.secondaryTestUrl && policy.secondaryTestLabel && (
                    <button
                      type="button"
                      onClick={() => onTestShieldUrl(policy.secondaryTestUrl!)}
                      className="inline-flex items-center gap-1 text-xs font-medium text-rose-400 transition-colors hover:text-rose-300 whitespace-nowrap"
                    >
                      <span>{policy.secondaryTestLabel}</span>
                      <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  )}

                  <button
                    type="button"
                    role="switch"
                    aria-checked={enabled}
                    aria-label={`Toggle ${policy.title}`}
                    onClick={() => onToggleShield(policy.key)}
                    className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-400 ${
                      enabled
                        ? 'border-emerald-400/50 bg-emerald-500/80'
                        : 'border-white/[0.14] bg-white/[0.08]'
                    }`}
                  >
                    <span
                      aria-hidden="true"
                      className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform duration-150 ${
                        enabled ? 'translate-x-5.5' : 'translate-x-1'
                      }`}
                    />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* Section 2: Persistent Custom Allowlist Manager */}
      <section
        aria-label="Persistent Custom Allowlist"
        className="rounded-xl border border-white/[0.08] bg-[#11151E]/80 backdrop-blur-md"
      >
        <div className="flex flex-col gap-4 border-b border-white/[0.07] px-6 py-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-white">
              Persistent Custom Allowlist
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Stored locally in browser storage (`chrome.storage.local` simulation) — never synced to external servers
            </p>
          </div>
          <div className="relative w-full sm:w-64">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500"
              aria-hidden="true"
            />
            <input
              type="text"
              value={allowSearch}
              onChange={(e) => setAllowSearch(e.target.value)}
              placeholder="Filter domains..."
              aria-label="Filter allowlisted domains"
              className="w-full rounded-lg border border-white/[0.08] bg-[#0A0D13] py-1.5 pl-8.5 pr-3 text-xs text-white placeholder-slate-500 focus:border-sky-400/60 focus:outline-none"
            />
          </div>
        </div>

        {/* Add Domain Form */}
        <form
          onSubmit={handleAddSubmit}
          className="border-b border-white/[0.07] bg-[#0D1119]/60 px-6 py-4"
        >
          <div className="grid grid-cols-1 gap-3 md:grid-cols-12">
            <div className="md:col-span-5">
              <label htmlFor="allowlist-pattern" className="sr-only">
                Domain, Wildcard, or IP Address
              </label>
              <input
                id="allowlist-pattern"
                type="text"
                value={newPattern}
                onChange={(e) => {
                  setNewPattern(e.target.value);
                  if (formError) setFormError(null);
                }}
                placeholder="Domain or IP (e.g. git.acme.internal or *.corp.local)"
                spellCheck={false}
                className="w-full rounded-lg border border-white/[0.1] bg-[#080B10] px-3.5 py-2 font-mono text-xs text-white placeholder-slate-500 focus:border-sky-400/60 focus:outline-none"
              />
            </div>
            <div className="md:col-span-5">
              <label htmlFor="allowlist-note" className="sr-only">
                Optional description
              </label>
              <input
                id="allowlist-note"
                type="text"
                value={newNote}
                onChange={(e) => setNewNote(e.target.value)}
                placeholder="Note (e.g. Internal CI dashboard)"
                className="w-full rounded-lg border border-white/[0.1] bg-[#080B10] px-3.5 py-2 text-xs text-white placeholder-slate-500 focus:border-sky-400/60 focus:outline-none"
              />
            </div>
            <div className="md:col-span-2">
              <button
                type="submit"
                className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-white px-4 py-2 text-xs font-semibold text-slate-950 transition-colors hover:bg-slate-200 whitespace-nowrap"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Add Rule</span>
              </button>
            </div>
          </div>
          {formError && (
            <p className="mt-2 text-xs text-rose-400" role="alert">
              {formError}
            </p>
          )}
        </form>

        {/* Allowlist Table */}
        {filteredAllowlist.length === 0 ? (
          <div className="px-6 py-10 text-center">
            <ShieldCheck className="mx-auto h-7 w-7 text-slate-600" aria-hidden="true" />
            <p className="mt-2.5 text-sm font-medium text-slate-300">
              {allowlist.length === 0
                ? 'No custom allowlist rules configured'
                : 'No allowlist rules match your filter'}
            </p>
            <p className="mt-1 text-xs text-slate-500">
              Add trusted internal hostnames above or click &ldquo;Trust Domain&rdquo; from an interstitial warning screen.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-white/[0.07] text-[11px] font-medium text-slate-400">
                  <th className="py-3 pl-6 pr-4">Host / Pattern</th>
                  <th className="py-3 px-4">Purpose / Note</th>
                  <th className="py-3 px-4">Source</th>
                  <th className="py-3 px-4 text-right">Added</th>
                  <th className="py-3 pl-4 pr-6 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06] text-xs">
                {filteredAllowlist.map((entry) => (
                  <tr
                    key={entry.id}
                    className="transition-colors hover:bg-white/[0.025]"
                  >
                    <td className="py-3 pl-6 pr-4 font-mono font-medium text-emerald-300 whitespace-nowrap">
                      {entry.pattern}
                    </td>
                    <td className="py-3 px-4 text-slate-300 max-w-sm truncate">
                      {entry.note}
                    </td>
                    <td className="py-3 px-4 text-slate-400 whitespace-nowrap">
                      {entry.source}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-400 whitespace-nowrap">
                      {entry.addedAt}
                    </td>
                    <td className="py-3 pl-4 pr-6 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onRemoveAllowlist(entry.id)}
                        className="inline-flex items-center gap-1 text-xs font-medium text-slate-400 transition-colors hover:text-rose-400"
                        aria-label={`Remove ${entry.pattern} from allowlist`}
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Remove</span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Section 3: Blocked-Threat & Local Shield Event Log */}
      <section
        aria-label="Blocked Threat and Shield Logs"
        className="rounded-xl border border-white/[0.08] bg-[#11151E]/80 backdrop-blur-md"
      >
        <div className="flex flex-col gap-4 border-b border-white/[0.07] px-6 py-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-white">
              Local Threat &amp; Shield Activity Log
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Recent local classifications, blocked phishing attempts, and false-positive shield bypasses
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            {/* Functional filter segmented buttons */}
            <div className="flex items-center gap-1 rounded-lg bg-[#0A0D13] p-1 border border-white/[0.07]">
              {(
                [
                  { id: 'all', label: 'All' },
                  { id: 'blocked', label: 'Blocked Threats' },
                  { id: 'private', label: 'Shielded Private' },
                  { id: 'allowlisted', label: 'Allowlisted' },
                ] as Array<{ id: LogFilter; label: string }>
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setLogFilter(tab.id)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                    logFilter === tab.id
                      ? 'bg-white/[0.12] text-white'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            {threatLogs.length > 0 && (
              <button
                type="button"
                onClick={onClearLogs}
                className="text-xs font-medium text-slate-400 transition-colors hover:text-rose-400 whitespace-nowrap"
              >
                Clear Log
              </button>
            )}
          </div>
        </div>

        {filteredLogs.length === 0 ? (
          <div className="px-6 py-10 text-center">
            <ShieldAlert className="mx-auto h-7 w-7 text-slate-600" aria-hidden="true" />
            <p className="mt-2.5 text-sm font-medium text-slate-300">
              No events recorded for this filter
            </p>
            <p className="mt-1 text-xs text-slate-500">
              Run a scan from Live Scanner to log threat blocks and private-network shield bypasses.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-white/[0.07] text-[11px] font-medium text-slate-400">
                  <th className="py-3 pl-6 pr-4">Time</th>
                  <th className="py-3 px-4">Destination URL</th>
                  <th className="py-3 px-4">Verdict</th>
                  <th className="py-3 px-4 text-right">Risk</th>
                  <th className="py-3 px-4 text-right">Latency</th>
                  <th className="py-3 pl-4 pr-6 text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06] text-xs">
                {filteredLogs.map((log) => {
                  const meta = getVerdictMeta(log.verdict);
                  const verdictColor =
                    meta.tone === 'rose'
                      ? 'text-rose-400'
                      : meta.tone === 'sky'
                        ? 'text-sky-400'
                        : meta.tone === 'amber'
                          ? 'text-amber-400'
                          : 'text-emerald-400';

                  return (
                    <tr
                      key={log.id}
                      className="transition-colors hover:bg-white/[0.025]"
                    >
                      <td className="py-3 pl-6 pr-4 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                        {log.timestamp}
                      </td>
                      <td className="py-3 px-4 max-w-md">
                        <div className="truncate font-mono text-slate-200">{log.url}</div>
                        <div className="mt-0.5 truncate text-[11px] text-slate-500">
                          {log.primaryReason}
                        </div>
                      </td>
                      <td className={`py-3 px-4 font-medium whitespace-nowrap ${verdictColor}`}>
                        {meta.shortLabel}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-200 whitespace-nowrap">
                        {log.riskScore.toFixed(1)}%
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-400 whitespace-nowrap">
                        {log.latencyMs.toFixed(2)} ms
                      </td>
                      <td className="py-3 pl-4 pr-6 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => onInspectUrl(log.url)}
                          className="inline-flex items-center gap-1 font-medium text-sky-400 transition-colors hover:text-sky-300"
                        >
                          <span>XAI</span>
                          <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
