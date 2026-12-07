import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  Eye,
  Info,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { URL_PRESETS } from '../data/presets';
import { getVerdictMeta } from '../engine/analyzer';
import { SegmentRisk, ThreatAnalysisResult, UrlSegment } from '../types/threat';

interface XaiBreakdownViewProps {
  analysis: ThreatAnalysisResult;
  onSelectPresetUrl: (url: string) => void;
  onOpenBlockPreview: () => void;
  onTrustCurrentDomain: () => void;
}

function getSegmentClasses(risk: SegmentRisk, isSelected: boolean): string {
  switch (risk) {
    case 'threat':
      return isSelected
        ? 'bg-rose-500/25 text-rose-100 border-rose-400'
        : 'bg-rose-500/15 text-rose-200 border-rose-500/40 hover:bg-rose-500/25';
    case 'warning':
      return isSelected
        ? 'bg-amber-500/25 text-amber-100 border-amber-400'
        : 'bg-amber-500/15 text-amber-200 border-amber-500/35 hover:bg-amber-500/25';
    case 'safe_private':
      return isSelected
        ? 'bg-sky-500/25 text-sky-100 border-sky-400'
        : 'bg-sky-500/15 text-sky-200 border-sky-500/35 hover:bg-sky-500/25';
    case 'safe_public':
      return isSelected
        ? 'bg-emerald-500/25 text-emerald-100 border-emerald-400'
        : 'bg-emerald-500/15 text-emerald-200 border-emerald-500/35 hover:bg-emerald-500/25';
    default:
      return isSelected
        ? 'bg-white/[0.12] text-white border-white/30'
        : 'bg-white/[0.03] text-slate-300 border-white/[0.08] hover:bg-white/[0.08]';
  }
}

function getRiskLabel(risk: SegmentRisk): { label: string; color: string } {
  switch (risk) {
    case 'threat':
      return { label: 'High-Risk Token', color: 'text-rose-400' };
    case 'warning':
      return { label: 'Elevated Signal', color: 'text-amber-400' };
    case 'safe_private':
      return { label: 'Protected Private Range', color: 'text-sky-400' };
    case 'safe_public':
      return { label: 'Verified Safe', color: 'text-emerald-400' };
    default:
      return { label: 'Neutral Segment', color: 'text-slate-400' };
  }
}

export function XaiBreakdownView({
  analysis,
  onSelectPresetUrl,
  onOpenBlockPreview,
  onTrustCurrentDomain,
}: XaiBreakdownViewProps) {
  const defaultFocus =
    analysis.segments.find((s) => s.risk === 'threat') ??
    analysis.segments.find((s) => s.risk === 'safe_private') ??
    analysis.segments.find((s) => s.risk === 'safe_public') ??
    analysis.segments[0];

  const [selectedSegmentId, setSelectedSegmentId] = useState<string>(defaultFocus?.id ?? '');

  useEffect(() => {
    const nextDefault =
      analysis.segments.find((s) => s.risk === 'threat') ??
      analysis.segments.find((s) => s.risk === 'safe_private') ??
      analysis.segments.find((s) => s.risk === 'safe_public') ??
      analysis.segments[0];
    setSelectedSegmentId(nextDefault?.id ?? '');
  }, [analysis.id, analysis.segments]);

  const activeSegment: UrlSegment | undefined =
    analysis.segments.find((s) => s.id === selectedSegmentId) ?? analysis.segments[0];

  const verdictMeta = getVerdictMeta(analysis.verdict);
  const maxAbsWeight = Math.max(
    0.5,
    ...analysis.attributions.map((a) => Math.abs(a.weight))
  );

  return (
    <div className="space-y-8">
      {/* Header & Interstitial Preview Action */}
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div className="max-w-2xl space-y-1.5">
          <p className="text-xs font-medium text-slate-400">
            Layer 3 Explainable AI · Token-Level Saliency &amp; Feature Attribution
          </p>
          <h1 className="text-2xl font-bold tracking-tight text-white sm:text-3xl">
            Explainable AI Breakdown &amp; URL Anatomy
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={onTrustCurrentDomain}
            disabled={analysis.verdict === 'ALLOWLISTED'}
            className="rounded-lg border border-white/[0.12] bg-white/[0.03] px-4 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-white/[0.08] disabled:cursor-not-allowed disabled:opacity-45 whitespace-nowrap shrink-0"
          >
            {analysis.verdict === 'ALLOWLISTED' ? 'Domain Allowlisted' : 'Add Host to Allowlist'}
          </button>
          <button
            type="button"
            onClick={onOpenBlockPreview}
            className="inline-flex items-center gap-2 rounded-lg bg-rose-600 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-rose-500 whitespace-nowrap shrink-0"
          >
            <Eye className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Preview Block Screen</span>
          </button>
        </div>
      </div>

      {/* Quick Preset Comparison Strip */}
      <div className="flex flex-wrap items-center gap-2 border-b border-white/[0.07] pb-4">
        <span className="mr-2 text-xs text-slate-400">Inspect sample:</span>
        {URL_PRESETS.map((preset) => {
          const active = analysis.url === preset.url;
          return (
            <button
              key={preset.id}
              type="button"
              onClick={() => onSelectPresetUrl(preset.url)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                active
                  ? 'bg-white text-slate-950'
                  : 'bg-white/[0.04] text-slate-300 hover:bg-white/[0.08] hover:text-white'
              }`}
            >
              {preset.label}
            </button>
          );
        })}
      </div>

      {/* Section 1: Visual URL Anatomy Highlighter */}
      <section
        aria-label="Visual URL Anatomy Highlighter"
        className="rounded-xl border border-white/[0.08] bg-[#11151E]/80 backdrop-blur-md"
      >
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-white/[0.07] px-6 py-4">
          <div>
            <h2 className="text-base font-semibold text-white">
              Visual URL Anatomy Highlighter
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Select any token to inspect its lexical role, Shannon entropy, and risk attribution
            </p>
          </div>
          <div className="flex items-center gap-4 text-xs">
            <span className="text-rose-400">Crimson: Threat Token</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-sky-400">Blue: Private Shield</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-emerald-400">Emerald: Verified Safe</span>
          </div>
        </div>

        {/* Highlighted Interactive Tokenized URL */}
        <div className="px-6 py-6">
          <div
            role="group"
            aria-label="Tokenized URL segments"
            className="flex flex-wrap items-center gap-1.5 rounded-lg border border-white/[0.08] bg-[#080B10] p-4 font-mono text-sm leading-relaxed"
          >
            {analysis.segments.map((seg) => {
              const isSelected = activeSegment?.id === seg.id;
              return (
                <button
                  key={seg.id}
                  type="button"
                  onClick={() => setSelectedSegmentId(seg.id)}
                  className={`rounded border px-2 py-1 text-left transition-colors break-all focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-400 ${getSegmentClasses(
                    seg.risk,
                    isSelected
                  )}`}
                >
                  {seg.value}
                </button>
              );
            })}
          </div>

          {/* Segment Anatomy Strip */}
          <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {analysis.segments.map((seg) => {
              const isSelected = activeSegment?.id === seg.id;
              const riskMeta = getRiskLabel(seg.risk);
              return (
                <button
                  key={seg.id}
                  type="button"
                  onClick={() => setSelectedSegmentId(seg.id)}
                  className={`flex flex-col items-start rounded-lg border p-3.5 text-left transition-colors ${
                    isSelected
                      ? 'border-white/25 bg-white/[0.06]'
                      : 'border-white/[0.06] bg-[#0B0F17] hover:border-white/[0.14]'
                  }`}
                >
                  <div className="flex w-full items-center justify-between gap-2 text-[11px]">
                    <span className="font-medium text-slate-400">{seg.label}</span>
                    <span className={`font-medium ${riskMeta.color}`}>{riskMeta.label}</span>
                  </div>
                  <div className="mt-1.5 w-full truncate font-mono text-xs font-semibold text-white">
                    {seg.value}
                  </div>
                  <div className="mt-1 text-xs text-slate-400 line-clamp-1">
                    {seg.reason}
                  </div>
                </button>
              );
            })}
          </div>

          {/* Focused Token Explanation Panel */}
          {activeSegment && (
            <div className="mt-5 flex flex-col gap-3 border-t border-white/[0.07] pt-5 md:flex-row md:items-center md:justify-between">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="font-semibold text-white">
                    Selected Segment: {activeSegment.label}
                  </span>
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span className="font-mono text-slate-300">{activeSegment.value}</span>
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span className={getRiskLabel(activeSegment.risk).color}>
                    {activeSegment.reason}
                  </span>
                </div>
                <p className="text-sm text-slate-300 max-w-3xl leading-relaxed">
                  {activeSegment.detail}
                </p>
              </div>
              <div className="font-mono text-right shrink-0 tabular-nums">
                <div className="text-xs text-slate-400">Token Attribution</div>
                <div
                  className={`text-lg font-bold ${
                    activeSegment.attributionWeight > 0.05
                      ? 'text-rose-400'
                      : activeSegment.attributionWeight < 0
                        ? 'text-emerald-400'
                        : 'text-slate-300'
                  }`}
                >
                  {activeSegment.attributionWeight > 0
                    ? `+${activeSegment.attributionWeight.toFixed(2)}`
                    : activeSegment.attributionWeight.toFixed(2)}
                </div>
              </div>
            </div>
          )}
        </div>
      </section>

      {/* Section 2: Diverging Feature Attribution Chart + Quantitative Signal Telemetry */}
      <div className="grid grid-cols-1 gap-8 lg:grid-cols-12 items-start">
        {/* Diverging Feature Attribution Bar Chart (8 cols) */}
        <section
          aria-label="Feature Attribution Bar Chart"
          className="lg:col-span-8 rounded-xl border border-white/[0.08] bg-[#11151E]/80 backdrop-blur-md"
        >
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-white/[0.07] px-6 py-4">
            <div>
              <h2 className="text-base font-semibold text-white">
                Feature Attribution Breakdown
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Directional signal contributions pushing the verdict toward Safe (left) or Phishing (right)
              </p>
            </div>
            <div className="flex items-center gap-3 text-xs font-mono tabular-nums">
              <span className="text-emerald-400">← Protective</span>
              <span aria-hidden="true" className="text-slate-600">|</span>
              <span className="text-rose-400">Risk Increasing →</span>
            </div>
          </div>

          <div className="divide-y divide-white/[0.06] px-6 py-2">
            {analysis.attributions.map((attr) => {
              const isRisk = attr.weight > 0;
              const isProtective = attr.weight < 0;
              const magnitudePct = Math.min(100, (Math.abs(attr.weight) / maxAbsWeight) * 100);

              return (
                <div key={attr.id} className="py-4">
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-medium text-white">{attr.label}</span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className="font-mono text-xs text-slate-400">{attr.rawValue}</span>
                    </div>
                    <span
                      className={`font-mono text-xs font-semibold tabular-nums ${
                        isRisk
                          ? 'text-rose-400'
                          : isProtective
                            ? 'text-emerald-400'
                            : 'text-slate-400'
                      }`}
                    >
                      {attr.weight > 0 ? `+${attr.weight.toFixed(2)}` : attr.weight.toFixed(2)}
                    </span>
                  </div>

                  {/* Diverging Bar Track centered at 50% */}
                  <div className="mt-2.5 grid grid-cols-2 items-center gap-0">
                    {/* Left half: Protective / Safe negative weights */}
                    <div className="flex h-2.5 justify-end overflow-hidden rounded-l bg-white/[0.05] pr-px">
                      {isProtective && (
                        <div
                          className={`h-full rounded-l transition-all duration-300 ${
                            attr.id === 'private-bypass' ? 'bg-sky-400' : 'bg-emerald-500'
                          }`}
                          style={{ width: `${Math.max(8, magnitudePct)}%` }}
                        />
                      )}
                    </div>
                    {/* Right half: Risk-increasing positive weights */}
                    <div className="flex h-2.5 justify-start overflow-hidden rounded-r border-l border-white/20 bg-white/[0.05] pl-px">
                      {isRisk && (
                        <div
                          className={`h-full rounded-r transition-all duration-300 ${
                            attr.weight >= 0.2 ? 'bg-rose-500' : 'bg-amber-400'
                          }`}
                          style={{ width: `${Math.max(6, magnitudePct)}%` }}
                        />
                      )}
                    </div>
                  </div>

                  <p className="mt-2 text-xs text-slate-400 leading-relaxed">
                    {attr.explanation}
                  </p>
                </div>
              );
            })}
          </div>
        </section>

        {/* Right Column (4 cols): Quantitative Feature Vector & Interstitial Launch Card */}
        <aside className="lg:col-span-4 space-y-6">
          <div className="rounded-xl border border-white/[0.08] bg-[#11151E]/80 p-6 backdrop-blur-md">
            <div className="flex items-center justify-between border-b border-white/[0.07] pb-4">
              <h2 className="text-sm font-semibold text-white">Lexical &amp; Tensor Telemetry</h2>
              <span
                className={`text-xs font-semibold ${
                  verdictMeta.tone === 'rose'
                    ? 'text-rose-400'
                    : verdictMeta.tone === 'sky'
                      ? 'text-sky-400'
                      : verdictMeta.tone === 'amber'
                        ? 'text-amber-400'
                        : 'text-emerald-400'
                }`}
              >
                {verdictMeta.shortLabel}
              </span>
            </div>

            <dl className="mt-4 divide-y divide-white/[0.06] text-xs">
              <div className="flex items-center justify-between py-2.5">
                <dt className="text-slate-400">Registrable Domain</dt>
                <dd className="font-mono font-medium text-white">{analysis.registrableDomain}</dd>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <dt className="text-slate-400">Host Shannon Entropy</dt>
                <dd className="font-mono font-medium tabular-nums text-white">
                  {analysis.hostEntropy.toFixed(2)} bits
                </dd>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <dt className="text-slate-400">Path / Query Entropy</dt>
                <dd className="font-mono font-medium tabular-nums text-white">
                  {analysis.queryEntropy.toFixed(2)} bits
                </dd>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <dt className="text-slate-400">Subdomain Depth</dt>
                <dd className="font-mono font-medium tabular-nums text-white">
                  {analysis.subdomainDepth}
                </dd>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <dt className="text-slate-400">INT8 Char-CNN Score</dt>
                <dd className="font-mono font-medium tabular-nums text-white">
                  {analysis.onnxExecuted ? `${analysis.charCnnScore.toFixed(1)}%` : 'Bypassed'}
                </dd>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <dt className="text-slate-400">Lexical Classifier Head</dt>
                <dd className="font-mono font-medium tabular-nums text-white">
                  {analysis.onnxExecuted ? `${analysis.lexicalScore.toFixed(1)}%` : 'Bypassed'}
                </dd>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <dt className="text-slate-400">Total Pipeline Latency</dt>
                <dd className="font-mono font-medium tabular-nums text-white">
                  {analysis.totalLatencyMs.toFixed(2)} ms
                </dd>
              </div>
            </dl>
          </div>

          {/* Interactive Interstitial Warning Preview Panel */}
          <div className="rounded-xl border border-rose-500/25 bg-[#131118]/90 p-6 backdrop-blur-md">
            <div className="flex items-start gap-3">
              {analysis.verdict === 'PHISHING_BLOCKED' || analysis.verdict === 'SUSPICIOUS' ? (
                <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" aria-hidden="true" />
              ) : analysis.verdict === 'SAFE_PRIVATE_BYPASS' ? (
                <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-sky-400" aria-hidden="true" />
              ) : (
                <Info className="mt-0.5 h-5 w-5 shrink-0 text-slate-300" aria-hidden="true" />
              )}
              <div className="space-y-1.5">
                <h3 className="text-sm font-semibold text-white">
                  Interactive Block Interstitial
                </h3>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Simulate the full-screen MV3 interstitial warning page shown when TANet v2 intercepts a malicious navigation. Test persistent allowlisting or one-time session bypasses.
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={onOpenBlockPreview}
              className="mt-5 inline-flex w-full items-center justify-center gap-2 rounded-lg bg-rose-600 px-4 py-2.5 text-xs font-semibold text-white transition-colors hover:bg-rose-500 whitespace-nowrap"
            >
              <span>Launch Full-Screen Warning Page</span>
              <ArrowUpRight className="h-4 w-4" aria-hidden="true" />
            </button>

            <div className="mt-3 flex items-center gap-2 text-[11px] text-slate-400">
              {analysis.verdict === 'PHISHING_BLOCKED' ? (
                <>
                  <AlertTriangle className="h-3.5 w-3.5 text-rose-400 shrink-0" aria-hidden="true" />
                  <span>Current URL triggers automatic block enforcement.</span>
                </>
              ) : (
                <>
                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400 shrink-0" aria-hidden="true" />
                  <span>Preview renders live warning UI for simulation testing.</span>
                </>
              )}
            </div>
          </div>
        </aside>
      </div>
    </div>
  );
}
