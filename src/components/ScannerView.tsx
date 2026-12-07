import React, { useState, useEffect } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  Cpu,
  Globe,
  Layers,
  Lock,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  SlidersHorizontal,
  Unlock,
} from 'lucide-react';
import { URL_PRESETS } from '../data/presets';
import { getVerdictMeta } from '../engine/analyzer';
import { ShieldConfig, ThreatAnalysisResult } from '../types/threat';

interface ScannerViewProps {
  inputUrl: string;
  onInputUrlChange: (url: string) => void;
  onAnalyzeUrl: (url: string) => void;
  analysis: ThreatAnalysisResult;
  isScanning: boolean;
  shieldConfig: ShieldConfig;
  onNavigateXai: () => void;
  onNavigateShield: () => void;
  onOpenBlockPreview: () => void;
  onTrustCurrentDomain: () => void;
}

export function ScannerView({
  inputUrl,
  onInputUrlChange,
  onAnalyzeUrl,
  analysis,
  isScanning,
  shieldConfig,
  onNavigateXai,
  onNavigateShield,
  onOpenBlockPreview,
  onTrustCurrentDomain,
}: ScannerViewProps) {
  const [activeStageReveal, setActiveStageReveal] = useState<number>(3);

  useEffect(() => {
    if (isScanning) {
      setActiveStageReveal(1);
      const t1 = window.setTimeout(() => setActiveStageReveal(2), 95);
      const t2 = window.setTimeout(() => setActiveStageReveal(3), 190);
      return () => {
        window.clearTimeout(t1);
        window.clearTimeout(t2);
      };
    } else {
      setActiveStageReveal(3);
    }
  }, [isScanning, analysis.id]);

  const verdictMeta = getVerdictMeta(analysis.verdict);
  const isThreat = analysis.verdict === 'PHISHING_BLOCKED' || analysis.verdict === 'SUSPICIOUS';
  const isPrivateShielded = analysis.verdict === 'SAFE_PRIVATE_BYPASS';
  const isHttps = analysis.normalizedUrl.startsWith('https://');

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!inputUrl.trim()) return;
    onAnalyzeUrl(inputUrl.trim());
  };

  const toneClasses = {
    emerald: {
      text: 'text-emerald-400',
      bar: 'bg-emerald-500',
      subtleBg: 'bg-emerald-500/[0.08]',
      border: 'border-emerald-500/25',
    },
    sky: {
      text: 'text-sky-400',
      bar: 'bg-sky-400',
      subtleBg: 'bg-sky-500/[0.08]',
      border: 'border-sky-500/25',
    },
    amber: {
      text: 'text-amber-400',
      bar: 'bg-amber-400',
      subtleBg: 'bg-amber-500/[0.08]',
      border: 'border-amber-500/25',
    },
    rose: {
      text: 'text-rose-400',
      bar: 'bg-rose-500',
      subtleBg: 'bg-rose-500/[0.09]',
      border: 'border-rose-500/30',
    },
  }[verdictMeta.tone];

  return (
    <div className="space-y-8">
      {/* Page Intro */}
      <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
        <div className="max-w-2xl space-y-1.5">
          <p className="text-xs font-medium text-slate-400">
            Threat Analysis Network · Local MV3 Extension Simulator · 0 Bytes Exfiltrated
          </p>
          <h1 className="text-2xl font-bold tracking-tight text-white sm:text-3xl">
            Live URL Threat Scanner &amp; Hybrid Pipeline
          </h1>
        </div>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-400 font-mono tabular-nums">
          <span>
            End-to-End: <strong className="text-white">{analysis.totalLatencyMs.toFixed(2)} ms</strong>
          </span>
          <span aria-hidden="true">·</span>
          <span>
            Resolved at: <strong className="text-white">Layer {analysis.layerResolved}</strong>
          </span>
          <span aria-hidden="true">·</span>
          <span>
            Engine: <strong className="text-white">ONNX INT8 Local</strong>
          </span>
        </div>
      </div>

      {/* Interactive URL Scanner Input Bar + Presets */}
      <section
        aria-label="URL Scanner Input"
        className="rounded-xl border border-white/[0.08] bg-[#11151E]/80 p-5 backdrop-blur-md"
      >
        <form onSubmit={handleSubmit} className="flex flex-col gap-3 sm:flex-row">
          <div className="relative flex-1">
            <Search
              className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
              aria-hidden="true"
            />
            <label htmlFor="tanet-url-input" className="sr-only">
              Enter a URL to inspect with TANet v2
            </label>
            <input
              id="tanet-url-input"
              type="text"
              value={inputUrl}
              onChange={(e) => onInputUrlChange(e.target.value)}
              placeholder="Enter any URL (e.g. https://github.com/RohithvijayR/TANet or http://192.168.1.45:8080/admin)"
              spellCheck={false}
              className="w-full rounded-lg border border-white/[0.1] bg-[#0A0D13] py-3 pl-10 pr-4 font-mono text-sm text-white placeholder-slate-500 transition-colors focus:border-sky-400/70 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            className="inline-flex items-center justify-center gap-2 rounded-lg bg-white px-5 py-3 text-sm font-semibold text-slate-950 transition-colors hover:bg-slate-200 active:bg-slate-300 whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white"
          >
            <span>Analyze URL</span>
            <ArrowRight className="h-4 w-4" aria-hidden="true" />
          </button>
        </form>

        {/* Quick-Test Preset Switcher (Functional interactive buttons) */}
        <div className="mt-4 flex flex-col gap-2.5 border-t border-white/[0.06] pt-4">
          <div className="flex items-center justify-between gap-4">
            <span className="text-xs font-medium text-slate-400">
              Quick-test presets
            </span>
            {(!shieldConfig.rfc1918 || !shieldConfig.localhostMdns || !shieldConfig.devTunnels) && (
              <button
                type="button"
                onClick={onNavigateShield}
                className="text-xs font-medium text-amber-400 transition-colors hover:text-amber-300 whitespace-nowrap shrink-0"
              >
                Some False-Positive Shields are disabled — Configure
              </button>
            )}
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-5">
            {URL_PRESETS.map((preset) => {
              const isSelected = analysis.url === preset.url;
              const accentRing =
                preset.category === 'phishing'
                  ? isSelected
                    ? 'border-rose-500/60 bg-rose-500/[0.12] text-white'
                    : 'border-white/[0.07] bg-[#0C1017] text-slate-300 hover:border-rose-500/35 hover:text-white'
                  : preset.category === 'safe_private'
                    ? isSelected
                      ? 'border-sky-400/60 bg-sky-500/[0.12] text-white'
                      : 'border-white/[0.07] bg-[#0C1017] text-slate-300 hover:border-sky-400/35 hover:text-white'
                    : isSelected
                      ? 'border-emerald-400/60 bg-emerald-500/[0.12] text-white'
                      : 'border-white/[0.07] bg-[#0C1017] text-slate-300 hover:border-emerald-400/35 hover:text-white';

              return (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => {
                    onInputUrlChange(preset.url);
                    onAnalyzeUrl(preset.url);
                  }}
                  className={`flex flex-col items-start rounded-lg border px-3 py-2.5 text-left transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-400 ${accentRing}`}
                >
                  <span className="text-xs font-semibold whitespace-nowrap truncate max-w-full">
                    {preset.label}
                  </span>
                  <span className="mt-0.5 text-[11px] text-slate-400 truncate max-w-full">
                    {preset.shortNote}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      </section>

      {/* Main 2-Column Workspace: Left = 3-Layer Hybrid Pipeline, Right = Browser Extension Popup Simulator */}
      <div className="grid grid-cols-1 gap-8 lg:grid-cols-12 items-start">
        {/* Left Column (7 cols): 3-Layer Hybrid Pipeline Execution Trace */}
        <section
          aria-label="3-Layer Hybrid Pipeline"
          className="lg:col-span-7 rounded-xl border border-white/[0.08] bg-[#11151E]/80 backdrop-blur-md"
        >
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-white/[0.07] px-6 py-4">
            <div>
              <h2 className="text-base font-semibold text-white">
                3-Layer Hybrid Detection Pipeline
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Real-time stage execution and per-layer latency telemetry
              </p>
            </div>
            <div className="text-right font-mono text-xs tabular-nums text-slate-300">
              Total: <span className="font-semibold text-white">{analysis.totalLatencyMs.toFixed(2)} ms</span>
            </div>
          </div>

          <div className="divide-y divide-white/[0.07]">
            {analysis.stages.map((stage, idx) => {
              const revealed = activeStageReveal >= stage.layer;
              const statusLabel =
                stage.status === 'bypassed'
                  ? 'Short-Circuited · Safe'
                  : stage.status === 'flagged'
                    ? 'Threat Flagged'
                    : stage.status === 'skipped'
                      ? 'Skipped · Fast-Path'
                      : stage.status === 'passed'
                        ? 'Passed'
                        : 'Attribution Ready';

              const statusColor =
                stage.status === 'flagged'
                  ? 'text-rose-400'
                  : stage.status === 'bypassed'
                    ? 'text-sky-400'
                    : stage.status === 'skipped'
                      ? 'text-slate-500'
                      : 'text-emerald-400';

              const StageIcon =
                stage.layer === 1 ? ShieldCheck : stage.layer === 2 ? Cpu : Layers;

              return (
                <div
                  key={stage.layer}
                  className={`px-6 py-5 transition-opacity duration-200 ${
                    revealed ? 'opacity-100' : 'opacity-40'
                  }`}
                >
                  <div className="flex flex-wrap items-start justify-between gap-4">
                    <div className="flex items-start gap-3.5">
                      <div
                        className={`mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border ${
                          stage.status === 'flagged'
                            ? 'border-rose-500/40 bg-rose-500/10 text-rose-400'
                            : stage.status === 'bypassed'
                              ? 'border-sky-500/35 bg-sky-500/10 text-sky-400'
                              : stage.status === 'skipped'
                                ? 'border-white/[0.06] bg-white/[0.02] text-slate-500'
                                : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-400'
                        }`}
                      >
                        <StageIcon className="h-4 w-4" aria-hidden="true" />
                      </div>
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5">
                          <h3 className="text-sm font-semibold text-white">
                            Layer {stage.layer}: {stage.name}
                          </h3>
                          <span aria-hidden="true" className="text-slate-600">
                            ·
                          </span>
                          <span className={`text-xs font-medium ${statusColor}`}>
                            {statusLabel}
                          </span>
                        </div>
                        <p className="text-xs text-slate-400">{stage.subtitle}</p>
                      </div>
                    </div>

                    <div className="font-mono text-xs tabular-nums text-right shrink-0">
                      <span
                        className={
                          stage.status === 'skipped'
                            ? 'text-slate-500'
                            : 'font-semibold text-white'
                        }
                      >
                        {stage.latencyMs.toFixed(2)} ms
                      </span>
                    </div>
                  </div>

                  <p className="mt-3 pl-11.5 text-sm text-slate-300 leading-relaxed">
                    {stage.summary}
                  </p>

                  {/* Unboxed inline telemetry metrics */}
                  <div className="mt-3 flex flex-wrap items-center gap-x-6 gap-y-2 pl-11.5 text-xs">
                    {stage.metrics.map((m) => (
                      <div key={m.label} className="flex items-center gap-2">
                        <span className="text-slate-500">{m.label}:</span>
                        <span className="font-mono font-medium tabular-nums text-slate-200">
                          {m.value}
                        </span>
                      </div>
                    ))}
                  </div>

                  {/* Proportional stage timing bar */}
                  <div className="mt-3.5 pl-11.5">
                    <div className="h-1 w-full overflow-hidden rounded-full bg-white/[0.06]">
                      <div
                        className={`h-full rounded-full transition-all duration-300 ${
                          stage.status === 'flagged'
                            ? 'bg-rose-500'
                            : stage.status === 'bypassed'
                              ? 'bg-sky-400'
                              : stage.status === 'skipped'
                                ? 'bg-slate-700'
                                : 'bg-emerald-500'
                        }`}
                        style={{
                          width:
                            stage.status === 'skipped'
                              ? '0%'
                              : `${Math.max(
                                  6,
                                  Math.min(
                                    100,
                                    (stage.latencyMs / Math.max(analysis.totalLatencyMs, 0.5)) * 100
                                  )
                                )}%`,
                        }}
                      />
                    </div>
                  </div>

                  {/* Real Uint8Array Bloom bit-probe readout on Layer 1 */}
                  {idx === 0 && !analysis.isRawIp && (
                    <div className="mt-3 pl-11.5 font-mono text-[11px] text-slate-400 tabular-nums">
                      Uint8Array bitset ({analysis.bloomDomainCount} domains, {(analysis.bloomBitSize / 8192).toFixed(0)} KB): probes [{analysis.bloomProbes.slice(0, 5).join(', ')}, …] · {analysis.bloomMatchedBits}/{analysis.bloomProbes.length} set ({analysis.bloomLatencyMs.toFixed(2)} ms)
                    </div>
                  )}
                </div>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.07] px-6 py-4">
            <button
              type="button"
              onClick={onNavigateXai}
              className="inline-flex items-center gap-1.5 text-xs font-semibold text-sky-400 transition-colors hover:text-sky-300 whitespace-nowrap shrink-0"
            >
              <span>Inspect full URL anatomy &amp; SHAP chart</span>
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
            <button
              type="button"
              onClick={onNavigateShield}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 transition-colors hover:text-white whitespace-nowrap shrink-0"
            >
              <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Configure Layer 1 Shield</span>
            </button>
          </div>
        </section>

        {/* Right Column (5 cols): Chrome MV3 Browser Extension Popup Simulator */}
        <aside
          aria-label="Extension Popup Preview"
          className="lg:col-span-5 flex flex-col items-stretch"
        >
          {/* Minimal Browser Toolbar Frame */}
          <div className="rounded-xl border border-white/[0.09] bg-[#0D1017] p-4">
            <div className="flex items-center justify-between gap-3 border-b border-white/[0.07] pb-3">
              <div className="flex items-center gap-2 min-w-0 flex-1 rounded-md border border-white/[0.07] bg-[#080A0F] px-3 py-1.5">
                {isHttps ? (
                  <Lock className="h-3.5 w-3.5 shrink-0 text-emerald-400" aria-hidden="true" />
                ) : (
                  <Unlock
                    className={`h-3.5 w-3.5 shrink-0 ${isPrivateShielded ? 'text-sky-400' : 'text-amber-400'}`}
                    aria-hidden="true"
                  />
                )}
                <span className="truncate font-mono text-xs text-slate-300">
                  {analysis.normalizedUrl}
                </span>
              </div>
              <div
                className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-md border ${toneClasses.border} ${toneClasses.subtleBg} ${toneClasses.text}`}
                title="TANet v2 Extension Active"
              >
                {isThreat ? (
                  <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                ) : (
                  <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                )}
              </div>
            </div>

            {/* Simulated Extension Popover Body */}
            <div className="mt-4 divide-y divide-white/[0.07]">
              {/* Verdict Header */}
              <div className="pb-4">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <p className="text-xs text-slate-400">
                      TANet v2 · Extension Popup
                    </p>
                    <div className="mt-1.5 flex items-center gap-2">
                      {isThreat ? (
                        <ShieldAlert className={`h-5 w-5 shrink-0 ${toneClasses.text}`} aria-hidden="true" />
                      ) : isPrivateShielded ? (
                        <ShieldCheck className={`h-5 w-5 shrink-0 ${toneClasses.text}`} aria-hidden="true" />
                      ) : (
                        <CheckCircle2 className={`h-5 w-5 shrink-0 ${toneClasses.text}`} aria-hidden="true" />
                      )}
                      <h2 className={`text-lg font-bold tracking-tight ${toneClasses.text}`}>
                        {verdictMeta.label}
                      </h2>
                    </div>
                  </div>
                  <div className="text-right font-mono tabular-nums">
                    <div className="text-2xl font-bold text-white leading-none">
                      {analysis.riskScore.toFixed(1)}%
                    </div>
                    <div className="mt-1 text-[11px] text-slate-400">Risk Score</div>
                  </div>
                </div>

                {/* Risk Meter */}
                <div className="mt-4">
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/[0.07]">
                    <div
                      className={`h-full rounded-full transition-all duration-300 ${toneClasses.bar}`}
                      style={{ width: `${Math.max(3, Math.min(100, analysis.riskScore))}%` }}
                    />
                  </div>
                  <div className="mt-2 flex items-center justify-between text-[11px] font-mono tabular-nums text-slate-400">
                    <span>Confidence: {analysis.confidence.toFixed(1)}%</span>
                    <span>Host: {analysis.host}</span>
                  </div>
                </div>
              </div>

              {/* Decision Rationale */}
              <div className="py-4 space-y-2.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-300">Primary Determination</span>
                  <span className="font-mono text-slate-400 tabular-nums">
                    {analysis.totalLatencyMs.toFixed(2)} ms
                  </span>
                </div>
                <p className="text-sm text-slate-300 leading-relaxed">
                  {analysis.primarySummary}
                </p>
              </div>

              {/* Top Signals */}
              <div className="py-4 space-y-2">
                <div className="text-xs font-medium text-slate-400">
                  Top Contributing Signals
                </div>
                <ul className="space-y-2">
                  {analysis.attributions.slice(0, 3).map((attr) => {
                    const isPositiveRisk = attr.weight > 0.08;
                    const isProtective = attr.weight < 0;
                    return (
                      <li
                        key={attr.id}
                        className="flex items-center justify-between gap-3 text-xs"
                      >
                        <span className="text-slate-300 truncate">{attr.label}</span>
                        <span
                          className={`font-mono tabular-nums shrink-0 ${
                            isPositiveRisk
                              ? 'text-rose-400'
                              : isProtective
                                ? 'text-emerald-400'
                                : 'text-slate-400'
                          }`}
                        >
                          {attr.weight > 0 ? `+${attr.weight.toFixed(2)}` : attr.weight.toFixed(2)}
                        </span>
                      </li>
                    );
                  })}
                </ul>
              </div>

              {/* Privacy & Local Footprint Summary */}
              <div className="py-3.5 flex items-center justify-between text-xs text-slate-400">
                <span className="inline-flex items-center gap-1.5">
                  <Globe className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
                  <span>Zero external cloud calls</span>
                </span>
                <span className="font-mono tabular-nums text-slate-300">
                  0 B sent
                </span>
              </div>

              {/* Popup Interactive Actions */}
              <div className="pt-4 flex flex-col gap-2.5">
                {isThreat ? (
                  <button
                    type="button"
                    onClick={onOpenBlockPreview}
                    className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-rose-600 px-4 py-2.5 text-xs font-semibold text-white transition-colors hover:bg-rose-500 whitespace-nowrap"
                  >
                    <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                    <span>Preview Interstitial Block Screen</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={onNavigateXai}
                    className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-white px-4 py-2.5 text-xs font-semibold text-slate-950 transition-colors hover:bg-slate-200 whitespace-nowrap"
                  >
                    <span>Open XAI Breakdown</span>
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                )}

                <div className="grid grid-cols-2 gap-2">
                  <button
                    type="button"
                    onClick={onNavigateXai}
                    className="rounded-lg border border-white/[0.1] bg-white/[0.03] px-3 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-white/[0.07] whitespace-nowrap"
                  >
                    View XAI Details
                  </button>
                  <button
                    type="button"
                    onClick={onTrustCurrentDomain}
                    disabled={analysis.verdict === 'ALLOWLISTED'}
                    className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-white/[0.1] bg-white/[0.03] px-3 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-white/[0.07] disabled:cursor-not-allowed disabled:opacity-45 whitespace-nowrap"
                  >
                    <ShieldOff className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>
                      {analysis.verdict === 'ALLOWLISTED' ? 'Allowlisted' : 'Trust Domain'}
                    </span>
                  </button>
                </div>
              </div>
            </div>
          </div>
        </aside>
      </div>
    </div>
  );
}
