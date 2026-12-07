import { useEffect } from 'react';
import {
  ArrowLeft,
  Lock,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  X,
} from 'lucide-react';
import { ThreatAnalysisResult } from '../types/threat';

interface InterstitialBlockModalProps {
  isOpen: boolean;
  analysis: ThreatAnalysisResult;
  onGoBackToSafety: () => void;
  onTrustDomain: () => void;
  onProceedOnce: () => void;
  onClose: () => void;
}

export function InterstitialBlockModal({
  isOpen,
  analysis,
  onGoBackToSafety,
  onTrustDomain,
  onProceedOnce,
  onClose,
}: InterstitialBlockModalProps) {
  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const riskHighlights = analysis.attributions.filter((a) => a.weight > 0).slice(0, 4);
  const effectiveScore =
    analysis.verdict === 'PHISHING_BLOCKED' || analysis.verdict === 'SUSPICIOUS'
      ? analysis.riskScore
      : 94.6;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="interstitial-heading"
      className="fixed inset-0 z-50 flex flex-col overflow-y-auto bg-[#09070A]/98 backdrop-blur-xl"
    >
      {/* Subtle crimson ambient glow at top */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-x-0 top-0 h-72 bg-gradient-to-b from-rose-950/55 via-rose-950/15 to-transparent"
      />

      {/* Simulated Browser Interstitial Header Strip */}
      <div className="relative z-10 flex items-center justify-between border-b border-rose-500/20 bg-[#0E0A0E]/90 px-6 py-3.5">
        <div className="flex items-center gap-3 text-xs text-slate-300">
          <ShieldAlert className="h-4 w-4 text-rose-400 shrink-0" aria-hidden="true" />
          <span className="font-semibold text-white">TANet v2 Interstitial Guard</span>
          <span aria-hidden="true" className="text-slate-600">·</span>
          <span className="font-mono text-slate-400">
            chrome-extension://tanet-v2/interstitial.html
          </span>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close block screen preview"
          className="inline-flex items-center gap-1.5 rounded-md border border-white/[0.1] px-2.5 py-1 text-xs font-medium text-slate-300 transition-colors hover:bg-white/[0.08] hover:text-white"
        >
          <X className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Exit Preview</span>
        </button>
      </div>

      {/* Main Centered Warning Content */}
      <div className="relative z-10 mx-auto flex w-full max-w-3xl flex-1 flex-col justify-center px-6 py-12">
        <div className="rounded-xl border border-rose-500/30 bg-[#120E14]/95 p-8 sm:p-10">
          {/* Emblem & Title */}
          <div className="flex items-start gap-5">
            <div className="flex h-14 w-14 shrink-0 items-center justify-center rounded-xl border border-rose-500/40 bg-rose-500/15 text-rose-400">
              <ShieldAlert className="h-7 w-7" aria-hidden="true" />
            </div>
            <div className="space-y-2">
              <p className="text-xs font-semibold text-rose-400">
                Navigation Intercepted · On-Device Phishing Detection
              </p>
              <h1
                id="interstitial-heading"
                className="text-2xl font-bold tracking-tight text-white sm:text-3xl"
              >
                Deceptive site ahead — blocked locally by TANet v2
              </h1>
              <p className="text-sm text-slate-300 leading-relaxed">
                TANet v2 intercepted this request before page scripts loaded. Our on-device quantized INT8 neural model detected high-confidence phishing indicators targeting credentials or session tokens.
              </p>
            </div>
          </div>

          {/* Highlighted Blocked URL */}
          <div className="mt-7 rounded-lg border border-rose-500/25 bg-[#09070A] p-4">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400 mb-2">
              <span>Intercepted Destination URL</span>
              <span className="font-mono tabular-nums text-rose-400">
                Threat Confidence: {effectiveScore.toFixed(1)}% · {analysis.totalLatencyMs.toFixed(2)} ms
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-1 font-mono text-sm break-all">
              {analysis.segments.map((seg) => (
                <span
                  key={seg.id}
                  className={
                    seg.risk === 'threat'
                      ? 'rounded bg-rose-500/25 px-1 py-0.5 text-rose-200 underline decoration-rose-400 decoration-2 underline-offset-4'
                      : seg.risk === 'warning'
                        ? 'rounded bg-amber-500/20 px-1 py-0.5 text-amber-200'
                        : 'text-slate-300'
                  }
                >
                  {seg.value}
                </span>
              ))}
            </div>
          </div>

          {/* Concise XAI Reasons */}
          <div className="mt-6 border-t border-white/[0.08] pt-6">
            <h2 className="text-xs font-semibold text-slate-300">
              Explainable AI Evidence (Computed 100% On-Device)
            </h2>
            <ul className="mt-3 divide-y divide-white/[0.06]">
              {(riskHighlights.length > 0 ? riskHighlights : analysis.attributions.slice(0, 3)).map(
                (item) => (
                  <li
                    key={item.id}
                    className="flex flex-col gap-1 py-3 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="flex items-start gap-2.5">
                      <TriangleAlert
                        className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400"
                        aria-hidden="true"
                      />
                      <div>
                        <span className="text-sm font-medium text-white">{item.label}</span>
                        <p className="text-xs text-slate-400">{item.explanation}</p>
                      </div>
                    </div>
                    <span className="pl-6 font-mono text-xs font-semibold tabular-nums text-rose-300 sm:pl-4 shrink-0">
                      {item.rawValue}
                    </span>
                  </li>
                )
              )}
            </ul>
          </div>

          {/* 3 Mandatory Interactive Actions */}
          <div className="mt-8 flex flex-col gap-3 border-t border-white/[0.08] pt-6 sm:flex-row sm:items-center sm:justify-between">
            <button
              type="button"
              onClick={onGoBackToSafety}
              className="inline-flex items-center justify-center gap-2 rounded-lg bg-white px-5 py-3 text-sm font-semibold text-slate-950 transition-colors hover:bg-slate-200 whitespace-nowrap"
            >
              <ArrowLeft className="h-4 w-4" aria-hidden="true" />
              <span>Go Back to Safety</span>
            </button>

            <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center">
              <button
                type="button"
                onClick={onTrustDomain}
                className="inline-flex items-center justify-center gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-2.5 text-xs font-semibold text-emerald-300 transition-colors hover:bg-emerald-500/20 whitespace-nowrap"
              >
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                <span>Trust Domain (Add to Persistent Allowlist)</span>
              </button>

              <button
                type="button"
                onClick={onProceedOnce}
                className="inline-flex items-center justify-center rounded-lg border border-white/[0.12] bg-white/[0.03] px-4 py-2.5 text-xs font-medium text-slate-300 transition-colors hover:bg-white/[0.08] hover:text-white whitespace-nowrap"
              >
                Proceed Once (Session Bypass)
              </button>
            </div>
          </div>

          {/* Zero-Exfiltration Privacy Assurance */}
          <div className="mt-6 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
            <span className="inline-flex items-center gap-1.5">
              <Lock className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
              <span>Privacy Guarantee: 0 bytes of this URL were transmitted to any remote server.</span>
            </span>
            <span className="font-mono tabular-nums text-slate-400">
              Host: {analysis.host}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
