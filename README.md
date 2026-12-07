# TANet v2 — Threat Analysis Network

**Privacy-first, real-time AI phishing detection Chrome Manifest V3 extension** performing 100% on-device URL & DOM threat inspection with **zero external network calls** and **zero data exfiltration**.

---

## Overview

TANet v2 protects against credential-harvesting phishing links, punycode homoglyph attacks, raw-IP login traps, and multi-tenant static-hosting abuse (`*.netlify.app`, `*.vercel.app`, `*.github.io`, `*.pages.dev`) without ever sending visited URLs to a remote API. All classification, WebAssembly neural/tree inference, and Explainable AI (XAI) attribution run locally inside the browser.

---

## 3-Layer Hybrid Architecture

```
Navigation (webNavigation / tabs.onUpdated)
  │
  ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ Layer 1 — Deterministic Gatekeeper (< 0.1 ms)                           │
│ • RFC 1918 private networks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) │
│ • Loopback (localhost, 127.0.0.1, ::1) & .local / .internal mDNS hosts  │
│ • Persistent user allowlist & one-time session bypasses                 │
│ • 131,072-bit Uint8Array Bloom filter (k=7 probes) for safe domains     │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ Bloom miss / escalated host
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ Layer 2 — On-Device ONNX Runtime Web Inference (~1–2 ms)                │
│ • Calibrated Gradient Boosted Decision Tree (tanet_phishing.onnx)       │
│ • Executed in WebAssembly via MV3 Offscreen Document (chrome.offscreen) │
│ • 15-feature deterministic URL vector + hard-negative dev training      │
│ • Subdomain DGA/gibberish check & DOM Content Guard (domScanner.ts)     │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ Verdict & probabilities
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ Layer 3 — Explainable AI (XAI) & Interstitial Protection                │
│ • Token-level URL anatomy saliency highlighter                          │
│ • Signed feature attribution breakdown                                  │
│ • Full-screen block interstitial: Go Back / Trust Domain / Proceed Once │
└─────────────────────────────────────────────────────────────────────────┘
```

### Layer Breakdown

- **Layer 1 — Deterministic Gatekeeper (`< 0.1 ms`)**
  - Short-circuits non-routable RFC 1918 private networks (`10/8`, `172.16/12`, `192.168/16`), IPv4/IPv6 loopback addresses, and `.local`/`.internal` developer hosts so local dashboards and OAuth callbacks never trigger false positives.
  - Checks a persistent user allowlist (`chrome.storage.local`) and active session bypasses, followed by a local `Uint8Array` Bloom filter (`131,072` bits, `7` hash probes) for known safe public domains.

- **Layer 2 — On-Device ONNX Runtime Web Inference (`~1–2 ms`)**
  - Runs a calibrated `GradientBoostingClassifier` (`public/models/tanet_phishing.onnx`) in WebAssembly inside a Chrome MV3 Offscreen Document (`offscreen.html`), keeping the MV3 service worker lightweight and crash-free.
  - Trained on a balanced 12,000-sample dataset combining phishing patterns, benign public URLs, and hard-negative developer/private URLs (`0.00%` false-positive rate on local dev workflows) using a deterministic 15-feature vector.
  - Includes a subdomain DGA/gibberish entropy detector and an on-device DOM Content Guard (`src/content/domScanner.ts`) that inspects multi-tenant static hosting pages (`*.netlify.app`, `*.vercel.app`, `*.github.io`, `*.pages.dev`) for password/OTP/card forms paired with mismatched brand titles or headings.

- **Layer 3 — Explainable AI (XAI) & Interstitial Protection**
  - Decomposes every URL into color-coded anatomical segments (protocol, subdomain, root domain, TLD, path, query) with signed feature attribution weights.
  - Automatically redirects `PHISHING_BLOCKED` navigations to a full-screen interstitial warning page with three explicit user controls: **Go Back to Safety**, **Trust Domain** (adds to persistent allowlist), and **Proceed Once** (grants a one-time session bypass).

---

## Tech Stack

| Component | Technology |
| :--- | :--- |
| **Language** | TypeScript |
| **UI Framework** | React 19 |
| **Styling** | Tailwind CSS v4 |
| **Bundler** | Vite 8 (multi-entry Rollup build for popup, offscreen, background, content script) |
| **Extension Platform** | Chrome Manifest V3 (`webNavigation`, `tabs`, `storage`, `scripting`, `offscreen`) |
| **ML Training & Export** | Python, Scikit-Learn (`GradientBoostingClassifier` + `CalibratedClassifierCV`), `skl2onnx` |
| **On-Device Inference** | ONNX Runtime Web (`onnxruntime-web` WASM backend) |

---

## Quick Start

### 1. Install & Build the Extension

```bash
git clone https://github.com/RohithvijayR/TANet.git
cd TANet
npm install
npm run build
```

> Pre-trained ONNX model artifacts (`public/models/tanet_phishing.onnx` and `public/models/model_meta.json`) are included in the repository so you can build and run immediately without retraining.

### 2. Load into Chrome

1. Open `chrome://extensions` in Chrome.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the generated `dist/` directory.
4. Pin **TANet v2 — Threat Analysis Network** to your toolbar to inspect URLs, configure False-Positive Shields, and view XAI breakdowns.

### 3. (Optional) Retrain the ONNX Model

If you want to customize features or retrain the classifier:

```bash
python3 -m venv ml/.venv
ml/.venv/bin/pip install -r ml/requirements.txt
ml/.venv/bin/python ml/train_export_onnx.py
npm run build
```

---

## Development Scripts

- `npm run dev` — Start Vite web preview server for UI & simulator development
- `npm run lint` — Run TypeScript typechecking (`tsc --noEmit`)
- `npm run build` — Compile MV3 extension bundle (`dist/manifest.json`, `dist/index.html`, `dist/offscreen.html`, `dist/background.js`, `dist/domScanner.js`, ONNX model, and WASM runtime assets)
