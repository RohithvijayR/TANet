#!/usr/bin/env python3
"""
Train and export the TANet v2 Layer 2 on-device phishing classifier to ONNX.

Generates a balanced 12,000-sample dataset combining:
  - Phishing URLs (brand spoofing, punycode xn--, raw IP login URLs, high-entropy paths, risky TLDs)
  - Benign public URLs (major SaaS, docs, developer platforms, news, e-commerce)
  - Hard-negative benign developer/private URLs (RFC 1918 dashboards, localhost OAuth callbacks
    with long JWT query strings, deep GitHub/SaaS URLs) labeled strictly as benign (0).

Exports a calibrated GradientBoostingClassifier with zipmap=False to:
  - public/models/tanet_phishing.onnx
  - public/models/model_meta.json
"""

import json
import math
import os
import random
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

import numpy as np
import onnxruntime as ort
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import accuracy_score, classification_report, roc_auc_score
from sklearn.model_selection import train_test_split

RANDOM_SEED = 42
random.seed(RANDOM_SEED)
np.random.seed(RANDOM_SEED)

FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "dot_count",
    "hyphen_count",
    "digit_ratio",
    "subdomain_depth",
    "shannon_entropy",
    "is_https",
    "is_ip_host",
    "has_punycode",
    "brand_impersonation_score",
    "suspicious_tld_score",
    "credential_keyword_count",
]

PROTECTED_BRANDS = [
    "paypal",
    "google",
    "microsoft",
    "apple",
    "amazon",
    "github",
    "chase",
    "bankofamerica",
    "wellsfargo",
    "netflix",
    "dropbox",
    "coinbase",
    "binance",
    "okta",
    "slack",
    "stripe",
    "icloud",
    "outlook",
    "office365",
]

RISKY_TLDS = {
    "xyz": 1.0,
    "top": 1.0,
    "tk": 1.0,
    "cfd": 1.0,
    "gq": 0.95,
    "ml": 0.95,
    "cf": 0.95,
    "ga": 0.95,
    "buzz": 0.85,
    "click": 0.85,
    "work": 0.75,
    "support": 0.75,
    "info": 0.6,
    "cc": 0.55,
    "ru": 0.5,
}

CREDENTIAL_KEYWORDS = [
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "update",
    "account",
    "secure",
    "security",
    "auth",
    "authenticate",
    "password",
    "passwd",
    "credential",
    "session",
    "token",
    "confirm",
    "wallet",
    "billing",
    "suspend",
    "unlock",
    "recovery",
]

IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_features(raw_url: str) -> np.ndarray:
    """Extract the exact 15-feature deterministic URL vector."""
    trimmed = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z\d+\-.]*://", trimmed):
        trimmed = f"http://{trimmed}"

    parsed = urlparse(trimmed)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    url_length = float(len(trimmed))
    hostname_length = float(len(host))
    path_length = float(len(path))
    query_length = float(len(query))
    dot_count = float(trimmed.count("."))
    hyphen_count = float(trimmed.count("-"))

    digits = sum(1 for ch in trimmed if ch.isdigit())
    digit_ratio = float(digits / max(1, len(trimmed)))

    is_ip_host = 1.0 if IPV4_RE.match(host) else 0.0
    parts = [p for p in host.split(".") if p]
    if is_ip_host > 0.5:
        subdomain_depth = 0.0
    else:
        subdomain_depth = float(max(0, len(parts) - 2))

    # Shannon entropy over host + path (consistent with TypeScript implementation)
    entropy_target = f"{host}{path}"
    entropy_val = float(shannon_entropy(entropy_target))

    is_https = 1.0 if parsed.scheme.lower() == "https" else 0.0
    has_punycode = 1.0 if "xn--" in host else 0.0

    # Brand impersonation: brand appears in host, but root registrable domain is NOT the brand itself
    brand_impersonation_score = 0.0
    if is_ip_host < 0.5 and len(parts) >= 2:
        root_label = parts[-2]
        subdomain_str = ".".join(parts[:-2])
        for brand in PROTECTED_BRANDS:
            if brand in host and root_label != brand:
                # Extra weight if brand is in subdomain or combined with hyphens
                brand_impersonation_score = 1.0 if brand in subdomain_str or "-" in root_label else 0.75
                break
    elif is_ip_host > 0.5:
        lower_path_q = f"{path}?{query}".lower()
        for brand in PROTECTED_BRANDS:
            if brand in lower_path_q:
                brand_impersonation_score = 0.9
                break

    tld = parts[-1] if parts and is_ip_host < 0.5 else ""
    suspicious_tld_score = float(RISKY_TLDS.get(tld, 0.0))

    lower_url = trimmed.lower()
    credential_keyword_count = float(
        sum(1 for kw in CREDENTIAL_KEYWORDS if kw in lower_url)
    )

    return np.array(
        [
            url_length,
            hostname_length,
            path_length,
            query_length,
            dot_count,
            hyphen_count,
            digit_ratio,
            subdomain_depth,
            entropy_val,
            is_https,
            is_ip_host,
            has_punycode,
            brand_impersonation_score,
            suspicious_tld_score,
            credential_keyword_count,
        ],
        dtype=np.float32,
    )


def rand_hex(n: int) -> str:
    return "".join(random.choice("0123456789abcdef") for _ in range(n))


def rand_b64url(n: int) -> str:
    chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    return "".join(random.choice(chars) for _ in range(n))


def generate_dataset(n_total: int = 12000):
    urls = []
    labels = []
    categories = []  # track category for FP evaluation

    n_phishing = n_total // 2
    n_benign_pub = int(n_total * 0.30)
    n_benign_hard_neg = n_total - n_phishing - n_benign_pub

    risky_tld_list = list(RISKY_TLDS.keys())
    phish_actions = [
        "verify-account",
        "secure-login",
        "update-billing",
        "signin-confirm",
        "unlock-session",
        "auth-validate",
        "security-alert",
        "wallet-sync",
    ]
    phish_paths = [
        "/signin",
        "/login.php",
        "/wp-admin/login.php",
        "/auth/verify",
        "/account/update",
        "/secure/confirm",
        "/webscr/cmd=_login-run",
    ]

    # 1. Phishing URLs
    for i in range(n_phishing):
        pattern_type = i % 6
        brand = random.choice(PROTECTED_BRANDS)
        action = random.choice(phish_actions)
        path = random.choice(phish_paths)
        tld = random.choice(risky_tld_list)

        if pattern_type == 0:
            # Brand-spoofed subdomain + risky TLD
            url = f"http://{action}-{brand}.com.{action}-{rand_hex(4)}.{tld}{path}?session={rand_hex(16)}"
        elif pattern_type == 1:
            # Punycode homoglyph + credential path
            url = f"https://xn--{brand[:4]}-{rand_hex(3)}.{action}.{tld}{path}?token={rand_b64url(24)}"
        elif pattern_type == 2:
            # Public raw IPv4 host + credential path
            oct1 = random.choice([45, 91, 103, 185, 193, 198, 203])
            oct2 = random.randint(1, 254)
            oct3 = random.randint(1, 254)
            oct4 = random.randint(1, 254)
            url = f"http://{oct1}.{oct2}.{oct3}.{oct4}{path}?session={rand_hex(18)}&brand={brand}"
        elif pattern_type == 3:
            # Deep nested subdomains + brand + hyphenated host
            url = f"http://portal.{brand}.login.auth-{rand_hex(5)}.{action}.{tld}/verify/credentials"
        elif pattern_type == 4:
            # High-entropy obfuscated path + risky TLD
            url = f"http://{brand}-{action}-portal.{tld}/{rand_b64url(22)}/login?verify={rand_hex(16)}"
        else:
            # Random/DGA hyphenated subdomain on free static hosting (no trust bonus!)
            free_host = random.choice(["netlify.app", "vercel.app", "pages.dev", "github.io", "web.app"])
            gib1 = "".join(random.choice("bcdfghjklmnpqrstvwxz") + random.choice("aeiou") for _ in range(3)) + random.choice("xz")
            gib2 = "".join(random.choice("bcdfghjklmnpqrstvwxz") for _ in range(2)) + rand_hex(4)
            url = f"https://{gib1}-{gib2}.{free_host}/"

        urls.append(url)
        labels.append(1)
        categories.append("phishing")

    # 2. Standard Benign Public URLs
    benign_domains = [
        "github.com",
        "google.com",
        "microsoft.com",
        "developer.mozilla.org",
        "stackoverflow.com",
        "npmjs.com",
        "pypi.org",
        "docs.python.org",
        "react.dev",
        "tailwindcss.com",
        "cloudflare.com",
        "aws.amazon.com",
        "stripe.com",
        "vercel.com",
        "wikipedia.org",
        "news.ycombinator.com",
        "arxiv.org",
        "huggingface.co",
    ]
    benign_paths = [
        "/",
        "/docs/getting-started",
        "/blog/release-notes",
        "/pricing",
        "/about",
        "/explore/trending",
        "/api/v2/reference",
        "/issues/412",
        "/pulls/89",
        "/packages/onnxruntime-web",
    ]

    for i in range(n_benign_pub):
        dom = random.choice(benign_domains)
        path = random.choice(benign_paths)
        q = f"?q={rand_b64url(8)}" if i % 4 == 0 else ""
        url = f"https://{dom}{path}{q}"
        urls.append(url)
        labels.append(0)
        categories.append("benign_public")

    # 3. Hard-Negative Benign Developer / Private URLs (strictly label = 0)
    for i in range(n_benign_hard_neg):
        kind = i % 4
        if kind == 0:
            # RFC 1918 local dashboards (192.168.x.x, 10.x.x.x, 172.16-31.x.x)
            sub_kind = i % 3
            if sub_kind == 0:
                ip = f"192.168.{random.randint(0, 255)}.{random.randint(1, 254)}"
            elif sub_kind == 1:
                ip = f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
            else:
                ip = f"172.{random.randint(16, 31)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
            port = random.choice([3000, 5173, 8000, 8080, 9090, 8443])
            path = random.choice(["/admin/dashboard", "/login", "/api/v1/health", "/metrics", "/settings"])
            url = f"http://{ip}:{port}{path}"
        elif kind == 1:
            # Localhost / 127.0.0.1 / .local OAuth callbacks with long JWT/PKCE query strings
            host = random.choice(["localhost", "127.0.0.1", "dev-gateway.local", "nas.local"])
            port = random.choice([3000, 4200, 5173, 8080])
            jwt = f"eyJhbGciOiJIUzI1NiJ9.{rand_b64url(36)}.{rand_b64url(24)}"
            url = f"http://{host}:{port}/auth/callback?code={jwt}&state={rand_hex(16)}"
        elif kind == 2:
            # Deep GitHub / SaaS URLs with commit hashes or PR tokens
            org = random.choice(["RohithvijayR", "microsoft", "vercel", "facebook", "google"])
            repo = random.choice(["TANet", "onnxruntime", "next.js", "react", "vite"])
            url = f"https://github.com/{org}/{repo}/commit/{rand_hex(40)}?w=1"
        else:
            # Clean, non-gibberish SaaS / dev preview URLs (no random DGA tokens)
            slug = random.choice(["docs", "portal", "tanet-demo", "staging", "preview"])
            suffix = random.choice(["trycloudflare.com", "ngrok-free.app"])
            url = f"https://{slug}.{suffix}/overview"

        urls.append(url)
        labels.append(0)
        categories.append("benign_hard_neg")

    X = np.vstack([extract_features(u) for u in urls])
    y = np.array(labels, dtype=np.int64)
    cats = np.array(categories)
    return X, y, cats


def main():
    print("Generating 12,000-sample TANet v2 training dataset...")
    X, y, cats = generate_dataset(12000)

    X_train, X_test, y_train, y_test, _, cats_test = train_test_split(
        X, y, cats, test_size=0.2, random_state=RANDOM_SEED, stratify=y
    )

    print("Training calibrated GradientBoostingClassifier...")
    base_clf = GradientBoostingClassifier(
        n_estimators=120,
        max_depth=4,
        learning_rate=0.08,
        subsample=0.9,
        random_state=RANDOM_SEED,
    )
    clf = CalibratedClassifierCV(base_clf, cv=3, method="isotonic")
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    y_prob = clf.predict_proba(X_test)[:, 1]
    acc = accuracy_score(y_test, y_pred)
    auc = roc_auc_score(y_test, y_prob)

    hard_neg_mask = cats_test == "benign_hard_neg"
    hard_neg_fp_rate = float(np.mean(y_pred[hard_neg_mask] == 1)) if np.any(hard_neg_mask) else 0.0

    pub_mask = cats_test == "benign_public"
    pub_fp_rate = float(np.mean(y_pred[pub_mask] == 1)) if np.any(pub_mask) else 0.0

    print(f"Test Accuracy: {acc:.4f} | ROC-AUC: {auc:.4f}")
    print(f"False-Positive Rate (Hard-Negative Private/Dev URLs): {hard_neg_fp_rate:.4%}")
    print(f"False-Positive Rate (Benign Public URLs): {pub_fp_rate:.4%}")
    print(classification_report(y_test, y_pred, target_names=["Benign", "Phishing"]))

    # Export to ONNX with zipmap=False for clean raw probability tensors in WebAssembly
    initial_type = [("float_input", FloatTensorType([None, len(FEATURE_NAMES)]))]
    onnx_model = convert_sklearn(
        clf,
        initial_types=initial_type,
        target_opset=15,
        options={id(clf): {"zipmap": False}},
    )

    repo_root = Path(__file__).resolve().parent.parent
    models_dir = repo_root / "public" / "models"
    models_dir.mkdir(parents=True, exist_ok=True)

    onnx_path = models_dir / "tanet_phishing.onnx"
    with open(onnx_path, "wb") as f:
        f.write(onnx_model.SerializeToString())

    # Verify ONNX Runtime inference matches scikit-learn
    sess = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
    input_name = sess.get_inputs()[0].name
    ort_outputs = sess.run(None, {input_name: X_test[:5]})
    ort_probs = ort_outputs[1][:, 1]
    max_diff = float(np.max(np.abs(ort_probs - y_prob[:5])))
    print(f"ONNX Runtime verification max prob diff: {max_diff:.6f}")

    meta = {
        "model_name": "tanet_phishing_gbdt_calibrated",
        "version": "2.0.0",
        "num_features": len(FEATURE_NAMES),
        "feature_names": FEATURE_NAMES,
        "dataset_size": int(len(y)),
        "test_accuracy": round(float(acc), 6),
        "roc_auc": round(float(auc), 6),
        "hard_negative_fp_rate": round(hard_neg_fp_rate, 6),
        "public_benign_fp_rate": round(pub_fp_rate, 6),
        "onnx_input_name": input_name,
        "onnx_output_names": [o.name for o in sess.get_outputs()],
        "model_size_bytes": os.path.getsize(onnx_path),
    }

    meta_path = models_dir / "model_meta.json"
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)

    print(f"Saved ONNX model to {onnx_path} ({meta['model_size_bytes']} bytes)")
    print(f"Saved metadata to {meta_path}")


if __name__ == "__main__":
    main()
