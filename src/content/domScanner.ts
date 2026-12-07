/**
 * TANet v2 On-Device Content/DOM Phishing Guard
 * Runs 100% locally (zero network calls) on multi-tenant free hosting platforms
 * (*.netlify.app, *.vercel.app, *.github.io, *.pages.dev).
 */

const BRAND_KEYWORDS = [
  'google',
  'microsoft',
  'outlook',
  'office 365',
  'paypal',
  'amazon',
  'apple',
  'icloud',
  'chase',
  'bank of america',
  'wells fargo',
  'citibank',
  'hsbc',
  'hdfc',
  'icici',
  'sbi',
  'netbanking',
  'banking',
  'netflix',
  'coinbase',
  'binance',
  'okta',
  'stripe',
  'dropbox',
  'docusign',
];

const CREDENTIAL_FORM_REGEX =
  /\b(otp|one[- ]time|passcode|pin|cvv|cvc|card[- ]?number|credit[- ]?card|debit[- ]?card|2fa|verification code|security code|password)\b/i;

function findCredentialSignals(): string | null {
  const passwordInputs = document.querySelectorAll('input[type="password"]');
  if (passwordInputs.length > 0) {
    return 'Password input field (<input type="password">) rendered on free hosting domain';
  }

  const otpOrCardInputs = document.querySelectorAll(
    'input[autocomplete="one-time-code"], input[autocomplete="cc-number"], input[autocomplete="cc-csc"]'
  );
  if (otpOrCardInputs.length > 0) {
    return 'OTP / payment card credential input rendered on free hosting domain';
  }

  const inputs = document.querySelectorAll('input, label');
  for (const el of Array.from(inputs)) {
    const text = [
      el.getAttribute('name'),
      el.getAttribute('id'),
      el.getAttribute('placeholder'),
      el.getAttribute('aria-label'),
      el.tagName === 'LABEL' ? el.textContent : '',
    ]
      .filter(Boolean)
      .join(' ');
    if (CREDENTIAL_FORM_REGEX.test(text)) {
      return 'OTP / card / credential collection form detected in DOM';
    }
  }

  return null;
}

function findMismatchedBrand(): string | null {
  const host = window.location.hostname.toLowerCase();
  const candidates: string[] = [document.title || ''];

  document.querySelectorAll('h1, h2, h3').forEach((el) => {
    if (el.textContent) candidates.push(el.textContent);
  });

  document.querySelectorAll('img[alt]').forEach((el) => {
    const alt = el.getAttribute('alt');
    if (alt) candidates.push(alt);
  });

  const combined = candidates.join(' ').toLowerCase();
  for (const brand of BRAND_KEYWORDS) {
    const brandToken = brand.replace(/\s+/g, '');
    if (combined.includes(brand) && !host.includes(brandToken)) {
      return brand;
    }
  }
  return null;
}

let reported = false;

function scanDom(): boolean {
  if (reported) return true;

  const credSignal = findCredentialSignals();
  if (!credSignal) return false;

  const mismatchedBrand = findMismatchedBrand();
  if (!mismatchedBrand) return false;

  reported = true;
  const reason = `DOM Guard: ${credSignal} impersonating "${mismatchedBrand}" on ${window.location.hostname}`;

  try {
    chrome.runtime.sendMessage({
      type: 'DOM_PHISHING_DETECTED',
      url: window.location.href,
      reason,
    });
  } catch {
    // Ignore extension context invalidation
  }
  return true;
}

if (!scanDom()) {
  const observer = new MutationObserver(() => {
    if (scanDom()) {
      observer.disconnect();
    }
  });

  if (document.body) {
    observer.observe(document.body, { childList: true, subtree: true });
    window.setTimeout(() => observer.disconnect(), 8000);
  }
}
