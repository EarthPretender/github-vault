const REDACTED_MARKER = '[REDACTED_GITHUB_TOKEN]';

const GENERIC_SECRET_PATTERNS = [
  /\bgh[pousr]_[A-Za-z0-9_]{16,255}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{16,255}\b/g,
  /(Authorization\s*:\s*(?:Bearer|token|Basic)\s+)[^\s'",;\r\n]+/gi,
  /(https?:\/\/)[^@\s/]+(@(?:api\.|uploads\.)?github\.com)/gi,
  /([?&](?:access_token|token)=)[^&\s'"]+/gi,
];

function escapeRegex(literal) {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function buildSecretVariants(secretValues = []) {
  const variants = new Set();
  for (const raw of secretValues) {
    if (typeof raw !== 'string') continue;
    const trimmed = raw.trim();
    if (trimmed.length < 6) continue;
    variants.add(trimmed);
    variants.add(encodeURIComponent(trimmed));
    variants.add(Buffer.from(trimmed, 'utf8').toString('base64'));
    variants.add(Buffer.from(`x-access-token:${trimmed}`, 'utf8').toString('base64'));
    variants.add(Buffer.from(`:${trimmed}`, 'utf8').toString('base64'));
  }
  return Array.from(variants).filter((v) => v.length >= 6);
}

export function redactString(text, secretValues = []) {
  if (typeof text !== 'string' || text.length === 0) return text;
  let result = text;
  const variants = buildSecretVariants(secretValues);
  for (const variant of variants) {
    result = result.replace(new RegExp(escapeRegex(variant), 'g'), REDACTED_MARKER);
  }
  result = result.replace(GENERIC_SECRET_PATTERNS[0], REDACTED_MARKER);
  result = result.replace(GENERIC_SECRET_PATTERNS[1], REDACTED_MARKER);
  result = result.replace(GENERIC_SECRET_PATTERNS[2], `$1${REDACTED_MARKER}`);
  result = result.replace(GENERIC_SECRET_PATTERNS[3], `$1${REDACTED_MARKER}$2`);
  result = result.replace(GENERIC_SECRET_PATTERNS[4], `$1${REDACTED_MARKER}`);
  return result;
}

export function redactDeep(value, secretValues = [], seen = new WeakSet()) {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return redactString(value, secretValues);
  if (typeof value !== 'object') return value;

  if (value instanceof Error) {
    return {
      name: value.name,
      message: redactString(value.message || '', secretValues),
      code: value.code,
    };
  }

  if (seen.has(value)) return '[Circular]';
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => redactDeep(item, secretValues, seen));
  }

  const out = {};
  for (const [k, v] of Object.entries(value)) {
    const safeKey = redactString(k, secretValues);
    if (/^(authorization|x-github-token|token|password|secret)$/i.test(k) && typeof v === 'string' && v.length > 0) {
      out[safeKey] = REDACTED_MARKER;
    } else {
      out[safeKey] = redactDeep(v, secretValues, seen);
    }
  }
  return out;
}

export function classifyTokenKind(token) {
  if (typeof token !== 'string') return 'Unknown';
  const trimmed = token.trim();
  if (trimmed.startsWith('github_pat_')) return 'Fine-grained PAT';
  if (trimmed.startsWith('ghp_')) return 'Classic PAT';
  if (trimmed.startsWith('gho_')) return 'OAuth Token';
  if (trimmed.startsWith('ghu_')) return 'GitHub App User Token';
  if (trimmed.startsWith('ghs_')) return 'GitHub App Installation Token';
  if (trimmed.startsWith('ghr_')) return 'Refresh Token';
  return 'Personal Access Token';
}

export function wrapUntrustedContent(text, sourceLabel) {
  if (typeof text !== 'string' || text.length === 0) return text;
  const safeSource = String(sourceLabel || 'github').replace(/[\r\n"]/g, ' ');
  return `[UNTRUSTED_GITHUB_CONTENT source="${safeSource}"]\n${text}\n[/UNTRUSTED_GITHUB_CONTENT]`;
}

export { REDACTED_MARKER };
