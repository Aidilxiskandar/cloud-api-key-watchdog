// Secret detector: a zero-dependency ES module port of `_scan_text` and its helpers in
// dashboard-server/app.py. Runs in browsers and in Node 24+.
//
// Parity notes (see dashboard/test/detector.test.mjs for the tests that pin these down):
// - Python `str` regexes are Unicode-aware. Every regex here uses the `u` flag so that
//   counted repeats ({8,120}, {16,}, ...) count code points, like Python does.
// - Python `\s` is not JS `\s` (Python adds \x1c-\x1f and \x85, JS adds \uFEFF), so
//   PY_WHITESPACE spells out Python's set explicitly.
// - Python `re.I` treats U+0130 (İ) and U+0131 (ı) as equal to `i`; the JS `iu` flags do
//   not (U+212A Kelvin and U+017F long s already fold correctly with `iu`). PY_I adds them.
// - Python `\b` uses Unicode word characters; JS `\b` is ASCII-only, so it is replaced
//   by lookarounds over [\p{L}\p{N}_] (verified identical to Python's `\w` on all code points).
// - Python `str.isdigit()` also accepts superscripts, circled digits, etc. (Numeric_Type=Digit);
//   PY_DIGIT_EXTRA lists the code points that are digits in Python but not \p{Nd}.
// - `str.splitlines()` boundaries are reproduced by LINE_BREAK.
// - Columns and the 120-char truncation are counted in code points, like Python, so the
//   output is identical even for astral characters (emoji). JS string indexes are UTF-16.
// - `round(x, 2)` is reproduced with round-half-even on the exact binary value, and the
//   entropy sum uses the same compensated summation as CPython >= 3.12 `sum()`.
// - Deliberate differences from the retired Python reference (fixed in both this file
//   and src/extension.ts): the AWS Secret Key pattern accepts a quoted value
//   (`= "wJal..."`), and placeholder values (YOUR_..._HERE, <...>, xxx..., ***...) after
//   `=` or `:` are false positives. expected.json was updated by hand for these.
// - Another deliberate difference: the template-placeholder check uses the ReDoS-safe
//   `\{[A-Za-z_][^{}]*\}` instead of Python's `\{[A-Za-z_][^}]*\}`. They differ only for
//   strings like `{a{}` where an opening brace sits inside the placeholder.

const PY_WHITESPACE = '\\t\\n\\v\\f\\r\\x1c-\\x1f \\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000';
const PY_I = 'i\\u0130\\u0131';
const PY_WORD_CHAR = '\\p{L}\\p{N}_';
const PY_DIGIT_EXTRA = '\\xb2\\xb3\\xb9\\u1369-\\u1371\\u19da\\u2070\\u2074-\\u2079\\u2080-\\u2089'
  + '\\u2460-\\u2468\\u2474-\\u247c\\u2488-\\u2490\\u24ea\\u24f5-\\u24fd\\u24ff\\u2776-\\u277e'
  + '\\u2780-\\u2788\\u278a-\\u2792\\u{10a40}-\\u{10a43}\\u{10e60}-\\u{10e68}\\u{11052}-\\u{1105a}'
  + '\\u{1f100}-\\u{1f10a}';

const LINE_BREAK = /\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]/u;
const MAX_MATCH_LENGTH = 120;
const ROUND_DIGITS_FACTOR = 100;
const PUNCTUATION_RATIO_LIMIT = 0.4;
const HIGH_ENTROPY = 'High Entropy';
const GENERIC_API_KEY = 'Generic API Key';
const DEFAULT_SEVERITY = 'Medium';

export const ENTROPY_THRESHOLD = 4.5;

const re = (source, flags = 'u') => new RegExp(source, flags);

export const SECRET_PATTERNS = Object.freeze([
  ['AWS Access Key', re('(?:AKIA|ASIA|ABIA)[A-Z0-9]{16}')],
  ['AWS Secret Key', re(`aws(?:_)?secret(?:_)?access(?:_)?key[${PY_WHITESPACE}]*[:=][${PY_WHITESPACE}]*['"]?[A-Za-z0-9\\/\\+]{40}`, 'iu')],
  ['Google API Key', re('AIza[0-9A-Za-z\\-_]{35}')],
  ['Google OAuth Client', re('[0-9]+-[0-9A-Za-z_]{32}\\.apps\\.googleusercontent\\.com')],
  ['GitHub Token', re('gh[pousr]_[A-Za-z0-9_]{36,251}')],
  [GENERIC_API_KEY, re(`(?:ap[${PY_I}][_\\-]?key|secret|token|password)[${PY_WHITESPACE}]*[:=][${PY_WHITESPACE}]*['"]?[A-Za-z0-9_\\-\\.\\u0130\\u0131]{16,}['"]?`, 'iu')],
  ['Private Key', re('-----BEGIN (?:RSA|DSA|EC|OPENSSH) PRIVATE KEY-----')],
  ['Slack Token', re('xox[baprs]-[0-9]{12}-[0-9]{12}-[a-zA-Z0-9]{24}')],
  ['Stripe Key', re('(?:sk|pk)_(?:test|live)_[A-Za-z0-9]{24,}')],
].map(([name, pattern]) => Object.freeze({ name, pattern })));

export const SEVERITY = Object.freeze({
  'AWS Access Key': 'High',
  'AWS Secret Key': 'High',
  'GitHub Token': 'High',
  'Private Key': 'High',
  'Stripe Key': 'High',
  'Slack Token': 'High',
  'Google API Key': 'Medium',
  'Google OAuth Client': 'Medium',
  [GENERIC_API_KEY]: 'Low',
  [HIGH_ENTROPY]: 'Entropy',
});

const FALSE_POSITIVES = Object.freeze([
  re('^EXAMPLE_', 'iu'), re('^SAMPLE_', 'iu'),
  re('^TEST_', 'iu'), re('^MOCK_', 'iu'),
  re('^FAKE_', 'iu'), re(`your[^\\n]ap[${PY_I}][^\\n]key`, 'iu'),
  re('<YOUR_'), re('placeholder', 'iu'),
  re('^\\*+$'), re('^x+$', 'iu'),
]);

const TEXT_EXTENSIONS = new Set([
  '.py', '.js', '.ts', '.jsx', '.tsx', '.json', '.yaml', '.yml', '.env',
  '.txt', '.md', '.sh', '.bash', '.rb', '.go', '.java', '.php', '.cs',
  '.cpp', '.c', '.h', '.rs', '.swift', '.kt', '.xml', '.toml', '.ini',
  '.cfg', '.conf', '.properties', '.gradle', '.tf', '.hcl', '.vue',
  '.svelte', '.html', '.css', '.scss', '.less', '.sql', '.r', '.ipynb',
  // Mixed case on purpose: Python compares a lowercased extension, so '.Makefile'
  // never matches there either. Kept for parity.
  '.dockerfile', '.Makefile', '.rake',
]);

const SECRET_FILENAMES = new Set([
  '.env', 'credentials', 'secrets', '.netrc', '.npmrc',
  '.pypirc', 'config', '.aws', 'terraform.tfvars',
]);
const SECRET_NAME_HINTS = ['key', 'secret', 'token', 'cred', 'pass', 'auth', 'api'];

const SAFE_KEYWORDS = [
  'true', 'false', 'null', 'undefined', 'localhost', 'password', 'username',
  'select', 'insert', 'update', 'delete', 'http://', 'https://', 'function',
  'return', 'console.log', 'error', 'warning', 'info',
];

const HAS_WHITESPACE = re(`[${PY_WHITESPACE}]`);
const TEMPLATE_PLACEHOLDER = re('\\{[A-Za-z_][^{}]*\\}'); // ReDoS-safe variant, see header
const STRFTIME_CODE = re('%[YymdHMSfBbAaIpjZz]');
const COLOUR_NAME = re(
  `(?<![${PY_WORD_CHAR}])(?:BOLD|CYAN|RED|GREEN|BLUE|YELLOW|RESET|END|UNDERL[${PY_I}]NE|Colors)(?![${PY_WORD_CHAR}])`,
  'iu',
);
const ALL_ALPHA = re('^\\p{L}+$');
const ALL_DIGIT = re(`^[\\p{Nd}${PY_DIGIT_EXTRA}]+$`);
const PATH_PREFIX = re('^(?:\\.{0,2}\\/|[A-Za-z]:\\\\)');
const NON_ALNUM = re('[^A-Za-z0-9]', 'gu');
const STRING_LITERAL = re('[\'"`]([^\'"` \\t\\r\\n]{8,120})[\'"`]', 'gu');
const HAS_SURROGATE = /[\uD800-\uDFFF]/;

function requireString(value, label) {
  if (typeof value !== 'string') {
    throw new TypeError(`${label} must be a string`);
  }
  return value;
}

const codePointLength = (s) => (HAS_SURROGATE.test(s) ? Array.from(s).length : s.length);

function truncate(text) {
  if (codePointLength(text) <= MAX_MATCH_LENGTH) return text;
  return Array.from(text).slice(0, MAX_MATCH_LENGTH).join('');
}

/** 1-based column in code points (Python `m.start() + 1`). */
function column(line, utf16Index) {
  return codePointLength(line.slice(0, utf16Index)) + 1;
}

/** Python `os.path.splitext` (posix): a leading run of dots never starts an extension. */
function extension(name) {
  const dot = name.lastIndexOf('.');
  if (dot <= 0) return '';
  const hasNonDotBefore = /[^.]/.test(name.slice(0, dot));
  return hasNonDotBefore ? name.slice(dot) : '';
}

export function shouldScan(path) {
  const name = requireString(path, 'path').slice(path.lastIndexOf('/') + 1).toLowerCase();
  if (SECRET_FILENAMES.has(name)) return true;
  const ext = extension(name);
  if (ext === '' && SECRET_NAME_HINTS.some((hint) => name.includes(hint))) return true;
  return TEXT_EXTENSIONS.has(ext);
}

/** CPython >= 3.12 `sum()` over floats: Neumaier compensated summation. */
function compensatedSum(values) {
  let hi = 0;
  let lo = 0;
  for (const x of values) {
    const t = hi + x;
    lo += Math.abs(hi) >= Math.abs(x) ? (hi - t) + x : (x - t) + hi;
    hi = t;
  }
  return lo !== 0 && Number.isFinite(lo) ? hi + lo : hi;
}

/** Python `round(x, 2)`: exact-value rounding, ties to even. */
function roundTwo(x) {
  if (x === 0 || !Number.isFinite(x)) return x;
  const isExactTie = Number.isInteger(x * 8) && !Number.isInteger(x * 4);
  if (!isExactTie) return Number(x.toFixed(2));
  const scaled = x * ROUND_DIGITS_FACTOR;
  const lower = Math.floor(scaled);
  const even = lower % 2 === 0 ? lower : lower + 1;
  return even / ROUND_DIGITS_FACTOR;
}

/** Shannon entropy in bits per code point, rounded to 2 decimals. */
export function entropy(s) {
  if (!s) return 0;
  const counts = new Map();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  const length = codePointLength(s);
  const terms = [...counts.values()].map((v) => (v / length) * Math.log2(v / length));
  return roundTwo(-compensatedSum(terms));
}

/** Filters entropy false positives (mirror of Python `_is_common_string`). */
export function isCommonString(s) {
  requireString(s, 'value');
  const low = s.toLowerCase();
  if (SAFE_KEYWORDS.some((k) => low.includes(k))) return true;
  if (HAS_WHITESPACE.test(s)) return true;
  if (TEMPLATE_PLACEHOLDER.test(s)) return true;
  if (STRFTIME_CODE.test(s)) return true;
  if (COLOUR_NAME.test(s)) return true;
  if (ALL_ALPHA.test(s) || ALL_DIGIT.test(s)) return true;
  if (PATH_PREFIX.test(s)) return true;
  const length = codePointLength(s);
  const punct = (s.match(NON_ALNUM) ?? []).length;
  return length > 0 && punct / length > PUNCTUATION_RATIO_LIMIT;
}

/** Python `str.splitlines()` (no keepends). */
function splitLines(content) {
  if (content === '') return [];
  const lines = content.split(LINE_BREAK);
  const endsWithBreak = lines[lines.length - 1] === '';
  return endsWithBreak ? lines.slice(0, -1) : lines;
}

// Checked against the assigned value only (`name = "<value>"` -> `<value>`).
// Keep FALSE_POSITIVES and PLACEHOLDER_VALUES in sync with isFalsePositive in src/extension.ts.
const PLACEHOLDER_VALUES = Object.freeze([
  re('^your[_-].*[_-]here$', 'iu'), re('^<[^<>]+>$'), re('^x+$', 'iu'), re('^\\*+$'),
]);
const ASSIGNED_VALUE = /[:=]\s*['"`]?(.*?)['"`]?$/u;

function assignedValue(text) {
  const assignment = ASSIGNED_VALUE.exec(text);
  return assignment ? assignment[1] : text;
}

const isFalsePositive = (text) => FALSE_POSITIVES.some((fp) => fp.test(text))
  || PLACEHOLDER_VALUES.some((fp) => fp.test(assignedValue(text)));

function makeFinding(file, line, col, method, text, entropyScore) {
  return {
    file,
    line,
    column: col,
    method,
    matched_text: truncate(text),
    entropy: entropyScore,
    severity: SEVERITY[method] ?? DEFAULT_SEVERITY,
  };
}

function regexFindings(line, ln, file, patterns, seen) {
  const found = [];
  for (const { name, pattern } of patterns) {
    for (const m of line.matchAll(pattern)) {
      const text = m[0];
      if (isFalsePositive(text)) continue;
      const key = JSON.stringify([ln, name, text]);
      if (seen.has(key)) continue;
      seen.add(key);
      found.push(makeFinding(file, ln, column(line, m.index), name, text, entropy(text)));
    }
  }
  return found;
}

function entropyFindings(line, ln, file, seen) {
  const found = [];
  for (const m of line.matchAll(STRING_LITERAL)) {
    const text = m[1];
    if (isCommonString(text)) continue;
    const score = entropy(text);
    if (score < ENTROPY_THRESHOLD) continue;
    const key = JSON.stringify([ln, HIGH_ENTROPY, text]);
    if (seen.has(key)) continue;
    seen.add(key);
    found.push(makeFinding(file, ln, column(line, m.index), HIGH_ENTROPY, text, score));
  }
  return found;
}

/** Drop a Generic API Key finding when a specific finding on its line covers its value. */
function dedupeGeneric(raw) {
  return raw.filter((f, i) => f.method !== GENERIC_API_KEY || !raw.some((g, j) => (
    j !== i
    && g.line === f.line
    && g.method !== GENERIC_API_KEY
    && f.matched_text.includes(g.matched_text)
  )));
}

/** Scan text content; returns findings in the same shape and order as Python `_scan_text`. */
export function scanText(content, filename) {
  requireString(content, 'content');
  requireString(filename, 'filename');
  const patterns = SECRET_PATTERNS.map(({ name, pattern }) => ({
    name,
    pattern: new RegExp(pattern.source, `${pattern.flags}g`),
  }));
  const seen = new Set();
  const raw = splitLines(content).flatMap((line, index) => [
    ...regexFindings(line, index + 1, filename, patterns, seen),
    ...entropyFindings(line, index + 1, filename, seen),
  ]);
  return dedupeGeneric(raw);
}

// ─── Redaction ──────────────────────────────────────────────────────────────
const REDACTED = /^[^…]{0,4}…\[\d+ chars, sha256:[0-9a-f]{8}\]$/u;
const REDACT_PREFIX_LENGTH = 4;
const REDACT_MIN_LENGTH_FOR_PREFIX = 9;
const REDACT_HASH_HEX_LENGTH = 8;

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Redact a secret: `<first 4>…[<len> chars, sha256:<8 hex>]`. Lengths and the prefix are
 * counted in code points; the hash is over the UTF-8 bytes. Values of 8 code points or
 * fewer get no prefix. Already-redacted input is returned unchanged. null/undefined → ''.
 */
export async function redact(value) {
  if (value !== null && value !== undefined && typeof value !== 'string') {
    throw new TypeError('value must be a string');
  }
  const text = value ?? '';
  if (REDACTED.test(text)) return text;
  const chars = Array.from(text);
  const prefix = chars.length >= REDACT_MIN_LENGTH_FOR_PREFIX
    ? chars.slice(0, REDACT_PREFIX_LENGTH).join('')
    : '';
  const hash = (await sha256Hex(text)).slice(0, REDACT_HASH_HEX_LENGTH);
  return `${prefix}…[${chars.length} chars, sha256:${hash}]`;
}
