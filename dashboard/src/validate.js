/** Validation of the POST /api/log payload. Returns a new, whitelisted object. */

export const MAX_STRING_LENGTH = 500;
export const MAX_FINDINGS = 500;

const REQUIRED_FIELDS = ['filename', 'status'];
const OPTIONAL_STRING_FIELDS = ['detected_key', 'detection_method', 'timestamp', 'machine_id'];
const FINDING_NUMBER_FIELDS = ['line', 'column', 'entropy', 'entropyScore'];
const FINDING_STRING_FIELDS = ['matchedText', 'detectionMethod', 'severity'];

/** @param {unknown} v @returns {v is Record<string, unknown>} */
function isPlainObject(v) {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** @param {unknown} v */
function isAbsent(v) {
  return v === undefined || v === null;
}

/** @param {unknown} v */
function isFiniteNumber(v) {
  return typeof v === 'number' && Number.isFinite(v);
}

/** @param {string} s */
function cap(s) {
  return s.slice(0, MAX_STRING_LENGTH);
}

/**
 * Validate one finding. Unknown keys are dropped. matchedText is NOT capped here:
 * it is redacted first (redaction needs the full value for length and hash).
 * @returns {{ ok: true, value: object } | { ok: false, error: string }}
 */
function validateFinding(raw, index) {
  if (!isPlainObject(raw)) return { ok: false, error: `findings[${index}] must be an object` };
  const out = {};
  for (const key of FINDING_NUMBER_FIELDS) {
    if (isAbsent(raw[key])) continue;
    if (!isFiniteNumber(raw[key])) return { ok: false, error: `findings[${index}].${key} must be a number` };
    out[key] = raw[key];
  }
  for (const key of FINDING_STRING_FIELDS) {
    if (isAbsent(raw[key])) continue;
    if (typeof raw[key] !== 'string') return { ok: false, error: `findings[${index}].${key} must be a string` };
    out[key] = key === 'matchedText' ? raw[key] : cap(raw[key]);
  }
  return { ok: true, value: out };
}

/** @returns {{ ok: true, value: object[] | null } | { ok: false, error: string }} */
function validateFindings(raw) {
  if (isAbsent(raw)) return { ok: true, value: null };
  if (!Array.isArray(raw)) return { ok: false, error: 'findings must be an array' };
  if (raw.length > MAX_FINDINGS) return { ok: false, error: `Too many findings (max ${MAX_FINDINGS})` };
  const value = [];
  for (let i = 0; i < raw.length; i += 1) {
    const result = validateFinding(raw[i], i);
    if (!result.ok) return result;
    value.push(result.value);
  }
  return { ok: true, value };
}

/** @returns {{ ok: true, value: object } | { ok: false, error: string }} */
function validateScalars(body) {
  const missing = REQUIRED_FIELDS.filter((f) => typeof body[f] !== 'string' || body[f].trim() === '');
  if (missing.length > 0) return { ok: false, error: `Missing required fields: ${missing.join(', ')}` };
  const out = { filename: cap(body.filename), status: cap(body.status) };
  for (const key of OPTIONAL_STRING_FIELDS) {
    if (isAbsent(body[key])) { out[key] = null; continue; }
    if (typeof body[key] !== 'string') return { ok: false, error: `${key} must be a string` };
    // detected_key stays full length until redacted.
    out[key] = key === 'detected_key' ? body[key] : cap(body[key]);
  }
  if (!isAbsent(body.entropy_score) && !isFiniteNumber(body.entropy_score)) {
    return { ok: false, error: 'entropy_score must be a number' };
  }
  out.entropy_score = isAbsent(body.entropy_score) ? null : body.entropy_score;
  return { ok: true, value: out };
}

/**
 * @param {unknown} body parsed JSON
 * @returns {{ ok: true, value: object } | { ok: false, error: string }}
 */
export function validateDetection(body) {
  if (!isPlainObject(body)) return { ok: false, error: 'Body must be a JSON object' };
  const scalars = validateScalars(body);
  if (!scalars.ok) return scalars;
  const findings = validateFindings(body.findings);
  if (!findings.ok) return findings;
  return { ok: true, value: { ...scalars.value, findings: findings.value } };
}
