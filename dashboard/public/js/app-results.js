// Pure helpers for scanner results: severity summary, filters, JSON report.
// Matched values are never included in the report unredacted.

export const SEVERITY_ORDER = ['High', 'Medium', 'Low', 'Entropy'];
export const ENTROPY_MIN = 4.5;
export const ENTROPY_MAX = 6;
const HIGH_ENTROPY = 'High Entropy';

/** Count findings per severity, always returning every severity key. */
export function summarizeBySeverity(findings) {
  const base = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, 0]));
  return (findings || []).reduce((acc, f) => {
    const key = SEVERITY_ORDER.includes(f.severity) ? f.severity : 'Medium';
    return { ...acc, [key]: acc[key] + 1 };
  }, base);
}

/** Sorted unique method names. */
export function uniqueMethods(findings) {
  return [...new Set((findings || []).map((f) => f.method).filter(Boolean))].sort();
}

/**
 * Filter findings. The entropy slider only applies to High Entropy findings,
 * like the original scanner. Returns a new array.
 * filters: { severity, method, minEntropy, text }
 */
export function filterFindings(findings, filters = {}) {
  const { severity = '', method = '', minEntropy = ENTROPY_MIN, text = '' } = filters;
  const needle = String(text).trim().toLowerCase();
  return (findings || []).filter((f) => {
    if (severity && f.severity !== severity) return false;
    if (method && f.method !== method) return false;
    if (f.method === HIGH_ENTROPY && (Number(f.entropy) || 0) < minEntropy) return false;
    if (needle && !`${f.file} ${f.method}`.toLowerCase().includes(needle)) return false;
    return true;
  });
}

/** Sort by severity, then file, then line. Returns a new array. */
export function sortFindings(findings) {
  const rank = (s) => {
    const i = SEVERITY_ORDER.indexOf(s);
    return i === -1 ? SEVERITY_ORDER.length : i;
  };
  return [...(findings || [])].sort((a, b) => rank(a.severity) - rank(b.severity)
    || String(a.file).localeCompare(String(b.file))
    || (a.line || 0) - (b.line || 0));
}

/**
 * Attach a redacted copy of matched_text to each finding using the detector's
 * async redact(). Returns new objects; the original matched_text stays in
 * memory only for the opt-in local reveal.
 */
export async function withRedacted(findings, redact) {
  return Promise.all((findings || []).map(async (f) => ({ ...f, redacted: await redact(f.matched_text || '') })));
}

/** JSON report containing redacted values only. */
export function buildReport({ source, findings, generatedAt = new Date().toISOString(), notes = [] }) {
  return {
    tool: 'Cloud API Key Watchdog scanner',
    generated_at: generatedAt,
    source,
    values: 'redacted',
    summary: { total: (findings || []).length, by_severity: summarizeBySeverity(findings) },
    notes,
    findings: (findings || []).map((f) => ({
      file: f.file,
      line: f.line,
      column: f.column,
      method: f.method,
      severity: f.severity,
      entropy: Number.isFinite(Number(f.entropy)) ? Number(Number(f.entropy).toFixed(3)) : null,
      redacted_value: f.redacted || '',
    })),
  };
}

/** Safe file name for the report download. */
export function reportFileName(source, date = new Date()) {
  const slug = String(source || 'scan').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60) || 'scan';
  return `watchdog-report-${slug}-${date.toISOString().slice(0, 10)}.json`;
}
