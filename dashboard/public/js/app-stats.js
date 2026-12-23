// Pure helpers that turn API responses into what the dashboard shows.
// No DOM access, so they can be tested with node:test.

export const DAILY_WINDOW_DAYS = 14;
export const TABLE_ROW_LIMIT = 50;
const DAY_MS = 24 * 60 * 60 * 1000;
const DATE_KEY = /^\d{4}-\d{2}-\d{2}$/;

/** Turn a counts object into [{ label, value }] sorted by value desc, then label. */
export function toSortedEntries(counts) {
  if (!counts || typeof counts !== 'object') return [];
  return Object.entries(counts)
    .map(([label, value]) => ({ label: String(label), value: toCount(value) }))
    .filter((entry) => entry.value > 0)
    .sort((a, b) => b.value - a.value || a.label.localeCompare(b.label));
}

function toCount(value) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
}

/** Derive the four stat cards from /api/stats. */
export function deriveStatCards(stats) {
  const safe = stats && typeof stats === 'object' ? stats : {};
  const methods = toSortedEntries(safe.by_method);
  const byStatus = safe.by_status && typeof safe.by_status === 'object' ? safe.by_status : {};
  const blocked = toCount(byStatus.BLOCKED);
  const allowed = toCount(byStatus.BYPASSED);
  const top = methods[0];
  return [
    { id: 'total', label: 'Total detections', value: String(toCount(safe.total)), note: 'saves that contained a secret' },
    { id: 'files', label: 'Unique files', value: String(toCount(safe.unique_files)), note: 'distinct file names' },
    {
      id: 'method',
      label: 'Top method',
      value: top ? top.label : 'None yet',
      note: top ? `${top.value} finding${top.value === 1 ? '' : 's'}` : 'no findings logged',
    },
    {
      id: 'status',
      label: 'Blocked vs allowed',
      value: `${blocked} / ${allowed}`,
      note: 'blocked saves / saves allowed anyway',
    },
  ];
}

function toDateKey(date) {
  return date.toISOString().slice(0, 10);
}

/**
 * Fill a YYYY-MM-DD → count map into a continuous series of `days` days.
 * The window ends on the later of `today` and the newest key in the data.
 */
export function dailySeries(dailyCounts, today = new Date(), days = DAILY_WINDOW_DAYS) {
  const counts = dailyCounts && typeof dailyCounts === 'object' ? dailyCounts : {};
  const keys = Object.keys(counts).filter((key) => DATE_KEY.test(key)).sort();
  const todayKey = toDateKey(today);
  const newest = keys.length && keys[keys.length - 1] > todayKey ? keys[keys.length - 1] : todayKey;
  const end = Date.parse(`${newest}T00:00:00Z`);
  return Array.from({ length: days }, (_, i) => {
    const key = toDateKey(new Date(end - (days - 1 - i) * DAY_MS));
    return { label: key.slice(5), date: key, value: toCount(counts[key]) };
  });
}

/** Short method name: "Regex (AWS Access Key)" → "AWS Access Key", any entropy method → "High Entropy". */
export function shortMethod(method) {
  const text = typeof method === 'string' ? method : '';
  if (/entropy/i.test(text)) return 'High Entropy';
  const match = /^Regex \((.+)\)$/.exec(text);
  return match ? match[1] : text || 'Unknown';
}

/** Summarise a detection record into one table row (values are already redacted by the server). */
export function detectionRow(record) {
  const r = record && typeof record === 'object' ? record : {};
  const findings = Array.isArray(r.findings) ? r.findings : [];
  const methods = findings.length
    ? [...new Set(findings.map((f) => shortMethod(f && f.detectionMethod)))]
    : [shortMethod(r.detection_method)];
  const firstKey = findings.length ? findings[0] && findings[0].matchedText : r.detected_key;
  return {
    id: r.id == null ? '' : String(r.id),
    filename: typeof r.filename === 'string' ? r.filename : '',
    methods,
    status: r.status === 'BYPASSED' ? 'BYPASSED' : r.status === 'BLOCKED' ? 'BLOCKED' : String(r.status || 'Unknown'),
    timestamp: typeof r.timestamp === 'string' ? r.timestamp : '',
    redactedKey: typeof firstKey === 'string' && firstKey ? firstKey : '',
    extraFindings: Math.max(0, findings.length - 1),
  };
}

/** Rows for the recent detections table, newest first (the API already sorts). */
export function detectionRows(records, limit = TABLE_ROW_LIMIT) {
  if (!Array.isArray(records)) return [];
  return records.slice(0, limit).map(detectionRow);
}

/** Human-readable local time for an ISO timestamp; falls back to the raw text. */
export function formatTimestamp(value, locale) {
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return value || '';
  return new Date(ms).toLocaleString(locale, {
    year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit',
  });
}
