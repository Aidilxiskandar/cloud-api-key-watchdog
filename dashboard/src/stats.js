/** /api/stats aggregation, same semantics as the Flask get_stats(). */
import { parseTimestamp } from './timestamp.js';

const RECENT_LIMIT = 10;

/** Map a finding's detectionMethod to its stats bucket. */
export function methodBucket(method) {
  if (typeof method !== 'string') return 'Unknown';
  if (method.includes('Entropy')) return 'High Entropy';
  if (method.startsWith('Regex (') && method.endsWith(')')) return method.slice(7, -1);
  return method;
}

/**
 * Count occurrences of each key. The Map is local to this call, so the
 * result is a fresh object and no caller-visible state is mutated.
 * @param {Iterable<string>} keys
 * @returns {Record<string, number>}
 */
function tally(keys) {
  const counts = new Map();
  for (const key of keys) counts.set(key, (counts.get(key) ?? 0) + 1);
  return Object.fromEntries(counts);
}

/** @param {object} r */
function methodKeys(r) {
  const findings = Array.isArray(r.findings) ? r.findings : [];
  if (findings.length === 0) {
    return [typeof r.detection_method === 'string' ? r.detection_method : 'Unknown'];
  }
  return findings.map((f) => methodBucket(f.detectionMethod));
}

/**
 * Newest by timestamp first; unparseable timestamps last (insertion order),
 * ties keep insertion order. Timestamps are reformatted like Flask ('' when unparseable).
 */
function recentRecords(entries) {
  const sorted = [...entries].sort((a, b) => {
    if (a.ts && b.ts) return b.ts.ms - a.ts.ms || a.index - b.index;
    if (a.ts) return -1;
    if (b.ts) return 1;
    return a.index - b.index;
  });
  return sorted.slice(0, RECENT_LIMIT).map(({ record, ts }) => ({
    ...record,
    timestamp: ts ? ts.display : '',
  }));
}

/**
 * @param {object[]} records in insertion order (oldest first)
 * @returns {{ total: number, by_method: object, by_status: object, daily_counts: object,
 *   unique_files: number, recent: object[] }}
 */
export function computeStats(records) {
  const entries = records.map((record, index) => ({ record, index, ts: parseTimestamp(record.timestamp) }));
  const dailyCounts = tally(entries.filter((e) => e.ts).map((e) => e.ts.date));
  const files = new Set(records.map((r) => r.filename).filter((f) => typeof f === 'string'));
  return {
    total: records.length,
    by_method: tally(records.flatMap(methodKeys)),
    by_status: tally(records.map((r) => r.status).filter((v) => typeof v === 'string')),
    daily_counts: dailyCounts,
    unique_files: files.size,
    recent: recentRecords(entries),
  };
}
