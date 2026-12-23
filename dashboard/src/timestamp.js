/**
 * Lenient ISO-8601 timestamp parsing for stats. Mirrors what pandas.to_datetime
 * accepts for the formats the extension sends ("YYYY-MM-DD HH:MM:SS") and ISO
 * strings; anything else is "unparseable" (pandas NaT) and skipped.
 */

const ISO_PATTERN =
  /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?)?(Z|[+-]\d{2}:?\d{2})?$/;

/** @param {string} offset "Z", "+08:00" or "-0530" @returns {number} minutes east of UTC */
function offsetMinutes(offset) {
  if (!offset || offset === 'Z') return 0;
  const sign = offset[0] === '-' ? -1 : 1;
  const digits = offset.slice(1).replace(':', '');
  return sign * (Number(digits.slice(0, 2)) * 60 + Number(digits.slice(2, 4)));
}

/** True when the components describe a real calendar date and time. */
function isValidParts(y, mo, d, h, mi, s) {
  if (mo < 1 || mo > 12 || h > 23 || mi > 59 || s > 59) return false;
  const probe = new Date(Date.UTC(y, mo - 1, d));
  return probe.getUTCFullYear() === y && probe.getUTCMonth() === mo - 1 && probe.getUTCDate() === d;
}

/**
 * @param {unknown} value
 * @returns {{ ms: number, date: string, display: string } | null}
 *   ms: instant used for ordering; date: YYYY-MM-DD as written (wall-clock date);
 *   display: "YYYY-MM-DD HH:MM:SS" (same as Flask's strftime in /api/stats recent).
 */
export function parseTimestamp(value) {
  if (typeof value !== 'string') return null;
  const m = ISO_PATTERN.exec(value.trim());
  if (!m) return null;
  const [y, mo, d, h, mi, s] = [m[1], m[2], m[3], m[4] ?? '0', m[5] ?? '0', m[6] ?? '0'].map(Number);
  if (!isValidParts(y, mo, d, h, mi, s)) return null;
  const fraction = m[7] ? Number(`0.${m[7]}`) * 1000 : 0;
  const ms = Date.UTC(y, mo - 1, d, h, mi, s) + fraction - offsetMinutes(m[8]) * 60000;
  const pad = (n) => String(n).padStart(2, '0');
  const date = `${m[1]}-${m[2]}-${m[3]}`;
  return { ms, date, display: `${date} ${pad(h)}:${pad(mi)}:${pad(s)}` };
}
