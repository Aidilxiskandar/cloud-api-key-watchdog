import { createHash } from 'crypto';

// Secrets must never leave the editor in clear text (see dashboard/CONTRACT.md).
// Only a short prefix, the length and a SHA-256 fingerprint are sent, so the
// dashboard can group repeats of the same secret without ever holding it.
const PREFIX_CHARS = 4;
const SHORT_VALUE_CHARS = 8; // values this short show no prefix at all
const FINGERPRINT_HEX = 8;
const REDACTED = /^[^…]{0,4}…\[\d+ chars, sha256:[0-9a-f]{8}\]$/u;

export function redactSecret(value: string): string {
    if (REDACTED.test(value)) { return value; }
    // Count code points, not UTF-16 units, so this matches dashboard/public/js/detector.js.
    const chars = Array.from(value);
    const fingerprint = createHash('sha256').update(value, 'utf8').digest('hex').slice(0, FINGERPRINT_HEX);
    const prefix = chars.length > SHORT_VALUE_CHARS ? chars.slice(0, PREFIX_CHARS).join('') : '';
    return `${prefix}…[${chars.length} chars, sha256:${fingerprint}]`;
}
