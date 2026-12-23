/** Applies server-side redaction to a validated detection (returns a new object). */
import { redact } from './redact.js';
import { MAX_STRING_LENGTH } from './validate.js';

// The extension sends this sentinel when a file has several findings; it is not a secret.
const MULTIPLE_SENTINEL = 'Multiple';

/** Empty/absent values hold no secret and are stored as is. @param {string | null} value */
async function redactCapped(value) {
  if (value === null || value === undefined || value === '') return value ?? null;
  return (await redact(value)).slice(0, MAX_STRING_LENGTH);
}

/**
 * @param {object} detection output of validateDetection
 * @returns {Promise<object>}
 */
export async function redactDetection(detection) {
  const detectedKey = detection.detected_key === MULTIPLE_SENTINEL
    ? MULTIPLE_SENTINEL
    : await redactCapped(detection.detected_key);
  const findings = detection.findings === null
    ? null
    : await Promise.all(detection.findings.map(async (f) => (
      f.matchedText === undefined ? { ...f } : { ...f, matchedText: await redactCapped(f.matchedText) }
    )));
  return { ...detection, detected_key: detectedKey, findings };
}
