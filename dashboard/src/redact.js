/**
 * Server-side redaction. The Worker uses the SAME implementation as the browser
 * (public/js/detector.js, dependency-free, crypto.subtle) so formats can never drift:
 *   <first 4 code points>…[<length in code points> chars, sha256:<first 8 hex of SHA-256(UTF-8)>]
 * Values of 8 code points or fewer get no prefix. Idempotent: values matching
 * REDACTED_PATTERN are returned unchanged.
 */
export { redact } from '../public/js/detector.js';

export const REDACTED_PATTERN = /^[^…]{0,4}…\[\d+ chars, sha256:[0-9a-f]{8}\]$/u;
