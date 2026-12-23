/** X-API-Key check: constant-time, fails closed when the secret is not set. */
import { errorResponse } from './http.js';

const encoder = new TextEncoder();

/** @param {string} text @returns {Promise<Uint8Array>} */
async function sha256(text) {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(text));
  return new Uint8Array(digest);
}

/**
 * Compare two strings in constant time by hashing both to fixed-length digests
 * and comparing every byte (no early exit, length of input does not leak).
 * @param {string} provided
 * @param {string} expected
 * @returns {Promise<boolean>}
 */
export async function keysMatch(provided, expected) {
  const [a, b] = await Promise.all([sha256(provided), sha256(expected)]);
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * @param {Request} request
 * @param {{ WATCHDOG_API_KEY?: string }} env
 * @returns {Promise<Response | null>} an error response, or null when authorized
 */
export async function requireApiKey(request, env) {
  const expected = typeof env.WATCHDOG_API_KEY === 'string' ? env.WATCHDOG_API_KEY : '';
  if (expected === '') {
    return errorResponse(503, 'Dashboard API key is not configured');
  }
  const provided = request.headers.get('X-API-Key') ?? '';
  if (!(await keysMatch(provided, expected))) {
    return errorResponse(401, 'Unauthorized: invalid or missing X-API-Key');
  }
  return null;
}
