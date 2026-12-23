/** Response helpers and security headers shared by every Worker response. */

export const SECURITY_HEADERS = Object.freeze({
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
    "connect-src 'self' https://api.github.com https://raw.githubusercontent.com; " +
    "font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
});

/**
 * Return a copy of `response` with the security headers (and optional extras) set.
 * @param {Response} response
 * @param {Record<string, string>} [extra]
 * @returns {Response}
 */
export function withSecurityHeaders(response, extra = {}) {
  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries({ ...SECURITY_HEADERS, ...extra })) {
    headers.set(name, value);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

/**
 * JSON API response with security headers and no caching.
 * @param {unknown} body
 * @param {number} [status]
 * @param {Record<string, string>} [extra]
 * @returns {Response}
 */
export function jsonResponse(body, status = 200, extra = {}) {
  const response = new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
  return withSecurityHeaders(response, { 'Cache-Control': 'no-store', ...extra });
}

/**
 * Generic JSON error. `message` must never contain internal details.
 * @param {number} status
 * @param {string} message
 * @param {Record<string, string>} [extra]
 */
export function errorResponse(status, message, extra = {}) {
  return jsonResponse({ error: message }, status, extra);
}
