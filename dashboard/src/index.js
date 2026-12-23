/**
 * Cloud API Key Watchdog dashboard Worker.
 * /api/* is handled here; everything else is static assets (public/).
 */
import { requireApiKey } from './auth.js';
import { errorResponse, withSecurityHeaders } from './http.js';
import {
  handleHealth, handleLog, handleDetections, handleStats, handleClear,
} from './routes.js';

/** path -> { method, auth, handler } */
const ROUTES = Object.freeze({
  '/api/health': { method: 'GET', auth: false, handler: handleHealth },
  '/api/log': { method: 'POST', auth: true, handler: handleLog },
  '/api/detections': { method: 'GET', auth: true, handler: handleDetections },
  '/api/stats': { method: 'GET', auth: true, handler: handleStats },
  '/api/clear': { method: 'POST', auth: true, handler: handleClear },
});

/** @param {Request} request @param {object} env @param {URL} url */
async function handleApi(request, env, url) {
  const route = ROUTES[url.pathname];
  if (!route) return errorResponse(404, 'Not found');
  if (request.method !== route.method) {
    return errorResponse(405, 'Method not allowed', { Allow: route.method });
  }
  if (route.auth) {
    const denied = await requireApiKey(request, env);
    if (denied) return denied;
  }
  return route.handler(request, env, url);
}

/** @param {string} pathname */
function isApiPath(pathname) {
  return pathname === '/api' || pathname.startsWith('/api/');
}

export default {
  /**
   * @param {Request} request
   * @param {{ DB: D1Database, ASSETS: Fetcher, WATCHDOG_API_KEY?: string }} env
   */
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (isApiPath(url.pathname)) return await handleApi(request, env, url);
      return withSecurityHeaders(await env.ASSETS.fetch(request));
    } catch (err) {
      console.error('Unhandled error', request.method, url.pathname, err);
      return errorResponse(500, 'Internal server error');
    }
  },
};
