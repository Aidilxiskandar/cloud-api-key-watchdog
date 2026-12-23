/** Shared helpers for the Worker tests (not a test file itself). */
import { env } from 'cloudflare:test';
import worker from '../src/index.js';

export const API_KEY = 'test-only-dashboard-key';
export const BASE = 'https://watchdog.test';

/**
 * Call the Worker's fetch handler directly.
 * @param {string} path
 * @param {RequestInit & { key?: string | null, json?: unknown }} [opts]
 * @param {object} [envOverride]
 */
export async function call(path, opts = {}, envOverride = env) {
  const { key = API_KEY, json, ...init } = opts;
  const headers = new Headers(init.headers);
  if (key !== null) headers.set('X-API-Key', key);
  if (json !== undefined) headers.set('Content-Type', 'application/json');
  const body = json !== undefined ? JSON.stringify(json) : init.body;
  return worker.fetch(new Request(`${BASE}${path}`, { ...init, headers, body }), envOverride);
}

export function logDetection(record, opts = {}) {
  return call('/api/log', { method: 'POST', json: record, ...opts });
}

/** Empty the local test database table between tests. */
export async function resetTable() {
  await env.DB.prepare('DELETE FROM detections').run();
}

/** A fake secret assembled at runtime so source scanners never see a literal key. */
export const FAKE_SECRET = ['AKIA', 'TESTONLY', 'NOTREAL1'].join('');
