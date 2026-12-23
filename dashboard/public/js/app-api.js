// Dashboard API client. The API key lives only in sessionStorage and is sent
// as the X-API-Key header, never in a URL. No DOM access here.

export const API_KEY_STORAGE = 'watchdog.apiKey';
export const MAX_API_KEY_LENGTH = 512;
const API_KEY_HEADER = 'X-API-Key';

export class ApiError extends Error {
  constructor(kind, message, status = 0) {
    super(message);
    this.name = 'ApiError';
    this.kind = kind; // 'auth' | 'not-configured' | 'http' | 'network' | 'bad-response'
    this.status = status;
  }
}

/** Build a same-origin API path with an optional machine_id query. */
export function buildApiPath(path, machineId) {
  if (!path.startsWith('/api/')) throw new Error('API paths must start with /api/');
  const id = typeof machineId === 'string' ? machineId.trim() : '';
  return id ? `${path}?machine_id=${encodeURIComponent(id)}` : path;
}

/** Read machine_id from a page query string (the extension opens /?machine_id=...). */
export function readMachineId(search) {
  const value = new URLSearchParams(search).get('machine_id');
  if (!value) return '';
  const trimmed = value.trim();
  return trimmed.length > 0 && trimmed.length <= 200 ? trimmed : '';
}

/** Map an HTTP status to an ApiError (or null when the response is OK). */
export function errorForStatus(status) {
  if (status >= 200 && status < 300) return null;
  if (status === 401 || status === 403) {
    return new ApiError('auth', 'The dashboard API key was missing or not accepted.', status);
  }
  if (status === 503) {
    return new ApiError('not-configured', 'Dashboard API key is not configured on the server.', status);
  }
  return new ApiError('http', `The server answered with HTTP ${status}.`, status);
}

/** Check a key typed by the user before storing it. Returns an error message or ''. */
export function validateApiKey(value) {
  const key = typeof value === 'string' ? value.trim() : '';
  if (!key) return 'Enter the dashboard API key.';
  if (key.length > MAX_API_KEY_LENGTH) return 'That key is too long.';
  if (/[^\x21-\x7e]/.test(key)) return 'The key can only contain printable characters without spaces.';
  return '';
}

export function createKeyStore(storage) {
  return {
    get() {
      try { return storage.getItem(API_KEY_STORAGE) || ''; } catch { return ''; }
    },
    set(key) {
      try { storage.setItem(API_KEY_STORAGE, key.trim()); } catch { /* storage blocked: key lives for this call only */ }
    },
    clear() {
      try { storage.removeItem(API_KEY_STORAGE); } catch { /* nothing stored */ }
    },
  };
}

/**
 * Create an API client. fetchImpl and keyStore are injected so the client can
 * be tested without a browser.
 */
export function createApiClient({ fetchImpl, keyStore, machineId = '' }) {
  async function request(path, { method = 'GET', auth = true } = {}) {
    const headers = { Accept: 'application/json' };
    if (auth) {
      const key = keyStore.get();
      if (!key) throw new ApiError('auth', 'Enter the dashboard API key to load data.', 0);
      headers[API_KEY_HEADER] = key;
    }
    let response;
    try {
      response = await fetchImpl(buildApiPath(path, machineId), {
        method, headers, credentials: 'same-origin', cache: 'no-store',
      });
    } catch {
      throw new ApiError('network', 'Could not reach the dashboard server.', 0);
    }
    const error = errorForStatus(response.status);
    if (error) throw error;
    try {
      return await response.json();
    } catch {
      throw new ApiError('bad-response', 'The server sent a response that is not valid JSON.', response.status);
    }
  }

  return {
    health: () => request('/api/health', { auth: false }),
    stats: () => request('/api/stats'),
    detections: () => request('/api/detections'),
    clear: () => request('/api/clear', { method: 'POST' }),
  };
}
