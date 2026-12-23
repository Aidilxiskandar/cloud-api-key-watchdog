import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  API_KEY_STORAGE, ApiError, buildApiPath, createApiClient, createKeyStore,
  errorForStatus, readMachineId, validateApiKey,
} from '../public/js/app-api.js';

function memoryStorage() {
  const map = new Map();
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k),
    map,
  };
}

function fakeFetch(status, body) {
  const calls = [];
  const impl = async (url, init) => {
    calls.push({ url, init });
    return { status, json: async () => (body instanceof Error ? Promise.reject(body) : body) };
  };
  return { impl, calls };
}

test('buildApiPath adds an encoded machine_id only when present', () => {
  assert.equal(buildApiPath('/api/stats', ''), '/api/stats');
  assert.equal(buildApiPath('/api/stats', '  '), '/api/stats');
  assert.equal(buildApiPath('/api/stats', 'a b&c=d'), '/api/stats?machine_id=a%20b%26c%3Dd');
  assert.throws(() => buildApiPath('https://evil.example/api', 'x'));
});

test('readMachineId reads and bounds the query value', () => {
  assert.equal(readMachineId('?machine_id=abc123'), 'abc123');
  assert.equal(readMachineId('?other=1'), '');
  assert.equal(readMachineId(`?machine_id=${'x'.repeat(201)}`), '');
});

test('errorForStatus maps auth, not configured and other errors', () => {
  assert.equal(errorForStatus(200), null);
  assert.equal(errorForStatus(401).kind, 'auth');
  assert.equal(errorForStatus(503).kind, 'not-configured');
  assert.match(errorForStatus(503).message, /not configured/);
  assert.equal(errorForStatus(500).kind, 'http');
});

test('validateApiKey rejects empty, long and whitespace keys', () => {
  assert.notEqual(validateApiKey(''), '');
  assert.notEqual(validateApiKey('a b'), '');
  assert.notEqual(validateApiKey('x'.repeat(600)), '');
  assert.equal(validateApiKey('  good-key_123  '), '');
});

test('key store keeps the key in the given storage and clears it', () => {
  const storage = memoryStorage();
  const store = createKeyStore(storage);
  store.set(' secret ');
  assert.equal(storage.map.get(API_KEY_STORAGE), 'secret');
  assert.equal(store.get(), 'secret');
  store.clear();
  assert.equal(store.get(), '');
});

test('client sends the key as X-API-Key header and never in the URL', async () => {
  const storage = memoryStorage();
  const keyStore = createKeyStore(storage);
  keyStore.set('k-123');
  const { impl, calls } = fakeFetch(200, { total: 1 });
  const api = createApiClient({ fetchImpl: impl, keyStore, machineId: 'm1' });
  assert.deepEqual(await api.stats(), { total: 1 });
  assert.equal(calls[0].url, '/api/stats?machine_id=m1');
  assert.equal(calls[0].init.headers['X-API-Key'], 'k-123');
  assert.ok(!calls[0].url.includes('k-123'));
});

test('client posts to /api/clear and does not send the key to /api/health', async () => {
  const keyStore = createKeyStore(memoryStorage());
  keyStore.set('k');
  const { impl, calls } = fakeFetch(200, { status: 'healthy' });
  const api = createApiClient({ fetchImpl: impl, keyStore });
  await api.health();
  await api.clear();
  assert.equal(calls[0].init.headers['X-API-Key'], undefined);
  assert.equal(calls[1].url, '/api/clear');
  assert.equal(calls[1].init.method, 'POST');
});

test('client fails with an auth error before calling fetch when no key is stored', async () => {
  const { impl, calls } = fakeFetch(200, {});
  const api = createApiClient({ fetchImpl: impl, keyStore: createKeyStore(memoryStorage()) });
  await assert.rejects(api.stats(), (e) => e instanceof ApiError && e.kind === 'auth' && e.status === 0);
  assert.equal(calls.length, 0);
});

test('client maps 401, 503, network errors and bad JSON', async () => {
  const keyStore = createKeyStore(memoryStorage());
  keyStore.set('k');
  const run = (fetchImpl) => createApiClient({ fetchImpl, keyStore }).stats();
  await assert.rejects(run(fakeFetch(401, {}).impl), (e) => e.kind === 'auth' && e.status === 401);
  await assert.rejects(run(fakeFetch(503, {}).impl), (e) => e.kind === 'not-configured');
  await assert.rejects(run(async () => { throw new TypeError('offline'); }), (e) => e.kind === 'network');
  await assert.rejects(run(fakeFetch(200, new SyntaxError('bad')).impl), (e) => e.kind === 'bad-response');
});

test('key store survives storage that throws', () => {
  const broken = { getItem() { throw new Error('x'); }, setItem() { throw new Error('x'); }, removeItem() { throw new Error('x'); } };
  const store = createKeyStore(broken);
  assert.equal(store.get(), '');
  assert.doesNotThrow(() => store.set('a'));
  assert.doesNotThrow(() => store.clear());
});
