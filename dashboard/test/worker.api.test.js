import { describe, it, expect, beforeEach } from 'vitest';
import { env } from 'cloudflare:test';
import { call, logDetection, resetTable, FAKE_SECRET } from './worker-helpers.js';
import { REDACTED_PATTERN } from '../src/redact.js';

const VALID = { filename: 'src/app.js', status: 'BLOCKED', machine_id: 'm1', timestamp: '2026-12-22 08:00:00' };

beforeEach(resetTable);

describe('authentication', () => {
  it('fails closed with 503 when WATCHDOG_API_KEY is not set', async () => {
    const res = await call('/api/detections', {}, { ...env, WATCHDOG_API_KEY: undefined });
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ error: 'Dashboard API key is not configured' });
  });

  it('treats an empty secret as not configured', async () => {
    const res = await call('/api/stats', { key: '' }, { ...env, WATCHDOG_API_KEY: '' });
    expect(res.status).toBe(503);
  });

  it.each(['/api/detections', '/api/stats'])('rejects a wrong or missing key on GET %s with 401', async (path) => {
    expect((await call(path, { key: 'wrong-key' })).status).toBe(401);
    expect((await call(path, { key: null })).status).toBe(401);
  });

  it.each(['/api/log', '/api/clear'])('rejects a wrong key on POST %s with 401', async (path) => {
    const res = await call(path, { method: 'POST', key: 'wrong-key', json: VALID });
    expect(res.status).toBe(401);
  });

  it('accepts the right key', async () => {
    expect((await logDetection(VALID)).status).toBe(200);
    const res = await call('/api/detections');
    expect(res.status).toBe(200);
    expect(await res.json()).toHaveLength(1);
  });

  it('serves health without a key and without counts', async () => {
    const res = await call('/api/health', { key: null }, { ...env, WATCHDOG_API_KEY: undefined });
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(Object.keys(body).sort()).toEqual(['status', 'timestamp']);
    expect(body.status).toBe('healthy');
  });
});

describe('POST /api/log redaction', () => {
  const withSecret = {
    ...VALID,
    detected_key: FAKE_SECRET,
    detection_method: 'Regex (AWS Access Key)',
    entropy_score: 3.9,
    findings: [{ line: 3, column: 9, matchedText: FAKE_SECRET, detectionMethod: 'Regex (AWS Access Key)', severity: 'High' }],
  };

  it('stores and returns only redacted values', async () => {
    const res = await logDetection(withSecret);
    expect(await res.json()).toEqual({ status: 'success', message: 'Detection logged' });

    const responses = await Promise.all(['/api/detections', '/api/stats'].map((p) => call(p).then((r) => r.text())));
    const { results } = await env.DB.prepare('SELECT * FROM detections').all();
    for (const text of [...responses, JSON.stringify(results)]) {
      expect(text).not.toContain(FAKE_SECRET);
      expect(text).not.toContain(FAKE_SECRET.slice(4));
    }

    const [record] = JSON.parse(responses[0]);
    expect(record.detected_key).toMatch(REDACTED_PATTERN);
    expect(record.detected_key.startsWith('AKIA…[20 chars, sha256:')).toBe(true);
    expect(record.findings[0].matchedText).toBe(record.detected_key);
    expect(record).toMatchObject({ filename: 'src/app.js', status: 'BLOCKED', machine_id: 'm1', entropy_score: 3.9 });
    expect(typeof record.id).toBe('number');
    expect(typeof record.received_at).toBe('string');
  });

  it('keeps already-redacted values as they are', async () => {
    const already = 'AKIA…[20 chars, sha256:1a2b3c4d]';
    await logDetection({ ...VALID, detected_key: already, findings: [{ matchedText: already, detectionMethod: 'x' }] });
    const [record] = await (await call('/api/detections')).json();
    expect(record.detected_key).toBe(already);
    expect(record.findings[0].matchedText).toBe(already);
  });

  it('redacts an emoji-prefixed secret once and keeps it unchanged when re-sent', async () => {
    const secret = ['\u{1F511}', 'ab', 'c-test-only-value'].join('');
    await logDetection({ ...VALID, detected_key: secret, findings: [{ matchedText: secret }] });
    const [first] = await (await call('/api/detections')).json();
    expect(first.detected_key.startsWith('\u{1F511}abc…[20 chars, sha256:')).toBe(true);
    expect(first.detected_key).toMatch(REDACTED_PATTERN);
    expect(JSON.stringify(first)).not.toContain(secret);

    await logDetection({ ...VALID, detected_key: first.detected_key, findings: [{ matchedText: first.detected_key }] });
    const [second] = await (await call('/api/detections')).json();
    expect(second.detected_key).toBe(first.detected_key);
    expect(second.findings[0].matchedText).toBe(first.detected_key);
  });

  it('keeps the "Multiple" sentinel and drops unknown fields', async () => {
    await logDetection({ ...VALID, detected_key: 'Multiple', extra: 'dropped', findings: [{ matchedText: 'abc', other: 1 }] });
    const [record] = await (await call('/api/detections')).json();
    expect(record.detected_key).toBe('Multiple');
    expect(record).not.toHaveProperty('extra');
    expect(record.findings[0]).not.toHaveProperty('other');
    expect(record.findings[0].matchedText).toMatch(REDACTED_PATTERN);
  });

  it('caps long strings at 500 characters', async () => {
    await logDetection({ ...VALID, filename: 'f'.repeat(800), status: 's'.repeat(600) });
    const [record] = await (await call('/api/detections')).json();
    expect(record.filename).toHaveLength(500);
    expect(record.status).toHaveLength(500);
  });
});

describe('POST /api/log validation', () => {
  const post = (body, headers = { 'Content-Type': 'application/json' }) =>
    call('/api/log', { method: 'POST', body, headers });

  it.each([
    [{ status: 'BLOCKED' }, 'Missing required fields: filename'],
    [{ filename: 'a' }, 'Missing required fields: status'],
    [{ filename: '', status: '' }, 'Missing required fields: filename, status'],
    [[1, 2], 'Body must be a JSON object'],
    [{ ...VALID, entropy_score: 'high' }, 'entropy_score must be a number'],
    [{ ...VALID, machine_id: 42 }, 'machine_id must be a string'],
    [{ ...VALID, findings: 'nope' }, 'findings must be an array'],
    [{ ...VALID, findings: [{ line: 'x' }] }, 'findings[0].line must be a number'],
    [{ ...VALID, findings: [{ matchedText: 7 }] }, 'findings[0].matchedText must be a string'],
  ])('rejects %j with 400', async (body, message) => {
    const res = await post(JSON.stringify(body));
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: message });
  });

  it('rejects malformed JSON with 400', async () => {
    const res = await post('{"filename": ');
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: 'Invalid JSON body' });
  });

  it('rejects a non-JSON content type with 415', async () => {
    expect((await post(JSON.stringify(VALID), { 'Content-Type': 'text/plain' })).status).toBe(415);
  });

  it('rejects bodies over 1 MB with 413', async () => {
    const big = JSON.stringify({ ...VALID, detected_key: 'x'.repeat(1024 * 1024) });
    expect((await post(big)).status).toBe(413);
  });

  it('rejects a too-large declared Content-Length with 413', async () => {
    const res = await post(JSON.stringify(VALID), {
      'Content-Type': 'application/json', 'Content-Length': String(2 * 1024 * 1024),
    });
    expect(res.status).toBe(413);
  });

  it('rejects more than 500 findings', async () => {
    const findings = Array.from({ length: 501 }, (_, i) => ({ line: i, matchedText: 'abc' }));
    const res = await post(JSON.stringify({ ...VALID, findings }));
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: 'Too many findings (max 500)' });
  });

  it('accepts exactly 500 findings', async () => {
    const findings = Array.from({ length: 500 }, (_, i) => ({ line: i, matchedText: 'abc' }));
    expect((await post(JSON.stringify({ ...VALID, findings }))).status).toBe(200);
  });
});

describe('routing, headers and errors', () => {
  it('returns 404 JSON for unknown /api paths', async () => {
    for (const path of ['/api', '/api/nope', '/api/scan/github']) {
      const res = await call(path);
      expect(res.status).toBe(404);
      expect(await res.json()).toEqual({ error: 'Not found' });
    }
  });

  it('returns 405 with Allow for the wrong method', async () => {
    const cases = [['/api/log', 'GET', 'POST'], ['/api/health', 'POST', 'GET'], ['/api/clear', 'GET', 'POST'], ['/api/stats', 'DELETE', 'GET']];
    for (const [path, method, allow] of cases) {
      const res = await call(path, { method });
      expect(res.status).toBe(405);
      expect(res.headers.get('Allow')).toBe(allow);
    }
  });

  it('sets security headers and no-store on API responses', async () => {
    for (const res of [await call('/api/health'), await call('/api/nope'), await call('/api/stats', { key: 'bad' })]) {
      expect(res.headers.get('Content-Security-Policy')).toContain("frame-ancestors 'none'");
      expect(res.headers.get('Strict-Transport-Security')).toContain('max-age=');
      expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff');
      expect(res.headers.get('Referrer-Policy')).toBe('no-referrer');
      expect(res.headers.get('X-Frame-Options')).toBe('DENY');
      expect(res.headers.get('Permissions-Policy')).toContain('camera=()');
      expect(res.headers.get('Cache-Control')).toBe('no-store');
      expect(res.headers.get('Access-Control-Allow-Origin')).toBeNull();
    }
  });

  it('sets security headers on static asset responses served through the Worker', async () => {
    const res = await call('/does-not-exist.html', { key: null });
    expect(res.headers.get('X-Frame-Options')).toBe('DENY');
    expect(res.headers.get('Content-Security-Policy')).toContain("script-src 'self'");
  });

  it('hides internal error details', async () => {
    const brokenDb = { prepare() { throw new Error('INTERNAL_DETAIL d1 exploded at /src/db.js:12'); } };
    const res = await call('/api/detections', {}, { ...env, DB: brokenDb });
    expect(res.status).toBe(500);
    const text = await res.text();
    expect(JSON.parse(text)).toEqual({ error: 'Internal server error' });
    expect(text).not.toMatch(/INTERNAL_DETAIL|db\.js|\bat\b/);
  });
});
