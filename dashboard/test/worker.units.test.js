import { describe, it, expect } from 'vitest';
import { redact, REDACTED_PATTERN } from '../src/redact.js';
import { parseTimestamp } from '../src/timestamp.js';
import { methodBucket } from '../src/stats.js';
import { keysMatch } from '../src/auth.js';

describe('redact', () => {
  it('uses the contract format with the SHA-256 prefix of the full value', async () => {
    // sha256("abcdefghi") = 19cc02f2..., sha256("abc") = ba7816bf...
    expect(await redact('abcdefghi')).toBe('abcd…[9 chars, sha256:19cc02f2]');
    expect(await redact('abc')).toBe('…[3 chars, sha256:ba7816bf]');
  });

  it('counts code points and is stable for a secret with an emoji in its first 4 characters', async () => {
    const secret = ['ab', '\u{1F511}', 'c-test-only-value'].join('');
    const once = await redact(secret);
    expect(once.startsWith('ab\u{1F511}c…[20 chars, sha256:')).toBe(true);
    expect(once).toMatch(REDACTED_PATTERN);
    expect(await redact(once)).toBe(once);
  });

  it('is idempotent', async () => {
    const once = await redact('some-long-secret-value');
    expect(once).toMatch(REDACTED_PATTERN);
    expect(await redact(once)).toBe(once);
  });

});

describe('parseTimestamp', () => {
  it.each([
    ['2026-12-20 10:00:00', '2026-12-20', '2026-12-20 10:00:00'],
    ['2026-12-20T10:00:00.123Z', '2026-12-20', '2026-12-20 10:00:00'],
    ['2026-12-20T23:30:00+08:00', '2026-12-20', '2026-12-20 23:30:00'],
    ['2026-12-20', '2026-12-20', '2026-12-20 00:00:00'],
  ])('parses %s', (value, date, display) => {
    expect(parseTimestamp(value)).toMatchObject({ date, display });
  });

  it.each(['', 'not-a-date', '2026-13-45 00:00:00', '2026-02-30 00:00:00', '2026-12-20 25:00:00', null, 42])(
    'rejects %j',
    (value) => expect(parseTimestamp(value)).toBeNull(),
  );

  it('orders by instant including offsets', () => {
    expect(parseTimestamp('2026-12-20T10:00:00+08:00').ms).toBeLessThan(parseTimestamp('2026-12-20T03:00:00Z').ms);
  });
});

describe('methodBucket', () => {
  it.each([
    ['Regex (AWS Access Key)', 'AWS Access Key'],
    ['High Entropy Detection', 'High Entropy'],
    ['Entropy (Shannon)', 'High Entropy'],
    ['Custom', 'Custom'],
    [undefined, 'Unknown'],
  ])('%s -> %s', (method, bucket) => expect(methodBucket(method)).toBe(bucket));
});

describe('keysMatch', () => {
  it('matches equal keys only', async () => {
    expect(await keysMatch('same', 'same')).toBe(true);
    expect(await keysMatch('same', 'Same')).toBe(false);
    expect(await keysMatch('', 'x')).toBe(false);
  });
});
