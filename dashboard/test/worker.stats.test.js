import { describe, it, expect, beforeEach } from 'vitest';
import { env } from 'cloudflare:test';
import { call, logDetection, resetTable } from './worker-helpers.js';
import input from './fixtures/worker/stats-input.json';
// Produced by running the ORIGINAL Flask get_stats (dashboard-server/app.py) over stats-input.json.
import expected from './fixtures/worker/stats-expected.json';

async function seed() {
  for (const record of input) {
    const res = await logDetection(record);
    expect(res.status).toBe(200);
  }
}

/** Keep only the fields the Flask fixture recorded for `recent`. */
function comparable(stats) {
  const { truncated, ...rest } = stats;
  expect(truncated).toBe(false);
  return {
    ...rest,
    recent: rest.recent.map(({ filename, status, timestamp }) => ({ filename, status, timestamp })),
  };
}

beforeEach(async () => {
  await resetTable();
  await seed();
});

describe('GET /api/stats parity with Flask', () => {
  it.each([
    ['all', ''],
    ['machine-one', '?machine_id=machine-one'],
    ['machine-two', '?machine_id=machine-two'],
  ])('matches Flask output for %s', async (label, query) => {
    const res = await call(`/api/stats${query}`);
    expect(res.status).toBe(200);
    expect(comparable(await res.json())).toEqual(expected[label]);
  });

  it('returns empty stats (with an empty recent list) when there is no data', async () => {
    await resetTable();
    const body = await (await call('/api/stats')).json();
    expect(body).toEqual({
      total: 0, by_method: {}, by_status: {}, daily_counts: {}, unique_files: 0, recent: [], truncated: false,
    });
  });
});

describe('machine_id filtering', () => {
  it('filters /api/detections and returns newest first', async () => {
    const all = await (await call('/api/detections')).json();
    expect(all).toHaveLength(input.length);
    expect(all.map((r) => r.id)).toEqual([...all.map((r) => r.id)].sort((a, b) => b - a));

    const one = await (await call('/api/detections?machine_id=machine-one')).json();
    expect(one).toHaveLength(input.filter((r) => r.machine_id === 'machine-one').length);
    expect(one.every((r) => r.machine_id === 'machine-one')).toBe(true);
  });

  it('clears only the given machine_id', async () => {
    const res = await call('/api/clear?machine_id=machine-one', { method: 'POST' });
    expect(await res.json()).toEqual({ status: 'cleared' });
    const left = await (await call('/api/detections')).json();
    expect(left.length).toBe(input.filter((r) => r.machine_id === 'machine-two').length);
    expect(left.every((r) => r.machine_id === 'machine-two')).toBe(true);
  });

  it('clears everything without machine_id', async () => {
    await call('/api/clear', { method: 'POST' });
    const { results } = await env.DB.prepare('SELECT COUNT(*) AS n FROM detections').all();
    expect(results[0].n).toBe(0);
  });
});
