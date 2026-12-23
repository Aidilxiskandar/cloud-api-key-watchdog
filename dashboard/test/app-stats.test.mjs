import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  dailySeries, deriveStatCards, detectionRow, detectionRows, formatTimestamp, shortMethod, toSortedEntries,
} from '../public/js/app-stats.js';
import { axisTicks, layoutBars, niceMax, truncateLabel } from '../public/js/app-charts.js';

test('toSortedEntries sorts by count then label and drops zero/invalid', () => {
  assert.deepEqual(toSortedEntries({ b: 2, a: 2, c: 5, z: 0, bad: 'x' }), [
    { label: 'c', value: 5 }, { label: 'a', value: 2 }, { label: 'b', value: 2 },
  ]);
  assert.deepEqual(toSortedEntries(null), []);
});

test('deriveStatCards builds total, files, top method and blocked/allowed', () => {
  const cards = deriveStatCards({
    total: 7, unique_files: 3, by_method: { 'High Entropy': 2, 'AWS Access Key': 5 },
    by_status: { BLOCKED: 6, BYPASSED: 1 },
  });
  const byId = Object.fromEntries(cards.map((c) => [c.id, c]));
  assert.equal(byId.total.value, '7');
  assert.equal(byId.files.value, '3');
  assert.equal(byId.method.value, 'AWS Access Key');
  assert.equal(byId.method.note, '5 findings');
  assert.equal(byId.status.value, '6 / 1');
});

test('deriveStatCards handles an empty or malformed response', () => {
  const cards = deriveStatCards(undefined);
  assert.equal(cards.length, 4);
  assert.equal(cards.find((c) => c.id === 'method').value, 'None yet');
  assert.equal(cards.find((c) => c.id === 'status').value, '0 / 0');
});

test('dailySeries fills missing days with zero and ends today', () => {
  const series = dailySeries({ '2026-12-20': 3, '2026-12-23': 1, junk: 9 }, new Date('2026-12-23T10:00:00Z'), 5);
  assert.deepEqual(series.map((d) => [d.date, d.value]), [
    ['2026-12-19', 0], ['2026-12-20', 3], ['2026-12-21', 0], ['2026-12-22', 0], ['2026-12-23', 1],
  ]);
  assert.equal(series[0].label, '12-19');
});

test('dailySeries extends to a future-dated newest key', () => {
  const series = dailySeries({ '2027-01-02': 4 }, new Date('2026-12-31T00:00:00Z'), 3);
  assert.deepEqual(series.map((d) => d.date), ['2026-12-31', '2027-01-01', '2027-01-02']);
});

test('shortMethod normalises regex and entropy names', () => {
  assert.equal(shortMethod('Regex (AWS Access Key)'), 'AWS Access Key');
  assert.equal(shortMethod('High Entropy Detection'), 'High Entropy');
  assert.equal(shortMethod(undefined), 'Unknown');
});

test('detectionRow uses findings when present, else detected_key', () => {
  const withFindings = detectionRow({
    id: 4, filename: 'a.env', status: 'BYPASSED', timestamp: '2026-12-23T01:00:00Z',
    findings: [
      { detectionMethod: 'Regex (GitHub Token)', matchedText: 'ghp_…[40 chars, sha256:12345678]' },
      { detectionMethod: 'High Entropy Detection', matchedText: 'abcd…[30 chars, sha256:abcdef01]' },
    ],
  });
  assert.deepEqual(withFindings.methods, ['GitHub Token', 'High Entropy']);
  assert.equal(withFindings.redactedKey, 'ghp_…[40 chars, sha256:12345678]');
  assert.equal(withFindings.extraFindings, 1);
  assert.equal(withFindings.status, 'BYPASSED');

  const plain = detectionRow({ filename: 'b.js', status: 'BLOCKED', detection_method: 'Regex (Stripe Key)', detected_key: 'sk_l…[32 chars, sha256:00000000]' });
  assert.deepEqual(plain.methods, ['Stripe Key']);
  assert.equal(plain.redactedKey, 'sk_l…[32 chars, sha256:00000000]');
  assert.equal(plain.extraFindings, 0);
});

test('detectionRows caps the rows and tolerates bad input', () => {
  assert.equal(detectionRows(Array.from({ length: 80 }, () => ({})), 50).length, 50);
  assert.deepEqual(detectionRows(null), []);
});

test('formatTimestamp falls back to the raw text for invalid dates', () => {
  assert.equal(formatTimestamp('not a date'), 'not a date');
  assert.notEqual(formatTimestamp('2026-12-23T01:00:00Z'), '2026-12-23T01:00:00Z');
});

test('niceMax rounds up to 1/2/5 steps and never goes below 1', () => {
  assert.equal(niceMax(0), 1);
  assert.equal(niceMax(1), 1);
  assert.equal(niceMax(3), 5);
  assert.equal(niceMax(7), 10);
  assert.equal(niceMax(12), 20);
  assert.equal(niceMax(450), 500);
});

test('axisTicks are integers from 0 to the nice max', () => {
  assert.deepEqual(axisTicks(3), [0, 2, 4, 5]);
  assert.deepEqual(axisTicks(20), [0, 5, 10, 15, 20]);
  assert.deepEqual(axisTicks(0), [0, 1]);
});

test('layoutBars scales heights to the nice max and fits the width', () => {
  const bars = layoutBars([{ label: 'a', value: 5 }, { label: 'b', value: 10 }], { width: 200, height: 100, gap: 0.5 });
  assert.equal(bars.length, 2);
  assert.equal(bars[1].height, 100);
  assert.equal(bars[0].height, 50);
  assert.equal(bars[0].y, 50);
  assert.equal(bars[0].width, 50);
  assert.equal(bars[0].x, 25);
  assert.ok(bars[1].x + bars[1].width <= 200);
  assert.deepEqual(layoutBars([], { width: 10, height: 10 }), []);
});

test('truncateLabel shortens long labels', () => {
  assert.equal(truncateLabel('short'), 'short');
  assert.equal(truncateLabel('Google OAuth Client', 10), 'Google OA…');
});
