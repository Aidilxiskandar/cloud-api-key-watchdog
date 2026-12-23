import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildReport, filterFindings, reportFileName, sortFindings, summarizeBySeverity, uniqueMethods, withRedacted,
} from '../public/js/app-results.js';
import { MAX_TEXT_FILE_BYTES, checkSelection, collectEntries, formatBytes, isZipName } from '../public/js/app-upload.js';

const FINDINGS = [
  { file: 'b.js', line: 3, column: 1, method: 'High Entropy', severity: 'Entropy', entropy: 4.6, matched_text: 'entropyvalue1' },
  { file: 'a.env', line: 9, column: 1, method: 'AWS Access Key', severity: 'High', entropy: 3.9, matched_text: 'AKIAREALKEY' },
  { file: 'a.env', line: 2, column: 1, method: 'Generic API Key', severity: 'Low', entropy: 4.1, matched_text: 'api_key=xxxxx' },
  { file: 'c.py', line: 1, column: 1, method: 'High Entropy', severity: 'Entropy', entropy: 5.5, matched_text: 'entropyvalue2' },
];

test('summarizeBySeverity always returns every severity', () => {
  assert.deepEqual(summarizeBySeverity(FINDINGS), { High: 1, Medium: 0, Low: 1, Entropy: 2 });
  assert.deepEqual(summarizeBySeverity([]), { High: 0, Medium: 0, Low: 0, Entropy: 0 });
});

test('uniqueMethods is sorted and unique', () => {
  assert.deepEqual(uniqueMethods(FINDINGS), ['AWS Access Key', 'Generic API Key', 'High Entropy']);
});

test('entropy slider only filters High Entropy findings', () => {
  const out = filterFindings(FINDINGS, { minEntropy: 5 });
  assert.deepEqual(out.map((f) => f.matched_text), ['AKIAREALKEY', 'api_key=xxxxx', 'entropyvalue2']);
});

test('severity, method and text filters combine', () => {
  assert.equal(filterFindings(FINDINGS, { severity: 'High' }).length, 1);
  assert.equal(filterFindings(FINDINGS, { method: 'High Entropy' }).length, 2);
  assert.equal(filterFindings(FINDINGS, { text: 'A.ENV' }).length, 2);
  assert.equal(filterFindings(FINDINGS, { text: 'AKIA' }).length, 0, 'text filter must not search secret values');
});

test('sortFindings orders by severity, file, line without mutating', () => {
  const copy = [...FINDINGS];
  const sorted = sortFindings(FINDINGS);
  assert.deepEqual(sorted.map((f) => `${f.severity}:${f.file}:${f.line}`), ['High:a.env:9', 'Low:a.env:2', 'Entropy:b.js:3', 'Entropy:c.py:1']);
  assert.deepEqual(FINDINGS, copy);
});

test('withRedacted adds redacted values and keeps originals untouched', async () => {
  const out = await withRedacted(FINDINGS, async (v) => `R(${v.length})`);
  assert.equal(out[1].redacted, 'R(11)');
  assert.equal(FINDINGS[1].redacted, undefined);
});

test('buildReport contains redacted values only', async () => {
  const redacted = await withRedacted(FINDINGS, async (v) => `${v.slice(0, 4)}…[${v.length} chars, sha256:00000000]`);
  const report = buildReport({ source: 'o/r', findings: redacted, generatedAt: '2026-12-23T00:00:00Z' });
  const json = JSON.stringify(report);
  for (const f of FINDINGS) assert.ok(!json.includes(f.matched_text), `leaked ${f.matched_text}`);
  assert.equal(report.summary.total, 4);
  assert.equal(report.findings[0].redacted_value, 'entr…[13 chars, sha256:00000000]');
  assert.equal(report.values, 'redacted');
});

test('reportFileName is a safe slug', () => {
  assert.equal(reportFileName('Owner/Repo <x>', new Date('2026-12-23T00:00:00Z')), 'watchdog-report-owner-repo-x-2026-12-23.json');
  assert.equal(reportFileName('', new Date('2026-12-23T00:00:00Z')), 'watchdog-report-scan-2026-12-23.json');
});

test('upload helpers: zip detection, sizes, selection checks', () => {
  assert.ok(isZipName('A.ZIP'));
  assert.ok(!isZipName('zip.txt'));
  assert.equal(formatBytes(2048), '2 KB');
  assert.equal(formatBytes(3 * 1024 * 1024), '3.0 MB');
  assert.equal(checkSelection([]).ok, false);
  assert.equal(checkSelection([{ name: 'a.zip', size: 60 * 1024 * 1024 }]).ok, false);
  assert.equal(checkSelection(Array.from({ length: 2001 }, () => ({ name: 'a', size: 1 }))).ok, false);
  assert.equal(checkSelection([{ name: 'a.js', size: 10 }]).ok, true);
});

function fakeFile(name, text, size = text.length) {
  return { name, size, text: async () => text, arrayBuffer: async () => new ArrayBuffer(8) };
}

test('collectEntries reads text files, expands zips and reports skips', async () => {
  let zipOptions;
  const readZip = async (_buf, options) => {
    zipOptions = options;
    return [{ name: 'inner/.env', text: 'A=1' }, { name: 'logo.png', text: 'x' }];
  };
  const shouldScan = (p) => !p.endsWith('.png');
  const { entries, skipped } = await collectEntries([
    fakeFile('app.js', 'const a = 1;'),
    fakeFile('pic.png', 'x'),
    fakeFile('huge.js', '', MAX_TEXT_FILE_BYTES + 1),
    fakeFile('repo.zip', ''),
  ], { readZip, shouldScan });
  assert.deepEqual(entries, [{ name: 'app.js', text: 'const a = 1;' }, { name: 'repo.zip/inner/.env', text: 'A=1' }]);
  assert.deepEqual(skipped.map((s) => s.name), ['pic.png', 'huge.js', 'repo.zip/logo.png']);
  assert.equal(zipOptions.filter, shouldScan, 'shouldScan is passed to readZip so skipped entries are never inflated');
});

test('collectEntries reports a broken zip instead of throwing', async () => {
  const readZip = async () => { throw new Error('zip bomb guard'); };
  const { entries, skipped } = await collectEntries([fakeFile('x.zip', '')], { readZip, shouldScan: () => true });
  assert.equal(entries.length, 0);
  assert.match(skipped[0].reason, /zip bomb guard/);
});
