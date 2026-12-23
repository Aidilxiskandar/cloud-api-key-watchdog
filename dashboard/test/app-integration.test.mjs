// Page helpers wired to the real detector.js (Agent A) and a minimal fake DOM
// for the SVG chart renderer.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { redact, scanText, shouldScan } from '../public/js/detector.js';
import { scanRepository } from '../public/js/app-github.js';
import { buildReport, withRedacted } from '../public/js/app-results.js';
import { renderBarChart } from '../public/js/app-charts.js';

const FAKE_AWS = ['AKIA', 'Z7QW3RTY5UIOP2LK'].join(''); // built at runtime so the repo has no literal key

test('GitHub scan with the real detector finds a key and the report stays redacted', async () => {
  const fetchImpl = async (url) => {
    if (url.endsWith('/repos/o/r')) return { ok: true, status: 200, json: async () => ({ default_branch: 'main' }) };
    if (url.includes('/git/trees/')) {
      return { ok: true, status: 200, json: async () => ({ tree: [{ type: 'blob', path: 'config/settings.py', size: 40 }, { type: 'blob', path: 'logo.png', size: 40 }] }) };
    }
    return { ok: true, status: 200, text: async () => `AWS_ACCESS_KEY_ID = "${FAKE_AWS}"\n` };
  };
  const result = await scanRepository('https://github.com/o/r', { fetchImpl, shouldScan, scanText });
  assert.equal(result.scanned, 1, 'png must be filtered by shouldScan');
  assert.ok(result.findings.some((f) => f.matched_text.includes(FAKE_AWS)));
  const redacted = await withRedacted(result.findings, redact);
  const json = JSON.stringify(buildReport({ source: 'o/r', findings: redacted }));
  assert.ok(!json.includes(FAKE_AWS));
  assert.match(json, /AKIA…\[20 chars, sha256:[0-9a-f]{8}\]/);
});

// --- minimal fake DOM, just enough for renderBarChart ---
class FakeNode {
  constructor(tag) { this.tag = tag; this.attrs = {}; this.children = []; this.textContent = ''; this.className = ''; }
  setAttribute(k, v) { this.attrs[k] = v; }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = nodes; }
  findAll(tag) { return this.children.flatMap((c) => [...(c.tag === tag ? [c] : []), ...c.findAll(tag)]); }
}

test('renderBarChart draws one rect per bar with a title, and an empty state', () => {
  globalThis.document = {
    createElement: (tag) => new FakeNode(tag),
    createElementNS: (_ns, tag) => new FakeNode(tag),
  };
  try {
    const box = new FakeNode('div');
    renderBarChart(box, [{ label: 'AWS Access Key', value: 3 }, { label: '<img src=x onerror=1>', value: 1 }], { title: 'T', rotateLabels: true });
    const rects = box.findAll('rect');
    assert.equal(rects.length, 2);
    assert.equal(rects[1].children[0].textContent, '<img src=x onerror=1>: 1', 'labels are text, not markup');
    assert.match(box.children[0].attrs['aria-label'], /^T: AWS Access Key 3/);
    assert.ok(Object.keys(rects[0].attrs).every((k) => k !== 'style'), 'no style attributes (CSP)');

    renderBarChart(box, [{ label: 'a', value: 0 }], { emptyText: 'Nothing' });
    assert.equal(box.children[0].tag, 'p');
    assert.equal(box.children[0].textContent, 'Nothing');
  } finally {
    delete globalThis.document;
  }
});
