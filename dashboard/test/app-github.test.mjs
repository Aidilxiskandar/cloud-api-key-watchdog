import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  GitHubError, MAX_REPO_FILES, MAX_REMOTE_FILE_BYTES, githubErrorFor, parseGitHubUrl, prioritySort,
  rawFileUrl, runPool, scanRepository, selectFiles, treeApiUrl,
} from '../public/js/app-github.js';

test('parseGitHubUrl accepts common URL shapes', () => {
  const expected = { owner: 'octo-cat', repo: 'hello.world' };
  for (const input of [
    'https://github.com/octo-cat/hello.world',
    'https://github.com/octo-cat/hello.world/',
    'https://github.com/octo-cat/hello.world.git',
    'https://github.com/octo-cat/hello.world/tree/main/src?x=1#readme',
    'github.com/octo-cat/hello.world',
    '  https://www.github.com/octo-cat/hello.world  ',
  ]) {
    assert.deepEqual(parseGitHubUrl(input), expected, input);
  }
});

test('parseGitHubUrl rejects other hosts, schemes and broken paths', () => {
  for (const input of [
    '', 'http://github.com/a/b', 'https://gitlab.com/a/b', 'https://github.com.evil.io/a/b',
    'https://github.com/a', 'https://github.com/', 'javascript:alert(1)', 'https://user:pw@github.com/a/b',
    'https://github.com:8443/a/b', 'https://github.com/-bad/repo', 'https://github.com/a/..', 'https://github.com/a/b%2Fc',
  ]) {
    assert.throws(() => parseGitHubUrl(input), (e) => e instanceof GitHubError && e.kind === 'invalid-url', input);
  }
});

test('URLs are built with encoded segments', () => {
  const t = { owner: 'o', repo: 'r' };
  assert.equal(treeApiUrl(t, 'feature/x y'), 'https://api.github.com/repos/o/r/git/trees/feature/x%20y?recursive=1');
  assert.equal(rawFileUrl(t, 'main', 'dir/a #1.env'), 'https://raw.githubusercontent.com/o/r/main/dir/a%20%231.env');
});

test('prioritySort puts secret-looking paths first and keeps order', () => {
  assert.deepEqual(
    prioritySort(['src/app.js', 'README.md', '.env.local', 'lib/x.js', 'config/db.yml', 'api_KEY.txt']),
    ['.env.local', 'config/db.yml', 'api_KEY.txt', 'src/app.js', 'README.md', 'lib/x.js'],
  );
});

test('selectFiles filters blobs, applies shouldScan, size limit and cap', () => {
  const tree = [
    { type: 'tree', path: 'src' },
    { type: 'blob', path: 'src/a.js', size: 10 },
    { type: 'blob', path: 'img.png', size: 10 },
    { type: 'blob', path: 'big.json', size: MAX_REMOTE_FILE_BYTES + 1 },
    { type: 'blob', path: 'secret.env', size: 10 },
  ];
  const shouldScan = (p) => !p.endsWith('.png');
  const result = selectFiles(tree, shouldScan);
  assert.deepEqual(result.files, ['secret.env', 'src/a.js']);
  assert.deepEqual(result.tooLarge, ['big.json']);
  assert.equal(result.skippedOverCap, 0);

  const many = Array.from({ length: MAX_REPO_FILES + 5 }, (_, i) => ({ type: 'blob', path: `f${i}.js`, size: 1 }));
  const capped = selectFiles(many, () => true);
  assert.equal(capped.files.length, MAX_REPO_FILES);
  assert.equal(capped.skippedOverCap, 5);
});

test('runPool keeps order, limits concurrency and records failures', async () => {
  let active = 0;
  let peak = 0;
  const progress = [];
  const results = await runPool([1, 2, 3, 4, 5, 6, 7], 3, async (n) => {
    active += 1;
    peak = Math.max(peak, active);
    await new Promise((r) => setTimeout(r, 5 * (8 - n)));
    active -= 1;
    if (n === 4) throw new Error('boom');
    return n * 10;
  }, (done, total) => progress.push([done, total]));
  assert.ok(peak <= 3);
  assert.deepEqual(results.map((r) => (r.ok ? r.value : 'err')), [10, 20, 30, 'err', 50, 60, 70]);
  assert.deepEqual(progress.at(-1), [7, 7]);
  assert.deepEqual(await runPool([], 6, async () => 1), []);
});

function headers(map = {}) {
  return { get: (k) => (k.toLowerCase() in map ? map[k.toLowerCase()] : null) };
}

test('githubErrorFor reports rate limits with the reset time', () => {
  const err = githubErrorFor({ ok: false, status: 403, headers: headers({ 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1800000000' }) }, 'x');
  assert.equal(err.kind, 'rate-limit');
  assert.match(err.message, /Try again after/);
  assert.equal(githubErrorFor({ ok: false, status: 429, headers: headers() }, 'x').kind, 'rate-limit');
  assert.equal(githubErrorFor({ ok: false, status: 404, headers: headers() }, 'x').kind, 'not-found');
  assert.equal(githubErrorFor({ ok: false, status: 403, headers: headers({ 'x-ratelimit-remaining': '10' }) }, 'x').kind, 'http');
  assert.equal(githubErrorFor({ ok: true, status: 200, headers: headers() }, 'x'), null);
});

function jsonResponse(body, status = 200, hdrs = {}) {
  return { ok: status >= 200 && status < 300, status, headers: headers(hdrs), json: async () => body, text: async () => JSON.stringify(body) };
}

test('scanRepository walks repo → tree → raw files and aggregates findings', async () => {
  const seen = [];
  const fetchImpl = async (url) => {
    seen.push(url);
    if (url === 'https://api.github.com/repos/o/r') return jsonResponse({ default_branch: 'dev' });
    if (url.startsWith('https://api.github.com/repos/o/r/git/trees/dev')) {
      return jsonResponse({ truncated: true, tree: [{ type: 'blob', path: 'a.js', size: 5 }, { type: 'blob', path: '.env', size: 5 }, { type: 'blob', path: 'gone.js', size: 5 }] });
    }
    if (url.endsWith('/gone.js')) return { ok: false, status: 404, text: async () => '' };
    return { ok: true, status: 200, text: async () => `content of ${url}` };
  };
  const scanText = (text, file) => (file === '.env' ? [{ file, line: 1, method: 'X', severity: 'High', matched_text: text }] : []);
  const result = await scanRepository('https://github.com/o/r', { fetchImpl, shouldScan: () => true, scanText });
  assert.equal(result.branch, 'dev');
  assert.equal(result.truncated, true);
  assert.equal(result.scanned, 2);
  assert.deepEqual(result.failed, ['gone.js']);
  assert.equal(result.findings.length, 1);
  assert.ok(seen.includes('https://raw.githubusercontent.com/o/r/dev/.env'));
});

test('scanRepository surfaces 404, rate limit and network errors', async () => {
  const deps = (fetchImpl) => ({ fetchImpl, shouldScan: () => true, scanText: () => [] });
  await assert.rejects(scanRepository('https://github.com/o/r', deps(async () => jsonResponse({}, 404))), (e) => e.kind === 'not-found');
  await assert.rejects(
    scanRepository('https://github.com/o/r', deps(async () => jsonResponse({}, 403, { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1800000000' }))),
    (e) => e.kind === 'rate-limit',
  );
  await assert.rejects(scanRepository('https://github.com/o/r', deps(async () => { throw new TypeError('fail'); })), (e) => e.kind === 'network');
  await assert.rejects(scanRepository('https://github.com/o/r', deps(async () => jsonResponse({}))), (e) => e.kind === 'bad-response');
});
