// GitHub repository scanning in the browser (unauthenticated public API).
// fetchImpl and the detector functions are injected, so everything here can
// be tested without a browser or network.

export const MAX_REPO_FILES = 150;
export const FETCH_CONCURRENCY = 6;
export const MAX_REMOTE_FILE_BYTES = 1024 * 1024;
export const PRIORITY_KEYWORDS = ['.env', 'secret', 'credential', 'config', 'token', 'key'];

const API_BASE = 'https://api.github.com';
const RAW_BASE = 'https://raw.githubusercontent.com';
const OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const REPO_RE = /^[A-Za-z0-9._-]{1,100}$/;

export class GitHubError extends Error {
  constructor(kind, message) {
    super(message);
    this.name = 'GitHubError';
    this.kind = kind; // 'invalid-url' | 'rate-limit' | 'not-found' | 'http' | 'network' | 'bad-response'
  }
}

/**
 * Parse https://github.com/owner/repo[.git][/anything][?query][#hash].
 * The scheme may be left out. Returns { owner, repo } or throws GitHubError.
 */
export function parseGitHubUrl(input) {
  const text = typeof input === 'string' ? input.trim() : '';
  if (!text || text.length > 2048) throw new GitHubError('invalid-url', 'Enter a GitHub repository URL.');
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `https://${text}`;
  let url;
  try {
    url = new URL(withScheme);
  } catch {
    throw new GitHubError('invalid-url', 'That does not look like a URL.');
  }
  const host = url.hostname.toLowerCase();
  if (url.protocol !== 'https:' || (host !== 'github.com' && host !== 'www.github.com') || url.port) {
    throw new GitHubError('invalid-url', 'Use a https://github.com/owner/repo URL.');
  }
  if (url.username || url.password) throw new GitHubError('invalid-url', 'Remove the credentials from the URL.');
  const [owner = '', rawRepo = ''] = url.pathname.split('/').filter(Boolean);
  const repo = rawRepo.replace(/\.git$/i, '');
  if (!OWNER_RE.test(owner) || !REPO_RE.test(repo) || repo === '.' || repo === '..') {
    throw new GitHubError('invalid-url', 'The URL must include an owner and a repository name.');
  }
  return { owner, repo };
}

/** Encode each path segment but keep the slashes (branch names and file paths). */
export function encodePath(path) {
  return String(path).split('/').map(encodeURIComponent).join('/');
}

export function repoApiUrl({ owner, repo }) {
  return `${API_BASE}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
}

export function treeApiUrl({ owner, repo }, branch) {
  return `${repoApiUrl({ owner, repo })}/git/trees/${encodePath(branch)}?recursive=1`;
}

export function rawFileUrl({ owner, repo }, branch, path) {
  return `${RAW_BASE}/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodePath(branch)}/${encodePath(path)}`;
}

/** True when the path contains one of the priority keywords. */
export function isPriorityPath(path) {
  const lower = String(path).toLowerCase();
  return PRIORITY_KEYWORDS.some((word) => lower.includes(word));
}

/** Stable sort: priority paths first, original order kept inside each group. Returns a new array. */
export function prioritySort(paths) {
  return paths
    .map((path, index) => ({ path, index, priority: isPriorityPath(path) ? 0 : 1 }))
    .sort((a, b) => a.priority - b.priority || a.index - b.index)
    .map((item) => item.path);
}

/**
 * Choose which tree entries to fetch: blobs that shouldScan accepts and are
 * not too large, priority first, capped at `limit`.
 */
export function selectFiles(tree, shouldScan, limit = MAX_REPO_FILES) {
  const entries = Array.isArray(tree) ? tree : [];
  const tooLarge = [];
  const candidates = [];
  entries.forEach((entry) => {
    if (!entry || entry.type !== 'blob' || typeof entry.path !== 'string') return;
    if (!shouldScan(entry.path)) return;
    if (Number(entry.size) > MAX_REMOTE_FILE_BYTES) tooLarge.push(entry.path);
    else candidates.push(entry.path);
  });
  const sorted = prioritySort(candidates);
  return { files: sorted.slice(0, limit), skippedOverCap: Math.max(0, sorted.length - limit), tooLarge };
}

/**
 * Run `worker(item, index)` over items with at most `limit` running at once.
 * Results keep the input order: { ok: true, value } or { ok: false, error }.
 */
export async function runPool(items, limit, worker, onProgress = () => {}) {
  const results = new Array(items.length);
  let next = 0;
  let done = 0;
  async function lane() {
    while (next < items.length) {
      const index = next;
      next += 1;
      try {
        results[index] = { ok: true, value: await worker(items[index], index) };
      } catch (error) {
        results[index] = { ok: false, error };
      }
      done += 1;
      onProgress(done, items.length);
    }
  }
  const lanes = Array.from({ length: Math.min(Math.max(1, limit), items.length) }, lane);
  await Promise.all(lanes);
  return results;
}

/** Format the X-RateLimit-Reset epoch seconds as a local time, or '' if missing. */
export function rateLimitResetText(resetHeader, locale) {
  const seconds = Number(resetHeader);
  if (!Number.isFinite(seconds) || seconds <= 0) return '';
  return new Date(seconds * 1000).toLocaleTimeString(locale, { hour: '2-digit', minute: '2-digit' });
}

/** Map a GitHub API response to a GitHubError, or null when OK. */
export function githubErrorFor(response, what) {
  if (response.ok) return null;
  const headers = response.headers;
  const remaining = headers && headers.get ? headers.get('x-ratelimit-remaining') : null;
  if (response.status === 429 || (response.status === 403 && remaining === '0')) {
    const reset = rateLimitResetText(headers.get('x-ratelimit-reset'));
    const when = reset ? ` Try again after ${reset}.` : ' Try again later.';
    return new GitHubError('rate-limit', `GitHub's limit of 60 unauthenticated requests per hour was reached.${when}`);
  }
  if (response.status === 404) {
    return new GitHubError('not-found', `${what} was not found. Check the URL; only public repositories can be scanned.`);
  }
  if (response.status === 403) return new GitHubError('http', `GitHub refused access to ${what} (HTTP 403).`);
  if (response.status === 409) return new GitHubError('http', 'This repository is empty.');
  return new GitHubError('http', `GitHub answered with HTTP ${response.status} for ${what}.`);
}

async function getJson(fetchImpl, url, what) {
  let response;
  try {
    response = await fetchImpl(url, { headers: { Accept: 'application/vnd.github+json' }, credentials: 'omit' });
  } catch {
    throw new GitHubError('network', 'Could not reach GitHub. Check your connection and try again.');
  }
  const error = githubErrorFor(response, what);
  if (error) throw error;
  try {
    return await response.json();
  } catch {
    throw new GitHubError('bad-response', `GitHub sent an unreadable answer for ${what}.`);
  }
}

async function getText(fetchImpl, url) {
  const response = await fetchImpl(url, { credentials: 'omit' });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.text();
}

/**
 * Scan a public repository.
 * deps: { fetchImpl, shouldScan, scanText, onProgress(done, total, phase) }
 * Returns { owner, repo, branch, findings, scanned, failed, truncated, skippedOverCap, tooLarge }.
 */
export async function scanRepository(input, deps) {
  const { fetchImpl, shouldScan, scanText, onProgress = () => {} } = deps;
  const target = parseGitHubUrl(input);
  onProgress(0, 0, 'Reading repository details');
  const info = await getJson(fetchImpl, repoApiUrl(target), 'The repository');
  const branch = info && typeof info.default_branch === 'string' ? info.default_branch : '';
  if (!branch) throw new GitHubError('bad-response', 'GitHub did not report a default branch.');
  onProgress(0, 0, 'Listing files');
  const tree = await getJson(fetchImpl, treeApiUrl(target, branch), 'The file list');
  const { files, skippedOverCap, tooLarge } = selectFiles(tree && tree.tree, shouldScan);

  const results = await runPool(files, FETCH_CONCURRENCY, async (path) => {
    const text = await getText(fetchImpl, rawFileUrl(target, branch, path));
    return scanText(text, path);
  }, (done, total) => onProgress(done, total, 'Scanning files'));

  const findings = results.flatMap((r) => (r.ok && Array.isArray(r.value) ? r.value : []));
  const failed = files.filter((_, i) => !results[i].ok);
  return {
    ...target, branch, findings,
    scanned: files.length - failed.length, failed,
    truncated: Boolean(tree && tree.truncated), skippedOverCap, tooLarge,
  };
}
