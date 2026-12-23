// Parity + unit tests for dashboard/public/js/detector.js.
// Expected output comes from the ORIGINAL Python detector (dashboard-server/app.py) via
// test/fixtures/detector/generate_expected.py. Run: node --test dashboard/test/
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import {
  SECRET_PATTERNS, SEVERITY, ENTROPY_THRESHOLD,
  shouldScan, entropy, isCommonString, scanText, redact,
} from '../public/js/detector.js';

const FIXTURES = fileURLToPath(new URL('./fixtures/detector/', import.meta.url));
// Fixtures are stored defanged so GitHub push protection does not flag the fake
// Slack/Stripe tokens; remove the marker in memory (see generate_expected.py).
const refang = (text) => text.replaceAll('%DEFANG%', '');
const expected = JSON.parse(refang(readFileSync(`${FIXTURES}expected.json`, 'utf8')));
const readCorpus = (name) => refang(readFileSync(`${FIXTURES}corpus/${name}`, 'utf8'));
const REDOS_INPUT_LENGTH = 100_000;
const REDOS_BUDGET_MS = 50;

describe('parity with Python _scan_text on the corpus', () => {
  for (const [name, want] of Object.entries(expected.corpus)) {
    test(`corpus/${name}`, () => {
      assert.deepStrictEqual(scanText(readCorpus(name), name), want);
    });
  }

  test('corpus covers every secret pattern and the Generic API Key dedupe', () => {
    const methods = new Set(Object.values(expected.corpus).flat().map((f) => f.method));
    for (const { name } of SECRET_PATTERNS) assert.ok(methods.has(name), `missing ${name}`);
    assert.ok(methods.has('High Entropy'));
    const dedupeFile = expected.corpus['dedupe.py'];
    const genericLines = dedupeFile.filter((f) => f.method === 'Generic API Key').map((f) => f.line);
    assert.ok(!genericLines.includes(2), 'API_KEY=AKIA... line must be deduped to the AWS finding');
  });

  test('fuzz lines match Python exactly', () => {
    for (const [line, want] of expected.fuzz_lines) {
      assert.deepStrictEqual(scanText(line, 'fuzz.txt'), want, JSON.stringify(line));
    }
  });
});

describe('helper parity with Python', () => {
  test('shouldScan', () => {
    for (const [path, want] of expected.should_scan) assert.equal(shouldScan(path), want, path);
  });

  test('entropy on 1500 random strings (incl. -0.0 for one-symbol strings)', () => {
    for (const [s, want] of expected.entropy) assert.ok(Object.is(entropy(s), want), `${s}: ${entropy(s)} vs ${want}`);
  });

  test('isCommonString on 1500 random strings', () => {
    for (const [s, want] of expected.is_common_string) assert.equal(isCommonString(s), want, JSON.stringify(s));
  });
});

describe('unit behaviour', () => {
  test('exports constants', () => {
    assert.equal(ENTROPY_THRESHOLD, 4.5);
    assert.equal(SEVERITY['AWS Access Key'], 'High');
    assert.equal(SEVERITY['Generic API Key'], 'Low');
    assert.equal(SECRET_PATTERNS.length, 9);
    assert.ok(Object.isFrozen(SECRET_PATTERNS) && Object.isFrozen(SEVERITY));
  });

  test('shouldScan cases', () => {
    assert.equal(shouldScan('a/b/.env'), true);
    assert.equal(shouldScan('src/main.PY'), true);
    assert.equal(shouldScan('deploy/api_token'), true);
    assert.equal(shouldScan('logo.png'), false);
    assert.equal(shouldScan('Build.Makefile'), false, 'Python lowercases, so .Makefile never matches');
    assert.throws(() => shouldScan(null), TypeError);
  });

  test('entropy values', () => {
    assert.equal(entropy(''), 0);
    assert.equal(entropy('ab'), 1);
    assert.equal(entropy('abcd'), 2);
    assert.ok(Object.is(entropy('aaaa'), -0), 'Python returns -0.0 here');
    assert.equal(entropy('\u{1F600}\u{1F601}'), 1, 'counts code points, not UTF-16 units');
  });

  test('isCommonString cases', () => {
    assert.equal(isCommonString('localhost:8080'), true);
    assert.equal(isCommonString('{user_name}'), true);
    assert.equal(isCommonString('%Y-%m-%d'), true);
    assert.equal(isCommonString('Colors.RED'), true);
    assert.equal(isCommonString('xREDx9Qz'), false, 'RED inside a word is not a colour');
    assert.equal(isCommonString('éRED9Qz7'), false, 'é is a word char in Python \\b');
    assert.equal(isCommonString('²³¹⁴'), true, 'Python isdigit() accepts superscripts');
    assert.equal(isCommonString('ab\x1fcd'), true, 'Python \\s includes \\x1f');
    assert.equal(isCommonString('ab\uFEFFcd9Q'), false, 'Python \\s excludes U+FEFF');
    assert.equal(isCommonString('./a/b/c'), true);
    assert.equal(isCommonString('q8Zr4mXl9Kp2Wv7T'), false);
  });

  test('documented difference: ReDoS-safe placeholder regex', () => {
    // Python's \{[A-Za-z_][^}]*\} matches "{a{}"; the safe \{[A-Za-z_][^{}]*\} does not.
    assert.equal(isCommonString('{a{}9Qz7Lm'), false);
    assert.equal(isCommonString('{a{b}9Qz7'), true, 'inner placeholder still matches');
  });

  test('ReDoS: 100k-char "{a{a{a..." completes in under 50 ms', () => {
    const input = '{a'.repeat(REDOS_INPUT_LENGTH / 2);
    const start = performance.now();
    isCommonString(input);
    const elapsed = performance.now() - start;
    assert.ok(elapsed < REDOS_BUDGET_MS, `took ${elapsed.toFixed(1)} ms`);
  });

  test('astral characters: columns are code points (same as Python)', () => {
    const line = "const e = '\u{1F600}\u{1F601}'; const k = 'AKIAFAKEFAKEFAKE0013';";
    const [finding] = scanText(line, 'a.js');
    assert.equal(finding.column, 28, 'Python column; the UTF-16 index would give 30');
    assert.equal(line.indexOf('AKIA') + 1, 30);
  });

  test('splitlines semantics: CRLF, lone CR, \\v, \\f, \\x1c-\\x1e, \\x85, U+2028/9', () => {
    const lines = ['AKIAFAKEFAKEFAKE0020', 'AKIAFAKEFAKEFAKE0021', 'AKIAFAKEFAKEFAKE0022'];
    for (const sep of ['\r\n', '\r', '\n', '\v', '\f', '\x1c', '\x1d', '\x1e', '\x85', '\u2028', '\u2029']) {
      const found = scanText(lines.join(sep) + sep, 'x');
      assert.deepEqual(found.map((f) => f.line), [1, 2, 3], JSON.stringify(sep));
    }
    assert.equal(scanText('a\x1fAKIAFAKEFAKEFAKE0020', 'x')[0].line, 1, '\\x1f is not a line break');
  });

  test('finding shape and key order', () => {
    const [f] = scanText('k = "AKIAFAKEFAKEFAKE0030"', 'f.py');
    assert.deepEqual(Object.keys(f), ['file', 'line', 'column', 'method', 'matched_text', 'entropy', 'severity']);
    assert.deepEqual(scanText('', 'x'), []);
    assert.throws(() => scanText(undefined, 'x'), TypeError);
    assert.throws(() => scanText('x', 1), TypeError);
  });

  test('scanText is repeatable (no regex lastIndex leakage)', () => {
    const text = readCorpus('app.js');
    assert.deepStrictEqual(scanText(text, 'app.js'), scanText(text, 'app.js'));
  });
});

describe('redact', () => {
  const shortHash = (s) => createHash('sha256').update(s, 'utf8').digest('hex').slice(0, 8);

  test('format for normal secrets', async () => {
    const value = 'AKIAFAKEFAKEFAKE0040';
    assert.equal(await redact(value), `AKIA…[20 chars, sha256:${shortHash(value)}]`);
  });

  test('values of 8 chars or fewer get no prefix', async () => {
    assert.equal(await redact('12345678'), `…[8 chars, sha256:${shortHash('12345678')}]`);
    assert.equal(await redact('123456789'), `1234…[9 chars, sha256:${shortHash('123456789')}]`);
    assert.equal(await redact(''), `…[0 chars, sha256:${shortHash('')}]`);
    assert.equal(await redact(null), `…[0 chars, sha256:${shortHash('')}]`);
  });

  test('idempotent and matches the contract regex', async () => {
    const once = await redact('ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE0040');
    assert.match(once, /^[^…]{0,4}…\[\d+ chars, sha256:[0-9a-f]{8}\]$/);
    assert.equal(await redact(once), once);
    const short = await redact('abc');
    assert.equal(await redact(short), short);
  });

  test('counts code points and hashes UTF-8', async () => {
    const value = '\u{1F511}\u{1F511}abcdefghij';
    assert.equal(await redact(value), `\u{1F511}\u{1F511}ab…[12 chars, sha256:${shortHash(value)}]`);
  });

  test('rejects non-string values', async () => {
    await assert.rejects(redact(42), TypeError);
  });
});

// Same cases as src/test/extension.test.ts + src/test/false-positive.test.ts, so the
// browser scanner and the VS Code extension behave identically. All keys are FAKE;
// the Slack/Stripe prefixes are split so push protection does not flag them.
describe('fixes shared with the VS Code extension', () => {
  const methods = (content) => scanText(content, 'case.js')
    .filter((f) => f.method !== 'High Entropy')
    .map((f) => f.method);

  test('AWS Secret Key accepts a quoted value', () => {
    assert.deepEqual(methods('aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'), ['AWS Secret Key']);
    assert.deepEqual(methods("aws_secret_access_key: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYFAKEKEY0001'"), ['AWS Secret Key']);
  });

  test('Slack token in a token assignment is reported as Slack Token, not Generic', () => {
    assert.deepEqual(methods(`slack_token = "${'xox'}b-123456789012-123456789012-abcdefghijklmnopqrstuvwx"`), ['Slack Token']);
  });

  for (const content of [
    'const apiKey = "YOUR_API_KEY_HERE";',
    'token = "YOUR_SLACK_TOKEN_HERE"',
    'secret = "xxxxxxxxxxxxxxxxxxxxxxxx"',
    'password = "XXXXXXXXXXXXXXXXXXXXXXXXXXXX"',
    'api_key = "your-api-key-goes-here"',
  ]) {
    test(`ignores placeholder: ${content}`, () => assert.deepEqual(methods(content), []));
  }

  for (const [method, content] of [
    ['AWS Access Key', 'aws_key = "AKIAIOSFODNN7ABCDEFG"'],
    ['Stripe Key', `stripe = "${'sk_'}live_12345678901234567890123456789012"`],
    ['Slack Token', `slack = "${'xox'}b-123456789012-123456789012-abcdefghijklmnopqrstuvwx"`],
  ]) {
    test(`still flags a real-looking ${method}`, () => assert.deepEqual(methods(content), [method]));
  }
});
