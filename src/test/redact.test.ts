import * as assert from 'assert';
import { redactSecret } from '../redact';

// Pure unit tests: no VS Code API, so they also run under plain mocha.
// The fake keys below are not real credentials. Provider prefixes are split
// so GitHub push protection doesn't flag them.
const FAKE_KEYS = [
	'AKIAFAKEFAKEFAKE1234',
	'gh' + 'p_FAKEfakeFAKEfakeFAKEfakeFAKEfake0000',
	'sk_' + 'live_FAKEfakeFAKEfakeFAKEfake',
];
const REDACTED_FORMAT = /^[^…]{0,4}…\[\d+ chars, sha256:[0-9a-f]{8}\]$/u;

suite('redactSecret', () => {
	test('never returns the secret value in clear text', () => {
		for (const key of FAKE_KEYS) {
			const redacted = redactSecret(key);
			assert.ok(!redacted.includes(key), `secret leaked: ${redacted}`);
			assert.ok(!redacted.includes(key.slice(4)), 'more than the 4-char prefix leaked');
		}
	});

	test('output matches the redacted format', () => {
		for (const key of FAKE_KEYS) {
			assert.match(redactSecret(key), REDACTED_FORMAT);
		}
	});

	test('matches the dashboard redact() output byte for byte', () => {
		// Same vectors as dashboard/test/worker.units.test.js
		assert.strictEqual(redactSecret('abcdefghi'), 'abcd…[9 chars, sha256:19cc02f2]');
		assert.strictEqual(redactSecret('abc'), '…[3 chars, sha256:ba7816bf]');
	});

	test('short values show no prefix', () => {
		assert.ok(redactSecret('12345678').startsWith('…['));
	});

	test('is idempotent', () => {
		const once = redactSecret(FAKE_KEYS[0]);
		assert.strictEqual(redactSecret(once), once);
	});

	test('counts code points, not UTF-16 units', () => {
		assert.match(redactSecret('😀😀😀😀😀😀😀😀😀'), /…\[9 chars, /u);
	});
});
