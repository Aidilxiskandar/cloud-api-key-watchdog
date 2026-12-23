import * as assert from 'assert';
import { detectWithRegex } from '../extension';

// Placeholder values must be ignored, but tightening the false-positive filter
// must never hide a real-looking key. All keys below are fake.
suite('False positive filter', () => {
	const placeholders = [
		'const apiKey = "YOUR_API_KEY_HERE";',
		'token = "YOUR_SLACK_TOKEN_HERE"',
		'secret = "xxxxxxxxxxxxxxxxxxxxxxxx"',
		'password = "XXXXXXXXXXXXXXXXXXXXXXXXXXXX"',
		'api_key = "your-api-key-goes-here"',
	];
	for (const content of placeholders) {
		test(`ignores placeholder: ${content}`, () => {
			assert.strictEqual(detectWithRegex(content).found, false);
		});
	}

	// Prefixes are split so GitHub push protection doesn't flag these fake keys.
	const realKeys: [string, string][] = [
		['AWS Access Key', 'aws_key = "AKIAIOSFODNN7ABCDEFG"'],
		['Stripe Key', 'stripe = "' + 'sk_' + 'live_12345678901234567890123456789012"'],
		['Slack Token', 'slack = "' + 'xo' + 'xb-123456789012-123456789012-abcdefghijklmnopqrstuvwx"'],
		['AWS Secret Key', "aws_secret_access_key: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYFAKEKEY0001'"],
	];
	for (const [method, content] of realKeys) {
		test(`still flags a real-looking ${method}`, () => {
			const result = detectWithRegex(content);
			assert.strictEqual(result.found, true);
			assert.ok(result.method.includes(method), result.method);
		});
	}
});
