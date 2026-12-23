import { cloudflareTest, readD1Migrations } from '@cloudflare/vitest-plugin';
import { defineConfig } from 'vitest/config';

// Worker tests only (test/worker*.test.js); they run inside workerd with a local D1.
export default defineConfig(async () => {
  const migrations = await readD1Migrations('./migrations');
  return {
    plugins: [
      cloudflareTest({
        wrangler: { configPath: './wrangler.jsonc' },
        miniflare: {
          bindings: {
            TEST_MIGRATIONS: migrations,
            WATCHDOG_API_KEY: 'test-only-dashboard-key',
          },
        },
      }),
    ],
    test: {
      include: ['test/worker*.test.js'],
      setupFiles: ['./test/worker-setup.js'],
    },
  };
});
