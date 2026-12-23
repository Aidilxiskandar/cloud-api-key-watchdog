# Dashboard rebuild contract (Cloudflare Workers + D1)

Replaces `dashboard-server/` (Flask on Railway). Security goals:
1. **Never store or return secret values.** Only redacted form: `<first 4 chars>…[<length> chars, sha256:<first 8 hex>]`
   e.g. `AKIA…[20 chars, sha256:1a2b3c4d]`. Regex for "already redacted": `^[^…]{0,4}…\[\d+ chars, sha256:[0-9a-f]{8}\]$`.
2. **Every /api route except /api/health requires `X-API-Key`** equal (constant-time) to the Worker secret
   `WATCHDOG_API_KEY`. If the secret is not set, those routes return 503 `{"error":"Dashboard API key is not configured"}` (fail closed).
3. **Scanning (GitHub repo / uploaded files) runs in the browser**, never on the Worker.
4. No third-party scripts, no CDN. Strict CSP. Zero runtime dependencies in the Worker and the pages.

## Layout (each part has one owner)
- `dashboard/public/js/detector.js`, `dashboard/public/js/zip.js`, `dashboard/test/detector.test.mjs`, `dashboard/test/zip.test.mjs`, `dashboard/test/fixtures/detector/*` — **Agent A (detector)**
- `dashboard/src/**`, `dashboard/migrations/**`, `dashboard/wrangler.jsonc`, `dashboard/package.json`, `dashboard/vitest.config.*`, `dashboard/test/worker*.test.*`, `dashboard/public/_headers` — **Agent B (worker)**
- `dashboard/public/index.html`, `dashboard/public/scanner.html`, `dashboard/public/css/**`, `dashboard/public/js/app-*.js`, `dashboard/test/app-*.test.mjs` — **Agent C (pages)**
- `src/extension.ts`, root `package.json`, `README.md` — main session

## API (Worker, JSON; same origin, no CORS)
- `POST /api/log` (auth). Body (from the VS Code extension, max 1 MB, max 500 findings):
  `{ filename, detected_key, detection_method, entropy_score, timestamp, status, machine_id, findings?: [{ line, column, matchedText, detectionMethod, entropy?, severity? }] }`
  Required: `filename`, `status`. Strings capped at 500 chars. `detected_key` and every `findings[].matchedText` are redacted
  on the server (idempotent: already-redacted values are kept). → `200 {"status":"success","message":"Detection logged"}`
- `GET /api/health` (no auth) → `{ status:"healthy", timestamp }` (no counts, no data).
- `GET /api/detections?machine_id=` (auth) → array of records, newest first, max 1000, same field names as the body plus `id`, `received_at`.
- `GET /api/stats?machine_id=` (auth) → `{ total, by_method, by_status, daily_counts, unique_files, recent }`
  (same meaning as the Flask version: by_method counts each finding's detectionMethod, mapping any method containing
  "Entropy" to "High Entropy" and "Regex (X)" to "X"; records without findings count their detection_method;
  daily_counts keyed YYYY-MM-DD from `timestamp`; recent = 10 newest by timestamp).
- `POST /api/clear?machine_id=` (auth) → `{status:"cleared"}`; without machine_id clears all.
- Anything else under /api → 404 JSON. Errors never include stack traces or internal messages.

## Browser modules (ES modules, no build step)
- `detector.js` exports: `SECRET_PATTERNS`, `SEVERITY`, `ENTROPY_THRESHOLD`, `shouldScan(path)`, `entropy(s)`,
  `isCommonString(s)`, `scanText(content, filename)` → `[{ file, line, column, method, matched_text, entropy, severity }]`,
  `redact(value)` → Promise<string> (format above, uses crypto.subtle SHA-256).
  Behaviour must match `dashboard-server/app.py` `_scan_text` (parity tests), except the ReDoS-safe placeholder regex `\{[A-Za-z_][^{}]*\}`.
- `zip.js` exports: `readZip(arrayBuffer, { maxFiles = 2000, maxTotalBytes = 50 MB })` → Promise<[{ name, text }]>
  (stored + deflate via DecompressionStream('deflate-raw'); skips directories; guards against zip bombs and path tricks).

## Pages
- `/` dashboard (stats, charts, recent table, clear button), `/scanner` scanner (GitHub URL + file/zip upload, results table with
  redacted display by default and an opt-in "reveal" toggle that stays in the browser).
- API key: the dashboard asks for it once, keeps it in `sessionStorage`, sends `X-API-Key`.
- GitHub scanning from the browser: `api.github.com/repos/{o}/{r}` → default branch, `git/trees/{branch}?recursive=1`,
  then `raw.githubusercontent.com` for up to 150 files (priority: names containing .env, secret, credential, config, token, key),
  6 in parallel. Unauthenticated (60 API calls/hour per user IP); show rate-limit errors plainly.
