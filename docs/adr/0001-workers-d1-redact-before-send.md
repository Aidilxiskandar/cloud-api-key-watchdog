# ADR 0001: Rebuild the dashboard on Cloudflare Workers + D1 and redact secrets before they leave the editor

- **Status:** Accepted
- **Date:** 2026-12-23
- **Implemented in:** `e0102dd` (dashboard rebuild), released in extension v1.2.0

## Context

The first version of the dashboard was a Flask app hosted on Railway. It had three problems:

1. **The extension sent raw secrets.** When a key was found, the full value was posted to the dashboard, so a tool meant to stop leaks was itself collecting live credentials in one place.
2. **The dashboard was public and unauthenticated.** Anyone who found the URL could read every detection.
3. **The default URL was dead.** The Railway app had been removed ("Application not found"), but the extension still pointed to it by default. Anyone who claimed that hostname would have received findings from every install.

The repository scanner also ran on the server, so scanned code passed through a machine the user did not control.

## Decision

1. **Redact in the editor, before sending.** `src/redact.ts` replaces each secret with a fingerprint: up to 4 characters of prefix (none for values of 8 characters or fewer), the length in code points, and the first 8 hex characters of its SHA-256 hash, for example `AKIA…[20 chars, sha256:1a2b3c4d]`. The same key gives the same fingerprint, so repeats can be spotted, but the value cannot be recovered. The Worker redacts again before writing, so a client that skips this step still cannot store a raw value.
2. **Each user hosts their own dashboard.** The dashboard is a Cloudflare Worker with a D1 database (`dashboard/`), deployed to the user's own Cloudflare account. There is no shared server. The extension's `dashboardUrl` setting is empty by default, so nothing is sent until the user sets it.
3. **No key, no data.** Every data route needs the `X-API-Key` header, checked with a constant-time compare. If the `WATCHDOG_API_KEY` secret was never set, the Worker answers `503` instead of running open. The dashboard page sends the key as a header, never in the URL.
4. **The repository scanner runs in the browser.** `dashboard/public/js/detector.js` fetches public GitHub files directly and scans them in the page. Scanned code is never sent to the Worker.
5. **One contract for both sides.** `dashboard/CONTRACT.md` defines the API and the redaction format, and the extension and dashboard redaction tests use the same test vectors, so both sides produce the same fingerprint.

## Consequences

**Good**

- A leaked database or intercepted request exposes only fingerprints, not usable keys.
- No central service to run, pay for, or have taken over; the dead default URL is gone.
- The free tier is enough for a personal or small-team dashboard.

**Costs and limits**

- A fingerprint cannot be used to test or rotate the real key; the developer has to go back to the file.
- Users who want the dashboard must deploy it themselves (`npx wrangler deploy`) and set the API key secret.
- Redaction lives in two places (TypeScript in the extension, JavaScript in the dashboard), so the shared test vectors must keep passing on both sides.

## Alternatives considered

- **Keep Flask, add login:** fixes access but still stores raw secrets centrally and still needs a server to maintain.
- **Encrypt secrets instead of redacting them:** the dashboard would still hold recoverable credentials and a key to protect.
- **Drop the dashboard entirely:** simplest, but loses the history and stats view.

See the [architecture diagram](../architecture.svg) and the [guided video](../media/watchdog-story.mp4).
