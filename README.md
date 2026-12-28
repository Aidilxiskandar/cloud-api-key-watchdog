# Cloud API Key Watchdog 🔒

[![CI](https://github.com/Aidilxiskandar/cloud-api-key-watchdog/actions/workflows/ci.yml/badge.svg)](https://github.com/Aidilxiskandar/cloud-api-key-watchdog/actions/workflows/ci.yml)

> Real-time secret detection that **blocks saves** when exposed API keys are found — keeping your credentials off disk and out of version control.

---

## Features

### 🛡 Save-Time Protection
Every time you save a file, the extension scans for exposed secrets. If a threat is found, a modal dialog gives you full control:

- **Block Save** — the file on disk stays clean; your edits are preserved in the editor so you can fix the secret and try again
- **Save Anyway** — allows the save and logs it as `BYPASSED` in the dashboard
- **Show Details** — opens a searchable list of every finding (line, column, detection type, matched text) before you decide

### 🔍 Two Detection Methods

**Regex Pattern Matching** — catches 9 known secret formats:
- AWS Access Key & Secret Key
- Google API Key & OAuth Client ID
- GitHub Tokens (`ghp_`, `gho_`, `ghs_`, `ghu_`, `ghr_`)
- Stripe Keys (`sk_live_`, `pk_live_`)
- Slack Tokens (`xoxb-`, `xoxp-`)
- RSA / DSA / EC / OpenSSH Private Keys
- Generic API Keys, secrets, tokens, and passwords

**Shannon Entropy Detection** — catches high-randomness strings (threshold: 4.5 bits) that don't match any known pattern, such as custom database passwords and encryption keys.

### 📊 Monitoring Dashboard (optional, self-hosted on Cloudflare)
A small dashboard you deploy to your own Cloudflare account (Workers + D1, free tier) shows:
- Detection stats and SVG charts (by method, per day, blocked vs allowed)
- Detection history with file, method, status and time
- **Only redacted values**: the extension never sends a secret, just a fingerprint such as `AKIA…[20 chars, sha256:1a5d44a2]`

### 🔎 Repository Scanner (runs in your browser)
At `/scanner` on the same dashboard:
- Scan any **public GitHub repository** by URL, or **upload files / a ZIP**
- Scanning happens entirely in the browser tab: your code is never sent to the server
- Severity counts, filters, an entropy slider, values hidden by default, and a JSON report with redacted values only

---

## Requirements

- **VS Code** 1.110 or later
- For the optional dashboard: a free Cloudflare account and Node.js 20+

---

## Setup

### 1. Install the extension
Search for **Cloud API Key Watchdog** in the VS Code Extensions panel and click Install. It works on its own: with no dashboard configured, detections stay on your machine.

### 2. (Optional) Deploy your own dashboard

```bash
cd dashboard
npm install
npx wrangler d1 create watchdog          # paste the printed database_id into wrangler.jsonc
npx wrangler d1 migrations apply watchdog --remote
npx wrangler secret put WATCHDOG_API_KEY # choose a long random key
npm run deploy                           # prints your https://….workers.dev URL
```

Then in VS Code settings set `apiKeyWatchdog.dashboardUrl` to that URL and `apiKeyWatchdog.dashboardApiKey` to the same key. The dashboard asks for the key once per browser tab.

Run it locally instead: `cp .dev.vars.example .dev.vars` (set a key), `npm run db:migrate:local`, `npm run dev`.

### Dashboard security
- Every data endpoint requires the API key and refuses all requests if no key is configured.
- Secrets are redacted in the extension **and** again on the server; the database never holds a secret value.
- Strict Content-Security-Policy (no third-party scripts, fonts or CDNs), HSTS, no framing, no referrer.
- 158 automated tests: Worker API (auth, redaction, validation, stats), detector parity with the original Python implementation, and the pages.

---

## Extension Settings

| Setting | Default | Description |
|---|---|---|
| `apiKeyWatchdog.enableEntropyDetection` | `true` | Enable Shannon entropy-based detection |
| `apiKeyWatchdog.entropyThreshold` | `4.5` | Entropy score above which a string is flagged |
| `apiKeyWatchdog.dashboardUrl` | *(empty)* | URL of your own dashboard. Empty = nothing is sent |
| `apiKeyWatchdog.dashboardApiKey` | *(empty)* | The `WATCHDOG_API_KEY` you set on the dashboard |

---

## Commands

| Command | Shortcut | Description |
|---|---|---|
| API Key Watchdog: Scan Current File | `Ctrl+Shift+S` | Manually scan the active file |
| API Key Watchdog: Open Dashboard | — | Open the monitoring dashboard in your browser |

Right-click in any editor to access **Scan Current File** from the context menu.

---

## How It Works

```
You press Ctrl+S
       │
       ▼
Extension intercepts the save (onWillSaveTextDocument)
       │
       ├─ Regex scan ──► matches known patterns (AWS, GitHub, Stripe…)
       │
       └─ Entropy scan ► flags high-entropy string literals (≥ 4.5 bits)
              │
              ▼
       Threat found?
       │
       ├─ NO  → save proceeds normally
       │
       └─ YES → modal dialog
                │
                ├─ Block Save   → disk unchanged, edits stay in editor
                ├─ Save Anyway  → saves + logs as BYPASSED
                └─ Show Details → QuickPick with every finding
```

### Architecture

![Architecture: the extension redacts each secret before posting it to your own Cloudflare Worker, which checks the API key and stores only fingerprints in D1; the repository scanner runs in the browser](docs/architecture.png)

[Open the diagram as SVG](docs/architecture.svg) (sharp at any zoom).

- **Watch it:** a 76-second [guided video](docs/media/watchdog-story.mp4) follows one leaked key from a saved file to the dashboard.
- **Why it's built this way:** [ADR 0001](docs/adr/0001-workers-d1-redact-before-send.md) explains the move from a Flask server to Cloudflare Workers + D1 and the redact-before-send design.

---

## Known Limitations

- The dashboard is optional and self-hosted; there is no shared public dashboard.
- The test files in `src/test/` contain **fake** example keys (e.g. AWS's documented `AKIAIOSFODNN7EXAMPLE`) on purpose, so scanners will flag them.
- Only **public** GitHub repositories can be scanned via URL in the scanner.
- Files larger than ~5 MB may take slightly longer to scan.

---

## Privacy

Without a dashboard URL, nothing leaves your machine. With your own dashboard configured, the extension sends the file path, detection method, status, time, a machine ID and **redacted** fingerprints of what it found, never the secret itself. The repository scanner runs in your browser and sends nothing to the dashboard.
