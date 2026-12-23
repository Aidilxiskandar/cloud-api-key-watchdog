# Changelog

## [1.2.1] - 2026-12-23

### Fixed
- AWS secret access keys written in quotes (`aws_secret_access_key = "..."`) are now detected. Before, they were missed.
- Slack tokens are reported as "Slack Token" instead of "Generic API Key".
- Placeholder values such as `YOUR_API_KEY_HERE`, `<your-key>` or `xxxx...` are no longer flagged as leaks. Real-looking keys are still caught (new tests).
- The extension and the dashboard's browser scanner now use the same detection rules.

### Changed
- Development: ESLint and the extension test suite run again, and CI now checks every change.

## [1.2.0] - 2026-12-23

### Security
- The extension no longer sends secret values to the dashboard: `detected_key` and every finding's `matchedText` are replaced by a redacted fingerprint (`AKIA…[20 chars, sha256:1a5d44a2]`) before anything leaves the editor.
- Removed the default dashboard URL (the old Railway deployment no longer exists, and a dead default could be claimed by someone else). With no URL set, detections stay local.
- Dashboard rebuilt on Cloudflare Workers + D1 (`dashboard/`): every data endpoint needs the API key and fails closed when none is configured, only redacted values are stored, and repository / upload scanning runs in the browser so code never reaches the server.
- Dependency updates: axios 1.20+, serialize-javascript 7.1.6 (enforced for mocha), and for the old Flask server gunicorn 23, Werkzeug 3.1.9, Flask 3.1.3, flask-cors 6.0.5.
- Old Flask server: error responses no longer include internal exception text; placeholder regex made ReDoS-safe.

## [1.1.0] - 2026-05-14

### Changed
- Dashboard is now cloud-hosted — no local Flask setup required
- Each user gets a private dashboard view via their unique machine ID
- Default `dashboardUrl` points to the live Railway deployment

## [1.0.0] - 2026-05-07

### Added
- Save-time secret detection using regex patterns (AWS, GitHub, Google, Stripe, Slack, Private Keys, Generic API Keys)
- Shannon entropy detection for unstructured high-entropy secrets (threshold: 4.5 bits)
- Modal dialog on detection: Block Save / Save Anyway / Show Details
- Block Save preserves editor edits — file on disk stays clean, unsaved changes restored automatically
- QuickPick findings list showing line, column, detection method, and matched text per finding
- BLOCKED vs BYPASSED status tracking
- Flask monitoring dashboard with real-time charts and detection history
- Manual repository scanner supporting GitHub URLs and file/ZIP uploads
- Status bar button to open the dashboard
- Output channel logging all detection events
- `API Key Watchdog: Scan Current File` command (`Ctrl+Shift+S`)
- `API Key Watchdog: Open Dashboard` command
- Right-click context menu integration
