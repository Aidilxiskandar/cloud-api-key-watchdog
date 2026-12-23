// Scanner page: GitHub repository or uploaded files/zip, scanned in the
// browser with detector.js. Nothing from here is sent to the Worker.
import { redact, scanText, shouldScan } from './detector.js';
import { readZip } from './zip.js';
import { scanRepository } from './app-github.js';
import { checkSelection, collectEntries, formatBytes } from './app-upload.js';
import {
  ENTROPY_MIN, SEVERITY_ORDER, buildReport, filterFindings, reportFileName,
  sortFindings, summarizeBySeverity, uniqueMethods, withRedacted,
} from './app-results.js';
import { byId, downloadJson, el, severityPill, showMessage } from './app-dom.js';

const MAX_ROWS = 1000;
const YIELD_EVERY = 20;

const ui = {
  ghForm: byId('github-form'),
  ghUrl: byId('gh-url'),
  ghSubmit: byId('gh-submit'),
  upForm: byId('upload-form'),
  upSubmit: byId('upload-submit'),
  fileInput: byId('file-input'),
  fileSummary: byId('file-summary'),
  drop: byId('drop-zone'),
  progressCard: byId('progress-card'),
  progress: byId('progress'),
  progressLabel: byId('progress-label'),
  message: byId('message'),
  notes: byId('notes'),
  results: byId('results'),
  resultsSource: byId('results-source'),
  summary: byId('summary'),
  fSev: byId('f-sev'),
  fMethod: byId('f-method'),
  fEntropy: byId('f-entropy'),
  fEntropyVal: byId('f-entropy-val'),
  fText: byId('f-text'),
  reveal: byId('reveal'),
  revealNote: byId('reveal-note'),
  download: byId('download-btn'),
  count: byId('result-count'),
  body: byId('results-body'),
};

let state = { source: '', findings: [], notes: [] };
let pendingFiles = [];
let busy = false;

function setBusy(value) {
  busy = value;
  ui.ghSubmit.disabled = value;
  ui.upSubmit.disabled = value;
  ui.progressCard.hidden = !value;
}

function setProgress(done, total, phase) {
  ui.progressLabel.textContent = total ? `${phase}: ${done} of ${total}` : `${phase}…`;
  if (total) {
    ui.progress.max = total;
    ui.progress.value = done;
  } else {
    ui.progress.removeAttribute('value'); // indeterminate
  }
}

function renderNotes(notes) {
  ui.notes.replaceChildren(...notes.map((text) => el('li', { text })));
  ui.notes.hidden = notes.length === 0;
}

function renderSummary(findings) {
  const counts = summarizeBySeverity(findings);
  ui.summary.replaceChildren(
    el('div', { className: 'stat stat-total' }, [
      el('p', { className: 'stat-label', text: 'Findings' }),
      el('p', { className: 'stat-value', text: String(findings.length) }),
    ]),
    ...SEVERITY_ORDER.map((sev) => el('div', { className: `stat stat-sev stat-${sev.toLowerCase()}` }, [
      el('p', { className: 'stat-label', text: sev }),
      el('p', { className: 'stat-value', text: String(counts[sev]) }),
    ])),
  );
}

function renderMethodOptions(findings) {
  const current = ui.fMethod.value;
  const methods = uniqueMethods(findings);
  ui.fMethod.replaceChildren(
    el('option', { value: '', text: 'All methods' }),
    ...methods.map((m) => el('option', { value: m, text: m })),
  );
  ui.fMethod.value = methods.includes(current) ? current : '';
}

function currentFilters() {
  return {
    severity: ui.fSev.value,
    method: ui.fMethod.value,
    minEntropy: Number(ui.fEntropy.value) || ENTROPY_MIN,
    text: ui.fText.value,
  };
}

function valueCell(finding, reveal) {
  if (reveal) return el('code', { className: 'revealed', text: finding.matched_text || '' });
  return el('code', { text: finding.redacted || '' });
}

function renderTable() {
  ui.fEntropyVal.textContent = Number(ui.fEntropy.value).toFixed(1);
  const visible = sortFindings(filterFindings(state.findings, currentFilters()));
  const shown = visible.slice(0, MAX_ROWS);
  const reveal = ui.reveal.checked;
  ui.count.textContent = `Showing ${shown.length} of ${state.findings.length} finding(s)`
    + (visible.length > MAX_ROWS ? ` (first ${MAX_ROWS} of ${visible.length} that match the filters).` : '.');
  if (!shown.length) {
    const text = state.findings.length ? 'No findings match these filters.' : 'No secrets found. Nice.';
    ui.body.replaceChildren(el('tr', {}, [el('td', { colspan: '5', className: 'empty', text })]));
    return;
  }
  ui.body.replaceChildren(...shown.map((f) => el('tr', {}, [
    el('td', { className: 'cell-file', 'data-label': 'Location', text: `${f.file}:${f.line}` }),
    el('td', { 'data-label': 'Method', text: f.method }),
    el('td', { 'data-label': 'Severity' }, [severityPill(f.severity)]),
    el('td', { 'data-label': 'Entropy', text: Number.isFinite(Number(f.entropy)) ? Number(f.entropy).toFixed(2) : '—' }),
    el('td', { className: 'cell-key', 'data-label': 'Value' }, [valueCell(f, reveal)]),
  ])));
}

async function showResults(source, findings, notes) {
  setProgress(0, 0, 'Redacting values');
  const redacted = await withRedacted(findings, redact);
  state = { source, findings: redacted, notes };
  ui.resultsSource.textContent = `· ${source}`;
  renderNotes(notes);
  renderSummary(redacted);
  renderMethodOptions(redacted);
  renderTable();
  ui.results.hidden = false;
}

function repoNotes(result) {
  const notes = [`Scanned ${result.scanned} file(s) on branch ${result.branch}.`];
  if (result.truncated) notes.push('GitHub truncated the file list for this large repository, so only part of it was scanned.');
  if (result.skippedOverCap) notes.push(`${result.skippedOverCap} more file(s) were not scanned because of the 150-file limit.`);
  if (result.tooLarge.length) notes.push(`${result.tooLarge.length} file(s) over 1 MB were skipped.`);
  if (result.failed.length) notes.push(`${result.failed.length} file(s) could not be downloaded and were skipped.`);
  return notes;
}

async function onGitHubSubmit(event) {
  event.preventDefault();
  if (busy) return;
  showMessage(ui.message, '', 'info');
  setBusy(true);
  try {
    const result = await scanRepository(ui.ghUrl.value, {
      fetchImpl: (...args) => window.fetch(...args), shouldScan, scanText, onProgress: setProgress,
    });
    await showResults(`${result.owner}/${result.repo}`, result.findings, repoNotes(result));
  } catch (error) {
    showMessage(ui.message, (error && error.message) || 'The scan failed.', 'error');
  } finally {
    setBusy(false);
  }
}

function setPendingFiles(files) {
  pendingFiles = Array.from(files || []);
  const total = pendingFiles.reduce((sum, f) => sum + f.size, 0);
  ui.fileSummary.textContent = pendingFiles.length
    ? `${pendingFiles.length} file(s) selected, ${formatBytes(total)}.`
    : '';
}

async function onUploadSubmit(event) {
  event.preventDefault();
  if (busy) return;
  const check = checkSelection(pendingFiles);
  if (!check.ok) {
    showMessage(ui.message, check.error, 'error');
    return;
  }
  showMessage(ui.message, '', 'info');
  setBusy(true);
  try {
    setProgress(0, 0, 'Reading files');
    const { entries, skipped } = await collectEntries(pendingFiles, { readZip, shouldScan });
    const findings = [];
    for (const [i, entry] of entries.entries()) {
      findings.push(...scanText(entry.text, entry.name));
      setProgress(i + 1, entries.length, 'Scanning files');
      if (i % YIELD_EVERY === 0) await new Promise((resolve) => setTimeout(resolve, 0)); // let the progress bar paint
    }
    const notes = [`Scanned ${entries.length} file(s).`];
    if (skipped.length) {
      notes.push(`${skipped.length} file(s) skipped: ${skipped.slice(0, 5).map((s) => `${s.name} (${s.reason})`).join('; ')}${skipped.length > 5 ? '; …' : ''}`);
    }
    await showResults(pendingFiles.length === 1 ? pendingFiles[0].name : `${pendingFiles.length} uploaded files`, findings, notes);
  } catch (error) {
    showMessage(ui.message, (error && error.message) || 'The scan failed.', 'error');
  } finally {
    setBusy(false);
  }
}

function onRevealChange() {
  ui.revealNote.textContent = ui.reveal.checked
    ? 'Values are visible on this screen. Make sure nobody is looking over your shoulder or sharing your screen. They are still not sent anywhere or written to the report.'
    : 'Values are redacted. Turning this on shows the matched text on this screen only; it is never sent anywhere and is not in the report.';
  renderTable();
}

function onDownload() {
  const report = buildReport({ source: state.source, findings: sortFindings(state.findings), notes: state.notes });
  downloadJson(reportFileName(state.source), report);
}

function wireDropZone() {
  const stop = (event) => { event.preventDefault(); event.stopPropagation(); };
  ['dragenter', 'dragover'].forEach((name) => ui.drop.addEventListener(name, (event) => {
    stop(event);
    ui.drop.classList.add('is-over');
  }));
  ['dragleave', 'drop'].forEach((name) => ui.drop.addEventListener(name, (event) => {
    stop(event);
    ui.drop.classList.remove('is-over');
  }));
  ui.drop.addEventListener('drop', (event) => setPendingFiles(event.dataTransfer && event.dataTransfer.files));
}

function init() {
  ui.ghForm.addEventListener('submit', onGitHubSubmit);
  ui.upForm.addEventListener('submit', onUploadSubmit);
  ui.fileInput.addEventListener('change', () => setPendingFiles(ui.fileInput.files));
  wireDropZone();
  [ui.fSev, ui.fMethod].forEach((node) => node.addEventListener('change', renderTable));
  [ui.fEntropy, ui.fText].forEach((node) => node.addEventListener('input', renderTable));
  ui.reveal.checked = false;
  ui.reveal.addEventListener('change', onRevealChange);
  ui.download.addEventListener('click', onDownload);
}

init();
