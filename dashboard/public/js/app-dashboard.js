// Dashboard page: health, stats, charts, recent detections, clear.
import { createApiClient, createKeyStore, readMachineId, validateApiKey } from './app-api.js';
import { deriveStatCards, dailySeries, detectionRows, formatTimestamp, toSortedEntries } from './app-stats.js';
import { renderBarChart } from './app-charts.js';
import { byId, el, showMessage, statusPill } from './app-dom.js';

const REFRESH_MS = 30_000;
const STATUS_LABELS = { BLOCKED: 'Blocked', BYPASSED: 'Allowed' };

const machineId = readMachineId(window.location.search);
const keyStore = createKeyStore(window.sessionStorage);
const api = createApiClient({ fetchImpl: (...args) => window.fetch(...args), keyStore, machineId });

const ui = {
  health: byId('health'),
  message: byId('message'),
  keyCard: byId('key-card'),
  keyForm: byId('key-form'),
  keyInput: byId('key-input'),
  keyError: byId('key-error'),
  forgetKey: byId('forget-key-btn'),
  refresh: byId('refresh-btn'),
  data: byId('data'),
  stats: byId('stats'),
  tableBody: byId('table-body'),
  tableNote: byId('table-note'),
  clearBtn: byId('clear-btn'),
  clearConfirm: byId('clear-confirm'),
  clearConfirmText: byId('clear-confirm-text'),
  clearYes: byId('clear-yes'),
  clearNo: byId('clear-no'),
};

let loading = false;
let lastTotal = 0;

function scopeText() {
  return machineId ? 'Showing detections from this machine only.' : 'Showing detections from every machine.';
}

function showKeyForm(errorText = '') {
  ui.data.hidden = true;
  ui.keyCard.hidden = false;
  ui.forgetKey.hidden = !keyStore.get();
  showMessage(ui.keyError, errorText, 'error');
  ui.keyInput.focus();
}

function handleError(error) {
  if (error && error.kind === 'auth') {
    keyStore.clear();
    showMessage(ui.message, '', 'info');
    showKeyForm(error.status ? 'That key was not accepted. Check it and try again.' : '');
    return;
  }
  if (error && error.kind === 'not-configured') {
    ui.data.hidden = true;
    ui.keyCard.hidden = true;
    showMessage(ui.message, 'Dashboard API key is not configured on the server. Set the WATCHDOG_API_KEY secret on the Worker.', 'error');
    return;
  }
  showMessage(ui.message, (error && error.message) || 'Something went wrong while loading data.', 'error');
}

async function checkHealth() {
  try {
    const body = await api.health();
    const healthy = body && body.status === 'healthy';
    ui.health.dataset.state = healthy ? 'ok' : 'bad';
    ui.health.textContent = healthy ? 'Server online' : 'Server unhealthy';
  } catch {
    ui.health.dataset.state = 'bad';
    ui.health.textContent = 'Server offline';
  }
}

function renderStats(stats) {
  ui.stats.replaceChildren(...deriveStatCards(stats).map((card) => el('div', { className: `stat stat-${card.id}` }, [
    el('p', { className: 'stat-label', text: card.label }),
    el('p', { className: 'stat-value', text: card.value }),
    el('p', { className: 'stat-note', text: card.note }),
  ])));
}

function renderCharts(stats) {
  renderBarChart(byId('chart-method'), toSortedEntries(stats.by_method).slice(0, 8), {
    title: 'Findings by method', emptyText: 'No findings logged yet.', rotateLabels: true,
  });
  renderBarChart(byId('chart-daily'), dailySeries(stats.daily_counts), {
    title: 'Detections per day', emptyText: 'No detections in the last 14 days.', rotateLabels: true,
  });
  const statusData = toSortedEntries(stats.by_status).map((d) => ({ ...d, label: STATUS_LABELS[d.label] || d.label }));
  renderBarChart(byId('chart-status'), statusData, {
    title: 'Blocked vs allowed', emptyText: 'No saves logged yet.', barClass: 'chart-bar chart-bar-alt',
  });
}

function renderTable(records) {
  const rows = detectionRows(records);
  ui.tableNote.textContent = rows.length
    ? `Newest ${rows.length} of ${records.length}. Values are redacted by the server. Refreshes every 30 s.`
    : '';
  if (!rows.length) {
    ui.tableBody.replaceChildren(el('tr', {}, [el('td', { colspan: '5', className: 'empty', text: 'No detections yet. Saves blocked by the extension will show up here.' })]));
    return;
  }
  ui.tableBody.replaceChildren(...rows.map((row) => el('tr', {}, [
    el('td', { className: 'cell-file', 'data-label': 'File', text: row.filename || '(no name)' }),
    el('td', { 'data-label': 'Method', text: row.methods.join(', ') }),
    el('td', { 'data-label': 'Status' }, [statusPill(row.status)]),
    el('td', { 'data-label': 'Time' }, [el('time', { datetime: row.timestamp, text: formatTimestamp(row.timestamp) })]),
    el('td', { className: 'cell-key', 'data-label': 'Key' }, [
      el('code', { text: row.redactedKey || '—' }),
      row.extraFindings ? el('span', { className: 'muted', text: ` +${row.extraFindings} more` }) : null,
    ]),
  ])));
}

async function loadData() {
  if (loading) return;
  if (!keyStore.get()) {
    showKeyForm();
    return;
  }
  loading = true;
  ui.refresh.disabled = true;
  try {
    const [stats, records] = await Promise.all([api.stats(), api.detections()]);
    const safeStats = stats && typeof stats === 'object' ? stats : {};
    lastTotal = Number(safeStats.total) || 0;
    renderStats(safeStats);
    renderCharts(safeStats);
    renderTable(Array.isArray(records) ? records : []);
    ui.keyCard.hidden = true;
    ui.data.hidden = false;
    ui.forgetKey.hidden = false;
    showMessage(ui.message, '', 'info');
  } catch (error) {
    handleError(error);
  } finally {
    loading = false;
    ui.refresh.disabled = false;
  }
}

function refreshAll() {
  checkHealth();
  loadData();
}

function onKeySubmit(event) {
  event.preventDefault();
  const problem = validateApiKey(ui.keyInput.value);
  if (problem) {
    showMessage(ui.keyError, problem, 'error');
    return;
  }
  keyStore.set(ui.keyInput.value);
  ui.keyInput.value = '';
  showMessage(ui.keyError, '', 'error');
  loadData();
}

function onForgetKey() {
  keyStore.clear();
  hideConfirm();
  showMessage(ui.message, 'The key was removed from this tab.', 'ok');
  showKeyForm();
}

function hideConfirm() {
  ui.clearConfirm.hidden = true;
  ui.clearBtn.hidden = false;
}

function onClearAsk() {
  ui.clearConfirmText.textContent = machineId
    ? `All ${lastTotal} detection(s) from this machine will be deleted.`
    : `All ${lastTotal} detection(s) from every machine will be deleted.`;
  ui.clearBtn.hidden = true;
  ui.clearConfirm.hidden = false;
  ui.clearNo.focus();
}

async function onClearConfirm() {
  ui.clearYes.disabled = true;
  try {
    await api.clear();
    hideConfirm();
    showMessage(ui.message, 'Detections cleared.', 'ok');
    await loadData();
    ui.clearBtn.focus();
  } catch (error) {
    handleError(error);
  } finally {
    ui.clearYes.disabled = false;
  }
}

function init() {
  byId('scope-note').textContent = scopeText();
  byId('clear-scope').textContent = machineId
    ? 'Delete the detections logged from this machine.'
    : 'Delete every logged detection. Open the dashboard from VS Code to limit this to one machine.';
  ui.keyForm.addEventListener('submit', onKeySubmit);
  ui.forgetKey.addEventListener('click', onForgetKey);
  ui.refresh.addEventListener('click', refreshAll);
  ui.clearBtn.addEventListener('click', onClearAsk);
  ui.clearNo.addEventListener('click', () => { hideConfirm(); ui.clearBtn.focus(); });
  ui.clearYes.addEventListener('click', onClearConfirm);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') refreshAll();
  });
  setInterval(() => {
    if (document.visibilityState === 'visible' && !ui.data.hidden) refreshAll();
  }, REFRESH_MS);
  refreshAll();
}

init();
