/** Handlers for each /api route. Auth is enforced by the router (index.js). */
import { readJsonBody } from './body.js';
import { validateDetection, MAX_STRING_LENGTH } from './validate.js';
import { redactDetection } from './sanitize.js';
import {
  insertDetection, listDetections, listForStats, clearDetections, MAX_LIST_ROWS, MAX_STATS_ROWS,
} from './db.js';
import { computeStats } from './stats.js';
import { jsonResponse, errorResponse } from './http.js';

/** machine_id filter from the query string; empty means "all" (Flask behaviour). */
function machineIdFrom(url) {
  const value = url.searchParams.get('machine_id');
  return value ? value.slice(0, MAX_STRING_LENGTH) : null;
}

export function handleHealth() {
  return jsonResponse({ status: 'healthy', timestamp: new Date().toISOString() });
}

export async function handleLog(request, env) {
  const body = await readJsonBody(request);
  if (!body.ok) return errorResponse(body.status, body.error);
  const valid = validateDetection(body.value);
  if (!valid.ok) return errorResponse(400, valid.error);
  const detection = await redactDetection(valid.value);
  await insertDetection(env.DB, detection, new Date().toISOString());
  return jsonResponse({ status: 'success', message: 'Detection logged' });
}

export async function handleDetections(request, env, url) {
  return jsonResponse(await listDetections(env.DB, machineIdFrom(url), MAX_LIST_ROWS));
}

export async function handleStats(request, env, url) {
  const records = await listForStats(env.DB, machineIdFrom(url), MAX_STATS_ROWS + 1);
  const truncated = records.length > MAX_STATS_ROWS;
  const sample = truncated ? records.slice(1) : records;
  return jsonResponse({ ...computeStats(sample), truncated });
}

export async function handleClear(request, env, url) {
  await clearDetections(env.DB, machineIdFrom(url));
  return jsonResponse({ status: 'cleared' });
}
