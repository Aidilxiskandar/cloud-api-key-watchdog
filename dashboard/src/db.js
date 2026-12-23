/** D1 data access. Every query uses prepared statements with bound parameters. */

export const MAX_LIST_ROWS = 1000;
export const MAX_STATS_ROWS = 10000;

const COLUMNS = 'id, machine_id, filename, status, detection_method, detected_key, entropy_score, timestamp, received_at, findings';

/** @param {string | null} text */
function parseFindings(text) {
  if (!text) return [];
  try {
    const parsed = JSON.parse(text);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

/** Map a D1 row to the public record shape. */
function toRecord(row) {
  return {
    id: row.id,
    filename: row.filename,
    detected_key: row.detected_key,
    detection_method: row.detection_method,
    entropy_score: row.entropy_score,
    timestamp: row.timestamp,
    status: row.status,
    machine_id: row.machine_id,
    findings: parseFindings(row.findings),
    received_at: row.received_at,
  };
}

/**
 * @param {D1Database} db
 * @param {object} d redacted, validated detection
 * @param {string} receivedAt ISO time
 */
export async function insertDetection(db, d, receivedAt) {
  await db.prepare(
    `INSERT INTO detections (machine_id, filename, status, detection_method, detected_key,
       entropy_score, timestamp, received_at, findings) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).bind(
    d.machine_id, d.filename, d.status, d.detection_method, d.detected_key,
    d.entropy_score, d.timestamp, receivedAt, d.findings === null ? null : JSON.stringify(d.findings),
  ).run();
}

/**
 * Newest first (by insertion order), optionally filtered by machine_id.
 * @param {D1Database} db
 * @param {string | null} machineId
 * @param {number} limit
 */
export async function listDetections(db, machineId, limit) {
  const stmt = machineId
    ? db.prepare(`SELECT ${COLUMNS} FROM detections WHERE machine_id = ? ORDER BY id DESC LIMIT ?`).bind(machineId, limit)
    : db.prepare(`SELECT ${COLUMNS} FROM detections ORDER BY id DESC LIMIT ?`).bind(limit);
  const { results } = await stmt.all();
  return results.map(toRecord);
}

/**
 * @param {D1Database} db
 * @param {string | null} machineId null clears everything
 */
export async function clearDetections(db, machineId) {
  const stmt = machineId
    ? db.prepare('DELETE FROM detections WHERE machine_id = ?').bind(machineId)
    : db.prepare('DELETE FROM detections');
  await stmt.run();
}

/**
 * Rows for /api/stats: the newest `limit` rows, returned oldest first
 * (insertion order, which the stats tie-breaking relies on).
 * @param {D1Database} db
 * @param {string | null} machineId
 * @param {number} limit
 */
export async function listForStats(db, machineId, limit) {
  const newestFirst = await listDetections(db, machineId, limit);
  return [...newestFirst].reverse();
}
