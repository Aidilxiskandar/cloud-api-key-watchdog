/** Reads a JSON request body with a hard size cap. */

export const MAX_BODY_BYTES = 1024 * 1024;

/**
 * @typedef {{ ok: true, value: unknown } | { ok: false, status: number, error: string }} BodyResult
 */

/** @returns {BodyResult} */
function fail(status, error) {
  return { ok: false, status, error };
}

/**
 * Read the stream, stopping as soon as more than `maxBytes` arrive.
 * @param {ReadableStream<Uint8Array> | null} stream
 * @param {number} maxBytes
 * @returns {Promise<Uint8Array | null>} null when the cap is exceeded
 */
async function readCapped(stream, maxBytes) {
  if (!stream) return new Uint8Array(0);
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

/**
 * @param {Request} request
 * @param {number} [maxBytes]
 * @returns {Promise<BodyResult>}
 */
export async function readJsonBody(request, maxBytes = MAX_BODY_BYTES) {
  const contentType = (request.headers.get('Content-Type') ?? '').toLowerCase();
  if (!contentType.startsWith('application/json')) {
    return fail(415, 'Content-Type must be application/json');
  }
  const declared = Number(request.headers.get('Content-Length') ?? '0');
  if (Number.isFinite(declared) && declared > maxBytes) {
    return fail(413, 'Request body too large (max 1 MB)');
  }
  const bytes = await readCapped(request.body, maxBytes);
  if (bytes === null) return fail(413, 'Request body too large (max 1 MB)');
  try {
    return { ok: true, value: JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) };
  } catch {
    return fail(400, 'Invalid JSON body');
  }
}
