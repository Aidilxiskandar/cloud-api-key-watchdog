// Minimal, defensive ZIP reader for the browser scanner (zero dependencies, ES module).
// Supports stored (0) and deflate (8) entries via DecompressionStream('deflate-raw').
// Rejects encrypted entries, ZIP64 and multi-disk archives with a clear error, skips
// directories, drops entries with unsafe paths, verifies CRC-32 and enforces limits on
// the number of files and on ACTUAL decompressed bytes (declared sizes are not trusted).

const SIG_EOCD = 0x06054b50;
const SIG_ZIP64_LOCATOR = 0x07064b50;
const SIG_CENTRAL = 0x02014b50;
const SIG_LOCAL = 0x04034b50;
const EOCD_MIN_SIZE = 22;
const ZIP64_LOCATOR_SIZE = 20;
const MAX_COMMENT_SIZE = 0xffff;
const CENTRAL_HEADER_SIZE = 46;
const LOCAL_HEADER_SIZE = 30;
const U16_MAX = 0xffff;
const U32_MAX = 0xffffffff;
const FLAG_ENCRYPTED = 0x0001;
const FLAG_STRONG_ENCRYPTION = 0x0040;
const METHOD_STORED = 0;
const METHOD_DEFLATE = 8;
const MEGABYTE = 1024 * 1024;

export const DEFAULT_MAX_FILES = 2000;
export const DEFAULT_MAX_TOTAL_BYTES = 50 * MEGABYTE;

export class ZipError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ZipError';
  }
}

function toBytes(input) {
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  throw new TypeError('readZip expects an ArrayBuffer or a typed array');
}

function findEndOfCentralDirectory(view) {
  const last = view.byteLength - EOCD_MIN_SIZE;
  const first = Math.max(0, last - MAX_COMMENT_SIZE);
  for (let offset = last; offset >= first; offset -= 1) {
    if (view.getUint32(offset, true) === SIG_EOCD) return offset;
  }
  throw new ZipError('Not a ZIP file: end of central directory record not found');
}

function readEndRecord(view) {
  const offset = findEndOfCentralDirectory(view);
  const record = {
    disk: view.getUint16(offset + 4, true),
    cdDisk: view.getUint16(offset + 6, true),
    entries: view.getUint16(offset + 10, true),
    cdSize: view.getUint32(offset + 12, true),
    cdOffset: view.getUint32(offset + 16, true),
  };
  const locatorAt = offset - ZIP64_LOCATOR_SIZE;
  const hasZip64Locator = locatorAt >= 0 && view.getUint32(locatorAt, true) === SIG_ZIP64_LOCATOR;
  if (hasZip64Locator || record.entries === U16_MAX || record.cdOffset === U32_MAX || record.cdSize === U32_MAX) {
    throw new ZipError('ZIP64 archives are not supported');
  }
  if (record.disk !== 0 || record.cdDisk !== 0) {
    throw new ZipError('Multi-disk (split) ZIP archives are not supported');
  }
  if (record.cdOffset + record.cdSize > offset) {
    throw new ZipError('Corrupt ZIP: central directory is out of bounds');
  }
  return record;
}

const utf8 = new TextDecoder('utf-8', { fatal: false, ignoreBOM: true });

function readCentralEntry(view, bytes, offset) {
  if (offset + CENTRAL_HEADER_SIZE > view.byteLength || view.getUint32(offset, true) !== SIG_CENTRAL) {
    throw new ZipError('Corrupt ZIP: bad central directory entry');
  }
  const nameLength = view.getUint16(offset + 28, true);
  const extraLength = view.getUint16(offset + 30, true);
  const commentLength = view.getUint16(offset + 32, true);
  const nameStart = offset + CENTRAL_HEADER_SIZE;
  if (nameStart + nameLength > view.byteLength) throw new ZipError('Corrupt ZIP: entry name out of bounds');
  return {
    entry: {
      flags: view.getUint16(offset + 8, true),
      method: view.getUint16(offset + 10, true),
      crc: view.getUint32(offset + 16, true),
      compressedSize: view.getUint32(offset + 20, true),
      uncompressedSize: view.getUint32(offset + 24, true),
      localOffset: view.getUint32(offset + 42, true),
      rawName: utf8.decode(bytes.subarray(nameStart, nameStart + nameLength)),
    },
    next: nameStart + nameLength + extraLength + commentLength,
  };
}

function readCentralDirectory(view, bytes, record) {
  const entries = [];
  let offset = record.cdOffset;
  for (let i = 0; i < record.entries; i += 1) {
    const { entry, next } = readCentralEntry(view, bytes, offset);
    entries.push(entry);
    offset = next;
  }
  return entries;
}

/** Normalise a ZIP path; returns null for paths that must be dropped (absolute or `..`). */
export function normaliseName(rawName) {
  const name = rawName.replace(/\\/g, '/');
  if (name.startsWith('/') || /^[A-Za-z]:/.test(name)) return null;
  const segments = name.split('/').filter((s) => s !== '' && s !== '.');
  if (segments.includes('..') || segments.length === 0) return null;
  return segments.join('/');
}

function assertSupported(entry) {
  if (entry.flags & (FLAG_ENCRYPTED | FLAG_STRONG_ENCRYPTION)) {
    throw new ZipError(`Encrypted ZIP entries are not supported: ${entry.rawName}`);
  }
  if (entry.compressedSize === U32_MAX || entry.uncompressedSize === U32_MAX || entry.localOffset === U32_MAX) {
    throw new ZipError(`ZIP64 entries are not supported: ${entry.rawName}`);
  }
  if (entry.method !== METHOD_STORED && entry.method !== METHOD_DEFLATE) {
    throw new ZipError(`Unsupported compression method ${entry.method} for entry: ${entry.rawName}`);
  }
}

function compressedData(view, bytes, entry) {
  const at = entry.localOffset;
  if (at + LOCAL_HEADER_SIZE > view.byteLength || view.getUint32(at, true) !== SIG_LOCAL) {
    throw new ZipError(`Corrupt ZIP: bad local header for entry: ${entry.rawName}`);
  }
  const start = at + LOCAL_HEADER_SIZE + view.getUint16(at + 26, true) + view.getUint16(at + 28, true);
  const end = start + entry.compressedSize;
  if (end > view.byteLength) throw new ZipError(`Corrupt ZIP: data out of bounds for entry: ${entry.rawName}`);
  return bytes.subarray(start, end);
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(chunks) {
  let crc = U32_MAX;
  for (const chunk of chunks) {
    for (let i = 0; i < chunk.length; i += 1) crc = CRC_TABLE[(crc ^ chunk[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ U32_MAX) >>> 0;
}

/** Inflate while counting real output bytes; aborts as soon as the budget is exceeded. */
async function inflate(data, budget, name) {
  const reader = new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader();
  const chunks = [];
  let produced = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return { chunks, produced };
      produced += value.byteLength;
      if (produced > budget) throw new ZipError('ZIP exceeds the uncompressed size limit (possible zip bomb)');
      chunks.push(value);
    }
  } catch (error) {
    await reader.cancel().catch(() => {});
    if (error instanceof ZipError) throw error;
    throw new ZipError(`Corrupt ZIP: could not inflate entry: ${name}`);
  }
}

async function extract(view, bytes, entry, budget) {
  const data = compressedData(view, bytes, entry);
  if (entry.method === METHOD_STORED && data.byteLength > budget) {
    throw new ZipError('ZIP exceeds the uncompressed size limit (possible zip bomb)');
  }
  const { chunks, produced } = entry.method === METHOD_STORED
    ? { chunks: [data], produced: data.byteLength }
    : await inflate(data, budget, entry.rawName);
  if (crc32(chunks) !== entry.crc) throw new ZipError(`Corrupt ZIP: CRC mismatch for entry: ${entry.rawName}`);
  return { chunks, produced };
}

function decodeText(chunks, length) {
  if (chunks.length === 1) return utf8.decode(chunks[0]);
  const joined = new Uint8Array(length);
  let at = 0;
  for (const chunk of chunks) {
    joined.set(chunk, at);
    at += chunk.byteLength;
  }
  return utf8.decode(joined);
}

function selectEntries(entries, filter, maxFiles) {
  const files = entries
    .filter((entry) => !entry.rawName.endsWith('/') && !entry.rawName.endsWith('\\'))
    .map((entry) => ({ ...entry, name: normaliseName(entry.rawName) }))
    .filter((entry) => entry.name !== null && filter(entry.name));
  if (files.length > maxFiles) {
    throw new ZipError(`ZIP has ${files.length} files; the limit is ${maxFiles}`);
  }
  files.forEach(assertSupported);
  return files;
}

/**
 * Read a ZIP archive into `[{ name, text }]` (UTF-8, invalid bytes become U+FFFD, a BOM is kept).
 * Options: maxFiles, maxTotalBytes (actual decompressed bytes across all entries), and an
 * optional `filter(name) => boolean` (e.g. detector's shouldScan) so skipped entries are never
 * decompressed and do not count towards the limits. Throws ZipError with a readable message.
 */
export async function readZip(input, {
  maxFiles = DEFAULT_MAX_FILES,
  maxTotalBytes = DEFAULT_MAX_TOTAL_BYTES,
  filter = () => true,
} = {}) {
  const bytes = toBytes(input);
  if (bytes.byteLength < EOCD_MIN_SIZE) throw new ZipError('Not a ZIP file: input is too small');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const record = readEndRecord(view);
  const files = selectEntries(readCentralDirectory(view, bytes, record), filter, maxFiles);
  const results = [];
  let total = 0;
  for (const entry of files) {
    const { chunks, produced } = await extract(view, bytes, entry, maxTotalBytes - total);
    total += produced;
    results.push({ name: entry.name, text: decodeText(chunks, produced) });
  }
  return results;
}
