// Read uploaded files (and .zip archives via zip.readZip) into
// [{ name, text }] for the detector. Size caps keep the tab responsive.
// readZip and shouldScan are injected so this module is testable in Node.

export const MAX_FILES = 2000;
export const MAX_TEXT_FILE_BYTES = 1024 * 1024;
export const MAX_ZIP_BYTES = 50 * 1024 * 1024;
export const MAX_TOTAL_BYTES = 50 * 1024 * 1024;

const MB = 1024 * 1024;

export function isZipName(name) {
  return /\.zip$/i.test(String(name));
}

export function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n >= MB) return `${(n / MB).toFixed(1)} MB`;
  if (n >= 1024) return `${Math.round(n / 1024)} KB`;
  return `${n} B`;
}

/**
 * Check the selection before reading anything. Returns { ok, error }.
 * files: array-like of { name, size }.
 */
export function checkSelection(files) {
  const list = Array.from(files || []);
  if (!list.length) return { ok: false, error: 'Choose at least one file or .zip archive.' };
  if (list.length > MAX_FILES) return { ok: false, error: `Too many files: the limit is ${MAX_FILES} per scan.` };
  const total = list.reduce((sum, f) => sum + (Number(f.size) || 0), 0);
  if (total > MAX_TOTAL_BYTES) {
    return { ok: false, error: `The selection is ${formatBytes(total)}; the limit is ${formatBytes(MAX_TOTAL_BYTES)} per scan.` };
  }
  const bigZip = list.find((f) => isZipName(f.name) && f.size > MAX_ZIP_BYTES);
  if (bigZip) return { ok: false, error: `${bigZip.name} is larger than ${formatBytes(MAX_ZIP_BYTES)}.` };
  return { ok: true, error: '' };
}

/**
 * Read files into scannable text entries.
 * deps: { readZip, shouldScan }
 * Returns { entries: [{ name, text }], skipped: [{ name, reason }] }.
 */
export async function collectEntries(files, { readZip, shouldScan }) {
  const entries = [];
  const skipped = [];
  for (const file of Array.from(files || [])) {
    const name = file.name;
    if (isZipName(name)) {
      try {
        // filter: entries shouldScan rejects are never decompressed by zip.js
        const inner = await readZip(await file.arrayBuffer(), { filter: shouldScan, maxFiles: MAX_FILES, maxTotalBytes: MAX_TOTAL_BYTES });
        inner.forEach((item) => {
          const fullName = `${name}/${item.name}`;
          if (!shouldScan(item.name)) skipped.push({ name: fullName, reason: 'file type is not scanned' });
          else if (item.text.length > MAX_TEXT_FILE_BYTES) skipped.push({ name: fullName, reason: 'larger than 1 MB' });
          else entries.push({ name: fullName, text: item.text });
        });
      } catch (error) {
        skipped.push({ name, reason: `could not read the archive (${error && error.message ? error.message : 'unknown error'})` });
      }
    } else if (!shouldScan(name)) {
      skipped.push({ name, reason: 'file type is not scanned' });
    } else if (file.size > MAX_TEXT_FILE_BYTES) {
      skipped.push({ name, reason: 'larger than 1 MB' });
    } else {
      try {
        entries.push({ name, text: await file.text() });
      } catch {
        skipped.push({ name, reason: 'could not be read' });
      }
    }
  }
  return { entries, skipped };
}
