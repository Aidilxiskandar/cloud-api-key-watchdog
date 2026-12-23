// Tests for dashboard/public/js/zip.js. Fixture archives are built at test time with
// Python's zipfile (stdlib only) into a temp dir. Python: $WATCHDOG_PYTHON or python3.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readZip, normaliseName, ZipError } from '../public/js/zip.js';

const PYTHON = process.env.WATCHDOG_PYTHON || 'python3';
const MEGABYTE = 1024 * 1024;
const BOMB_BUDGET_MS = 5000;

const BUILD_FIXTURES = String.raw`
import sys, zipfile, os
out = sys.argv[1]
def make(name, entries, method=zipfile.ZIP_DEFLATED):
    with zipfile.ZipFile(os.path.join(out, name), "w", method) as zf:
        for item in entries:
            if isinstance(item, zipfile.ZipInfo):
                zf.writestr(item, b"")
            else:
                zf.writestr(item[0], item[1])

make("stored.zip", [("a.txt", b"hello stored"), ("b.env", b"KEY=value\n")], zipfile.ZIP_STORED)
make("deflated.zip", [
    zipfile.ZipInfo("src/"),
    zipfile.ZipInfo("src/lib/"),
    ("src/lib/config.py", b"api_key = 'x'\n" * 500),
    ("src/caf\u00e9.js", "const s = '\u00e9\U0001F600';".encode("utf-8")),
    ("bad-utf8.txt", b"ok \xff\xfe end"),
    ("bom.txt", b"\xef\xbb\xbfBOM first"),
    ("./dot/./x.txt", b"dot segments"),
    ("win\\path\\y.txt", b"backslashes"),
])
make("evil.zip", [
    ("../evil.txt", b"escape"),
    ("a/../../evil2.txt", b"escape"),
    ("/etc/passwd", b"absolute"),
    ("C:/windows/x.txt", b"drive"),
    ("..\\win-evil.txt", b"escape"),
    ("safe/ok.txt", b"kept"),
])
make("bomb.zip", [("zeros.bin", b"\0" * (60 * 1024 * 1024))])
make("two-halves.zip", [("a.bin", b"\0" * (30 * 1024 * 1024)), ("b.bin", b"\0" * (30 * 1024 * 1024))])
make("many.zip", [("f%d.txt" % i, b"x") for i in range(5)] + [("keep.env", b"y")])
make("encrypted.zip", [("secret.txt", b"flag set by the test, data is plain"), ("plain.txt", b"plain")])
make("empty.zip", [])
`;

let dir;
const load = (name) => {
  const buf = readFileSync(join(dir, name));
  return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
};
const asMap = (files) => Object.fromEntries(files.map((f) => [f.name, f.text]));

function patchCentral(buffer, mutate) {
  const bytes = new Uint8Array(buffer.slice(0));
  const view = new DataView(bytes.buffer);
  for (let i = 0; i + 4 <= bytes.length; i += 1) {
    if (view.getUint32(i, true) === 0x02014b50) mutate(view, i);
  }
  return bytes.buffer;
}

before(() => {
  dir = mkdtempSync(join(tmpdir(), 'watchdog-zip-'));
  execFileSync(PYTHON, ['-I', '-c', BUILD_FIXTURES, dir]);
});
after(() => rmSync(dir, { recursive: true, force: true }));

describe('readZip: valid archives', () => {
  test('stored entries', async () => {
    assert.deepEqual(await readZip(load('stored.zip')), [
      { name: 'a.txt', text: 'hello stored' },
      { name: 'b.env', text: 'KEY=value\n' },
    ]);
  });

  test('deflated entries, nested dirs skipped, names normalised, UTF-8 with replacement', async () => {
    const files = asMap(await readZip(load('deflated.zip')));
    assert.deepEqual(Object.keys(files).sort(), [
      'bad-utf8.txt', 'bom.txt', 'dot/x.txt', 'src/café.js', 'src/lib/config.py', 'win/path/y.txt',
    ]);
    assert.equal(files['src/lib/config.py'], "api_key = 'x'\n".repeat(500));
    assert.equal(files['src/café.js'], "const s = 'é\u{1F600}';");
    assert.equal(files['bad-utf8.txt'], 'ok \uFFFD\uFFFD end', 'like Python decode(errors="replace")');
    assert.equal(files['bom.txt'], '\uFEFFBOM first', 'BOM kept, like Python decode("utf-8")');
  });

  test('accepts a Uint8Array view with an offset', async () => {
    const zip = new Uint8Array(load('stored.zip'));
    const padded = new Uint8Array(zip.length + 7);
    padded.set(zip, 7);
    const files = await readZip(padded.subarray(7));
    assert.equal(files.length, 2);
  });

  test('empty archive gives an empty list', async () => {
    assert.deepEqual(await readZip(load('empty.zip')), []);
  });

  test('filter option skips entries before decompression', async () => {
    const files = await readZip(load('deflated.zip'), { filter: (n) => n.endsWith('.py') });
    assert.deepEqual(files.map((f) => f.name), ['src/lib/config.py']);
  });
});

describe('readZip: path tricks', () => {
  test('drops `..` and absolute entries, keeps safe ones', async () => {
    assert.deepEqual(await readZip(load('evil.zip')), [{ name: 'safe/ok.txt', text: 'kept' }]);
  });

  test('normaliseName', () => {
    assert.equal(normaliseName('a/./b//c.txt'), 'a/b/c.txt');
    assert.equal(normaliseName('a\\b.txt'), 'a/b.txt');
    assert.equal(normaliseName('../x'), null);
    assert.equal(normaliseName('a/b/../../x'), null);
    assert.equal(normaliseName('/x'), null);
    assert.equal(normaliseName('c:x'), null);
    assert.equal(normaliseName('./'), null);
    assert.equal(normaliseName('..foo/bar..'), '..foo/bar..', '`..` only as a whole segment');
  });
});

describe('readZip: limits and zip bombs', () => {
  test('60 MB of zeros is rejected using actual decompressed bytes', async () => {
    const start = performance.now();
    await assert.rejects(readZip(load('bomb.zip')), { name: 'ZipError', message: /size limit/ });
    assert.ok(performance.now() - start < BOMB_BUDGET_MS);
  });

  test('bomb is detected even when the declared size lies', async () => {
    const lying = patchCentral(load('bomb.zip'), (view, at) => view.setUint32(at + 24, 10, true));
    await assert.rejects(readZip(lying), { name: 'ZipError', message: /size limit/ });
  });

  test('running total across entries is enforced', async () => {
    await assert.rejects(readZip(load('two-halves.zip')), /size limit/);
    const files = await readZip(load('two-halves.zip'), { maxTotalBytes: 61 * MEGABYTE });
    assert.equal(files.length, 2);
  });

  test('stored data larger than the budget is rejected', async () => {
    await assert.rejects(readZip(load('stored.zip'), { maxTotalBytes: 5 }), /size limit/);
  });

  test('maxFiles is enforced (after filtering)', async () => {
    await assert.rejects(readZip(load('many.zip'), { maxFiles: 3 }), /6 files; the limit is 3/);
    const files = await readZip(load('many.zip'), { maxFiles: 1, filter: (n) => n.endsWith('.env') });
    assert.deepEqual(files, [{ name: 'keep.env', text: 'y' }]);
  });
});

describe('readZip: rejected archives', () => {
  test('encrypted entry', async () => {
    // Python's zipfile cannot write encrypted entries, so set the "encrypted" flag bit
    // (general purpose bit 0) on the central directory records directly.
    const flagged = patchCentral(load('encrypted.zip'), (view, at) => view.setUint16(at + 8, view.getUint16(at + 8, true) | 1, true));
    await assert.rejects(readZip(flagged), { name: 'ZipError', message: /Encrypted.*secret\.txt/ });
  });

  test('ZIP64 end record markers', async () => {
    const bytes = new Uint8Array(load('stored.zip').slice(0));
    const eocd = bytes.length - 22;
    new DataView(bytes.buffer).setUint16(eocd + 10, 0xffff, true);
    await assert.rejects(readZip(bytes.buffer), /ZIP64/);
  });

  test('ZIP64 entry sizes', async () => {
    const patched = patchCentral(load('stored.zip'), (view, at) => view.setUint32(at + 20, 0xffffffff, true));
    await assert.rejects(readZip(patched), /ZIP64 entries/);
  });

  test('unsupported compression method', async () => {
    const patched = patchCentral(load('stored.zip'), (view, at) => view.setUint16(at + 10, 99, true));
    await assert.rejects(readZip(patched), /Unsupported compression method 99/);
  });

  test('CRC mismatch', async () => {
    const patched = patchCentral(load('stored.zip'), (view, at) => view.setUint32(at + 16, 0, true));
    await assert.rejects(readZip(patched), /CRC mismatch/);
  });

  test('corrupt deflate stream', async () => {
    const bytes = new Uint8Array(load('deflated.zip').slice(0));
    const view = new DataView(bytes.buffer);
    let local = -1;
    for (let i = 0; i < bytes.length - 4; i += 1) {
      if (view.getUint32(i, true) === 0x04034b50 && view.getUint16(i + 8, true) === 8) { local = i; break; }
    }
    const dataStart = local + 30 + view.getUint16(local + 26, true) + view.getUint16(local + 28, true);
    bytes.fill(0xff, dataStart, dataStart + 8);
    await assert.rejects(readZip(bytes.buffer), { name: 'ZipError', message: /Corrupt ZIP/ });
  });

  test('garbage input gives a clear error', async () => {
    const garbage = new TextEncoder().encode('this is definitely not a zip file, just some text').buffer;
    await assert.rejects(readZip(garbage), { name: 'ZipError', message: /Not a ZIP file/ });
    await assert.rejects(readZip(new ArrayBuffer(3)), /too small/);
    const truncated = load('stored.zip').slice(0, 40);
    await assert.rejects(readZip(truncated), ZipError);
  });

  test('wrong input type', async () => {
    await assert.rejects(readZip('not a buffer'), TypeError);
  });
});
