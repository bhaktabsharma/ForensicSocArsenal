import { describe, expect, it } from 'vitest';
import { buildHexRows, formatHexdump, parseSearchQuery, searchBlob } from './hexdump';
import { extractStrings, extractStringsFromBlob, StringScanner } from './strings';
import { analyzeEntropy, classifyEntropy, entropyOfBytes } from './entropy';
import { compareBlobs } from './fileCompare';

const ascii = (s: string) => new TextEncoder().encode(s);
const utf16 = (s: string) => {
  const out = new Uint8Array(s.length * 2);
  for (let i = 0; i < s.length; i++) out[i * 2] = s.charCodeAt(i);
  return out;
};
const opts = { minLength: 4, ascii: true, utf16le: true, maxResults: 1000 };

describe('hexdump', () => {
  it('builds rows with printable ASCII and dots', () => {
    const rows = buildHexRows(new Uint8Array([0x41, 0x00, 0x7f, 0x7e]), 0x10, 16);
    expect(rows).toHaveLength(1);
    expect(rows[0].offset).toBe(0x10);
    expect(rows[0].ascii).toBe('A..~');
  });

  it('formats a classic hexdump line', () => {
    const line = formatHexdump(ascii('Hello, forensics!'));
    expect(line.split('\n')[0]).toBe('00000000  48 65 6c 6c 6f 2c 20 66  6f 72 65 6e 73 69 63 73  |Hello, forensics|');
    expect(line.split('\n')[1].startsWith('00000010  21')).toBe(true);
  });

  it('parses search queries per mode and rejects bad hex', () => {
    expect(Array.from(parseSearchQuery('de ad BE ef', 'hex'))).toEqual([0xde, 0xad, 0xbe, 0xef]);
    expect(Array.from(parseSearchQuery('AB', 'utf16le'))).toEqual([0x41, 0, 0x42, 0]);
    expect(() => parseSearchQuery('xyz', 'hex')).toThrow();
    expect(() => parseSearchQuery('', 'ascii')).toThrow();
  });

  it('finds matches across chunk boundaries and overlapping matches', async () => {
    const data = new Uint8Array(100);
    data.set(ascii('NEEDLE'), 22);
    data.set(ascii('NEEDLE'), 60);
    const blob = new Blob([data]);
    const r = await searchBlob(blob, ascii('NEEDLE'), { chunkSize: 23 });
    expect(r.offsets).toEqual([22, 60]);
    const overlap = await searchBlob(new Blob([ascii('aaaa')]), ascii('aa'), { chunkSize: 2 });
    expect(overlap.offsets).toEqual([0, 1, 2]);
  });

  it('caps hits and reports truncation', async () => {
    const r = await searchBlob(new Blob([ascii('abababab')]), ascii('ab'), { maxHits: 2 });
    expect(r.offsets).toEqual([0, 2]);
    expect(r.truncated).toBe(true);
  });
});

describe('strings extraction', () => {
  it('extracts ASCII strings with correct offsets and honours minimum length', () => {
    const data = new Uint8Array([0, 0, ...ascii('hello'), 0xff, ...ascii('hi'), 0, ...ascii('world!')]);
    const r = extractStrings(data, { ...opts, utf16le: false });
    expect(r.map((s) => [s.offset, s.value])).toEqual([
      [2, 'hello'],
      [11, 'world!'],
    ]);
  });

  it('extracts UTF-16LE strings at both alignments', () => {
    const even = new Uint8Array([...utf16('Kernel32'), 0xff, 0xff]);
    const odd = new Uint8Array([0xaa, ...utf16('Powershell'), 0xff, 0xff]);
    const e = extractStrings(even, { ...opts, ascii: false });
    expect(e).toHaveLength(1);
    expect(e[0]).toMatchObject({ offset: 0, encoding: 'utf16le', value: 'Kernel32', length: 8 });
    const o = extractStrings(odd, { ...opts, ascii: false });
    expect(o[0]).toMatchObject({ offset: 1, value: 'Powershell' });
  });

  it('does not report UTF-16 text as garbage ASCII fragments', () => {
    const r = extractStrings(utf16('cmd.exe /c whoami'), opts);
    expect(r.filter((s) => s.encoding === 'ascii')).toHaveLength(0);
    expect(r.find((s) => s.encoding === 'utf16le')?.value).toBe('cmd.exe /c whoami');
  });

  it('gives identical results when streamed in tiny chunks (boundary correctness)', () => {
    const data = new Uint8Array([...ascii('first-string'), 0, ...utf16('wide text here'), 0xff, ...ascii('tail end')]);
    const whole = extractStrings(data, opts);
    const scanner = new StringScanner(opts);
    for (let i = 0; i < data.length; i += 3) scanner.push(data.subarray(i, i + 3), i);
    expect(scanner.finish()).toEqual(whole);
  });

  it('streams a Blob and reports scan limits and result caps', async () => {
    const data = new Uint8Array([...ascii('aaaa'), 0, ...ascii('bbbb'), 0, ...ascii('cccc')]);
    const r = await extractStringsFromBlob(new Blob([data]), { ...opts, maxResults: 2 }, { chunkSize: 4 });
    expect(r.strings).toHaveLength(2);
    expect(r.truncatedResults).toBe(true);
    const limited = await extractStringsFromBlob(new Blob([data]), opts, { maxBytes: 6 });
    expect(limited.truncatedInput).toBe(true);
    expect(limited.scannedBytes).toBe(6);
  });

  it('clips very long runs but keeps the true length', () => {
    const long = new Uint8Array(5000).fill(0x41);
    const r = extractStrings(long, { ...opts, utf16le: false });
    expect(r[0].length).toBe(5000);
    expect(r[0].value.length).toBe(2048);
    expect(r[0].clipped).toBe(true);
  });

  it('returns nothing for empty input', () => {
    expect(extractStrings(new Uint8Array(0), opts)).toEqual([]);
  });
});

describe('entropy', () => {
  it('is 0 for constant data, 1 for two equiprobable values, 8 for all byte values', () => {
    expect(entropyOfBytes(new Uint8Array(1000))).toBe(0);
    expect(entropyOfBytes(new Uint8Array([0, 1, 0, 1, 0, 1, 0, 1]))).toBeCloseTo(1, 10);
    const all = new Uint8Array(256 * 4).map((_, i) => i & 0xff);
    expect(entropyOfBytes(all)).toBeCloseTo(8, 10);
    expect(entropyOfBytes(new Uint8Array(0))).toBe(0);
  });

  it('classifies bands', () => {
    expect(classifyEntropy(0).level).toBe('none');
    expect(classifyEntropy(3).level).toBe('low');
    expect(classifyEntropy(5.5).level).toBe('medium');
    expect(classifyEntropy(7).level).toBe('high');
    expect(classifyEntropy(7.9).level).toBe('very-high');
  });

  it('computes per-block entropy over a Blob with a clear low/high split', async () => {
    const low = new Uint8Array(4096);
    const high = new Uint8Array(4096).map((_, i) => (i * 167 + (i >> 3) * 13) & 0xff);
    const report = await analyzeEntropy(new Blob([low, high]), { minBlockSize: 1024 });
    expect(report.blockSize).toBe(1024);
    expect(report.blocks).toHaveLength(8);
    expect(report.blocks.slice(0, 4).every((b) => b === 0)).toBe(true);
    expect(report.blocks.slice(4).every((b) => b > 7)).toBe(true);
    expect(report.highEntropyRatio).toBeCloseTo(0.5, 5);
  });

  it('handles empty and tiny files', async () => {
    const empty = await analyzeEntropy(new Blob([]));
    expect(empty.overall).toBe(0);
    expect(empty.blocks).toEqual([]);
    const tiny = await analyzeEntropy(new Blob([new Uint8Array([1, 2, 3])]));
    expect(tiny.blocks).toHaveLength(1);
  });
});

describe('file comparison', () => {
  it('reports identical files', async () => {
    const r = await compareBlobs(new Blob([ascii('same bytes')]), new Blob([ascii('same bytes')]));
    expect(r.identical).toBe(true);
    expect(r.firstDifference).toBeNull();
    expect(r.ranges).toEqual([]);
  });

  it('locates differing ranges across chunk boundaries', async () => {
    const a = new Uint8Array(100);
    const b = new Uint8Array(100);
    b[10] = 1;
    b[11] = 1;
    b[50] = 9;
    b[99] = 2;
    const r = await compareBlobs(new Blob([a]), new Blob([b]), { chunkSize: 11 });
    expect(r.identical).toBe(false);
    expect(r.firstDifference).toBe(10);
    expect(r.differingBytes).toBe(4);
    expect(r.ranges).toEqual([
      { start: 10, length: 2 },
      { start: 50, length: 1 },
      { start: 99, length: 1 },
    ]);
  });

  it('treats a size difference as a difference even when the common prefix matches', async () => {
    const r = await compareBlobs(new Blob([ascii('abc')]), new Blob([ascii('abcdef')]));
    expect(r.identical).toBe(false);
    expect(r.differingBytes).toBe(0);
    expect(r.tailBytes).toBe(3);
    expect(r.firstDifference).toBe(3);
  });

  it('caps the number of reported ranges', async () => {
    const a = new Uint8Array(20);
    const b = new Uint8Array(20).map((_, i) => (i % 2 ? 1 : 0));
    const r = await compareBlobs(new Blob([a]), new Blob([b]), { maxRanges: 3 });
    expect(r.ranges).toHaveLength(3);
    expect(r.rangesTruncated).toBe(true);
    expect(r.differingBytes).toBe(10);
  });
});
