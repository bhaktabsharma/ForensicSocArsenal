import { describe, expect, it } from 'vitest';
import { compareHashes, hashBlob, hashBytes, hashText, identifyHashType, normalizeHash, parseChecksumFile } from './hashing';

// Reference digests for "abc" (FIPS 180 / RFC 1321 test vectors).
const ABC = {
  md5: '900150983cd24fb0d6963f7d28e17f72',
  sha1: 'a9993e364706816aba3e25717850c26c9cd0d89d',
  sha256: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
  sha384:
    'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7',
  sha512:
    'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
};

describe('hashing', () => {
  it('matches published test vectors for all algorithms', async () => {
    const r = await hashText('abc', ['md5', 'sha1', 'sha256', 'sha384', 'sha512']);
    expect(r).toEqual(ABC);
  });

  it('hashes the empty input to the known empty digests', async () => {
    const r = await hashBytes(new Uint8Array(0), ['md5', 'sha1', 'sha256']);
    expect(r.md5).toBe('d41d8cd98f00b204e9800998ecf8427e');
    expect(r.sha1).toBe('da39a3ee5e6b4b0d3255bfef95601890afd80709');
    expect(r.sha256).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  });

  it('streams a Blob in small chunks and equals the single-shot digest', async () => {
    const data = new Uint8Array(100_003).map((_, i) => (i * 31 + 7) & 0xff);
    const whole = await hashBytes(data, ['sha256', 'md5']);
    const progress: number[] = [];
    const streamed = await hashBlob(new Blob([data]), ['sha256', 'md5'], {
      chunkSize: 4096,
      onProgress: (p) => progress.push(p),
    });
    expect(streamed).toEqual(whole);
    expect(progress[0]).toBe(0);
    expect(progress[progress.length - 1]).toBe(data.length);
  });

  it('hashes an empty Blob', async () => {
    const r = await hashBlob(new Blob([]), ['sha1']);
    expect(r.sha1).toBe('da39a3ee5e6b4b0d3255bfef95601890afd80709');
  });

  it('honours AbortSignal', async () => {
    const ctrl = new AbortController();
    ctrl.abort();
    await expect(hashBlob(new Blob([new Uint8Array(10_000)]), ['md5'], { chunkSize: 1024, signal: ctrl.signal })).rejects.toThrow(
      /cancelled/i,
    );
  });

  it('hashes unicode text as UTF-8', async () => {
    const r = await hashText('é', ['sha256']);
    // UTF-8 bytes C3 A9
    const bytes = await hashBytes(new Uint8Array([0xc3, 0xa9]), ['sha256']);
    expect(r.sha256).toBe(bytes.sha256);
  });
});

describe('hash helpers', () => {
  it('normalizes prefixes, case and separators', () => {
    expect(normalizeHash('  SHA256: BA78:16BF ')).toBe('ba7816bf');
    expect(normalizeHash('0xABCD')).toBe('abcd');
  });

  it('identifies hash type by length and rejects non-hex', () => {
    expect(identifyHashType(ABC.md5)).toEqual(['md5']);
    expect(identifyHashType(ABC.sha256)).toEqual(['sha256']);
    expect(identifyHashType('xyz')).toEqual([]);
    expect(identifyHashType('abcd')).toEqual([]);
  });

  it('compares hashes ignoring case and whitespace', () => {
    expect(compareHashes(ABC.md5.toUpperCase(), ` ${ABC.md5} `).equal).toBe(true);
    const diff = compareHashes(ABC.md5, ABC.md5.slice(0, 10) + 'ffff' + ABC.md5.slice(14));
    expect(diff.equal).toBe(false);
    expect(diff.firstDifference).toBe(10);
  });

  it('never reports two empty or invalid values as equal', () => {
    expect(compareHashes('', '').equal).toBe(false);
    expect(compareHashes('zz', 'zz').equal).toBe(false);
  });

  it('parses GNU and BSD checksum files', () => {
    const text = [
      '# comment',
      `${ABC.sha256}  report final.pdf`,
      `${ABC.md5} *binary.bin`,
      `SHA256 (a.txt) = ${ABC.sha256}`,
      'garbage line',
    ].join('\n');
    const e = parseChecksumFile(text);
    expect(e).toHaveLength(3);
    expect(e[0]).toMatchObject({ filename: 'report final.pdf', algorithm: 'sha256' });
    expect(e[1]).toMatchObject({ filename: 'binary.bin', algorithm: 'md5' });
    expect(e[2]).toMatchObject({ filename: 'a.txt', algorithm: 'sha256' });
  });
});
