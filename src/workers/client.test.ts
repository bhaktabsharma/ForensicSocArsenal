import { describe, expect, it } from 'vitest';
import { runTask } from './client';

// Node has no global Worker, so these tests exercise the main-thread fallback path of the same handlers.
describe('runTask (main-thread fallback)', () => {
  it('hashes a blob and reports progress', async () => {
    const seen: number[] = [];
    const r = await runTask('hash', { blob: new Blob(['abc']), algos: ['md5', 'sha256'] }, { onProgress: (d) => seen.push(d) });
    expect(r.md5).toBe('900150983cd24fb0d6963f7d28e17f72');
    expect(r.sha256).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(seen.at(-1)).toBe(3);
  });

  it('rejects immediately when already aborted', async () => {
    const c = new AbortController();
    c.abort();
    await expect(runTask('hash', { blob: new Blob(['x']), algos: ['md5'] }, { signal: c.signal })).rejects.toMatchObject({ name: 'AbortError' });
  });

  it('extracts IOCs from the strings of a binary-like blob', async () => {
    const bytes = new Uint8Array([0, 1, 2, ...new TextEncoder().encode('connect http://evil.example.com/x now'), 0, 0xff]);
    const r = await runTask('iocFile', { blob: new Blob([bytes]), maxBytes: 1e6 });
    expect(r.iocs.map((i) => i.value)).toContain('http://evil.example.com/x');
    expect(r.truncatedInput).toBe(false);
  });

  it('handles an empty blob without error', async () => {
    const r = await runTask('strings', { blob: new Blob([]), opts: { minLength: 4, ascii: true, utf16le: true, maxResults: 10 }, maxBytes: 100 });
    expect(r.strings).toEqual([]);
  });
});
