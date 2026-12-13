import { afterEach, describe, expect, it, vi } from 'vitest';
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

describe('runTask with a timeout and requireWorker', () => {
  const g = globalThis as unknown as { Worker?: unknown };
  afterEach(() => {
    delete g.Worker;
    vi.useRealTimers();
  });

  it('refuses to run on the main thread when a worker is required', async () => {
    await expect(runTask('regex', { pattern: 'a', flags: '', text: 'a' }, { requireWorker: true })).rejects.toThrow(/background worker/);
  });
  it('runs on the main thread without requireWorker', async () => {
    const r = await runTask('regex', { pattern: 'a', flags: '', text: 'a' });
    expect(r.matches).toHaveLength(1);
  });
  it('terminates a worker that never answers and rejects with a TimeoutError', async () => {
    vi.useFakeTimers();
    const terminate = vi.fn();
    g.Worker = class { onmessage = null; onerror = null; postMessage() {} terminate = terminate; };
    const p = runTask('regex', { pattern: '(a+)+$', flags: '', text: 'x' }, { timeoutMs: 500, requireWorker: true });
    const assertion = expect(p).rejects.toMatchObject({ name: 'TimeoutError' });
    await vi.advanceTimersByTimeAsync(501);
    await assertion;
    expect(terminate).toHaveBeenCalledTimes(1);
  });
  it('does not time out a worker that answers in time, and clears the timer', async () => {
    vi.useFakeTimers();
    const terminate = vi.fn();
    class W {
      onmessage: ((e: { data: unknown }) => void) | null = null;
      onerror = null;
      terminate = terminate;
      postMessage() { setTimeout(() => this.onmessage?.({ data: { type: 'result', value: { ok: true } } }), 100); }
    }
    g.Worker = W;
    const p = runTask('regex', { pattern: 'a', flags: '', text: 'a' }, { timeoutMs: 500, requireWorker: true });
    await vi.advanceTimersByTimeAsync(150);
    await expect(p).resolves.toEqual({ ok: true });
    expect(terminate).toHaveBeenCalledTimes(1);
    expect(vi.getTimerCount()).toBe(0);
  });
  it('rejects instead of falling back when the worker fails to load and a worker is required', async () => {
    class W {
      onmessage = null;
      onerror: ((e: { preventDefault(): void; message: string }) => void) | null = null;
      terminate() {}
      postMessage() { queueMicrotask(() => this.onerror?.({ preventDefault() {}, message: 'load failed' })); }
    }
    g.Worker = W;
    await expect(runTask('regex', { pattern: 'a', flags: '', text: 'a' }, { requireWorker: true })).rejects.toThrow(/background worker/);
  });
});
