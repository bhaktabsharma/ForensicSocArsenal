import { readChunks } from './bytes';

export interface StringsOptions {
  minLength: number;
  ascii: boolean;
  utf16le: boolean;
  maxResults: number;
}

export interface ExtractedString {
  offset: number;
  encoding: 'ascii' | 'utf16le';
  /** True length in characters (value may be shortened for very long runs). */
  length: number;
  value: string;
  clipped: boolean;
}

const MAX_STORED_CHARS = 2048;

interface Run {
  start: number;
  chars: number[];
  len: number;
}

const isPrint = (b: number) => (b >= 0x20 && b <= 0x7e) || b === 0x09;

/**
 * Streaming string scanner. Handles runs that span chunk boundaries so results
 * are identical whether the input is fed in one piece or many.
 *
 * Detects 7-bit printable ASCII (plus TAB) and UTF-16LE text whose characters
 * are in the same range. UTF-16BE and non-Latin UTF-16 are NOT detected.
 */
export class StringScanner {
  private results: ExtractedString[] = [];
  private capped = false;
  private ascii: Run | null = null;
  private wide: [Run | null, Run | null] = [null, null];
  private prev = -1;

  constructor(private readonly opts: StringsOptions) {}

  get truncated(): boolean {
    return this.capped;
  }

  push(data: Uint8Array, baseOffset: number): void {
    const { ascii, utf16le } = this.opts;
    for (let i = 0; i < data.length; i++) {
      const b = data[i];
      const pos = baseOffset + i;
      if (ascii) {
        if (isPrint(b)) {
          if (!this.ascii) this.ascii = { start: pos, chars: [], len: 0 };
          this.ascii.len++;
          if (this.ascii.chars.length < MAX_STORED_CHARS) this.ascii.chars.push(b);
        } else if (this.ascii) {
          this.flush(this.ascii, 'ascii');
          this.ascii = null;
        }
      }
      if (utf16le && this.prev >= 0 && pos > 0) {
        const o = pos - 1;
        const par = o & 1;
        const valid = b === 0 && isPrint(this.prev);
        const run = this.wide[par];
        if (run) {
          if (valid) {
            run.len++;
            if (run.chars.length < MAX_STORED_CHARS) run.chars.push(this.prev);
          } else {
            this.flush(run, 'utf16le');
            this.wide[par] = null;
          }
        } else if (valid) {
          this.wide[par] = { start: o, chars: [this.prev], len: 1 };
        }
      }
      this.prev = b;
    }
  }

  finish(): ExtractedString[] {
    if (this.ascii) this.flush(this.ascii, 'ascii');
    for (const r of this.wide) if (r) this.flush(r, 'utf16le');
    this.ascii = null;
    this.wide = [null, null];
    return this.results.sort((a, b) => a.offset - b.offset || (a.encoding === 'ascii' ? -1 : 1));
  }

  private flush(run: Run, encoding: 'ascii' | 'utf16le'): void {
    if (run.len < this.opts.minLength) return;
    if (this.results.length >= this.opts.maxResults) {
      this.capped = true;
      return;
    }
    let value = '';
    for (const c of run.chars) value += String.fromCharCode(c);
    this.results.push({ offset: run.start, encoding, length: run.len, value, clipped: run.len > run.chars.length });
  }
}

export function extractStrings(data: Uint8Array, opts: StringsOptions, baseOffset = 0): ExtractedString[] {
  const s = new StringScanner(opts);
  s.push(data, baseOffset);
  return s.finish();
}

export interface BlobStringsResult {
  strings: ExtractedString[];
  scannedBytes: number;
  truncatedInput: boolean;
  truncatedResults: boolean;
}

export async function extractStringsFromBlob(
  blob: Blob,
  opts: StringsOptions,
  run: { maxBytes?: number; signal?: AbortSignal; onProgress?: (done: number, total: number) => void; chunkSize?: number } = {},
): Promise<BlobStringsResult> {
  const scanner = new StringScanner(opts);
  const limit = Math.min(blob.size, run.maxBytes ?? blob.size);
  let scanned = 0;
  for await (const { offset, data } of readChunks(blob, { chunkSize: run.chunkSize ?? 4 * 1024 * 1024, signal: run.signal, maxBytes: limit })) {
    scanner.push(data, offset);
    scanned += data.length;
    run.onProgress?.(scanned, limit);
  }
  const strings = scanner.finish();
  return { strings, scannedBytes: scanned, truncatedInput: limit < blob.size, truncatedResults: scanner.truncated };
}
