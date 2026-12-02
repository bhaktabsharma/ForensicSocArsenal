/**
 * Streaming line reader for log files. Blobs are read in chunks (never loaded whole), gzip is detected from its
 * magic bytes and inflated with a hard cap on the inflated size (zip-bomb safeguard), over-long lines are cut at a
 * fixed length so a file without newlines cannot exhaust memory, and the loop yields to the UI and honours cancel.
 */
import { abortError } from '../bytes';

export interface ReadLinesOptions {
  signal?: AbortSignal;
  /** Stop after this many lines. Default 2,000,000. */
  maxLines?: number;
  /** Stop after this many (decompressed) bytes. Default 1 GiB. */
  maxBytes?: number;
  /** Lines longer than this are truncated. Default 65,536 characters. */
  maxLineChars?: number;
  /** `bytes` counts compressed input for gzip files, so it reaches `total` (the file size) at the end. */
  onProgress?: (bytes: number, total: number) => void;
  /** 'auto' (default) sniffs the gzip magic number. */
  gzip?: 'auto' | boolean;
}

export interface ReadLinesResult {
  lines: number;
  /** Decompressed bytes read. */
  bytes: number;
  /** Lines cut at `maxLineChars`. */
  truncatedLines: number;
  stoppedEarly: 'max-lines' | 'max-bytes' | null;
  gzip: boolean;
  /** U+FFFD characters produced by invalid UTF-8 (the decoder substitutes them, it never fails). */
  replacementChars: number;
}

export const DEFAULT_MAX_LINES = 2_000_000;
export const DEFAULT_MAX_LINE_CHARS = 65_536;

const tick = () => new Promise<void>((r) => setTimeout(r, 0));

function countReplacement(s: string): number {
  if (!s.includes('�')) return 0;
  let n = 0;
  for (let i = s.indexOf('�'); i !== -1; i = s.indexOf('�', i + 1)) n++;
  return n;
}

class LineSplitter {
  private cur = '';
  private overflow = false;
  lines = 0;
  truncatedLines = 0;
  replacementChars = 0;
  done = false;
  /** Text was left unprocessed after the line cap was reached. */
  dropped = false;

  constructor(
    private readonly onLine: (line: string, lineNo: number) => void,
    private readonly maxLines: number,
    private readonly maxChars: number,
  ) {}

  private append(s: string) {
    if (this.overflow || s.length === 0) return;
    this.cur += s;
    if (this.cur.length > this.maxChars) {
      this.cur = this.cur.slice(0, this.maxChars);
      this.overflow = true;
    }
  }

  private emit() {
    let line = this.cur;
    if (line.endsWith('\r')) line = line.slice(0, -1);
    if (this.overflow) this.truncatedLines++;
    this.cur = '';
    this.overflow = false;
    this.lines++;
    this.onLine(line, this.lines);
    if (this.lines >= this.maxLines) this.done = true;
  }

  push(text: string) {
    if (this.done) {
      if (text.length > 0) this.dropped = true;
      return;
    }
    this.replacementChars += countReplacement(text);
    let start = 0;
    while (!this.done) {
      const nl = text.indexOf('\n', start);
      if (nl < 0) {
        this.append(text.slice(start));
        return;
      }
      this.append(text.slice(start, nl));
      this.emit();
      start = nl + 1;
    }
    if (start < text.length) this.dropped = true;
  }

  finish() {
    if (!this.done && (this.cur.length > 0 || this.overflow)) this.emit();
  }
}

export async function readLines(source: Blob | string, onLine: (line: string, lineNo: number) => void, opts: ReadLinesOptions = {}): Promise<ReadLinesResult> {
  const maxLines = opts.maxLines ?? DEFAULT_MAX_LINES;
  const maxBytes = opts.maxBytes ?? 1024 * 1024 * 1024;
  const sp = new LineSplitter(onLine, maxLines, opts.maxLineChars ?? DEFAULT_MAX_LINE_CHARS);
  const throwIfAborted = () => {
    if (opts.signal?.aborted) throw abortError();
  };

  if (typeof source === 'string') {
    const total = source.length;
    const STEP = 1 << 20;
    let consumed = 0;
    // Split on a line boundary near each step so a line is never cut between pushes.
    for (let pos = 0; pos < total && !sp.done; ) {
      throwIfAborted();
      let end = Math.min(total, pos + STEP);
      if (end < total) {
        const nl = source.indexOf('\n', end);
        end = nl < 0 ? total : nl + 1;
      }
      sp.push(source.slice(pos, end));
      consumed = end;
      pos = end;
      opts.onProgress?.(consumed, total);
      await tick();
    }
    sp.finish();
    const more = sp.dropped || (sp.done && consumed < total);
    return { lines: sp.lines, bytes: consumed, truncatedLines: sp.truncatedLines, stoppedEarly: more ? 'max-lines' : null, gzip: false, replacementChars: sp.replacementChars };
  }

  let isGzip = false;
  if (opts.gzip === true) isGzip = true;
  else if (opts.gzip !== false && source.size >= 2) {
    const head = new Uint8Array(await source.slice(0, 2).arrayBuffer());
    isGzip = head[0] === 0x1f && head[1] === 0x8b;
  }
  if (isGzip && typeof DecompressionStream === 'undefined') throw new Error('This browser cannot decompress gzip (no DecompressionStream). Decompress the file first.');

  let compressedRead = 0;
  let stream: ReadableStream<Uint8Array> = source.stream() as ReadableStream<Uint8Array>;
  if (isGzip) {
    const counter = new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, ctl) {
        compressedRead += chunk.length;
        ctl.enqueue(chunk);
      },
    });
    stream = stream.pipeThrough(counter).pipeThrough(new DecompressionStream('gzip') as unknown as ReadableWritablePair<Uint8Array, Uint8Array>);
  }

  const reader = stream.getReader();
  const decoder = new TextDecoder('utf-8');
  let bytes = 0;
  let stopped: ReadLinesResult['stoppedEarly'] = null;
  let lastYield = performance.now();
  try {
    for (;;) {
      throwIfAborted();
      const { done, value } = await reader.read();
      if (done) break;
      let chunk = value;
      if (bytes + chunk.length > maxBytes) {
        chunk = chunk.subarray(0, Math.max(0, maxBytes - bytes));
        stopped = 'max-bytes';
      }
      bytes += chunk.length;
      sp.push(decoder.decode(chunk, { stream: true }));
      opts.onProgress?.(isGzip ? compressedRead : bytes, source.size);
      if (stopped || sp.done) break;
      if (performance.now() - lastYield > 30) {
        await tick();
        lastYield = performance.now();
      }
    }
    if (!stopped && !sp.done) sp.push(decoder.decode());
    sp.finish();
    if (sp.done && !stopped) {
      if (sp.dropped) stopped = 'max-lines';
      else {
        // Exactly at the cap: report truncation only if more data actually follows.
        const next = await reader.read().catch(() => ({ done: true, value: undefined }));
        if (!next.done && next.value && next.value.length > 0) stopped = 'max-lines';
      }
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
  return { lines: sp.lines, bytes, truncatedLines: sp.truncatedLines, stoppedEarly: stopped, gzip: isGzip, replacementChars: sp.replacementChars };
}
