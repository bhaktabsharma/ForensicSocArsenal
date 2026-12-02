/** Low-level byte helpers shared by every forensic engine module. Pure functions, no DOM access. */

export function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return '—';
  if (n < 1024) return `${n} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v >= 100 ? 0 : v >= 10 ? 1 : 2)} ${units[i]}`;
}

export function toHex(bytes: Uint8Array, sep = ''): string {
  const out: string[] = new Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) out[i] = bytes[i].toString(16).padStart(2, '0');
  return out.join(sep);
}

/** Parses hex text. Accepts whitespace, ':' or '-' separators, "0x" prefixes and "\x" escapes. */
export function fromHex(input: string): Uint8Array {
  const cleaned = input
    .replace(/\\x/gi, '')
    .replace(/0x/gi, '')
    .replace(/[\s:,\-]/g, '');
  if (cleaned.length === 0) return new Uint8Array(0);
  if (!/^[0-9a-fA-F]+$/.test(cleaned)) throw new Error('Input contains non-hexadecimal characters.');
  if (cleaned.length % 2 !== 0) throw new Error('Hex input has an odd number of digits.');
  const out = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(cleaned.substr(i * 2, 2), 16);
  return out;
}

export function isPrintableAscii(b: number): boolean {
  return b >= 0x20 && b <= 0x7e;
}

export async function readSlice(blob: Blob, start: number, end: number): Promise<Uint8Array> {
  const s = Math.max(0, Math.min(start, blob.size));
  const e = Math.max(s, Math.min(end, blob.size));
  return new Uint8Array(await blob.slice(s, e).arrayBuffer());
}

export function abortError(): Error {
  const e = new Error('Operation cancelled.');
  e.name = 'AbortError';
  return e;
}

export function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) throw abortError();
}

export interface ChunkOptions {
  chunkSize?: number;
  signal?: AbortSignal;
  /** Stop reading after this many bytes (the caller reports truncation). */
  maxBytes?: number;
}

export const DEFAULT_CHUNK = 4 * 1024 * 1024;

/** Sequentially yields chunks of a Blob together with their absolute offset. */
export async function* readChunks(
  blob: Blob,
  opts: ChunkOptions = {},
): AsyncGenerator<{ offset: number; data: Uint8Array }> {
  const chunkSize = opts.chunkSize ?? DEFAULT_CHUNK;
  const limit = Math.min(blob.size, opts.maxBytes ?? blob.size);
  for (let offset = 0; offset < limit; offset += chunkSize) {
    throwIfAborted(opts.signal);
    const data = await readSlice(blob, offset, Math.min(offset + chunkSize, limit));
    yield { offset, data };
  }
}

export function concatBytes(parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function startsWith(bytes: Uint8Array, prefix: number[], offset = 0): boolean {
  if (bytes.length < offset + prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) if (bytes[offset + i] !== prefix[i]) return false;
  return true;
}

export function asciiAt(bytes: Uint8Array, offset: number, length: number): string {
  let s = '';
  for (let i = offset; i < Math.min(bytes.length, offset + length); i++) s += String.fromCharCode(bytes[i]);
  return s;
}

/** Triggers a browser download. Browser-only; never used inside engines. */
export function downloadBlob(data: BlobPart, filename: string, mime = 'application/octet-stream'): void {
  const url = URL.createObjectURL(new Blob([data], { type: mime }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
