import { fromHex, isPrintableAscii, readSlice, throwIfAborted } from './bytes';

export interface HexRow {
  offset: number;
  bytes: number[];
  ascii: string;
}

export function buildHexRows(data: Uint8Array, baseOffset = 0, perRow = 16): HexRow[] {
  const rows: HexRow[] = [];
  for (let i = 0; i < data.length; i += perRow) {
    const slice = data.subarray(i, Math.min(i + perRow, data.length));
    let ascii = '';
    for (const b of slice) ascii += isPrintableAscii(b) ? String.fromCharCode(b) : '.';
    rows.push({ offset: baseOffset + i, bytes: Array.from(slice), ascii });
  }
  return rows;
}

/** Classic `hexdump -C` layout, useful for copy/export. */
export function formatHexdump(data: Uint8Array, baseOffset = 0, perRow = 16): string {
  const lines: string[] = [];
  for (const row of buildHexRows(data, baseOffset, perRow)) {
    const left = row.bytes.slice(0, perRow / 2).map((b) => b.toString(16).padStart(2, '0')).join(' ');
    const right = row.bytes.slice(perRow / 2).map((b) => b.toString(16).padStart(2, '0')).join(' ');
    const hex = `${left.padEnd((perRow / 2) * 3 - 1, ' ')}  ${right.padEnd((perRow / 2) * 3 - 1, ' ')}`;
    lines.push(`${row.offset.toString(16).padStart(8, '0')}  ${hex}  |${row.ascii}|`);
  }
  return lines.join('\n');
}

export type SearchMode = 'hex' | 'ascii' | 'utf16le';

export function parseSearchQuery(query: string, mode: SearchMode): Uint8Array {
  if (mode === 'hex') {
    const b = fromHex(query);
    if (b.length === 0) throw new Error('Enter at least one hex byte.');
    return b;
  }
  if (query.length === 0) throw new Error('Enter a search string.');
  if (mode === 'ascii') return new TextEncoder().encode(query);
  const out = new Uint8Array(query.length * 2);
  for (let i = 0; i < query.length; i++) {
    const c = query.charCodeAt(i);
    out[i * 2] = c & 0xff;
    out[i * 2 + 1] = c >> 8;
  }
  return out;
}

export interface SearchResult {
  offsets: number[];
  truncated: boolean;
}

/** Finds every occurrence of `needle` (overlapping matches included) without loading the whole Blob. */
export async function searchBlob(
  blob: Blob,
  needle: Uint8Array,
  opts: { from?: number; maxHits?: number; chunkSize?: number; signal?: AbortSignal } = {},
): Promise<SearchResult> {
  const maxHits = opts.maxHits ?? 1000;
  const chunk = opts.chunkSize ?? 1024 * 1024;
  const offsets: number[] = [];
  if (needle.length === 0) return { offsets, truncated: false };
  let pos = Math.max(0, opts.from ?? 0);
  while (pos < blob.size) {
    throwIfAborted(opts.signal);
    const data = await readSlice(blob, pos, pos + chunk + needle.length - 1);
    const limit = data.length - needle.length;
    for (let i = 0; i <= limit; i++) {
      if (data[i] !== needle[0]) continue;
      let ok = true;
      for (let j = 1; j < needle.length; j++) {
        if (data[i + j] !== needle[j]) {
          ok = false;
          break;
        }
      }
      if (ok) {
        // Matches that start in the overlap region are found by the next chunk.
        if (i >= chunk) break;
        offsets.push(pos + i);
        if (offsets.length >= maxHits) return { offsets, truncated: true };
      }
    }
    pos += chunk;
  }
  return { offsets, truncated: false };
}
