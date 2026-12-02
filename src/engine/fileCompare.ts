import { readSlice, throwIfAborted } from './bytes';

export interface DiffRange {
  start: number;
  length: number;
}

export interface CompareResult {
  sizeA: number;
  sizeB: number;
  /** Same size and every byte equal. */
  identical: boolean;
  firstDifference: number | null;
  /** Differing bytes within the overlapping region. */
  differingBytes: number;
  comparedBytes: number;
  /** Bytes present in only one file (size difference). */
  tailBytes: number;
  ranges: DiffRange[];
  rangesTruncated: boolean;
}

/** Byte-by-byte comparison in bounded memory. Neither input is modified. */
export async function compareBlobs(
  a: Blob,
  b: Blob,
  opts: { chunkSize?: number; maxRanges?: number; signal?: AbortSignal; onProgress?: (done: number, total: number) => void } = {},
): Promise<CompareResult> {
  const chunk = opts.chunkSize ?? 1024 * 1024;
  const maxRanges = opts.maxRanges ?? 500;
  const common = Math.min(a.size, b.size);
  const ranges: DiffRange[] = [];
  let rangesTruncated = false;
  let differing = 0;
  let first: number | null = null;
  let open: DiffRange | null = null;

  const closeRange = () => {
    if (!open) return;
    if (ranges.length < maxRanges) ranges.push(open);
    else rangesTruncated = true;
    open = null;
  };

  for (let off = 0; off < common; off += chunk) {
    throwIfAborted(opts.signal);
    const end = Math.min(off + chunk, common);
    const [da, db] = await Promise.all([readSlice(a, off, end), readSlice(b, off, end)]);
    for (let i = 0; i < da.length; i++) {
      if (da[i] !== db[i]) {
        const abs = off + i;
        if (first === null) first = abs;
        differing++;
        if (open && open.start + open.length === abs) open.length++;
        else {
          closeRange();
          open = { start: abs, length: 1 };
        }
      } else if (open) {
        closeRange();
      }
    }
    opts.onProgress?.(end, common);
  }
  closeRange();

  const tailBytes = Math.abs(a.size - b.size);
  if (tailBytes > 0 && first === null) first = common;
  return {
    sizeA: a.size,
    sizeB: b.size,
    identical: a.size === b.size && differing === 0,
    firstDifference: first,
    differingBytes: differing,
    comparedBytes: common,
    tailBytes,
    ranges,
    rangesTruncated,
  };
}
