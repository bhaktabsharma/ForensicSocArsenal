import { readChunks } from './bytes';

/** Shannon entropy in bits per byte (0 = constant data, 8 = uniformly random). */
export function shannonFromCounts(counts: ArrayLike<number>, total: number): number {
  if (total <= 0) return 0;
  let h = 0;
  for (let i = 0; i < counts.length; i++) {
    const c = counts[i];
    if (c > 0) {
      const p = c / total;
      h -= p * Math.log2(p);
    }
  }
  // Guard against -0 and tiny negative rounding.
  return h < 1e-12 ? 0 : h;
}

export function entropyOfBytes(bytes: Uint8Array): number {
  const counts = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) counts[bytes[i]]++;
  return shannonFromCounts(counts, bytes.length);
}

export type EntropyClass = 'none' | 'low' | 'medium' | 'high' | 'very-high';

export interface EntropyClassification {
  level: EntropyClass;
  label: string;
  description: string;
}

/**
 * Heuristic bands. They describe statistical randomness only; they cannot
 * prove that data is encrypted, compressed or packed.
 */
export function classifyEntropy(e: number): EntropyClassification {
  if (e < 1) return { level: 'none', label: 'Near-constant', description: 'Padding, zero-fill or highly repetitive data.' };
  if (e < 4.5) return { level: 'low', label: 'Low', description: 'Structured data or plain text.' };
  if (e < 6.5) return { level: 'medium', label: 'Medium', description: 'Typical of native code, mixed content or encoded text.' };
  if (e < 7.5) return { level: 'high', label: 'High', description: 'Dense data; some compressed or media content falls here.' };
  return { level: 'very-high', label: 'Very high', description: 'Close to random: compressed, encrypted or packed content is likely, but not proven.' };
}

export interface EntropyReport {
  size: number;
  overall: number;
  classification: EntropyClassification;
  blockSize: number;
  blocks: number[];
  uniqueByteValues: number;
  /** Share of blocks at or above 7.2 bits/byte. */
  highEntropyRatio: number;
  min: number;
  max: number;
}

function nextPow2(n: number): number {
  let p = 1;
  while (p < n) p <<= 1;
  return p;
}

export async function analyzeEntropy(
  blob: Blob,
  opts: { maxBlocks?: number; minBlockSize?: number; signal?: AbortSignal; onProgress?: (done: number, total: number) => void } = {},
): Promise<EntropyReport> {
  const maxBlocks = opts.maxBlocks ?? 512;
  const blockSize = Math.max(opts.minBlockSize ?? 256, nextPow2(Math.ceil(blob.size / maxBlocks) || 1));
  const total = new Uint32Array(256);
  const blocks: number[] = [];
  let cur = new Uint32Array(256);
  let curLen = 0;
  let done = 0;

  const closeBlock = () => {
    if (curLen > 0) blocks.push(shannonFromCounts(cur, curLen));
    cur = new Uint32Array(256);
    curLen = 0;
  };

  // Chunks are multiples of blockSize so blocks never straddle a chunk boundary except the final one.
  const chunkSize = Math.max(blockSize, Math.floor((4 * 1024 * 1024) / blockSize) * blockSize);
  for await (const { data } of readChunks(blob, { chunkSize, signal: opts.signal })) {
    for (let i = 0; i < data.length; i++) {
      const b = data[i];
      total[b]++;
      cur[b]++;
      if (++curLen === blockSize) closeBlock();
    }
    done += data.length;
    opts.onProgress?.(done, blob.size);
  }
  // A short tail block gives a noisy estimate; keep it only when it is the sole block or reasonably long.
  if (curLen >= 64 || (blocks.length === 0 && curLen > 0)) closeBlock();

  const overall = shannonFromCounts(total, blob.size);
  let unique = 0;
  for (let i = 0; i < 256; i++) if (total[i] > 0) unique++;
  const high = blocks.filter((b) => b >= 7.2).length;
  return {
    size: blob.size,
    overall,
    classification: classifyEntropy(overall),
    blockSize,
    blocks,
    uniqueByteValues: unique,
    highEntropyRatio: blocks.length ? high / blocks.length : 0,
    min: blocks.length ? Math.min(...blocks) : 0,
    max: blocks.length ? Math.max(...blocks) : 0,
  };
}
