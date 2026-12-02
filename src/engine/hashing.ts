import { createMD5, createSHA1, createSHA256, createSHA384, createSHA512, type IHasher } from 'hash-wasm';
import { DEFAULT_CHUNK, readChunks, throwIfAborted } from './bytes';

export const HASH_ALGORITHMS = ['md5', 'sha1', 'sha256', 'sha384', 'sha512'] as const;
export type HashAlgorithm = (typeof HASH_ALGORITHMS)[number];

export const ALGO_LABEL: Record<HashAlgorithm, string> = {
  md5: 'MD5',
  sha1: 'SHA-1',
  sha256: 'SHA-256',
  sha384: 'SHA-384',
  sha512: 'SHA-512',
};

export const HEX_LENGTH: Record<HashAlgorithm, number> = {
  md5: 32,
  sha1: 40,
  sha256: 64,
  sha384: 96,
  sha512: 128,
};

export type HashResult = Partial<Record<HashAlgorithm, string>>;

export interface HashOptions {
  chunkSize?: number;
  signal?: AbortSignal;
  onProgress?: (processed: number, total: number) => void;
}

const FACTORIES: Record<HashAlgorithm, () => Promise<IHasher>> = {
  md5: () => createMD5(),
  sha1: () => createSHA1(),
  sha256: () => createSHA256(),
  sha384: () => createSHA384(),
  sha512: () => createSHA512(),
};

/** Streams a Blob through every requested algorithm in a single pass (constant memory). */
export async function hashBlob(
  blob: Blob,
  algorithms: readonly HashAlgorithm[],
  opts: HashOptions = {},
): Promise<HashResult> {
  const unique = [...new Set(algorithms)];
  const hashers = await Promise.all(unique.map((a) => FACTORIES[a]()));
  hashers.forEach((h) => h.init());
  const total = blob.size;
  let processed = 0;
  opts.onProgress?.(0, total);
  for await (const { data } of readChunks(blob, { chunkSize: opts.chunkSize ?? DEFAULT_CHUNK, signal: opts.signal })) {
    for (const h of hashers) h.update(data);
    processed += data.length;
    opts.onProgress?.(processed, total);
  }
  throwIfAborted(opts.signal);
  const out: HashResult = {};
  unique.forEach((a, i) => {
    out[a] = hashers[i].digest('hex');
  });
  return out;
}

export async function hashBytes(bytes: Uint8Array, algorithms: readonly HashAlgorithm[]): Promise<HashResult> {
  const unique = [...new Set(algorithms)];
  const out: HashResult = {};
  for (const a of unique) {
    const h = await FACTORIES[a]();
    h.init();
    h.update(bytes);
    out[a] = h.digest('hex');
  }
  return out;
}

export async function hashText(text: string, algorithms: readonly HashAlgorithm[]): Promise<HashResult> {
  return hashBytes(new TextEncoder().encode(text), algorithms);
}

/** Removes whitespace, "algo:" prefixes and "0x", lowercases. Returns '' when nothing usable remains. */
export function normalizeHash(input: string): string {
  return input
    .trim()
    .replace(/^(?:md5|sha-?1|sha-?256|sha-?384|sha-?512)\s*[:=]\s*/i, '')
    .replace(/^0x/i, '')
    .replace(/[\s:]/g, '')
    .toLowerCase();
}

/** Candidate algorithms by digest length. Length alone is ambiguous (e.g. a 32-hex value may also be NTLM). */
export function identifyHashType(hex: string): HashAlgorithm[] {
  const h = normalizeHash(hex);
  if (!/^[0-9a-f]+$/.test(h)) return [];
  return HASH_ALGORITHMS.filter((a) => HEX_LENGTH[a] === h.length);
}

export interface HashComparison {
  equal: boolean;
  a: string;
  b: string;
  lengthA: number;
  lengthB: number;
  validA: boolean;
  validB: boolean;
  firstDifference: number | null;
  typesA: HashAlgorithm[];
  typesB: HashAlgorithm[];
}

export function compareHashes(rawA: string, rawB: string): HashComparison {
  const a = normalizeHash(rawA);
  const b = normalizeHash(rawB);
  const validA = /^[0-9a-f]+$/.test(a);
  const validB = /^[0-9a-f]+$/.test(b);
  let firstDifference: number | null = null;
  if (a !== b) {
    const n = Math.min(a.length, b.length);
    firstDifference = n;
    for (let i = 0; i < n; i++) {
      if (a[i] !== b[i]) {
        firstDifference = i;
        break;
      }
    }
  }
  return {
    equal: a.length > 0 && a === b && validA && validB,
    a,
    b,
    lengthA: a.length,
    lengthB: b.length,
    validA,
    validB,
    firstDifference,
    typesA: identifyHashType(a),
    typesB: identifyHashType(b),
  };
}

export interface ChecksumEntry {
  hash: string;
  filename: string;
  algorithm: HashAlgorithm | null;
}

/**
 * Parses checksum listings: GNU coreutils ("<hash>  <file>" or "<hash> *<file>")
 * and BSD style ("SHA256 (file) = <hash>"). Lines starting with '#' are ignored.
 */
export function parseChecksumFile(text: string): ChecksumEntry[] {
  const entries: ChecksumEntry[] = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    let m = /^(MD5|SHA-?1|SHA-?256|SHA-?384|SHA-?512)\s*\((.+)\)\s*=\s*([0-9a-fA-F]+)$/i.exec(line);
    if (m) {
      const hash = m[3].toLowerCase();
      entries.push({ hash, filename: m[2], algorithm: algorithmFromLabel(m[1]) ?? identifyHashType(hash)[0] ?? null });
      continue;
    }
    m = /^([0-9a-fA-F]{32,128})\s+[* ]?(.+)$/.exec(line);
    if (m) {
      const hash = m[1].toLowerCase();
      const types = identifyHashType(hash);
      entries.push({ hash, filename: m[2].trim(), algorithm: types.length === 1 ? types[0] : (types[0] ?? null) });
    }
  }
  return entries;
}

function algorithmFromLabel(label: string): HashAlgorithm | null {
  const l = label.toLowerCase().replace('-', '');
  return (HASH_ALGORITHMS as readonly string[]).includes(l) ? (l as HashAlgorithm) : null;
}

/** Well-known digests that explain many "suspicious" matches. */
export const KNOWN_EMPTY_HASHES: Record<string, string> = {
  d41d8cd98f00b204e9800998ecf8427e: 'MD5 of empty input',
  da39a3ee5e6b4b0d3255bfef95601890afd80709: 'SHA-1 of empty input',
  e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855: 'SHA-256 of empty input',
  '38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b':
    'SHA-384 of empty input',
  cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e:
    'SHA-512 of empty input',
};
