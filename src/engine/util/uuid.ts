/** UUID generation (v4, v7) and inspection (v1 to v8). Randomness comes from the Web Crypto CSPRNG. */
import { formatInstantNs } from './timestamps';

const hex2 = (n: number) => n.toString(16).padStart(2, '0');

function format(b: Uint8Array): string {
  const h = Array.from(b, hex2).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export function uuidV4(): string {
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  return format(b);
}

export interface V7State {
  ms: number;
  counter: number;
}

/**
 * RFC 9562 UUIDv7: 48-bit Unix millisecond timestamp, version, a 12-bit counter in rand_a (so IDs made in the same
 * millisecond still sort in creation order), variant, and 62 random bits. `state` carries ordering across calls.
 */
export function uuidV7(nowMs: number, state: V7State = { ms: -1, counter: 0 }): string {
  const rnd = crypto.getRandomValues(new Uint8Array(10));
  let ms = Math.floor(nowMs);
  let counter: number;
  if (ms > state.ms) {
    counter = ((rnd[0] << 8) | rnd[1]) & 0x7ff; // leave headroom for increments inside this millisecond
  } else {
    ms = state.ms;
    counter = state.counter + 1;
    if (counter > 0xfff) {
      ms += 1;
      counter = ((rnd[0] << 8) | rnd[1]) & 0x7ff;
    }
  }
  state.ms = ms;
  state.counter = counter;
  const b = new Uint8Array(16);
  const big = BigInt(ms);
  for (let i = 0; i < 6; i++) b[i] = Number((big >> BigInt(8 * (5 - i))) & 0xffn);
  b[6] = 0x70 | (counter >> 8);
  b[7] = counter & 0xff;
  b[8] = 0x80 | (rnd[2] & 0x3f);
  for (let i = 0; i < 7; i++) b[9 + i] = rnd[3 + i];
  return format(b);
}

export function generateUuids(kind: 'v4' | 'v7', count: number, nowMs = Date.now()): string[] {
  const n = Math.max(0, Math.min(Math.floor(count), 10_000));
  if (kind === 'v4') return Array.from({ length: n }, uuidV4);
  const st: V7State = { ms: -1, counter: 0 };
  return Array.from({ length: n }, () => uuidV7(nowMs, st));
}

export interface UuidInfo {
  ok: true;
  canonical: string;
  input: string;
  version: number | null;
  versionName: string;
  variant: string;
  isNil: boolean;
  isMax: boolean;
  timestamp?: { iso: string | null; source: string };
  clockSequence?: number;
  node?: { hex: string; multicast: boolean; note: string };
  notes: string[];
}

export type UuidParse = UuidInfo | { ok: false; error: string };

const VERSION_NAMES: Record<number, string> = {
  1: 'Version 1: Gregorian time + node',
  2: 'Version 2: DCE security',
  3: 'Version 3: name-based (MD5)',
  4: 'Version 4: random',
  5: 'Version 5: name-based (SHA-1)',
  6: 'Version 6: reordered Gregorian time',
  7: 'Version 7: Unix time + random',
  8: 'Version 8: custom / vendor-specific',
};

/** 100 ns intervals between 1582-10-15 (UUID epoch) and 1970-01-01. */
const GREGORIAN_TO_UNIX_TICKS = 122_192_928_000_000_000n;

export function parseUuid(input: string): UuidParse {
  const raw = input.trim();
  const t = raw.replace(/^urn:uuid:/i, '').replace(/^\{(.*)\}$/, '$1').trim();
  const compact = /^[0-9a-f]{32}$/i.test(t) ? t : /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(t) ? t.replace(/-/g, '') : null;
  if (!compact) return { ok: false, error: 'Not a UUID. Expected 32 hex digits, with or without hyphens (8-4-4-4-12), optionally in {braces} or as urn:uuid:…' };
  const h = compact.toLowerCase();
  const canonical = `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
  const notes: string[] = [];
  const isNil = h === '0'.repeat(32);
  const isMax = h === 'f'.repeat(32);
  const verNibble = parseInt(h[12], 16);
  const varNibble = parseInt(h[16], 16);

  let variant: string;
  if ((varNibble & 0x8) === 0) variant = 'NCS backward compatibility (0xxx)';
  else if ((varNibble & 0xc) === 0x8) variant = 'RFC 4122 / RFC 9562 (10xx)';
  else if ((varNibble & 0xe) === 0xc) variant = 'Microsoft GUID backward compatibility (110x)';
  else variant = 'Reserved for future use (111x)';
  const rfc = (varNibble & 0xc) === 0x8;

  const info: UuidInfo = { ok: true, canonical, input: raw, version: null, versionName: '', variant, isNil, isMax, notes };
  if (isNil) {
    info.versionName = 'Nil UUID (all zeros)';
    return info;
  }
  if (isMax) {
    info.versionName = 'Max UUID (all ones)';
    return info;
  }
  if (!rfc) notes.push('The variant bits are not the RFC 4122 pattern, so the "version" digit may not carry its usual meaning. Fields are decoded below only for RFC variants.');
  info.version = verNibble;
  info.versionName = VERSION_NAMES[verNibble] ?? `Unassigned version ${verNibble}`;
  if (!rfc) return info;

  const timeLow = BigInt('0x' + h.slice(0, 8));
  const timeMid = BigInt('0x' + h.slice(8, 12));
  const timeHi = BigInt('0x' + h.slice(13, 16));
  const clockSeq = parseInt(h.slice(16, 20), 16) & 0x3fff;
  const nodeHex = h.slice(20);

  if (verNibble === 1 || verNibble === 6) {
    const ticks = verNibble === 1 ? (timeHi << 48n) | (timeMid << 32n) | timeLow : (timeLow << 28n) | (timeMid << 12n) | timeHi;
    info.timestamp = { iso: formatInstantNs((ticks - GREGORIAN_TO_UNIX_TICKS) * 100n), source: `${verNibble === 1 ? 'v1' : 'v6'} 60-bit count of 100 ns intervals since 1582-10-15` };
    info.clockSequence = clockSeq;
    const multicast = (parseInt(nodeHex.slice(0, 2), 16) & 1) === 1;
    info.node = {
      hex: nodeHex.match(/../g)!.join(':'),
      multicast,
      note: multicast ? 'The multicast bit is set, so this node is a random value, not a real MAC address.' : 'May be the MAC address of the machine that generated the UUID (privacy-sensitive). It is not looked up here.',
    };
    notes.push('The embedded time is whatever clock the generator had; it is not proof of when the identifier was created.');
  } else if (verNibble === 7) {
    const ms = BigInt('0x' + h.slice(0, 12));
    info.timestamp = { iso: formatInstantNs(ms * 1_000_000n), source: 'v7 48-bit Unix time in milliseconds' };
    notes.push('The embedded time is whatever clock the generator had; it is not proof of when the identifier was created.');
  } else if (verNibble === 3 || verNibble === 5) {
    notes.push('The other 122 bits are a hash of a namespace and a name; they contain no time or machine data.');
  } else if (verNibble === 4) {
    notes.push('All bits except version and variant are random; there is nothing to decode.');
  } else if (verNibble === 2) {
    notes.push('DCE security UUIDs embed a POSIX UID/GID and a domain; they are decoded by few tools and not interpreted here.');
  } else if (verNibble === 8) {
    notes.push('Version 8 layouts are defined by the generator; the bits cannot be interpreted generically.');
  }
  return info;
}
