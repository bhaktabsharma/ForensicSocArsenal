/**
 * Forensic timestamp formats. All arithmetic is exact BigInt nanoseconds, so 100 ns FILETIME ticks and
 * nanosecond Unix values keep every digit (a JavaScript double cannot).
 *
 * The rule: a bare number is ambiguous. `interpretTimestamp` returns EVERY format whose value falls in a
 * representable date, flags which ones are plausible for modern evidence, and never picks one.
 */

export type TsFormatId = 'unix-s' | 'unix-ms' | 'unix-us' | 'unix-ns' | 'filetime' | 'webkit' | 'mac' | 'hfs' | 'dotnet' | 'ole' | 'dos';

export interface TsFormatDef {
  id: TsFormatId;
  label: string;
  unit: string;
  epoch: string;
  /** Nanoseconds in one unit (days for OLE). */
  nsPerUnit: bigint;
  /** Unix-epoch time of this format's zero, in nanoseconds (negative when the epoch is earlier than 1970). */
  zeroNs: bigint;
  /** Digits kept after the decimal point when converting a date back to this format (OLE: 1e-9 day = 0.09 ms). */
  decimals: number;
}

const S = 1_000_000_000n;

export const TS_FORMATS: TsFormatDef[] = [
  { id: 'unix-s', label: 'Unix seconds', unit: 'seconds', epoch: '1970-01-01', nsPerUnit: S, zeroNs: 0n, decimals: 0 },
  { id: 'unix-ms', label: 'Unix milliseconds', unit: 'milliseconds', epoch: '1970-01-01', nsPerUnit: 1_000_000n, zeroNs: 0n, decimals: 0 },
  { id: 'unix-us', label: 'Unix microseconds', unit: 'microseconds', epoch: '1970-01-01', nsPerUnit: 1_000n, zeroNs: 0n, decimals: 0 },
  { id: 'unix-ns', label: 'Unix nanoseconds', unit: 'nanoseconds', epoch: '1970-01-01', nsPerUnit: 1n, zeroNs: 0n, decimals: 0 },
  { id: 'filetime', label: 'Windows FILETIME', unit: '100 ns ticks', epoch: '1601-01-01', nsPerUnit: 100n, zeroNs: -11_644_473_600n * S, decimals: 0 },
  { id: 'webkit', label: 'WebKit / Chrome time', unit: 'microseconds', epoch: '1601-01-01', nsPerUnit: 1_000n, zeroNs: -11_644_473_600n * S, decimals: 0 },
  { id: 'mac', label: 'Mac / Cocoa absolute time', unit: 'seconds', epoch: '2001-01-01', nsPerUnit: S, zeroNs: 978_307_200n * S, decimals: 3 },
  { id: 'hfs', label: 'HFS+ / classic Mac', unit: 'seconds', epoch: '1904-01-01', nsPerUnit: S, zeroNs: -2_082_844_800n * S, decimals: 0 },
  { id: 'dotnet', label: '.NET DateTime ticks', unit: '100 ns ticks', epoch: '0001-01-01', nsPerUnit: 100n, zeroNs: -62_135_596_800n * S, decimals: 0 },
  { id: 'ole', label: 'OLE / Excel date', unit: 'days', epoch: '1899-12-30', nsPerUnit: 86_400n * S, zeroNs: -2_209_161_600n * S, decimals: 9 },
  { id: 'dos', label: 'DOS / FAT date+time', unit: 'packed 32-bit', epoch: '1980-01-01', nsPerUnit: 0n, zeroNs: 0n, decimals: 0 },
];

export const TS_FORMAT_BY_ID = Object.fromEntries(TS_FORMATS.map((f) => [f.id, f])) as Record<TsFormatId, TsFormatDef>;

/** Years outside this window are listed but not marked plausible for modern evidence. */
export const PLAUSIBLE_FROM_MS = Date.UTC(1980, 0, 1);
export const PLAUSIBLE_TO_MS = Date.UTC(2100, 0, 1);

const MAX_DATE_MS = 8_640_000_000_000_000n;

function floorDiv(a: bigint, b: bigint): bigint {
  const q = a / b;
  return a % b !== 0n && a < 0n !== b < 0n ? q - 1n : q;
}

/** ISO 8601 UTC text for a nanosecond instant since the Unix epoch, or null outside JavaScript's Date range. */
export function formatInstantNs(ns: bigint): string | null {
  const ms = floorDiv(ns, 1_000_000n);
  if (ms > MAX_DATE_MS || ms < -MAX_DATE_MS) return null;
  const subMs = ns - ms * 1_000_000n;
  const base = new Date(Number(ms)).toISOString(); // YYYY-MM-DDTHH:mm:ss.sssZ (expanded years when needed)
  if (subMs === 0n) return base;
  const frac = subMs.toString().padStart(6, '0').replace(/0+$/, '');
  return base.replace('Z', `${frac}Z`);
}

export interface Decimal {
  /** value = int / 10^scale */
  int: bigint;
  scale: number;
}

/** Strict decimal or 0x-hex integer parser. No separators are guessed. */
export function parseNumeric(input: string): { ok: true; value: Decimal; isHex: boolean } | { ok: false; error: string } {
  const t = input.trim();
  if (!t) return { ok: false, error: 'Enter a number.' };
  if (/^[+-]?0x[0-9a-f]+$/i.test(t)) {
    const neg = t.startsWith('-');
    const v = BigInt(t.replace(/^[+-]/, ''));
    return { ok: true, value: { int: neg ? -v : v, scale: 0 }, isHex: true };
  }
  const m = /^([+-]?)(\d+)(?:\.(\d{1,30}))?$/.exec(t);
  if (!m) return { ok: false, error: 'Not a number. Use digits with an optional decimal point or a 0x… hex value; separators such as "," or "_" are not guessed.' };
  const frac = m[3] ?? '';
  const int = BigInt(m[2] + frac);
  return { ok: true, value: { int: m[1] === '-' ? -int : int, scale: frac.length }, isHex: false };
}

export function decodeDos(packed: bigint): { iso: string; fields: { y: number; mo: number; d: number; h: number; mi: number; s: number } } | { error: string } {
  if (packed < 0n || packed > 0xffffffffn) return { error: 'DOS date/time is a 32-bit value (0 to 4294967295).' };
  const date = Number(packed >> 16n);
  const time = Number(packed & 0xffffn);
  const y = 1980 + (date >> 9);
  const mo = (date >> 5) & 15;
  const d = date & 31;
  const h = time >> 11;
  const mi = (time >> 5) & 63;
  const s = (time & 31) * 2;
  if (mo < 1 || mo > 12) return { error: `Month field is ${mo} (must be 1 to 12).` };
  const probe = new Date(Date.UTC(y, mo - 1, d));
  if (d < 1 || probe.getUTCMonth() !== mo - 1) return { error: `Day field ${d} is not valid for ${y}-${String(mo).padStart(2, '0')}.` };
  if (h > 23 || mi > 59 || s > 59) return { error: `Time fields ${h}:${mi}:${s} are out of range.` };
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return { iso: `${p(y, 4)}-${p(mo)}-${p(d)}T${p(h)}:${p(mi)}:${p(s)}`, fields: { y, mo, d, h, mi, s } };
}

export function encodeDos(y: number, mo: number, d: number, h: number, mi: number, s: number): bigint | null {
  if (y < 1980 || y > 2107) return null;
  const date = ((y - 1980) << 9) | (mo << 5) | d;
  const time = (h << 11) | (mi << 5) | (s >> 1);
  return (BigInt(date) << 16n) | BigInt(time);
}

export interface TsCandidate {
  id: TsFormatId;
  label: string;
  unit: string;
  epoch: string;
  /** DOS/FAT stores the local time of the source machine, so its text carries no "Z". */
  utc: boolean;
  /** ISO 8601 text, or null when the value is outside the representable range or invalid for the format. */
  iso: string | null;
  plausible: boolean;
  note?: string;
}

export interface InterpretResult {
  value: string;
  isHex: boolean;
  candidates: TsCandidate[];
}

const isPlausibleIso = (iso: string | null, utc: boolean): boolean => {
  if (!iso) return false;
  const ms = Date.parse(utc ? iso : iso + 'Z');
  return ms >= PLAUSIBLE_FROM_MS && ms < PLAUSIBLE_TO_MS;
};

export function interpretTimestamp(input: string, only?: TsFormatId[]): { ok: true; result: InterpretResult } | { ok: false; error: string } {
  const p = parseNumeric(input);
  if (!p.ok) return p;
  const { int, scale } = p.value;
  const pow = 10n ** BigInt(scale);
  const candidates: TsCandidate[] = [];
  for (const f of TS_FORMATS) {
    if (only && !only.includes(f.id)) continue;
    const base = { id: f.id, label: f.label, unit: f.unit, epoch: f.epoch };
    if (f.id === 'dos') {
      if (scale > 0) {
        candidates.push({ ...base, utc: false, iso: null, plausible: false, note: 'A packed DOS value is an integer.' });
        continue;
      }
      const r = decodeDos(int);
      if ('error' in r) candidates.push({ ...base, utc: false, iso: null, plausible: false, note: r.error });
      else candidates.push({ ...base, utc: false, iso: r.iso, plausible: isPlausibleIso(r.iso, false), note: 'Local time of the source system, 2-second resolution; not UTC.' });
      continue;
    }
    const ns = floorDiv(int * f.nsPerUnit, pow) + f.zeroNs;
    const iso = formatInstantNs(ns);
    candidates.push({ ...base, utc: true, iso, plausible: isPlausibleIso(iso, true), note: iso ? undefined : 'Outside the date range this tool can represent.' });
  }
  return { ok: true, result: { value: input.trim(), isHex: p.isHex, candidates } };
}

/** Candidates ordered plausible-first, keeping the format order within each group. Nothing is dropped or auto-selected. */
export const plausibleFirst = (c: TsCandidate[]): TsCandidate[] => [...c.filter((x) => x.plausible), ...c.filter((x) => !x.plausible)];

/** Unit suggestion for Unix-style numbers from the digit count of the integer part. A heuristic: verify against the source. */
export function unixUnitByMagnitude(input: string): TsFormatId | null {
  const m = /^[+-]?(\d+)/.exec(input.trim());
  if (!m) return null;
  const digits = m[1].replace(/^0+(?=\d)/, '').length;
  if (digits <= 11) return 'unix-s';
  if (digits <= 14) return 'unix-ms';
  if (digits <= 17) return 'unix-us';
  return 'unix-ns';
}

function scaledString(ns: bigint, nsPerUnit: bigint, decimals: number): string {
  const pow = 10n ** BigInt(decimals);
  // Whole units truncate toward the past; fractional units round to nearest so a round trip lands within half a last digit.
  const v = decimals === 0 ? floorDiv(ns, nsPerUnit) : floorDiv(ns * pow * 2n + nsPerUnit, nsPerUnit * 2n);
  if (decimals === 0) return v.toString();
  const neg = v < 0n;
  const digits = (neg ? -v : v).toString().padStart(decimals + 1, '0');
  return `${neg ? '-' : ''}${digits.slice(0, -decimals)}.${digits.slice(-decimals)}`;
}

export interface EpochValue {
  id: TsFormatId;
  label: string;
  unit: string;
  epoch: string;
  value: string | null;
  note?: string;
}

/** Every format's numeric value for a UTC instant given in milliseconds since the Unix epoch. */
export function instantToEpochs(ms: number): EpochValue[] {
  const ns = BigInt(Math.trunc(ms)) * 1_000_000n;
  return TS_FORMATS.map((f) => {
    const base = { id: f.id, label: f.label, unit: f.unit, epoch: f.epoch };
    if (f.id === 'dos') {
      const d = new Date(Math.trunc(ms));
      const packed = encodeDos(d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDate(), d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds());
      return { ...base, value: packed === null ? null : packed.toString(), note: packed === null ? 'DOS dates only cover 1980 to 2107.' : 'The UTC fields are packed as-is (odd seconds round down). FAT normally holds local time.' };
    }
    return { ...base, value: scaledString(ns - f.zeroNs, f.nsPerUnit, f.decimals) };
  });
}

/** "in 3 h 5 min" / "2 d 4 h ago" for a number of seconds (positive = future). */
export function describeDelta(seconds: number): string {
  const future = seconds >= 0;
  let s = Math.abs(Math.round(seconds));
  if (s === 0) return 'now';
  const units: [string, number][] = [['y', 31_557_600], ['d', 86_400], ['h', 3_600], ['min', 60], ['s', 1]];
  const parts: string[] = [];
  for (const [name, size] of units) {
    if (s >= size && parts.length < 2) {
      parts.push(`${Math.floor(s / size)} ${name}`);
      s %= size;
    }
  }
  const text = parts.join(' ');
  return future ? `in ${text}` : `${text} ago`;
}
