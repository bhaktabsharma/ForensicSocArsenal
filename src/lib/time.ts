/**
 * Careful date/time normalisation for forensic timelines.
 * The rule: never guess. Ambiguous input (01/02/2026, no zone and no chosen zone) is rejected with a reason,
 * and the caller keeps the ORIGINAL text next to the normalised UTC instant.
 */

export type ZoneChoice = 'UTC' | 'local' | string; // string = fixed offset such as "+05:30"

export interface ParsedDate {
  date: Date;
  /** The zone the text was interpreted in: "UTC", "local (<IANA>)" or a fixed offset. */
  zoneUsed: string;
  /** True when the text itself carried a zone (Z or an offset), so the chosen zone was not needed. */
  explicitZone: boolean;
}

export type ParseResult = { ok: true; value: ParsedDate } | { ok: false; reason: string };

export function parseOffset(s: string): number | null {
  const m = /^([+-])(\d{2}):?(\d{2})$/.exec(s.trim());
  if (!m) return null;
  const h = Number(m[2]);
  const min = Number(m[3]);
  if (h > 14 || min > 59) return null;
  return (m[1] === '-' ? -1 : 1) * (h * 60 + min);
}

export function formatOffset(minutes: number): string {
  const sign = minutes < 0 ? '-' : '+';
  const a = Math.abs(minutes);
  return `${sign}${String(Math.floor(a / 60)).padStart(2, '0')}:${String(a % 60).padStart(2, '0')}`;
}

function validParts(y: number, mo: number, d: number, h: number, mi: number, s: number): boolean {
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 60) return false;
  const probe = new Date(Date.UTC(y, mo - 1, d));
  return probe.getUTCMonth() === mo - 1 && probe.getUTCDate() === d; // rejects 2026-02-31
}

const LOCAL_RE = /^(\d{4})[-/](\d{2})[-/](\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d{1,9}))?)?)?\s*(Z|UTC|GMT|[+-]\d{2}:?\d{2})?$/i;

export function parseUserDate(input: string, zone: ZoneChoice = 'UTC'): ParseResult {
  const text = input.trim();
  if (!text) return { ok: false, reason: 'Empty value.' };

  // Pure digits: Unix seconds (10 digits) or milliseconds (13 digits). Other lengths are ambiguous.
  if (/^\d+$/.test(text)) {
    if (text.length === 10) return { ok: true, value: { date: new Date(Number(text) * 1000), zoneUsed: 'UTC', explicitZone: true } };
    if (text.length === 13) return { ok: true, value: { date: new Date(Number(text)), zoneUsed: 'UTC', explicitZone: true } };
    return { ok: false, reason: `A ${text.length}-digit number is ambiguous; use the Timestamp Converter to pick its epoch.` };
  }

  const m = LOCAL_RE.exec(text);
  if (m) {
    const [y, mo, d, h, mi, s] = m.slice(1, 7).map((v) => (v ? Number(v) : 0));
    const ms = m[7] ? Math.round(Number(`0.${m[7]}`) * 1000) : 0;
    if (!validParts(y, mo, d, h, mi, s)) return { ok: false, reason: 'Not a real calendar date/time.' };
    const z = m[8];
    let offsetMin: number | null = null;
    let zoneUsed: string;
    let explicit = true;
    if (z) {
      offsetMin = /^(z|utc|gmt)$/i.test(z) ? 0 : parseOffset(z);
      if (offsetMin === null) return { ok: false, reason: `Invalid time zone offset "${z}".` };
      zoneUsed = offsetMin === 0 ? 'UTC' : formatOffset(offsetMin);
    } else {
      explicit = false;
      if (zone === 'UTC') {
        offsetMin = 0;
        zoneUsed = 'UTC';
      } else if (zone === 'local') {
        const local = new Date(y, mo - 1, d, h, mi, s, ms);
        return { ok: true, value: { date: local, zoneUsed: `local (${Intl.DateTimeFormat().resolvedOptions().timeZone})`, explicitZone: false } };
      } else {
        offsetMin = parseOffset(zone);
        if (offsetMin === null) return { ok: false, reason: `Invalid time zone "${zone}". Use UTC, local, or an offset like +05:30.` };
        zoneUsed = formatOffset(offsetMin);
      }
    }
    const utc = Date.UTC(y, mo - 1, d, h, mi, s, ms) - offsetMin * 60_000;
    return { ok: true, value: { date: new Date(utc), zoneUsed, explicitZone: explicit } };
  }

  // RFC 2822 / HTTP dates ("Sat, 28 Nov 2026 10:00:00 +0530") carry a month name and a zone, so Date.parse is unambiguous.
  if (/[A-Za-z]{3}/.test(text) && /(GMT|UTC|Z|[+-]\d{4})\s*$/.test(text)) {
    const t = Date.parse(text);
    if (!Number.isNaN(t)) return { ok: true, value: { date: new Date(t), zoneUsed: /([+-]\d{4})\s*$/.exec(text)?.[1].replace(/(\d{2})(\d{2})$/, '$1:$2') ?? 'UTC', explicitZone: true } };
  }

  if (/^\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}/.test(text)) return { ok: false, reason: 'Day/month order is ambiguous. Use YYYY-MM-DD.' };
  return { ok: false, reason: 'Unrecognised format. Use ISO 8601 (YYYY-MM-DD HH:mm:ss, optionally with Z or ±hh:mm).' };
}
