/**
 * Shared RFC 5322 / 2047 / 2822 helpers for the email tools: header-block parsing, encoded words, address lists
 * and dates. Pure TypeScript (no DOM) so it runs in tests and workers. Nothing here validates authenticity.
 */

export interface HeaderField {
  /** Position in the message, 0 = first (top-most) header. */
  index: number;
  /** Name exactly as written. */
  name: string;
  /** Lower-cased name, for lookups. */
  key: string;
  /** Unfolded value, trimmed. */
  value: string;
  /** Value with the original line breaks kept (folding preserved). */
  raw: string;
  /** 1-based line number in the pasted text. */
  line: number;
}

export interface HeaderBlock {
  fields: HeaderField[];
  /** Offset (in the input string) where the body starts; input length when there is no blank line. */
  bodyStart: number;
  warnings: string[];
}

const FIELD_LINE = /^([\x21-\x39\x3b-\x7e]+)[ \t]*:(.*)$/;

/** Parses a header block (a whole message is fine: parsing stops at the first blank line). */
export function parseHeaderBlock(text: string): HeaderBlock {
  const fields: HeaderField[] = [];
  const warnings: string[] = [];
  let pos = 0;
  let lineNo = 0;
  let bodyStart = text.length;
  let current: { name: string; first: string; cont: string[]; line: number } | null = null;

  const flush = () => {
    if (!current) return;
    const rawLines = [current.first, ...current.cont];
    const value = (current.first.trimStart() + current.cont.join('')).trim();
    fields.push({ index: fields.length, name: current.name, key: current.name.toLowerCase(), value, raw: rawLines.join('\n').trim(), line: current.line });
    current = null;
  };

  while (pos < text.length) {
    let eol = pos;
    while (eol < text.length && text[eol] !== '\n' && text[eol] !== '\r') eol++;
    const line = text.slice(pos, eol);
    let next = eol;
    if (text[next] === '\r' && text[next + 1] === '\n') next += 2;
    else if (next < text.length) next += 1;
    lineNo++;

    if (/^[ \t]*$/.test(line)) {
      if (fields.length === 0 && !current) {
        pos = next; // blank lines before the first header are ignored
        continue;
      }
      flush();
      bodyStart = next;
      break;
    }
    if (/^[ \t]/.test(line) && current) {
      current.cont.push(line);
    } else {
      const m = FIELD_LINE.exec(line);
      if (m) {
        flush();
        current = { name: m[1], first: m[2], cont: [], line: lineNo };
      } else if (fields.length === 0 && !current && /^From \S+/.test(line)) {
        warnings.push('Ignored a leading mbox "From " separator line.');
      } else {
        warnings.push(`Line ${lineNo} is not a valid header line and was skipped: ${JSON.stringify(line.slice(0, 80))}`);
      }
    }
    pos = next;
  }
  flush();
  return { fields, bodyStart, warnings };
}

export function getAll(fields: HeaderField[], name: string): HeaderField[] {
  const k = name.toLowerCase();
  return fields.filter((f) => f.key === k);
}

export function getFirst(fields: HeaderField[], name: string): HeaderField | undefined {
  const k = name.toLowerCase();
  return fields.find((f) => f.key === k);
}

// ---------------------------------------------------------------------------
// RFC 2047 encoded words

export interface DecodedWords {
  text: string;
  /** Problems found while decoding (unknown charset, invalid payload). The raw encoded word is kept in that case. */
  issues: string[];
  /** True when at least one encoded word was present. */
  encoded: boolean;
}

const ENCODED_WORD = /=\?([^?\s]+)\?([bBqQ])\?([^?\s]*)\?=/g;

function bytesFromQ(payload: string): Uint8Array | null {
  const out: number[] = [];
  for (let i = 0; i < payload.length; i++) {
    const c = payload[i];
    if (c === '_') out.push(0x20);
    else if (c === '=') {
      const h = payload.slice(i + 1, i + 3);
      if (!/^[0-9a-fA-F]{2}$/.test(h)) return null;
      out.push(parseInt(h, 16));
      i += 2;
    } else out.push(c.charCodeAt(0) & 0xff);
  }
  return Uint8Array.from(out);
}

function bytesFromB(payload: string): Uint8Array | null {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(payload)) return null;
  try {
    const bin = atob(payload);
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
}

export function decodeMimeWords(input: string): DecodedWords {
  const issues: string[] = [];
  let encoded = false;
  // Whitespace between two adjacent encoded words is not part of the text (RFC 2047 §6.2).
  const squeezed = input.replace(/(=\?[^?\s]+\?[bBqQ]\?[^?\s]*\?=)[ \t\r\n]+(?==\?[^?\s]+\?[bBqQ]\?[^?\s]*\?=)/g, '$1');
  const text = squeezed.replace(ENCODED_WORD, (whole, charsetRaw: string, enc: string, payload: string) => {
    encoded = true;
    const charset = charsetRaw.split('*')[0];
    const bytes = enc.toLowerCase() === 'b' ? bytesFromB(payload) : bytesFromQ(payload);
    if (!bytes) {
      issues.push(`Invalid ${enc.toUpperCase()}-encoded payload in "${whole.slice(0, 60)}".`);
      return whole;
    }
    try {
      return new TextDecoder(charset, { fatal: false }).decode(bytes);
    } catch {
      issues.push(`Unknown character set "${charset}"; encoded word left undecoded.`);
      return whole;
    }
  });
  return { text, issues, encoded };
}

// ---------------------------------------------------------------------------
// Addresses (RFC 5322, practical subset)

export interface Mailbox {
  display: string;
  address: string;
  local: string;
  /** Lower-cased domain; empty when the address has no "@". */
  domain: string;
  raw: string;
}

function stripComments(s: string): string {
  let out = '';
  let depth = 0;
  let quoted = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quoted) {
      out += c;
      if (c === '\\' && i + 1 < s.length) out += s[++i];
      else if (c === '"') quoted = false;
    } else if (depth > 0) {
      if (c === '\\') i++;
      else if (c === '(') depth++;
      else if (c === ')') depth--;
    } else if (c === '"') {
      quoted = true;
      out += c;
    } else if (c === '(') depth++;
    else out += c;
  }
  return out;
}

function splitTopLevel(s: string, sep: string): string[] {
  const parts: string[] = [];
  let cur = '';
  let quoted = false;
  let angle = 0;
  let paren = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quoted) {
      cur += c;
      if (c === '\\' && i + 1 < s.length) cur += s[++i];
      else if (c === '"') quoted = false;
      continue;
    }
    if (c === '"') quoted = true;
    else if (c === '<') angle++;
    else if (c === '>' && angle > 0) angle--;
    else if (c === '(') paren++;
    else if (c === ')' && paren > 0) paren--;
    if (c === sep && angle === 0 && paren === 0) {
      parts.push(cur);
      cur = '';
    } else cur += c;
  }
  parts.push(cur);
  return parts;
}

function unquote(s: string): string {
  const t = s.trim();
  if (t.length >= 2 && t.startsWith('"') && t.endsWith('"')) return t.slice(1, -1).replace(/\\(.)/g, '$1');
  return t;
}

/** Index of the first ":" outside quotes, <angle brackets> and (comments), or -1. */
function topLevelColon(s: string): number {
  let quoted = false;
  let angle = 0;
  let paren = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quoted) {
      if (c === '\\') i++;
      else if (c === '"') quoted = false;
    } else if (c === '"') quoted = true;
    else if (c === '<') angle++;
    else if (c === '>' && angle > 0) angle--;
    else if (c === '(') paren++;
    else if (c === ')' && paren > 0) paren--;
    else if (c === ':' && angle === 0 && paren === 0) return i;
  }
  return -1;
}

export function parseAddressList(value: string): Mailbox[] {
  const out: Mailbox[] = [];
  for (const seg of splitTopLevel(value, ',')) {
    let raw = seg.trim();
    // Group syntax "Name: a@x, b@y;" may sit anywhere in a list. The members were split on commas, so strip the
    // "Name:" prefix from the first member and the ";" from the last ("undisclosed-recipients:;" has no members).
    const colon = topLevelColon(raw);
    if (colon >= 0 && !/[@<]/.test(raw.slice(0, colon))) raw = raw.slice(colon + 1);
    raw = raw.trim().replace(/;\s*$/, '').trim();
    if (!raw) continue;
    const commentName = /\(([^()]*)\)\s*$/.exec(raw)?.[1];
    const noComments = stripComments(raw).trim();
    const angle = /<([^<>]*)>/.exec(noComments);
    let address: string;
    let display: string;
    if (angle) {
      address = angle[1].trim();
      display = unquote(noComments.slice(0, angle.index));
    } else {
      address = noComments;
      display = commentName ? commentName.trim() : '';
    }
    address = address.replace(/^mailto:/i, '').replace(/^<|>$/g, '');
    const at = address.lastIndexOf('@');
    const domain = at >= 0 ? address.slice(at + 1).trim().toLowerCase().replace(/^\[|\]$/g, '') : '';
    out.push({ display: decodeMimeWords(display).text, address, local: at >= 0 ? address.slice(0, at) : address, domain, raw });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Dates (RFC 5322 §3.3)

export type ParsedDate =
  | {
      ok: true;
      ms: number;
      iso: string;
      /** Minutes east of UTC. */
      offsetMinutes: number;
      /** Zone exactly as written, e.g. "+0530" or "GMT". */
      zoneText: string;
      /** "-0000" means the sender did not know its zone (RFC 5322 §3.3). */
      unknownZone: boolean;
      /** Day-of-week was given but does not match the date. */
      weekdayMismatch: boolean;
    }
  | { ok: false; reason: string };

const MONTHS = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];
const DAYS = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];
const NAMED_ZONES: Record<string, number> = { UT: 0, GMT: 0, Z: 0, EST: -300, EDT: -240, CST: -360, CDT: -300, MST: -420, MDT: -360, PST: -480, PDT: -420 };

export function parseRfc2822Date(input: string): ParsedDate {
  const s = stripComments(input).trim();
  const m = /^(?:([A-Za-z]{3})[A-Za-z]*\s*,\s*)?(\d{1,2})\s+([A-Za-z]{3})[A-Za-z]*\s+(\d{2,4})\s+(\d{1,2}):(\d{2})(?::(\d{2}))?\s*([+-]\d{4}|[A-Za-z]{1,5})?$/.exec(s);
  if (!m) return { ok: false, reason: `Not an RFC 5322 date: ${JSON.stringify(s.slice(0, 60))}` };
  const [, dow, dd, mon, yy, hh, mi, ss, zone] = m;
  const month = MONTHS.indexOf(mon.toLowerCase());
  if (month < 0) return { ok: false, reason: `Unknown month "${mon}".` };
  let year = Number(yy);
  if (yy.length === 2) year += year < 50 ? 2000 : 1900;
  else if (yy.length === 3) year += 1900;
  const day = Number(dd);
  const hour = Number(hh);
  const min = Number(mi);
  const sec = ss === undefined ? 0 : Number(ss);
  if (hour > 23 || min > 59 || sec > 60) return { ok: false, reason: 'Time of day out of range.' };
  const check = new Date(Date.UTC(year, month, day));
  if (check.getUTCMonth() !== month || check.getUTCDate() !== day) return { ok: false, reason: `${day} ${mon} ${year} is not a calendar date.` };
  if (!zone) return { ok: false, reason: 'No time zone in the date, so it cannot be placed on a UTC timeline.' };

  let offset: number;
  let unknownZone = false;
  if (/^[+-]\d{4}$/.test(zone)) {
    const sign = zone[0] === '-' ? -1 : 1;
    const zh = Number(zone.slice(1, 3));
    const zm = Number(zone.slice(3, 5));
    if (zm > 59) return { ok: false, reason: `Invalid zone offset ${zone}.` };
    offset = sign * (zh * 60 + zm);
    unknownZone = zone === '-0000';
  } else {
    const named = NAMED_ZONES[zone.toUpperCase()];
    if (named === undefined) return { ok: false, reason: `Zone abbreviation "${zone}" is ambiguous (RFC 5322 only defines UT, GMT and the US zones), so the date was not converted.` };
    offset = named;
  }
  const ms = Date.UTC(year, month, day, hour, min, sec) - offset * 60_000;
  const weekday = new Date(Date.UTC(year, month, day)).getUTCDay();
  const weekdayMismatch = dow !== undefined && DAYS[weekday] !== dow.toLowerCase();
  return { ok: true, ms, iso: new Date(ms).toISOString(), offsetMinutes: offset, zoneText: zone, unknownZone, weekdayMismatch };
}

/** "+0530" or "GMT" -> "+05:30" / "UTC", for the timeline's timezone column. */
export function zoneLabel(d: Extract<ParsedDate, { ok: true }>): string {
  if (d.unknownZone) return 'unknown (-0000)';
  if (d.offsetMinutes === 0) return 'UTC';
  const a = Math.abs(d.offsetMinutes);
  return `${d.offsetMinutes < 0 ? '-' : '+'}${String(Math.floor(a / 60)).padStart(2, '0')}:${String(a % 60).padStart(2, '0')}`;
}

/** Lower-cases a domain and strips a trailing dot. */
export function normDomain(d: string): string {
  return d.trim().toLowerCase().replace(/\.$/, '');
}
