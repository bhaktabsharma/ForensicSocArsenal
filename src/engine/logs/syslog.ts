/**
 * Syslog / journalctl text parsing.
 *
 * The central forensic problem: classic syslog timestamps ("Dec  1 09:00:00") carry NO year and NO time zone.
 * They are never resolved silently. A parsed line keeps its original text; an absolute time exists only when the
 * line itself carries a year and zone (RFC 5424, rsyslog ISO, journalctl short-iso, journal export), or when the
 * analyst supplies both as explicit assumptions, in which case the result is labelled "assumed".
 *
 * For ordering and for windows (brute-force detection) every event also has `t`, a number in which only
 * DIFFERENCES between classic lines are meaningful (it uses a placeholder year and counts December→January
 * roll-overs). Mixing classic and exact lines in one file makes `t` unreliable; `LogParser.formats` shows the mix.
 */

export type LogFormat = 'rfc5424' | 'rfc3164' | 'classic' | 'iso' | 'unix' | 'journal';

export interface LogEvent {
  /** 1-based line number (or entry number for journal exports). */
  line: number;
  raw: string;
  format: LogFormat;
  /** The timestamp exactly as written. */
  tsText: string;
  /** Epoch milliseconds when the entry carries its own year AND zone; otherwise null. */
  exactMs: number | null;
  /** Fraction below one millisecond, in microseconds (display only). */
  subMs: number;
  /** Zone as written ("Z", "+05:30", "+0530"), or "" when absent. */
  zoneText: string;
  zoneOffsetMin: number | null;
  /** Calendar parts as written. `year` is null for classic syslog. */
  parts: { year: number | null; month: number; day: number; hour: number; minute: number; second: number } | null;
  /** Number of December→January roll-overs seen before this line (classic lines only). */
  yearIndex: number;
  /** Order key (see file header). */
  t: number;
  host: string;
  tag: string;
  pid: number | null;
  message: string;
  /** Raw syslog PRI value when present. */
  pri: number | null;
  facility: string;
  severity: string;
  /** Extra fields (journal entries). */
  fields?: Record<string, string>;
}

const FACILITIES = ['kern', 'user', 'mail', 'daemon', 'auth', 'syslog', 'lpr', 'news', 'uucp', 'cron', 'authpriv', 'ftp', 'ntp', 'security', 'console', 'solaris-cron', 'local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7'];
export const SEVERITIES = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'];

const MONTHS: Record<string, number> = { Jan: 1, Feb: 2, Mar: 3, Apr: 4, May: 5, Jun: 6, Jul: 7, Aug: 8, Sep: 9, Oct: 10, Nov: 11, Dec: 12 };

interface Parsed {
  exactMs: number | null;
  subMs: number;
  zoneText: string;
  zoneOffsetMin: number | null;
  parts: LogEvent['parts'];
  t: number;
}

const PRI = /^<(\d{1,3})>/;
const ISO = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?(Z|[+-]\d{2}(?::?\d{2})?)?(?= |$)/;
const CLASSIC = /^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?(?= |$)/;
const UNIX = /^(\d{10})(?:\.(\d{1,6}))?(?= )/;
const R5424 = /^<(\d{1,3})>(\d{1,2}) (\S+) (\S+) (\S+) (\S+) (\S+)(?: (.*))?$/;
const TAG = /^([A-Za-z0-9_./@()+-]+)(?:\[(\d+)\])?: ?(.*)$/;

export function daysInMonth(year: number, month: number): number {
  return new Date(Date.UTC(year, month, 0)).getUTCDate();
}

export function validDate(year: number, month: number, day: number, h: number, mi: number, s: number): boolean {
  return month >= 1 && month <= 12 && day >= 1 && day <= daysInMonth(year, month) && h <= 23 && mi <= 59 && s <= 60;
}

function parseZone(z: string | undefined): { text: string; offset: number | null } {
  if (!z) return { text: '', offset: null };
  if (z === 'Z') return { text: 'Z', offset: 0 };
  const m = /^([+-])(\d{2})(?::?(\d{2}))?$/.exec(z);
  if (!m) return { text: z, offset: null };
  const hh = Number(m[2]);
  const mm = Number(m[3] ?? '0');
  if (hh > 23 || mm > 59) return { text: z, offset: null };
  return { text: z, offset: (m[1] === '-' ? -1 : 1) * (hh * 60 + mm) };
}

const fracToMs = (f: string | undefined): { ms: number; sub: number } => {
  if (!f) return { ms: 0, sub: 0 };
  const six = f.slice(0, 6).padEnd(6, '0');
  const us = Number(six);
  return { ms: Math.floor(us / 1000), sub: us % 1000 };
};

function splitStructured(rest: string): { sd: string; msg: string } {
  if (rest.startsWith('-')) return { sd: '-', msg: rest.slice(1).replace(/^ /, '') };
  if (rest[0] !== '[') return { sd: '', msg: rest };
  let i = 0;
  while (rest[i] === '[') {
    i++;
    while (i < rest.length && rest[i] !== ']') {
      if (rest[i] === '\\') i++;
      i++;
    }
    i++;
  }
  return { sd: rest.slice(0, i), msg: rest.slice(i).replace(/^ /, '') };
}

function priParts(pri: number | null): { facility: string; severity: string } {
  if (pri === null || pri > 191) return { facility: '', severity: '' };
  return { facility: FACILITIES[pri >> 3] ?? String(pri >> 3), severity: SEVERITIES[pri & 7] };
}

export function splitTag(rest: string): { tag: string; pid: number | null; message: string } {
  const m = TAG.exec(rest);
  if (!m) return { tag: '', pid: null, message: rest };
  return { tag: m[1], pid: m[2] ? Number(m[2]) : null, message: m[3] };
}

export class LogParser {
  /** December→January transitions seen so far in classic-format lines. */
  rollovers = 0;
  readonly formats: Record<LogFormat, number> = { rfc5424: 0, rfc3164: 0, classic: 0, iso: 0, unix: 0, journal: 0 };
  /** Lines whose timestamp was out of order (earlier than the previous line) by more than a minute. */
  backwards = 0;
  private prevMonth = 0;
  private prevT: number | null = null;
  /** Reason the last `parse` call returned null. */
  lastReason = '';

  parse(line: string, lineNo: number): LogEvent | null {
    let rest = line;
    let pri: number | null = null;
    if (rest.charCodeAt(0) === 60) {
      const pm = PRI.exec(rest);
      if (pm) {
        const v = Number(pm[1]);
        if (v > 191) {
          this.lastReason = `PRI value ${v} is out of range`;
          return null;
        }
        const r5 = R5424.exec(rest);
        if (r5 && /^\d{1,2}$/.test(r5[2]) && (r5[3] === '-' || /^\d{4}-/.test(r5[3]))) return this.from5424(line, lineNo, r5);
        pri = v;
        rest = rest.slice(pm[0].length);
      }
    }
    const iso = ISO.exec(rest);
    if (iso) return this.build(line, lineNo, pri, rest, iso[0], 'iso', this.isoParts(iso));
    const cl = CLASSIC.exec(rest);
    if (cl) return this.build(line, lineNo, pri, rest, cl[0], pri !== null ? 'rfc3164' : 'classic', this.classicParts(cl));
    const ux = UNIX.exec(rest);
    if (ux) {
      const ms = Number(ux[1]) * 1000;
      const f = fracToMs(ux[2]);
      return this.build(line, lineNo, pri, rest, ux[0], 'unix', { exactMs: ms + f.ms, subMs: f.sub, zoneText: '', zoneOffsetMin: 0, parts: null, t: ms + f.ms });
    }
    this.lastReason = 'no recognised timestamp at the start of the line';
    return null;
  }

  private isoParts(m: RegExpExecArray): Parsed {
    const [y, mo, d, h, mi, s] = [m[1], m[2], m[3], m[4], m[5], m[6]].map(Number);
    const f = fracToMs(m[7]);
    const z = parseZone(m[8]);
    const valid = validDate(y, mo, d, h, mi, s);
    const base = valid ? Date.UTC(y, mo - 1, d, h, mi, s) + f.ms : NaN;
    const exactMs = valid && z.offset !== null ? base - z.offset * 60_000 : null;
    return { exactMs, subMs: f.sub, zoneText: z.text, zoneOffsetMin: z.offset, parts: valid ? { year: y, month: mo, day: d, hour: h, minute: mi, second: s } : null, t: exactMs ?? base };
  }

  private classicParts(m: RegExpExecArray): Parsed {
    const mo = MONTHS[m[1]];
    const [d, h, mi, s] = [m[2], m[3], m[4], m[5]].map(Number);
    const f = fracToMs(m[6]);
    if (this.prevMonth - mo >= 6) this.rollovers++;
    this.prevMonth = mo;
    // Placeholder year: only differences between lines are meaningful. 2000 is a leap year, so 29 Feb is representable.
    const t = Date.UTC(2000 + this.rollovers, mo - 1, Math.min(d, 31), h, mi, s) + f.ms;
    const ok = d >= 1 && d <= 31 && h <= 23 && mi <= 59 && s <= 60;
    return { exactMs: null, subMs: f.sub, zoneText: '', zoneOffsetMin: null, parts: ok ? { year: null, month: mo, day: d, hour: h, minute: mi, second: s } : null, t };
  }

  private from5424(line: string, lineNo: number, m: RegExpExecArray): LogEvent | null {
    const pri = Number(m[1]);
    const ts = m[3];
    const iso = ts === '-' ? null : ISO.exec(ts);
    if (!iso || iso[0].length !== ts.length) {
      this.lastReason = 'RFC 5424 message with a missing or malformed timestamp';
      return null;
    }
    const { sd, msg } = splitStructured(m[8] ?? '');
    const p = this.isoParts(iso);
    const ev = this.finish(line, lineNo, pri, 'rfc5424', ts, p, m[4] === '-' ? '' : m[4], m[5] === '-' ? '' : m[5], /^\d+$/.test(m[6]) ? Number(m[6]) : null, msg.replace(/^﻿/, ''));
    if (sd && sd !== '-') ev.fields = { structuredData: sd, msgid: m[7] };
    else if (m[7] !== '-') ev.fields = { msgid: m[7] };
    return ev;
  }

  private build(line: string, lineNo: number, pri: number | null, rest: string, tsText: string, format: LogFormat, p: Parsed): LogEvent | null {
    const after = rest.slice(tsText.length).replace(/^ +/, '');
    if (after.length === 0) {
      this.lastReason = 'timestamp with nothing after it';
      return null;
    }
    const sp = after.indexOf(' ');
    const host = sp > 0 ? after.slice(0, sp) : after;
    const body = sp > 0 ? after.slice(sp + 1) : '';
    const { tag, pid, message } = splitTag(body);
    return this.finish(line, lineNo, pri, format, tsText, p, host, tag, pid, message);
  }

  private finish(line: string, lineNo: number, pri: number | null, format: LogFormat, tsText: string, p: Parsed, host: string, tag: string, pid: number | null, message: string): LogEvent {
    this.formats[format]++;
    const t = Number.isNaN(p.t) ? (this.prevT ?? 0) : p.t;
    if (this.prevT !== null && t < this.prevT - 60_000) this.backwards++;
    this.prevT = t;
    return { line: lineNo, raw: line, format, tsText, exactMs: p.exactMs, subMs: p.subMs, zoneText: p.zoneText, zoneOffsetMin: p.zoneOffsetMin, parts: p.parts, yearIndex: format === 'classic' || format === 'rfc3164' ? this.rollovers : 0, t, host, tag, pid, message, pri, ...priParts(pri) };
  }
}

// ---------------------------------------------------------------------------
// Time resolution

export interface TimeAssumptions {
  /** Year to apply to classic timestamps. */
  year?: number;
  /** Whether `year` is the year of the first or the last classic line. */
  anchor?: 'first' | 'last';
  /** Offset of the log's local time from UTC, in minutes. */
  offsetMinutes?: number;
  /** Roll-overs counted by the parser (needed for anchor "last"). */
  totalRollovers?: number;
}

export interface ResolvedTime {
  ms: number | null;
  /** exact: the entry carries year and zone. assumed: year/zone came from the analyst. unresolved: not enough information. */
  kind: 'exact' | 'assumed' | 'unresolved';
  /** Label for the zone that was used, for display and for the timeline. */
  zone: string;
  note?: string;
}

export function offsetLabel(min: number): string {
  if (min === 0) return 'UTC';
  const a = Math.abs(min);
  return `UTC${min < 0 ? '-' : '+'}${String(Math.floor(a / 60)).padStart(2, '0')}:${String(a % 60).padStart(2, '0')}`;
}

export function resolveTime(e: LogEvent, a: TimeAssumptions = {}): ResolvedTime {
  if (e.exactMs !== null) return { ms: e.exactMs, kind: 'exact', zone: e.zoneText === 'Z' || e.zoneText === '' ? 'UTC' : offsetLabel(e.zoneOffsetMin ?? 0) };
  const p = e.parts;
  if (!p) return { ms: null, kind: 'unresolved', zone: '', note: 'The timestamp is not a valid calendar date.' };
  if (a.offsetMinutes === undefined) return { ms: null, kind: 'unresolved', zone: '', note: 'No time zone was given for this log.' };
  let year = p.year;
  if (year === null) {
    if (a.year === undefined) return { ms: null, kind: 'unresolved', zone: '', note: 'This timestamp has no year and none was given.' };
    year = a.anchor === 'last' ? a.year - ((a.totalRollovers ?? 0) - e.yearIndex) : a.year + e.yearIndex;
  }
  if (!validDate(year, p.month, p.day, p.hour, p.minute, p.second)) return { ms: null, kind: 'unresolved', zone: '', note: `${p.month}/${p.day} does not exist in ${year}.` };
  const ms = Date.UTC(year, p.month - 1, p.day, p.hour, p.minute, p.second) - a.offsetMinutes * 60_000 + Math.floor(e.subMs / 1000);
  return { ms, kind: 'assumed', zone: `assumed ${offsetLabel(a.offsetMinutes)}` };
}

// ---------------------------------------------------------------------------
// Message patterns

/** Replaces the variable parts of a message so repeated events group together ("Failed password for <user> from <ip>" style). */
export function messagePattern(message: string): string {
  const s = message.length > 400 ? message.slice(0, 400) : message;
  return s
    .replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, '<ip>')
    .replace(/\b[0-9a-fA-F]{8,}\b/g, '<hex>')
    .replace(/\d+/g, '<n>');
}

/** "last message repeated N times" means N more identical lines were NOT written, so counts from the log are a lower bound. */
export function repeatedCount(message: string): number {
  const m = /^last message repeated (\d+) times?$/.exec(message.trim());
  return m ? Number(m[1]) : 0;
}
