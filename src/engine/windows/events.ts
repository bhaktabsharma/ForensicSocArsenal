/**
 * Reader for Windows event XML exports (`wevtutil qe <log> /f:xml`, `Get-WinEvent ... | ForEach ToXml()`,
 * Event Viewer "Save All Events As… XML" fragments, and a single "Copy as XML").
 *
 * The input is split into `<Event>…</Event>` chunks which are parsed one at a time, so a very large export never
 * becomes one huge tree. Nothing is decoded beyond XML text: no message DLLs, no SID lookups, no localisation.
 * A field a given event does not carry is left undefined rather than guessed.
 */
import { kid, kids, parseXml, textOf, type XmlNode } from './xml';

export interface WinEvent {
  /** 1-based position among the events read. */
  n: number;
  provider: string;
  eventId: number;
  /** 1 critical … 5 verbose; undefined if absent. */
  level?: number;
  channel: string;
  computer: string;
  recordId?: number;
  /** ISO-8601 UTC string, as written in SystemTime (without being rewritten). */
  timeIso?: string;
  /** Epoch milliseconds parsed from SystemTime. */
  ms?: number;
  /** Security.UserID attribute of <System>, a SID. */
  userSid?: string;
  /** EventData <Data Name="…"> pairs; unnamed <Data> items are keyed Data1, Data2, … */
  data: Record<string, string>;
  /** Leaf elements under <UserData> (e.g. Param1, User, Address), keyed by element name. */
  userData: Record<string, string>;
}

export interface EventReadResult {
  events: WinEvent[];
  /** Event chunks seen, including ones that could not be used. */
  chunks: number;
  /** Chunks without a usable <System>/EventID. */
  skipped: number;
  notes: string[];
  stoppedAtCap: boolean;
}

export const MAX_EVENT_CHUNK_CHARS = 4_000_000;
export const DEFAULT_MAX_EVENTS = 200_000;

/** `<Event` followed by whitespace, `>` or `/` (so `<EventData` and `<EventID` do not match). */
function startAt(s: string, from: number): number {
  for (let i = s.indexOf('<Event', from); i >= 0; i = s.indexOf('<Event', i + 6)) {
    const c = s.charCodeAt(i + 6);
    if (c === 62 || c === 47 || c === 32 || c === 9 || c === 10 || c === 13) return i;
  }
  return -1;
}

const END = '</Event>';

const num = (s: string | undefined): number | undefined => {
  if (!s) return undefined;
  const v = Number(s);
  return Number.isFinite(v) ? v : undefined;
};

/** SystemTime has up to 7 fractional digits; Date.parse wants at most 3 (or accepts more in V8, but this is portable). */
export function parseSystemTime(s: string | undefined): number | undefined {
  if (!s) return undefined;
  const m = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})?$/.exec(s.trim());
  if (!m) return undefined;
  const ms = (m[3] ?? '').padEnd(3, '0').slice(0, 3);
  const ms0 = Date.parse(`${m[1]}T${m[2]}.${ms}${m[4] ?? 'Z'}`);
  return Number.isFinite(ms0) ? ms0 : undefined;
}

function leaves(n: XmlNode, out: Record<string, string>, depth = 0): void {
  if (depth > 8) return;
  for (const c of n.children) {
    if (c.children.length === 0) {
      const t = c.text.trim();
      if (t && !(c.name in out)) out[c.name] = t;
      for (const [k, v] of Object.entries(c.attrs)) if (v && !(`${c.name}.${k}` in out)) out[`${c.name}.${k}`] = v;
    } else leaves(c, out, depth + 1);
  }
}

export function eventFromNode(ev: XmlNode, n: number): WinEvent | null {
  const sys = kid(ev, 'System');
  const idNode = kid(sys, 'EventID');
  const eventId = num(textOf(idNode));
  if (!sys || eventId === undefined) return null;
  const prov = kid(sys, 'Provider');
  const tc = kid(sys, 'TimeCreated');
  const timeIso = tc?.attrs.SystemTime;
  const data: Record<string, string> = {};
  let unnamed = 0;
  for (const d of kids(kid(ev, 'EventData'), 'Data')) {
    const key = d.attrs.Name || `Data${++unnamed}`;
    if (!(key in data)) data[key] = d.text.trim();
  }
  const userData: Record<string, string> = {};
  const ud = kid(ev, 'UserData');
  if (ud) leaves(ud, userData);
  return {
    n,
    provider: prov?.attrs.Name ?? prov?.attrs.EventSourceName ?? '',
    eventId,
    level: num(textOf(kid(sys, 'Level'))),
    channel: textOf(kid(sys, 'Channel')),
    computer: textOf(kid(sys, 'Computer')),
    recordId: num(textOf(kid(sys, 'EventRecordID'))),
    timeIso,
    ms: parseSystemTime(timeIso),
    userSid: kid(sys, 'Security')?.attrs.UserID,
    data,
    userData,
  };
}

/** Incremental reader: feed lines (or any text pieces), then call `finish()`. Memory use is one event at a time. */
export class EventReader {
  readonly events: WinEvent[] = [];
  chunks = 0;
  skipped = 0;
  stoppedAtCap = false;
  private readonly notes = new Set<string>();
  private buf = '';
  private inEvent = false;
  private sawAnyEvent = false;
  private oversized = 0;

  constructor(private readonly maxEvents = DEFAULT_MAX_EVENTS) {}

  push(text: string): void {
    if (this.stoppedAtCap) return;
    let from = 0;
    while (from <= text.length) {
      if (!this.inEvent) {
        const s = startAt(text, from);
        if (s < 0) return;
        this.inEvent = true;
        this.buf = '';
        from = s;
      }
      const e = text.indexOf(END, from);
      if (e < 0) {
        this.append(text.slice(from) + '\n');
        return;
      }
      this.append(text.slice(from, e + END.length));
      this.flush();
      from = e + END.length;
      if (this.stoppedAtCap) return;
    }
  }

  private append(s: string): void {
    if (this.buf.length + s.length > MAX_EVENT_CHUNK_CHARS) {
      this.oversized++;
      this.buf = this.buf.slice(0, MAX_EVENT_CHUNK_CHARS);
      return;
    }
    this.buf += s;
  }

  private flush(): void {
    this.chunks++;
    this.inEvent = false;
    const raw = this.buf;
    this.buf = '';
    const { root, notes } = parseXml(raw);
    for (const nt of notes) this.notes.add(nt);
    const ev = kid(root, 'Event');
    const rec = ev ? eventFromNode(ev, this.events.length + 1) : null;
    if (!rec) {
      this.skipped++;
      return;
    }
    this.sawAnyEvent = true;
    this.events.push(rec);
    if (this.events.length >= this.maxEvents) this.stoppedAtCap = true;
  }

  finish(): EventReadResult {
    if (this.inEvent && this.buf) {
      this.skipped++;
      this.chunks++;
      this.notes.add('The input ended inside an <Event> element; that last event was not used.');
    }
    if (this.oversized) this.notes.add(`${this.oversized} event(s) were larger than ${MAX_EVENT_CHUNK_CHARS.toLocaleString()} characters and were cut.`);
    if (this.stoppedAtCap) this.notes.add(`Stopped after ${this.maxEvents.toLocaleString()} events (cap); later events were not read.`);
    if (!this.sawAnyEvent && this.chunks === 0) this.notes.add('No <Event> elements were found. This reader accepts XML exports (wevtutil qe … /f:xml, Get-WinEvent … ToXml()).');
    return { events: this.events, chunks: this.chunks, skipped: this.skipped, notes: [...this.notes], stoppedAtCap: this.stoppedAtCap };
  }
}

/** Convenience for tests and small inputs. */
export function readEventsFromText(text: string, maxEvents = DEFAULT_MAX_EVENTS): EventReadResult {
  const r = new EventReader(maxEvents);
  r.push(text);
  return r.finish();
}

/** One-line summary of the fields that identify an event, for lists and exports. */
export const eventLabel = (e: WinEvent): string => `${e.provider || e.channel || 'event'} ${e.eventId}`;
