/**
 * One loader for every log tool: detects the input (syslog/auth.log text, `journalctl -o short-iso` text,
 * `-o json` lines, `-o export` bytes), streams the WHOLE input for counters and the auth detectors, and keeps only
 * the first `maxRetained` events in memory for tables. Anything beyond the cap is still counted, never silently
 * ignored, and `capped` says so.
 */
import { abortError } from '../bytes';
import { AuthCollector } from './auth';
import { detectJournalFormat, parseJournalExport, parseJournalJsonLine, type JournalStats } from './journal';
import { readLines, type ReadLinesResult } from './lines';
import { LogParser, messagePattern, type LogEvent, type LogFormat } from './syslog';

export const DEFAULT_RETAINED = 200_000;
const MAX_EXPORT_BYTES = 256 * 1024 * 1024;
const MAX_PATTERNS = 20_000;
const MAX_MINUTE_BUCKETS = 200_000;
const MAX_UNPARSED_SAMPLES = 25;

export type InputKind = 'text' | 'journal-json' | 'journal-export';

export interface LoadOptions {
  wantAuth?: boolean;
  maxRetained?: number;
  maxLines?: number;
  maxBytes?: number;
  signal?: AbortSignal;
  onProgress?: (done: number, total: number) => void;
}

export interface UnparsedSample {
  line: number;
  text: string;
  reason: string;
}

export interface LogStats {
  byTag: Map<string, number>;
  byHost: Map<string, number>;
  bySeverity: Map<string, number>;
  patterns: Map<string, { count: number; sample: string; line: number }>;
  /** Event counts per minute of the order key `t`. Capped; `minuteOverflow` counts events that did not fit. */
  perMinute: Map<number, number>;
  minuteOverflow: number;
  patternOverflow: number;
}

export interface LoadedLog {
  input: InputKind;
  events: LogEvent[];
  /** Number of events parsed in total (>= events.length). */
  eventCount: number;
  capped: boolean;
  maxRetained: number;
  read: ReadLinesResult | null;
  lines: number;
  bytes: number;
  formats: Record<LogFormat, number>;
  rollovers: number;
  /** Events whose time was more than a minute earlier than the event before them. */
  backwards: number;
  unparsedCount: number;
  unparsed: UnparsedSample[];
  /** journalctl "-- Logs begin ... --" style lines. */
  metaLines: number;
  first: LogEvent | null;
  last: LogEvent | null;
  stats: LogStats;
  auth: AuthCollector | null;
  journal: JournalStats | null;
}

const bump = (m: Map<string, number>, k: string) => m.set(k, (m.get(k) ?? 0) + 1);

export function topN(m: Map<string, number>, n: number): [string, number][] {
  return [...m.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, n);
}

export function topPatterns(stats: LogStats, n: number) {
  return [...stats.patterns.entries()].map(([pattern, v]) => ({ pattern, ...v })).sort((a, b) => b.count - a.count).slice(0, n);
}

export async function loadLog(src: Blob | string, o: LoadOptions = {}): Promise<LoadedLog> {
  const maxRetained = o.maxRetained ?? DEFAULT_RETAINED;
  const parser = new LogParser();
  const auth = o.wantAuth ? new AuthCollector() : null;
  const events: LogEvent[] = [];
  const stats: LogStats = { byTag: new Map(), byHost: new Map(), bySeverity: new Map(), patterns: new Map(), perMinute: new Map(), minuteOverflow: 0, patternOverflow: 0 };
  const out: LoadedLog = {
    input: 'text', events, eventCount: 0, capped: false, maxRetained, read: null, lines: 0, bytes: 0,
    formats: parser.formats, rollovers: 0, backwards: 0, unparsedCount: 0, unparsed: [], metaLines: 0, first: null, last: null, stats, auth, journal: null,
  };
  let prevT: number | null = null;

  const onEvent = (ev: LogEvent) => {
    out.eventCount++;
    if (events.length < maxRetained) events.push(ev);
    else out.capped = true;
    if (!out.first || ev.t < out.first.t) out.first = ev;
    if (!out.last || ev.t > out.last.t) out.last = ev;
    if (prevT !== null && ev.t < prevT - 60_000) out.backwards++;
    prevT = ev.t;
    bump(stats.byTag, ev.tag || '(none)');
    bump(stats.byHost, ev.host || '(none)');
    if (ev.severity) bump(stats.bySeverity, ev.severity);
    const key = messagePattern(ev.message);
    const p = stats.patterns.get(key);
    if (p) p.count++;
    else if (stats.patterns.size < MAX_PATTERNS) stats.patterns.set(key, { count: 1, sample: ev.message.slice(0, 300), line: ev.line });
    else stats.patternOverflow++;
    const minute = Math.floor(ev.t / 60_000);
    const c = stats.perMinute.get(minute);
    if (c !== undefined) stats.perMinute.set(minute, c + 1);
    else if (stats.perMinute.size < MAX_MINUTE_BUCKETS) stats.perMinute.set(minute, 1);
    else stats.minuteOverflow++;
    auth?.add(ev);
  };

  const unparsed = (line: number, text: string, reason: string) => {
    out.unparsedCount++;
    if (out.unparsed.length < MAX_UNPARSED_SAMPLES) out.unparsed.push({ line, text: text.slice(0, 300), reason });
  };

  const onLine = (line: string, no: number) => {
    if (line.length === 0 || line.trim().length === 0) return;
    if (line.startsWith('-- ')) {
      out.metaLines++;
      return;
    }
    if (no === 1 && /^(__CURSOR|__REALTIME_TIMESTAMP)=/.test(line)) throw new Error('This looks like a journal export that is gzip-compressed or was read as text. Decompress it and open the plain file.');
    if (line.charCodeAt(0) === 123) {
      const j = parseJournalJsonLine(line, no);
      if (j) {
        parser.formats.journal++;
        out.input = 'journal-json';
        onEvent(j);
        return;
      }
    }
    const ev = parser.parse(line, no);
    if (ev) onEvent(ev);
    else unparsed(no, line, parser.lastReason);
  };

  let exportBytes: Uint8Array | null = null;
  if (typeof src === 'string') {
    if (/^\s*(__CURSOR|__REALTIME_TIMESTAMP)=/.test(src.slice(0, 64))) exportBytes = new TextEncoder().encode(src);
  } else if (src.size > 0 && detectJournalFormat(new Uint8Array(await src.slice(0, 512).arrayBuffer())) === 'export') {
    const head = new Uint8Array(await src.slice(0, 2).arrayBuffer());
    const gz = head[0] === 0x1f && head[1] === 0x8b;
    if (!gz) {
      if (src.size > MAX_EXPORT_BYTES) throw new Error(`Journal exports above ${MAX_EXPORT_BYTES / 1048576} MiB are not loaded because the binary format is parsed in memory. Export a narrower range with journalctl --since/--until.`);
      exportBytes = new Uint8Array(await src.arrayBuffer());
    }
  }

  if (exportBytes) {
    if (o.signal?.aborted) throw abortError();
    out.input = 'journal-export';
    out.bytes = exportBytes.length;
    const js = await parseJournalExport(exportBytes, (e) => {
      parser.formats.journal++;
      onEvent(e);
    }, { signal: o.signal, maxEntries: o.maxLines });
    out.journal = js;
    out.lines = js.entries;
  } else {
    const r = await readLines(src, onLine, { signal: o.signal, maxLines: o.maxLines, maxBytes: o.maxBytes, onProgress: o.onProgress });
    out.read = r;
    out.lines = r.lines;
    out.bytes = r.bytes;
  }
  out.rollovers = parser.rollovers;
  return out;
}
