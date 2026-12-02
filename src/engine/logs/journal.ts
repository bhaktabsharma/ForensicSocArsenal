/**
 * journalctl exports.
 *
 * `-o export` is a byte format: "NAME=value\n" for text fields and "NAME\n<uint64 LE length><bytes>\n" for binary
 * or multi-line fields; entries are separated by an empty line. It is parsed as bytes, never as text lines, because
 * a binary field may itself contain newlines. `-o json` is one JSON object per line.
 *
 * Journal timestamps (`__REALTIME_TIMESTAMP`) are microseconds since the Unix epoch, i.e. exact UTC, as recorded by
 * the system clock of the machine that wrote the entry. A clock that was wrong or stepped is not detectable here.
 */
import { abortError } from '../bytes';
import { SEVERITIES, type LogEvent } from './syslog';

export type JournalFormat = 'export' | 'json' | 'text';

export interface JournalStats {
  entries: number;
  /** Entries without a usable __REALTIME_TIMESTAMP (not turned into events). */
  noTimestamp: number;
  /** The export ended inside a field or entry; everything after that point was ignored. */
  malformed: boolean;
  /** The entry that was being read when the export broke off was discarded rather than reported half-read. */
  partialEntryDropped: boolean;
  /** The last text field ends at the end of the data without a line break: journalctl always writes one, so the export may be cut off. */
  unterminated: boolean;
  bootIds: Map<string, number>;
  stoppedEarly: boolean;
}

export interface JournalOptions {
  signal?: AbortSignal;
  maxEntries?: number;
}

const KEEP = new Set(['_SYSTEMD_UNIT', '_COMM', '_EXE', '_CMDLINE', '_UID', '_GID', '_TRANSPORT', '_BOOT_ID', '__MONOTONIC_TIMESTAMP', '_SOURCE_REALTIME_TIMESTAMP', '_MACHINE_ID', '_AUDIT_LOGINUID', '_AUDIT_SESSION', '_SELINUX_CONTEXT', 'UNIT', 'USER_UNIT', 'SYSLOG_FACILITY', 'PRIORITY', 'CODE_FILE', 'MESSAGE_ID']);
const FACILITIES = ['kern', 'user', 'mail', 'daemon', 'auth', 'syslog', 'lpr', 'news', 'uucp', 'cron', 'authpriv', 'ftp'];
const FIELD_NAME = /^[A-Z_][A-Z0-9_]*$/;
const tick = () => new Promise<void>((r) => setTimeout(r, 0));

export function detectJournalFormat(head: Uint8Array): JournalFormat {
  const text = new TextDecoder('utf-8').decode(head.subarray(0, 256)).replace(/^﻿/, '').trimStart();
  if (text.startsWith('{')) return 'json';
  if (/^[A-Z_][A-Z0-9_]*[=\n]/.test(text) && /__(CURSOR|REALTIME_TIMESTAMP)|_BOOT_ID|MESSAGE|PRIORITY/.test(text)) return 'export';
  return 'text';
}

/** Builds an event from decoded journal fields, or null if there is no usable timestamp. */
export function journalEvent(fields: Record<string, string>, entryNo: number): LogEvent | null {
  const rt = fields.__REALTIME_TIMESTAMP;
  if (!rt || !/^\d{10,17}$/.test(rt)) return null;
  const us = Number(rt);
  if (!Number.isSafeInteger(us)) return null;
  const ms = Math.floor(us / 1000);
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return null;
  const sevNum = fields.PRIORITY !== undefined && /^[0-7]$/.test(fields.PRIORITY) ? Number(fields.PRIORITY) : null;
  const facNum = fields.SYSLOG_FACILITY !== undefined && /^\d{1,2}$/.test(fields.SYSLOG_FACILITY) ? Number(fields.SYSLOG_FACILITY) : null;
  const tag = fields.SYSLOG_IDENTIFIER || fields._COMM || '';
  const pidText = fields._PID || fields.SYSLOG_PID || '';
  const pid = /^\d+$/.test(pidText) ? Number(pidText) : null;
  const message = fields.MESSAGE ?? '';
  const extra: Record<string, string> = {};
  for (const k of Object.keys(fields)) if (KEEP.has(k)) extra[k] = fields[k];
  const iso = d.toISOString();
  return {
    line: entryNo,
    raw: `${iso} ${fields._HOSTNAME ?? ''} ${tag}${pid !== null ? `[${pid}]` : ''}: ${message}`,
    format: 'journal',
    tsText: rt,
    exactMs: ms,
    subMs: us % 1000,
    zoneText: 'UTC',
    zoneOffsetMin: 0,
    parts: { year: d.getUTCFullYear(), month: d.getUTCMonth() + 1, day: d.getUTCDate(), hour: d.getUTCHours(), minute: d.getUTCMinutes(), second: d.getUTCSeconds() },
    yearIndex: 0,
    t: ms,
    host: fields._HOSTNAME ?? '',
    tag,
    pid,
    message,
    pri: null,
    facility: facNum !== null ? (FACILITIES[facNum] ?? String(facNum)) : '',
    severity: sevNum !== null ? SEVERITIES[sevNum] : '',
    fields: extra,
  };
}

const dec = new TextDecoder('utf-8');

function readU64(b: Uint8Array, at: number): number {
  const lo = b[at] | (b[at + 1] << 8) | (b[at + 2] << 16) | (b[at + 3] << 24);
  const hi = b[at + 4] | (b[at + 5] << 8) | (b[at + 6] << 16) | (b[at + 7] << 24);
  return (hi >>> 0) * 4294967296 + (lo >>> 0);
}

export async function parseJournalExport(bytes: Uint8Array, onEvent: (e: LogEvent) => void, opts: JournalOptions = {}): Promise<JournalStats> {
  const maxEntries = opts.maxEntries ?? 1_000_000;
  const stats: JournalStats = { entries: 0, noTimestamp: 0, malformed: false, partialEntryDropped: false, unterminated: false, bootIds: new Map(), stoppedEarly: false };
  const len = bytes.length;
  let pos = 0;
  let fields: Record<string, string> = {};
  let have = false;
  let lastYield = performance.now();

  const flush = () => {
    if (!have) return;
    stats.entries++;
    const boot = fields._BOOT_ID;
    if (boot) stats.bootIds.set(boot, (stats.bootIds.get(boot) ?? 0) + 1);
    const ev = journalEvent(fields, stats.entries);
    if (ev) onEvent(ev);
    else stats.noTimestamp++;
    fields = {};
    have = false;
  };

  while (pos < len) {
    if (opts.signal?.aborted) throw abortError();
    if (stats.entries >= maxEntries) {
      stats.stoppedEarly = true;
      break;
    }
    if (bytes[pos] === 0x0a) {
      flush();
      pos++;
      continue;
    }
    let nl = bytes.indexOf(0x0a, pos);
    if (nl < 0) {
      nl = len;
      stats.unterminated = true;
    }
    const eq = bytes.subarray(pos, nl).indexOf(0x3d);
    if (eq >= 0) {
      const name = dec.decode(bytes.subarray(pos, pos + eq));
      if (!FIELD_NAME.test(name)) {
        stats.malformed = true;
        break;
      }
      fields[name] = dec.decode(bytes.subarray(pos + eq + 1, nl));
      have = true;
      pos = nl + 1;
    } else {
      const name = dec.decode(bytes.subarray(pos, nl));
      if (!FIELD_NAME.test(name) || nl + 9 > len) {
        stats.malformed = true;
        break;
      }
      const size = readU64(bytes, nl + 1);
      const start = nl + 9;
      if (size > len - start) {
        stats.malformed = true;
        break;
      }
      fields[name] = dec.decode(bytes.subarray(start, start + size));
      have = true;
      pos = start + size;
      if (bytes[pos] === 0x0a) pos++;
    }
    if (performance.now() - lastYield > 30) {
      await tick();
      lastYield = performance.now();
    }
  }
  if (stats.malformed) stats.partialEntryDropped = have;
  else flush();
  return stats;
}

/** One line of `journalctl -o json`. Returns null if it is not a JSON object with a usable timestamp. */
export function parseJournalJsonLine(line: string, entryNo: number): LogEvent | null {
  const t = line.trim();
  if (!t.startsWith('{')) return null;
  let obj: unknown;
  try {
    obj = JSON.parse(t);
  } catch {
    return null;
  }
  if (typeof obj !== 'object' || obj === null || Array.isArray(obj)) return null;
  const fields: Record<string, string> = {};
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    if (typeof v === 'string') fields[k] = v;
    else if (typeof v === 'number') fields[k] = String(v);
    else if (Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === 'number' && x >= 0 && x <= 255)) fields[k] = dec.decode(Uint8Array.from(v as number[]));
    else if (Array.isArray(v) && typeof v[0] === 'string') fields[k] = v[0];
  }
  return journalEvent(fields, entryNo);
}
