import { useMemo, useState, type ReactNode } from 'react';
import { Download, Save } from 'lucide-react';
import { FileDropzone } from '../../components/FileDropzone';
import { Badge, Field, KV, Notice, Panel, Stat } from '../../components/ui';
import { VirtualTable, type Column } from '../../components/VirtualTable';
import { addTimelineEvents } from '../../db/repo';
import { formatBytes } from '../../engine/bytes';
import { histogram } from '../../engine/logs/histogram';
import { topN, type LoadedLog } from '../../engine/logs/load';
import { offsetLabel, resolveTime, type LogEvent, type LogFormat, type ResolvedTime, type TimeAssumptions } from '../../engine/logs/syslog';
import { useLoadedFiles } from '../../hooks/useLoadedFiles';
import { downloadCsv, fileStamp } from '../../lib/export';
import { errorMessage } from '../../lib/format';
import { notify } from '../../lib/notify';
import { getPrefs } from '../../lib/prefs';
import { fmtUtc } from '../email/shared';
import { Segmented } from '../kit';
import { TextIn, useDebounced } from '../util/shared';

/** Upper bound for one "add to timeline" action. */
export const TIMELINE_CAP = 5000;

// ---------------------------------------------------------------------------
// Input

export interface LogSource {
  src: Blob | string;
  name: string;
  evidenceId?: string;
}

/** Paste-or-file input. Files are streamed by the loader and never read into memory whole (except journal exports). */
export function useLogInput(o: { label: string; placeholder: string; fileHint: string; hint?: ReactNode; rows?: number }) {
  const [mode, setMode] = useState<'paste' | 'file'>('paste');
  const [text, setText] = useState('');
  const files = useLoadedFiles({ multiple: false });
  const lf = files.files[0];
  const file = lf?.file ?? null;
  const ready = mode === 'paste' ? text.trim().length > 0 : !!file;

  const source = (): LogSource => {
    if (mode === 'paste') return { src: text, name: 'pasted text' };
    if (!file) throw new Error('Choose a file first.');
    return { src: file, name: file.name, evidenceId: lf?.evidenceId };
  };
  const clear = () => {
    setText('');
    files.clear();
  };

  const ui = (
    <div className="space-y-3">
      <Segmented label="Input" value={mode} onChange={setMode} options={[{ id: 'paste', label: 'Paste text' }, { id: 'file', label: 'Open a file' }]} />
      {mode === 'paste' ? <TextIn label={o.label} value={text} onChange={setText} rows={o.rows ?? 10} placeholder={o.placeholder} hint={o.hint} /> : <FileDropzone api={files} hint={o.fileHint} />}
    </div>
  );
  return { ui, ready, source, clear, mode, text };
}

// ---------------------------------------------------------------------------
// Time interpretation

const OFFSETS = [-720, -660, -600, -570, -540, -480, -420, -360, -300, -240, -210, -180, -120, -60, 0, 60, 120, 180, 210, 240, 270, 300, 330, 345, 360, 390, 420, 480, 525, 540, 570, 600, 630, 660, 720, 765, 780, 840];

/**
 * Analyst-supplied year and zone for classic syslog lines. Nothing is assumed by default: with both fields empty,
 * those lines stay unresolved. Entries that carry their own year and zone ignore these values.
 */
export function useTimeInputs() {
  const [year, setYear] = useState('');
  const [anchor, setAnchor] = useState<'first' | 'last'>('first');
  const [zone, setZone] = useState('none');
  const parsed = /^\d{4}$/.test(year.trim()) ? Number(year.trim()) : undefined;
  const yearInvalid = year.trim() !== '' && (parsed === undefined || parsed < 1970 || parsed > 2100);
  const base = useMemo<TimeAssumptions>(
    () => ({ year: yearInvalid ? undefined : parsed, anchor, offsetMinutes: zone === 'none' ? undefined : Number(zone) }),
    [parsed, yearInvalid, anchor, zone],
  );

  const ui = (
    <Panel title="Time interpretation (classic syslog lines only)">
      <p className="mb-3 text-[13px] text-muted">
        Classic syslog lines such as <span className="mono">Dec  1 09:00:00</span> carry no year and no time zone, so they are never resolved silently. Leave both fields empty to keep them as written (they stay unresolved), or enter what you know: every time derived from your input is marked <span className="mono">*</span> and labelled "assumed". Lines that carry their own year and zone (RFC 5424, ISO 8601, journal) ignore these fields.
      </p>
      <div className="grid gap-3 sm:grid-cols-3">
        <Field label="Year" hint={yearInvalid ? 'Enter a four-digit year between 1970 and 2100, or leave empty.' : 'Leave empty if unknown.'}>
          <input className="input" inputMode="numeric" maxLength={4} placeholder="e.g. 2026" value={year} onChange={(e) => setYear(e.target.value)} aria-invalid={yearInvalid} />
        </Field>
        <Field label="The year is the year of the" hint="Only matters when the log crosses 31 December: earlier or later lines get the neighbouring year.">
          <select className="input" value={anchor} onChange={(e) => setAnchor(e.target.value as 'first' | 'last')}>
            <option value="first">first line</option>
            <option value="last">last line</option>
          </select>
        </Field>
        <Field label="Log time zone (fixed offset)" hint="A fixed offset ignores daylight-saving changes inside the log.">
          <select className="input" value={zone} onChange={(e) => setZone(e.target.value)}>
            <option value="none">Not set (stay unresolved)</option>
            {OFFSETS.map((m) => <option key={m} value={String(m)}>{offsetLabel(m)}</option>)}
          </select>
        </Field>
      </div>
    </Panel>
  );
  return { ui, base };
}

export const withRollovers = (a: TimeAssumptions, log: LoadedLog | null): TimeAssumptions => ({ ...a, totalRollovers: log?.rollovers ?? 0 });

export function fmtResolved(r: ResolvedTime): string {
  if (r.ms === null) return '—';
  return fmtUtc(r.ms) + (r.kind === 'assumed' ? ' *' : '');
}

const FORMAT_NAME: Record<LogFormat, string> = {
  rfc5424: 'RFC 5424',
  rfc3164: 'RFC 3164 (with PRI)',
  classic: 'classic syslog',
  iso: 'ISO 8601',
  unix: 'epoch seconds',
  journal: 'journal',
};

const num = (n: number) => n.toLocaleString();

// ---------------------------------------------------------------------------
// Summary

export function LogSummary({ log, assume }: { log: LoadedLog; assume: TimeAssumptions }) {
  const times = useMemo(() => {
    let exact = 0;
    let assumed = 0;
    let unresolved = 0;
    for (const e of log.events) {
      const k = resolveTime(e, assume).kind;
      if (k === 'exact') exact++;
      else if (k === 'assumed') assumed++;
      else unresolved++;
    }
    return { exact, assumed, unresolved };
  }, [log, assume]);

  const mix = Object.entries(log.formats).filter(([, n]) => n > 0).map(([k, n]) => `${FORMAT_NAME[k as LogFormat]} ${num(n)}`).join(', ') || '—';
  const r = log.read;
  const j = log.journal;
  const range = (e: LogEvent | null) => (e ? `${e.tsText}${e.zoneText ? ` ${e.zoneText}` : ''} → ${fmtResolved(resolveTime(e, assume))}` : '—');
  const inputName = log.input === 'journal-export' ? 'journalctl -o export' : log.input === 'journal-json' ? 'journalctl -o json' : 'text log';

  return (
    <Panel title="What was read">
      <div className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-4">
          <Stat label={j ? 'Entries' : 'Lines read'} value={num(log.lines)} sub={`${formatBytes(log.bytes)}${r?.gzip ? ', gzip' : ''}`} />
          <Stat label="Events parsed" value={num(log.eventCount)} sub={log.capped ? `first ${num(log.events.length)} kept for tables` : 'all kept for tables'} />
          <Stat label="Lines not parsed" value={num(log.unparsedCount)} tone={log.unparsedCount > 0 ? 'warn' : undefined} sub="never silently dropped" />
          <Stat label="Out of time order" value={num(log.backwards)} tone={log.backwards > 0 ? 'warn' : undefined} sub="lines >1 min before the previous" />
        </div>
        <KV
          rows={[
            ['Input', inputName],
            ['Timestamp formats', mix],
            ['First event (as written → UTC)', <span className="mono break-all">{range(log.first)}</span>],
            ['Last event (as written → UTC)', <span className="mono break-all">{range(log.last)}</span>],
            ['Time resolution (retained events)', <span>{num(times.exact)} exact, {num(times.assumed)} assumed from your input, {num(times.unresolved)} unresolved</span>],
            ['Year roll-overs (Dec → Jan)', num(log.rollovers)],
            ...(j ? ([['Boots in the export', num(j.bootIds.size)]] as [string, ReactNode][]) : []),
          ]}
        />
        <div className="space-y-2">
          {times.unresolved > 0 && (
            <Notice tone="warn" title={`${num(times.unresolved)} retained events have no resolved time`}>
              Their timestamp has no year and/or zone (or is not a valid date). They show "—" and are left out of timeline exports until you supply a year and zone above. The text as written is always kept.
            </Notice>
          )}
          {times.assumed > 0 && (
            <Notice tone="warn" title="Some times rest on your assumptions">
              {num(times.assumed)} events use the year and zone you entered (marked <span className="mono">*</span>). They are only as correct as those inputs, and a fixed offset cannot follow a daylight-saving change.
            </Notice>
          )}
          {log.backwards > 0 && (
            <Notice tone="warn" title="The file is not in time order">
              {num(log.backwards)} lines are more than a minute earlier than the line before them (merged logs, a stepped clock, or rotated files joined in the wrong order). Tables show file order unless you sort by time.
            </Notice>
          )}
          {log.capped && (
            <Notice tone="warn" title="Tables show only the first events">
              {num(log.eventCount)} events were parsed, but only the first {num(log.events.length)} are kept in memory for the tables and exports. Counters, patterns, the activity chart and the authentication detections cover all of them.
            </Notice>
          )}
          {r?.stoppedEarly && (
            <Notice tone="warn" title="Reading stopped early">
              {r.stoppedEarly === 'max-lines' ? `The line limit (${num(r.lines)} lines) was reached` : 'The size limit was reached'}; the rest of the file was not read, so every count is a lower bound.
            </Notice>
          )}
          {r && r.truncatedLines > 0 && <Notice tone="warn">{num(r.truncatedLines)} very long lines were cut at {num(65536)} characters.</Notice>}
          {r && r.replacementChars > 0 && <Notice tone="warn">{num(r.replacementChars)} bytes were not valid UTF-8 and were shown as U+FFFD (�). The original bytes are unchanged in the file.</Notice>}
          {log.metaLines > 0 && <div className="text-xs text-muted">{num(log.metaLines)} journalctl marker lines ("-- Logs begin …", "-- Boot … --") were skipped.</div>}
          {j && (j.malformed || j.noTimestamp > 0 || j.stoppedEarly || j.unterminated) && (
            <Notice tone="warn" title="Journal export problems">
              {j.malformed && <>The export ends inside a field or entry{j.partialEntryDropped ? ' (the half-read entry was discarded, not reported)' : ''}; nothing after that point was read. </>}
              {j.noTimestamp > 0 && <>{num(j.noTimestamp)} entries have no usable __REALTIME_TIMESTAMP and were not turned into events. </>}
              {j.unterminated && !j.malformed && <>The export does not end with a line break, which journalctl always writes: the last field may be cut off (or trailing whitespace was trimmed from pasted text). </>}
              {j.stoppedEarly && <>The entry limit was reached; the rest was not read.</>}
            </Notice>
          )}
          {log.stats.minuteOverflow > 0 && <div className="text-xs text-muted">{num(log.stats.minuteOverflow)} events fall outside the activity chart's bucket limit.</div>}
        </div>
        {log.unparsed.length > 0 && (
          <details className="text-[13px]">
            <summary className="cursor-pointer text-muted">First {log.unparsed.length} of {num(log.unparsedCount)} lines that could not be parsed</summary>
            <ul className="mt-2 space-y-1">
              {log.unparsed.map((u) => (
                <li key={u.line} className="min-w-0"><span className="mono text-muted">line {u.line}</span> <Badge>{u.reason}</Badge> <span className="mono break-all">{u.text}</span></li>
              ))}
            </ul>
          </details>
        )}
      </div>
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// Activity chart

const pad2 = (n: number) => String(n).padStart(2, '0');

export function ActivityChart({ log }: { log: LoadedLog }) {
  const h = useMemo(() => histogram(log.stats.perMinute, 60), [log]);
  if (!h) return null;
  const noYear = log.first?.exactMs === null;
  const label = (minute: number) => {
    const d = new Date(minute * 60_000);
    const hm = `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}`;
    const md = `${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())}`;
    return noYear ? `${md} ${hm}` : `${d.getUTCFullYear()}-${md} ${hm}`;
  };
  const unit = h.binMinutes >= 1440 ? `${h.binMinutes / 1440} day` : h.binMinutes >= 60 ? `${h.binMinutes / 60} hour` : `${h.binMinutes} minute`;
  return (
    <Panel title={`Activity over time (${unit}${h.binMinutes === 1 ? '' : 's'} per bar, ${num(h.total)} events)`}>
      <div role="img" aria-label={`Event counts over time, busiest bar ${num(h.max)} events`} className="flex h-28 items-end gap-px">
        {h.bins.map((b) => (
          <div key={b.startMinute} className="min-w-px flex-1 rounded-t-sm bg-accent" style={{ height: `${b.count === 0 ? 0 : Math.max(2, (b.count / h.max) * 100)}%` }} title={`${label(b.startMinute)}: ${num(b.count)} events`} />
        ))}
      </div>
      <div className="mt-1 flex justify-between text-[11px] text-muted"><span className="mono">{label(h.startMinute)}</span><span className="mono">{label(h.endMinute)}</span></div>
      <p className="mt-2 text-xs text-muted">
        {noYear ? 'Axis shows the time as written, without a year or zone (only the distances between bars are meaningful). ' : 'Axis shows UTC. '}
        Bars are event counts, not severity.
      </p>
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// Event table

type Sort = 'file' | 'time';

export function eventSummary(e: LogEvent): string {
  const who = `${e.host ? `${e.host} ` : ''}${e.tag}${e.pid !== null ? `[${e.pid}]` : ''}`.trim();
  return `${who ? `${who}: ` : ''}${e.message}`.slice(0, 300);
}

/** Timeline rows for events whose time is resolved. Events without a resolved time are skipped, never guessed. */
export function toTimelineRows(events: LogEvent[], assume: TimeAssumptions, sourceName: string, kindLabel: string, evidenceId?: string) {
  const rows = [];
  let skipped = 0;
  for (const e of events) {
    const r = resolveTime(e, assume);
    if (r.ms === null) {
      skipped++;
      continue;
    }
    rows.push({
      caseId: getPrefs().currentCaseId,
      timestamp: r.ms,
      originalTimestamp: `${e.tsText}${e.zoneText ? ` ${e.zoneText}` : ''}`,
      timezone: r.zone,
      source: `${kindLabel}: ${sourceName}`,
      category: e.format === 'journal' ? 'journal' : 'syslog',
      summary: eventSummary(e),
      details: `${e.format === 'journal' ? 'Entry' : 'Line'} ${e.line}${e.severity ? `, severity ${e.severity}` : ''}${e.facility ? `, facility ${e.facility}` : ''}. ${r.kind === 'assumed' ? `Year and zone were supplied by the analyst (${r.zone}); the log line does not contain them. ` : ''}Raw: ${e.raw.slice(0, 600)}`,
      evidenceId: evidenceId ?? null,
    });
  }
  return { rows, skipped };
}

export function EventExplorer({ log, assume, name, evidenceId, kindLabel, defaultSort = 'file', allowTimeline = true, title = 'Events' }: {
  log: LoadedLog; assume: TimeAssumptions; name: string; evidenceId?: string; kindLabel: string; defaultSort?: Sort; allowTimeline?: boolean; title?: string;
}) {
  const [text, setText] = useState('');
  const [proc, setProc] = useState('');
  const [host, setHost] = useState('');
  const [sev, setSev] = useState('');
  const [sort, setSort] = useState<Sort>(defaultSort);
  const [sel, setSel] = useState<LogEvent | null>(null);
  const q = useDebounced(text.trim().toLowerCase());

  const procs = useMemo(() => topN(log.stats.byTag, 60), [log]);
  const hosts = useMemo(() => topN(log.stats.byHost, 40), [log]);
  const sevs = useMemo(() => [...log.stats.bySeverity.keys()], [log]);

  const rows = useMemo(() => {
    const list = log.events.filter((e) => (!q || e.raw.toLowerCase().includes(q)) && (!proc || (e.tag || '(none)') === proc) && (!host || (e.host || '(none)') === host) && (!sev || e.severity === sev));
    return sort === 'time' ? [...list].sort((a, b) => a.t - b.t || a.line - b.line) : list;
  }, [log, q, proc, host, sev, sort]);

  const addable = useMemo(() => {
    let n = 0;
    for (const e of rows) if (resolveTime(e, assume).ms !== null) n++;
    return n;
  }, [rows, assume]);

  const columns: Column<LogEvent>[] = [
    { key: 'line', header: log.input === 'text' ? 'Line' : 'Entry', width: '64px', render: (e) => <span className="mono text-muted">{e.line}</span> },
    { key: 'ts', header: 'Time as written', width: '160px', render: (e) => <span className="mono">{e.tsText}{e.zoneText ? ` ${e.zoneText}` : ''}</span> },
    { key: 'utc', header: 'UTC (resolved)', width: '190px', render: (e) => <span className="mono">{fmtResolved(resolveTime(e, assume))}</span> },
    ...(hosts.length > 1 ? [{ key: 'host', header: 'Host', width: '110px', render: (e: LogEvent) => e.host }] : []),
    { key: 'proc', header: 'Process', width: '140px', render: (e) => `${e.tag}${e.pid !== null ? `[${e.pid}]` : ''}` },
    ...(sevs.length > 0 ? [{ key: 'sev', header: 'Sev', width: '64px', render: (e: LogEvent) => e.severity }] : []),
    { key: 'msg', header: 'Message', width: 'minmax(360px, 1fr)', render: (e) => e.message },
  ];

  const exportCsv = () =>
    downloadCsv(
      ['line', 'time_as_written', 'zone_as_written', 'utc', 'time_basis', 'host', 'process', 'pid', 'severity', 'facility', 'message'],
      rows.map((e) => {
        const r = resolveTime(e, assume);
        return [e.line, e.tsText, e.zoneText, r.ms === null ? '' : new Date(r.ms).toISOString(), r.kind === 'assumed' ? `assumed (${r.zone})` : r.kind, e.host, e.tag, e.pid ?? '', e.severity, e.facility, e.message];
      }),
      `log-events-${fileStamp()}.csv`,
    );

  const toTimeline = async () => {
    const pool = sort === 'time' ? rows : [...rows].sort((a, b) => a.t - b.t || a.line - b.line);
    const { rows: out } = toTimelineRows(pool, assume, name, kindLabel, evidenceId);
    const take = out.slice(0, TIMELINE_CAP);
    try {
      const n = await addTimelineEvents(take);
      notify('success', 'Added to timeline', `${num(n)} event${n === 1 ? '' : 's'} recorded with the original timestamp text and the zone basis${out.length > take.length ? `; ${num(out.length - take.length)} more matched but the limit is ${num(TIMELINE_CAP)} per action, so narrow the filter to add the rest` : ''}.`);
    } catch (e) {
      notify('error', 'Could not add events', errorMessage(e));
    }
  };

  const filtersOn = !!(q || proc || host || sev);
  const sr = sel ? resolveTime(sel, assume) : null;

  return (
    <Panel
      title={`${title} (${num(rows.length)}${filtersOn ? ` of ${num(log.events.length)}` : ''})`}
      actions={
        <>
          <button className="btn btn-sm" disabled={rows.length === 0} onClick={exportCsv}><Download size={13} /> CSV</button>
          {allowTimeline && (
            <button className="btn btn-sm btn-primary" disabled={addable === 0} onClick={() => void toTimeline()}>
              <Save size={13} /> {addable > TIMELINE_CAP ? `Add first ${num(TIMELINE_CAP)} of ${num(addable)}` : `Add ${num(addable)}`} to timeline
            </button>
          )}
        </>
      }
    >
      <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-3 text-[13px]">
          <label className="flex items-center gap-1.5">Contains
            <input className="input !w-56" value={text} onChange={(e) => setText(e.target.value)} placeholder="text in the line (not a regex)" />
          </label>
          <label className="flex items-center gap-1.5">Process
            <select className="input !w-auto max-w-40" value={proc} onChange={(e) => setProc(e.target.value)}>
              <option value="">All</option>
              {procs.map(([t, n]) => <option key={t} value={t}>{t} ({num(n)})</option>)}
            </select>
          </label>
          {hosts.length > 1 && (
            <label className="flex items-center gap-1.5">Host
              <select className="input !w-auto max-w-40" value={host} onChange={(e) => setHost(e.target.value)}>
                <option value="">All</option>
                {hosts.map(([t, n]) => <option key={t} value={t}>{t} ({num(n)})</option>)}
              </select>
            </label>
          )}
          {sevs.length > 0 && (
            <label className="flex items-center gap-1.5">Severity
              <select className="input !w-auto" value={sev} onChange={(e) => setSev(e.target.value)}>
                <option value="">All</option>
                {sevs.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </label>
          )}
          <Segmented label="Sort" value={sort} onChange={setSort} options={[{ id: 'file', label: 'File order' }, { id: 'time', label: 'Time order' }]} />
        </div>
        {allowTimeline && addable < rows.length && rows.length > 0 && <div className="text-xs text-muted">{num(rows.length - addable)} of the listed events have no resolved time and will not be added to the timeline.</div>}
        <VirtualTable rows={rows} columns={columns} getKey={(e) => e.line} onRowClick={setSel} height={420} scrollX empty="No events match the filters." />
        {sel && (
          <div className="rounded-lg border border-line p-3 text-[13px]">
            <div className="mb-2 flex items-center justify-between gap-2">
              <span className="font-semibold">{log.input === 'text' ? 'Line' : 'Entry'} {sel.line}</span>
              <button className="btn btn-sm" onClick={() => setSel(null)}>Close</button>
            </div>
            <div className="mb-1 text-xs text-muted">Raw line (evidence, unchanged)</div>
            <pre className="mono mb-3 max-h-40 overflow-auto rounded bg-bg2 p-2 text-xs whitespace-pre-wrap break-all">{sel.raw}</pre>
            <div className="mb-1 text-xs text-muted">Parser output</div>
            <KV
              rows={[
                ['Format', FORMAT_NAME[sel.format]],
                ['Timestamp as written', <span className="mono">{sel.tsText}{sel.zoneText ? ` ${sel.zoneText}` : ''}</span>],
                ['Resolved (UTC)', <span><span className="mono">{sr ? fmtResolved(sr) : '—'}</span>{sr && sr.kind !== 'exact' ? <span className="text-muted"> {sr.kind === 'assumed' ? `(assumed ${sr.zone.replace('assumed ', '')})` : sr.note}</span> : null}</span>],
                ['Host / process', `${sel.host || '—'} / ${sel.tag || '—'}${sel.pid !== null ? `[${sel.pid}]` : ''}`],
                ['Facility / severity', `${sel.facility || '—'} / ${sel.severity || '—'}`],
                ...Object.entries(sel.fields ?? {}).map(([k, v]) => [k, <span className="mono break-all">{v}</span>] as [string, ReactNode]),
              ]}
            />
          </div>
        )}
      </div>
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// Small tables

export function TopTable({ title, rows, head }: { title: string; head: [string, string]; rows: [string, number][] }) {
  return (
    <Panel title={title}>
      {rows.length === 0 ? <div className="text-[13px] text-muted">Nothing to show.</div> : (
        <table className="w-full text-[13px]">
          <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">{head[0]}</th><th className="text-right">{head[1]}</th></tr></thead>
          <tbody>
            {rows.map(([k, n]) => <tr key={k} className="border-t border-line/50"><td className="mono break-all py-1 pr-3">{k}</td><td className="text-right tabular-nums">{num(n)}</td></tr>)}
          </tbody>
        </table>
      )}
    </Panel>
  );
}

export { num };
