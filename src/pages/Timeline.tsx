import { useMemo, useState } from 'react';
import { useLiveQuery } from 'dexie-react-hooks';
import { Download, GitCommitHorizontal, Plus, Trash2, Upload } from 'lucide-react';
import { useRef } from 'react';
import { db } from '../db/db';
import { addTimelineEvents, deleteTimelineEvents } from '../db/repo';
import type { TimelineEvent } from '../db/schema';
import { downloadCsv, downloadJson, fileStamp } from '../lib/export';
import { errorMessage } from '../lib/format';
import { notify } from '../lib/notify';
import { usePrefs } from '../lib/prefs';
import { parseUserDate } from '../lib/time';
import { parseTimelineImport, type TimelinePreview } from '../lib/timelineIo';
import { Badge, ConfirmDialog, EmptyState, ErrorBanner, Field, KV, Notice, Panel, Tabs, Mono } from '../components/ui';
import { VirtualTable, type Column } from '../components/VirtualTable';

/** Density chart: events per time bucket across the filtered range. Hand-drawn SVG keeps the bundle small. */
function Density({ events }: { events: TimelineEvent[] }) {
  if (events.length < 2) return null;
  const min = events[0].tsMs;
  const max = events[events.length - 1].tsMs;
  const span = Math.max(1, max - min);
  const N = 48;
  const buckets = new Array<number>(N).fill(0);
  for (const e of events) buckets[Math.min(N - 1, Math.floor(((e.tsMs - min) / span) * N))]++;
  const peak = Math.max(...buckets);
  return (
    <figure aria-label="Event density over time" className="card-pad">
      <svg viewBox={`0 0 ${N * 10} 60`} className="h-20 w-full" preserveAspectRatio="none" role="img" aria-label={`Events per bucket, peak ${peak}`}>
        {buckets.map((b, i) => <rect key={i} x={i * 10 + 1} width={8} y={56 - (b / peak) * 52} height={Math.max(b ? 2 : 0, (b / peak) * 52)} rx={1.5} fill="var(--accent)" opacity={0.85}><title>{`${b} events`}</title></rect>)}
        <line x1="0" x2={N * 10} y1="57" y2="57" stroke="var(--line)" />
      </svg>
      <figcaption className="mt-1 flex justify-between text-[11px] text-muted"><span>{new Date(min).toISOString().replace('T', ' ').slice(0, 19)} UTC</span><span>peak {peak} / bucket</span><span>{new Date(max).toISOString().replace('T', ' ').slice(0, 19)} UTC</span></figcaption>
    </figure>
  );
}

export default function TimelinePage() {
  const prefs = usePrefs();
  const all = useLiveQuery(() => db.timeline.orderBy('tsMs').toArray(), [], []);
  const [tab, setTab] = useState<'view' | 'add' | 'import'>('view');
  const [q, setQ] = useState('');
  const [source, setSource] = useState('');
  const [category, setCategory] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [scope, setScope] = useState<'all' | 'case'>('all');
  const [selected, setSelected] = useState<TimelineEvent | null>(null);
  const [confirmDel, setConfirmDel] = useState(false);
  const [form, setForm] = useState({ time: '', zone: 'UTC', source: 'manual', category: 'observation', summary: '', details: '' });
  const [err, setErr] = useState<string | null>(null);
  const [importText, setImportText] = useState('');
  const [importZone, setImportZone] = useState('UTC');
  const [preview, setPreview] = useState<TimelinePreview | null>(null);
  const fileIn = useRef<HTMLInputElement>(null);

  const sources = useMemo(() => [...new Set(all.map((e) => e.source))].sort(), [all]);
  const categories = useMemo(() => [...new Set(all.map((e) => e.category))].sort(), [all]);
  const shown = useMemo(() => {
    const f = from ? Date.parse(`${from}T00:00:00Z`) : -Infinity;
    const t = to ? Date.parse(`${to}T23:59:59.999Z`) : Infinity;
    const needle = q.toLowerCase();
    return all.filter((e) => e.tsMs >= f && e.tsMs <= t && (!source || e.source === source) && (!category || e.category === category) && (scope === 'all' || e.caseId === prefs.currentCaseId) && (!needle || `${e.summary} ${e.details} ${e.source}`.toLowerCase().includes(needle)));
  }, [all, q, source, category, from, to, scope, prefs.currentCaseId]);

  const parsedNew = form.time ? parseUserDate(form.time, form.zone) : null;

  const add = async () => {
    const p = parseUserDate(form.time, form.zone);
    if (!p.ok) return setErr(p.reason);
    try {
      await addTimelineEvents([{ caseId: prefs.currentCaseId, timestamp: p.value.date, originalTimestamp: form.time, timezone: p.value.zoneUsed, source: form.source || 'manual', category: form.category || 'observation', summary: form.summary || '(no summary)', details: form.details }]);
      setForm({ ...form, time: '', summary: '', details: '' });
      setErr(null);
      setTab('view');
    } catch (e) {
      setErr(errorMessage(e));
    }
  };

  const columns: Column<TimelineEvent>[] = [
    { key: 'ts', header: 'Time (UTC)', width: '170px', className: 'mono', render: (e) => e.timestamp.replace('T', ' ').slice(0, 23) },
    { key: 'orig', header: 'Original · zone', width: '210px', className: 'text-muted', render: (e) => `${e.originalTimestamp} · ${e.timezone}` },
    { key: 'src', header: 'Source', width: '110px', render: (e) => e.source },
    { key: 'cat', header: 'Category', width: '110px', render: (e) => <Badge>{e.category}</Badge> },
    { key: 'sum', header: 'Summary', width: '1fr', render: (e) => e.summary },
  ];

  const HEAD = ['timestamp_utc', 'original_timestamp', 'timezone', 'source', 'category', 'summary', 'details', 'case_id', 'evidence_id'];

  return (
    <div className="mx-auto max-w-6xl space-y-4 p-4 sm:p-6">
      <div>
        <h1 className="text-xl font-semibold">Timeline</h1>
        <p className="text-[13px] text-muted">Every event keeps its original timestamp text, the time zone it was read in and its source, next to the normalised UTC time. Ambiguous times are rejected, never guessed.</p>
      </div>
      <Tabs value={tab} onChange={setTab} tabs={[{ id: 'view', label: `Events (${all.length})` }, { id: 'add', label: 'Add event' }, { id: 'import', label: 'Import' }]} />

      {tab === 'add' && (
        <Panel title="Add an event">
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Timestamp" hint="e.g. 2026-11-28 14:05:00, or with a zone: 2026-11-28T14:05:00+05:30"><input className="input mono" value={form.time} onChange={(e) => setForm({ ...form, time: e.target.value })} /></Field>
            <Field label="Zone for times without one" hint="UTC, local, or an offset like +05:30"><input className="input" value={form.zone} onChange={(e) => setForm({ ...form, zone: e.target.value })} /></Field>
            <Field label="Source"><input className="input" value={form.source} onChange={(e) => setForm({ ...form, source: e.target.value })} /></Field>
            <Field label="Category"><input className="input" value={form.category} onChange={(e) => setForm({ ...form, category: e.target.value })} /></Field>
          </div>
          <Field label="Summary"><input className="input mt-3" value={form.summary} onChange={(e) => setForm({ ...form, summary: e.target.value })} /></Field>
          <Field label="Details"><textarea className="input mt-3" rows={3} value={form.details} onChange={(e) => setForm({ ...form, details: e.target.value })} /></Field>
          {parsedNew && (parsedNew.ok ? <p className="mt-2 text-[13px] text-ok">Normalised: <Mono>{parsedNew.value.date.toISOString()}</Mono> (read as {parsedNew.value.zoneUsed})</p> : <p className="mt-2 text-[13px] text-danger">{parsedNew.reason}</p>)}
          {err && <div className="mt-2"><ErrorBanner message={err} onDismiss={() => setErr(null)} /></div>}
          <button className="btn btn-primary mt-3" onClick={add} disabled={!form.time.trim() || (parsedNew ? !parsedNew.ok : false)}><Plus size={14} /> Add event</button>
          <p className="mt-2 text-xs text-muted">Filed under {prefs.currentCaseId ?? 'no case'}.</p>
        </Panel>
      )}

      {tab === 'import' && (
        <Panel title="Import events (CSV or JSON)">
          <p className="mb-2 text-[13px] text-muted">CSV needs a header with a <Mono>timestamp</Mono> column; optional <Mono>source, category, summary, details, timezone</Mono>. JSON may be an array of objects with the same keys.</p>
          <div className="mb-2 flex flex-wrap items-center gap-2">
            <label className="text-xs text-muted" htmlFor="tz">Zone for rows without one:</label>
            <input id="tz" className="input w-32" value={importZone} onChange={(e) => { setImportZone(e.target.value); if (importText) setPreview(parseTimelineImport(importText, e.target.value, { source: 'import', category: 'event' })); }} />
            <button className="btn" onClick={() => fileIn.current?.click()}><Upload size={14} /> Load file…</button>
            <input ref={fileIn} type="file" accept=".csv,.json,.txt" className="hidden" onChange={async (e) => { const f = e.target.files?.[0]; e.target.value = ''; if (!f) return; const t = await f.text(); setImportText(t); setPreview(parseTimelineImport(t, importZone, { source: f.name, category: 'event' })); }} />
          </div>
          <textarea className="input mono" rows={6} aria-label="Timeline data" value={importText} onChange={(e) => { setImportText(e.target.value); setPreview(parseTimelineImport(e.target.value, importZone, { source: 'import', category: 'event' })); }} placeholder={'timestamp,source,category,summary\n2026-11-28 14:05:00 +05:30,evtx,logon,User logon'} />
          {preview && (
            <div className="mt-3 space-y-2">
              <Notice tone={preview.events.length ? 'ok' : 'warn'} title={`${preview.events.length} events ready, ${preview.failed.length} rejected (${preview.format})`}>Rejected rows are listed so nothing is dropped silently.</Notice>
              {preview.failed.length > 0 && <details className="text-[13px]" open><summary className="cursor-pointer">Rejected rows</summary><ul className="mt-1 space-y-0.5 text-muted">{preview.failed.slice(0, 20).map((f, i) => <li key={i}>row {f.row}: <Mono>{f.original || '(empty)'}</Mono> — {f.reason}</li>)}</ul></details>}
              <button className="btn btn-primary" disabled={!preview.events.length} onClick={async () => { const n = await addTimelineEvents(preview.events.map((e) => ({ ...e, caseId: prefs.currentCaseId }))); notify('success', `Imported ${n} events`); setPreview(null); setImportText(''); setTab('view'); }}>Import {preview.events.length} events</button>
            </div>
          )}
        </Panel>
      )}

      {tab === 'view' && (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <input className="input max-w-[14rem]" placeholder="Search events…" aria-label="Search events" value={q} onChange={(e) => setQ(e.target.value)} />
            <select className="input w-auto" aria-label="Source" value={source} onChange={(e) => setSource(e.target.value)}><option value="">All sources</option>{sources.map((s) => <option key={s}>{s}</option>)}</select>
            <select className="input w-auto" aria-label="Category" value={category} onChange={(e) => setCategory(e.target.value)}><option value="">All categories</option>{categories.map((s) => <option key={s}>{s}</option>)}</select>
            <input type="date" className="input w-auto" aria-label="From date (UTC)" value={from} onChange={(e) => setFrom(e.target.value)} />
            <input type="date" className="input w-auto" aria-label="To date (UTC)" value={to} onChange={(e) => setTo(e.target.value)} />
            <select className="input w-auto" aria-label="Scope" value={scope} onChange={(e) => setScope(e.target.value as 'all' | 'case')}><option value="all">All cases</option><option value="case" disabled={!prefs.currentCaseId}>Current case only</option></select>
            <div className="flex-1" />
            <button className="btn btn-sm" disabled={!shown.length} onClick={() => downloadCsv(HEAD, shown.map((e) => [e.timestamp, e.originalTimestamp, e.timezone, e.source, e.category, e.summary, e.details, e.caseId ?? '', e.evidenceId ?? '']), `timeline-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>
            <button className="btn btn-sm" disabled={!shown.length} onClick={() => downloadJson(shown, `timeline-${fileStamp()}.json`)}><Download size={13} /> JSON</button>
          </div>
          {all.length === 0 ? (
            <EmptyState icon={GitCommitHorizontal} title="The timeline is empty" action={<button className="btn btn-primary" onClick={() => setTab('add')}>Add an event</button>}>Add events by hand or import CSV/JSON. Parsers for logs and artifacts will feed this timeline in later phases.</EmptyState>
          ) : (
            <>
              <Density events={shown} />
              <div className="text-xs text-muted">{shown.length.toLocaleString()} of {all.length.toLocaleString()} events · times shown in UTC</div>
              <VirtualTable rows={shown} columns={columns} getKey={(e) => e.id} onRowClick={setSelected} height={420} empty="No events match the filters." />
            </>
          )}
          {selected && (
            <Panel title="Event details" actions={<><button className="btn btn-sm btn-danger" onClick={() => setConfirmDel(true)}><Trash2 size={13} /> Delete</button><button className="btn btn-sm" onClick={() => setSelected(null)}>Close</button></>}>
              <KV rows={[['UTC time', <Mono key="a">{selected.timestamp}</Mono>], ['Original timestamp', <Mono key="b">{selected.originalTimestamp}</Mono>], ['Interpreted zone', selected.timezone], ['Source', selected.source], ['Category', selected.category], ['Summary', selected.summary], ['Details', selected.details || '—'], ['Case', selected.caseId ?? '—'], ['Evidence', selected.evidenceId ?? '—']]} />
            </Panel>
          )}
          <ConfirmDialog open={confirmDel} danger title="Delete this event?" confirmLabel="Delete" message="The event is removed from the timeline. The deletion is recorded in the audit log." onCancel={() => setConfirmDel(false)} onConfirm={async () => { if (selected) await deleteTimelineEvents([selected.id]); setSelected(null); setConfirmDel(false); }} />
        </>
      )}
    </div>
  );
}
