import { useMemo, useState } from 'react';
import { Download, Save } from 'lucide-react';
import { ActionBar, Field, Notice, Panel, SeverityBadge, Stat, Tabs } from '../../components/ui';
import { VirtualTable, type Column } from '../../components/VirtualTable';
import { addTimelineEvents } from '../../db/repo';
import { analyzeFileMeta, buildMacb, FM_RULES, fmtInstant, instantMs, type FmAssume, type FmConfig, type FmResolved, type MacbRow } from '../../engine/linux/fileMeta';
import { MAX_ENTRIES, parseFileMetaText, type FmKey, type FmParse } from '../../engine/linux/fileMetaParse';
import { escapeControls } from '../../engine/linux/processParse';
import type { Severity } from '../../engine/linux/commandRules';
import { readLines } from '../../engine/logs/lines';
import { useAnalysis } from '../../hooks/useAnalysis';
import { downloadCsv, fileStamp } from '../../lib/export';
import { errorMessage } from '../../lib/format';
import { notify } from '../../lib/notify';
import { getPrefs } from '../../lib/prefs';
import type { ToolDef } from '../../registry/types';
import { RunStatus } from '../kit';
import { useDebounced } from '../util/shared';
import { RuleCatalogue, SeverityStats } from './commandViews';
import { MAX_PER_RULE } from '../../engine/linux/fileMeta';
import { num, TIMELINE_CAP, TopTable, useLogInput } from './shared';

type TabId = 'overview' | 'entries' | 'timeline' | 'findings' | 'rules' | 'input';

const MAX_LINES = 1_000_000;
const OFFSETS = [-720, -660, -600, -540, -480, -420, -360, -300, -240, -210, -180, -120, -60, 0, 60, 120, 180, 210, 240, 270, 300, 330, 345, 360, 390, 420, 480, 525, 540, 570, 600, 660, 720, 780];
const offsetLabel = (m: number) => `UTC${m < 0 ? '-' : '+'}${String(Math.floor(Math.abs(m) / 60)).padStart(2, '0')}:${String(Math.abs(m) % 60).padStart(2, '0')}`;

/** A datetime-local value read as UTC. Returns null for empty or invalid text. */
function utcMs(v: string): number | null {
  const m = /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d)(?::(\d\d))?$/.exec(v);
  if (!m) return null;
  const t = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6] ?? 0));
  return Number.isFinite(t) ? t : null;
}

interface Result {
  parse: FmParse;
  name: string;
  evidenceId?: string;
  read: { lines: number; stoppedEarly: string | null; truncatedLines: number };
  lsKey: 'm' | 'c' | 'a';
  baseDir: string;
}

const KEY_WORD: Record<FmKey, string> = { m: 'modified', a: 'accessed', c: 'changed', b: 'created' };

export default function FileMetaTool({ tool }: { tool: ToolDef }) {
  void tool;
  const inp = useLogInput({
    label: 'File metadata listing',
    placeholder: '  File: /etc/passwd\n  Size: 2345  Blocks: 8  IO Block: 4096  regular file\nAccess: (0644/-rw-r--r--)  Uid: (0/root)  Gid: (0/root)\nAccess: 2026-12-01 09:00:00.123456789 +0000\nModify: 2026-11-30 12:00:00.000000000 +0000\nChange: 2026-12-01 09:00:00.123456789 +0000\n Birth: 2026-11-01 08:00:00.111111111 +0000',
    fileHint: 'Output of stat, ls -l (or ls -lR, -li, --full-time, --time-style=long-iso) or find -ls, as text. Several can be combined in one file.',
    rows: 10,
  });
  const a = useAnalysis<Result>();
  const [tab, setTab] = useState<TabId>('overview');

  // Applied when parsing
  const [lsKey, setLsKey] = useState<'m' | 'c' | 'a'>('m');
  const [baseDir, setBaseDir] = useState('');
  // Applied live
  const [year, setYear] = useState('');
  const [zone, setZone] = useState('none');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [collected, setCollected] = useState('');
  const [threshold, setThreshold] = useState('20');
  // Views
  const [text, setText] = useState('');
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  const [windowOnly, setWindowOnly] = useState(false);
  const [letters, setLetters] = useState({ M: true, A: false, C: true, B: true });
  const [sevFilter, setSevFilter] = useState<'all' | Severity>('all');
  const q = useDebounced(text.trim().toLowerCase());

  const yearNum = /^\d{4}$/.test(year.trim()) ? Number(year.trim()) : undefined;
  const yearBad = year.trim() !== '' && (yearNum === undefined || yearNum < 1970 || yearNum > 2100);
  const dYear = useDebounced(yearBad ? undefined : yearNum);
  const assume = useMemo<FmAssume>(() => ({ year: dYear, offsetMinutes: zone === 'none' ? undefined : Number(zone) }), [dYear, zone]);
  const dFrom = useDebounced(from);
  const dTo = useDebounced(to);
  const dCollected = useDebounced(collected);
  const dThreshold = useDebounced(threshold);
  const cfg = useMemo<FmConfig>(() => {
    const th = Number(dThreshold);
    return { fromMs: utcMs(dFrom), toMs: utcMs(dTo), collectedMs: utcMs(dCollected), clusterThreshold: Number.isFinite(th) && th >= 2 && th <= 100_000 ? Math.floor(th) : 20 };
  }, [dFrom, dTo, dCollected, dThreshold]);

  const run = () =>
    a.run(async (ctx) => {
      const s = inp.source();
      const lines: string[] = [];
      const read = await readLines(s.src, (l) => void lines.push(l), { signal: ctx.signal, maxLines: MAX_LINES, maxLineChars: 8192, maxBytes: 64 * 1024 * 1024, onProgress: (d, t) => ctx.progress(d, t) });
      const parse = parseFileMetaText(lines, { lsKey, baseDir: baseDir.trim() === '' ? null : baseDir.trim() });
      setTab('overview');
      return { parse, name: s.name, evidenceId: s.evidenceId, read: { lines: read.lines, stoppedEarly: read.stoppedEarly, truncatedLines: read.truncatedLines }, lsKey, baseDir: baseDir.trim() };
    }, { input: inp.mode === 'file' ? 'file' : `${inp.text.length.toLocaleString()} characters` });

  const r = a.result;
  const P = r?.parse ?? null;
  const an = useMemo(() => (P ? analyzeFileMeta(P, assume, cfg) : null), [P, assume, cfg]);

  const sevByEntry = useMemo(() => {
    const m = new Map<number, Severity>();
    const rank: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
    for (const f of an?.findings ?? []) {
      const cur = m.get(f.entry);
      if (!cur || rank[f.severity] > rank[cur]) m.set(f.entry, f.severity);
    }
    return m;
  }, [an]);

  const rows = useMemo(() => {
    if (!an) return [];
    return an.rows.filter((x) => {
      if (flaggedOnly && !sevByEntry.has(x.e.id)) return false;
      if (windowOnly && !x.inWindow) return false;
      if (!q) return true;
      return `${x.e.path} ${x.e.user ?? ''} ${x.e.uid ?? ''} ${x.e.modeText ?? ''} ${x.e.target ?? ''}`.toLowerCase().includes(q);
    });
  }, [an, flaggedOnly, windowOnly, q, sevByEntry]);

  const macb = useMemo(() => (an ? buildMacb(an.rows) : null), [an]);
  const macbRows = useMemo(() => {
    if (!macb || !P) return [];
    return macb.rows.filter((m) => {
      if (!((letters.M && m.flags[0] === 'M') || (letters.A && m.flags[1] === 'A') || (letters.C && m.flags[2] === 'C') || (letters.B && m.flags[3] === 'B'))) return false;
      return !q || P.entries[m.entry].path.toLowerCase().includes(q);
    });
  }, [macb, P, letters, q]);

  const findings = useMemo(() => (an?.findings ?? []).filter((f) => sevFilter === 'all' || f.severity === sevFilter), [an, sevFilter]);

  const topDirs = useMemo<[string, number][]>(() => {
    if (!P) return [];
    const c = new Map<string, number>();
    for (const e of P.entries) {
      const i = e.path.lastIndexOf('/');
      const d = i > 0 ? e.path.slice(0, i) : i === 0 ? '/' : '(no directory)';
      c.set(d, (c.get(d) ?? 0) + 1);
    }
    return [...c.entries()].sort((x, y) => y[1] - x[1]).slice(0, 15);
  }, [P]);

  const timeCell = (x: FmResolved, k: FmKey) => {
    const i = x.t[k];
    if (i) return <span className="mono">{fmtInstant(i).replace(' UTC', '')}{x.assumed ? ' *' : ''}</span>;
    const raw = x.e.times[k];
    if (raw) return <span className="mono text-muted" title="Could not be placed on the UTC axis without a year and a zone (or the listing printed only a date)">{raw.text} ?</span>;
    return <span className="text-muted">—</span>;
  };

  const columns: Column<FmResolved>[] = [
    { key: 'sev', header: 'Flag', width: '82px', render: (x) => { const s = sevByEntry.get(x.e.id); return s ? <SeverityBadge severity={s} /> : <span className="text-muted">—</span>; } },
    { key: 'mode', header: 'Mode', width: '120px', render: (x) => <span className="mono">{x.e.mode !== null ? (x.e.mode & 0o7777).toString(8).padStart(4, '0') : '—'} {x.e.modeText?.slice(0, 10) ?? ''}</span> },
    { key: 'own', header: 'Owner', width: '130px', render: (x) => `${x.e.user ?? x.e.uid ?? '?'}:${x.e.group ?? x.e.gid ?? '?'}` },
    { key: 'size', header: 'Size', width: '90px', render: (x) => (x.e.size === null ? '—' : num(x.e.size)) },
    { key: 'm', header: 'Modified (UTC)', width: '210px', render: (x) => timeCell(x, 'm') },
    { key: 'c', header: 'Changed (UTC)', width: '210px', render: (x) => timeCell(x, 'c') },
    { key: 'b', header: 'Created (UTC)', width: '210px', render: (x) => timeCell(x, 'b') },
    { key: 'a', header: 'Accessed (UTC)', width: '210px', render: (x) => timeCell(x, 'a') },
    { key: 'path', header: 'Path', width: 'minmax(360px, 1fr)', render: (x) => <span className="mono">{escapeControls(x.e.path)}{x.e.target !== null ? ` -> ${escapeControls(x.e.target)}` : ''}</span> },
  ];
  const macbCols: Column<MacbRow>[] = [
    { key: 't', header: 'Time (UTC)', width: '240px', render: (m) => <span className="mono">{fmtInstant({ sec: m.sec, ns: m.ns }).replace(' UTC', '')}{m.assumed ? ' *' : ''}</span> },
    { key: 'f', header: 'MACB', width: '80px', render: (m) => <span className="mono">{m.flags}</span> },
    { key: 'mode', header: 'Mode', width: '110px', render: (m) => <span className="mono">{P?.entries[m.entry].modeText?.slice(0, 10) ?? '—'}</span> },
    { key: 'own', header: 'Owner', width: '120px', render: (m) => { const e = P?.entries[m.entry]; return e ? `${e.user ?? e.uid ?? '?'}:${e.group ?? e.gid ?? '?'}` : '—'; } },
    { key: 'path', header: 'Path', width: 'minmax(360px, 1fr)', render: (m) => <span className="mono">{escapeControls(P?.entries[m.entry].path ?? '')}</span> },
  ];

  const toTimeline = async () => {
    if (!r || !P) return;
    const out = [];
    for (const m of macbRows) {
      const e = P.entries[m.entry];
      const key = (['m', 'a', 'c', 'b'] as FmKey[])[[m.flags[0] === 'M', m.flags[1] === 'A', m.flags[2] === 'C', m.flags[3] === 'B'].indexOf(true)];
      const words = [m.flags[0] === 'M' ? 'modified' : '', m.flags[1] === 'A' ? 'accessed' : '', m.flags[2] === 'C' ? 'changed' : '', m.flags[3] === 'B' ? 'created' : ''].filter(Boolean).join(', ');
      out.push({
        caseId: getPrefs().currentCaseId,
        timestamp: m.sec * 1000 + Math.floor((m.ns ?? 0) / 1e6),
        originalTimestamp: e.times[key]?.text ?? '',
        timezone: m.assumed ? `analyst-supplied (${zone === 'none' ? 'no zone' : offsetLabel(Number(zone))}, year ${dYear ?? '?'})` : 'as printed in the listing',
        source: `File metadata: ${r.name}`,
        category: 'filesystem',
        summary: `${m.flags} ${words}: ${e.path}`.slice(0, 300),
        details: `Line ${e.line}. ${e.modeText ?? ''} ${e.user ?? e.uid ?? '?'}:${e.group ?? e.gid ?? '?'}${e.size !== null ? `, ${e.size} bytes` : ''}. ${m.assumed ? 'The listing did not carry a full time; year and zone were supplied by the analyst. ' : ''}Raw: ${e.raw.slice(0, 500)}`,
        evidenceId: r.evidenceId ?? null,
      });
      if (out.length >= TIMELINE_CAP) break;
    }
    try {
      const n = await addTimelineEvents(out);
      notify('success', 'Added to timeline', `${num(n)} event${n === 1 ? '' : 's'} recorded. Times are as printed in the listing or as you interpreted them.`);
    } catch (e) {
      notify('error', 'Could not add events', errorMessage(e));
    }
  };

  const ts = (i?: { sec: number; ns: number | null }) => (i ? fmtInstant(i) : '');

  return (
    <div className="space-y-4">
      <Notice tone="warn" title="File times are easy to change, and a listing is only as trustworthy as the system it came from">
        touch, cp -p, tar, rsync and package managers all set times, and anyone with root can set any of them. Change time (ctime) is the hardest to forge from user space, but root can still move the clock. Findings here are leads with an innocent explanation each; nothing is read from disk, executed or looked up.
      </Notice>

      <Panel title="Input">
        <div className="space-y-3">
          {inp.ui}
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="A plain ls -l time is the" hint="ls shows one time. It is modification time unless the command used -c (change) or -u (access). find -ls is always modification time.">
              <select className="input" value={lsKey} onChange={(e) => setLsKey(e.target.value as 'm' | 'c' | 'a')}>
                <option value="m">modification time (ls -l, default)</option>
                <option value="c">status-change time (ls -lc)</option>
                <option value="a">access time (ls -lu)</option>
              </select>
            </Field>
            <Field label="Directory the listing came from (optional)" hint="Prefixed to names with no path. Without it, an ls of one directory has names only and location rules are skipped. ls -R headers are used automatically.">
              <input className="input mono" placeholder="/etc/cron.d" value={baseDir} onChange={(e) => setBaseDir(e.target.value)} />
            </Field>
          </div>
          <p className="text-xs text-muted">These two apply when you run the analysis. Everything below updates the results immediately.</p>
          <ActionBar onRun={() => void run()} runLabel="Parse and analyze" running={a.running} disabled={!inp.ready} onCancel={a.cancel} onReset={() => { a.reset(); inp.clear(); }} />
          <RunStatus a={a} />
        </div>
      </Panel>

      <Panel title="Time interpretation and window of interest (all optional)">
        <p className="mb-3 text-[13px] text-muted">stat and ls --full-time print a full time with a zone and are used as printed. Default ls output has no year, no seconds and no zone, so it stays unplaced until you enter them (marked * when you did). Window and collection times are read as UTC.</p>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          <Field label="Year for ls lines without one" hint={yearBad ? 'Enter a four-digit year, or leave empty.' : 'With a collection time below, dates that would lie after it use the previous year, as ls does.'}>
            <input className="input" inputMode="numeric" maxLength={4} placeholder="2026" value={year} onChange={(e) => setYear(e.target.value)} aria-invalid={yearBad} />
          </Field>
          <Field label="Zone of ls lines without one" hint="A fixed offset; daylight-saving changes are not handled.">
            <select className="input" value={zone} onChange={(e) => setZone(e.target.value)}>
              <option value="none">Not set (stay unplaced)</option>
              {OFFSETS.map((m) => <option key={m} value={String(m)}>{offsetLabel(m)}</option>)}
            </select>
          </Field>
          <Field label="Listing collected at (UTC)" hint="Enables the 'time after collection' rule.">
            <input className="input" type="datetime-local" value={collected} onChange={(e) => setCollected(e.target.value)} />
          </Field>
          <Field label="Window starts (UTC)" hint="Security-relevant files changed inside the window are flagged.">
            <input className="input" type="datetime-local" value={from} onChange={(e) => setFrom(e.target.value)} />
          </Field>
          <Field label="Window ends (UTC)">
            <input className="input" type="datetime-local" value={to} onChange={(e) => setTo(e.target.value)} />
          </Field>
          <Field label="Files sharing one mtime before it is reported" hint="Between 2 and 100,000.">
            <input className="input" inputMode="numeric" value={threshold} onChange={(e) => setThreshold(e.target.value)} />
          </Field>
        </div>
      </Panel>

      {P && r && an && (
        <>
          {P.entries.length === 0 && <Notice tone="warn" title="No entries recognised">Nothing in {num(r.read.lines)} lines looked like a stat block or an ls -l / find -ls line. English time styles and GNU stat output are supported; stat -c custom formats, BSD and macOS stat, and ls without -l are not.</Notice>}
          {r.read.stoppedEarly !== null && <Notice tone="warn">Reading stopped at the line or size limit; the rest of the input was not read.</Notice>}
          {P.entryOverflow > 0 && <Notice tone="warn">{num(P.entryOverflow)} entries beyond the {num(MAX_ENTRIES)} limit were counted but not kept.</Notice>}
          {(P.overlong > 0 || r.read.truncatedLines > 0) && <Notice tone="warn">{num(P.overlong + r.read.truncatedLines)} lines longer than 8,192 characters were skipped.</Notice>}
          {an.stats.relativePaths > 0 && <Notice tone="accent" title="Location rules skipped for some entries">{num(an.stats.relativePaths)} of {num(an.stats.entries)} entries have no directory in their path (an ls of one directory), so rules about where a file lives do not apply to them. Enter the directory above and run again, or list with ls -lR or find -ls.</Notice>}
          {an.stats.unresolvedAny > 0 && <Notice tone="warn" title="Some times are not on the UTC axis">{num(an.stats.unresolvedAny)} entries have a time that is not placed (ls default style without a year or zone, or a date only). They show the printed text with "?", and are left out of the timeline and the time rules. Enter a year and a zone above to place the ones that have a time of day.</Notice>}
          {an.stats.assumed > 0 && <Notice tone="accent">{num(an.stats.assumed)} entries use a year or zone you supplied; their times are marked *.</Notice>}
          {an.stats.duplicatePaths > 0 && <Notice tone="accent">{num(an.stats.duplicatePaths)} paths appear more than once (separate listings or snapshots); each is analysed on its own.</Notice>}
          {P.incompleteStat > 0 && <Notice tone="warn">{num(P.incompleteStat)} stat blocks had no usable times and were dropped.</Notice>}
          {an.capped.length > 0 && <Notice tone="warn">Rules with more than {MAX_PER_RULE} matches show only the first {MAX_PER_RULE}: {an.capped.map((id) => `${id} (${num(an.matched[id])})`).join(', ')}. The counts are exact; the CSV holds what is shown.</Notice>}
          {macb?.capped && <Notice tone="warn">The MACB timeline is limited to 400,000 rows.</Notice>}

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
            <Stat label="Entries" value={num(an.stats.entries)} sub={`${num(P.counts.stat)} stat, ${num(P.counts.ls + P.counts.findLs)} ls/find`} />
            <Stat label="With change time" value={num(an.stats.withCtime)} sub="stat only" />
            <Stat label="Placed on UTC axis" value={num(an.stats.resolvedAny)} />
            <Stat label="Findings" value={num(an.findings.length)} tone={an.bySeverity.high + an.bySeverity.critical > 0 ? 'danger' : an.findings.length ? 'warn' : undefined} />
            <Stat label="Setuid / setgid files" value={num(an.stats.setid)} />
            <Stat label="Not understood" value={num(P.unparsedCount)} tone={P.unparsedCount ? 'warn' : undefined} />
          </div>

          <Tabs value={tab} onChange={setTab} tabs={[
            { id: 'overview', label: 'Overview' },
            { id: 'entries', label: `Entries (${num(an.stats.entries)})` },
            { id: 'timeline', label: `MACB timeline (${num(macb?.rows.length ?? 0)})` },
            { id: 'findings', label: `Findings (${num(an.findings.length)})` },
            { id: 'rules', label: 'Rules' },
            { id: 'input', label: 'What was read' },
          ]} />

          {(tab === 'entries' || tab === 'timeline') && (
            <div className="flex flex-wrap items-center gap-3 text-[13px]">
              <label className="flex items-center gap-1.5">Path contains <input className="input !w-64" value={text} onChange={(e) => setText(e.target.value)} placeholder="text in the path" /></label>
              {tab === 'entries' && <label className="flex items-center gap-1.5"><input type="checkbox" checked={flaggedOnly} onChange={(e) => setFlaggedOnly(e.target.checked)} /> Flagged only</label>}
              {tab === 'entries' && <label className="flex items-center gap-1.5"><input type="checkbox" checked={windowOnly} onChange={(e) => setWindowOnly(e.target.checked)} disabled={cfg.fromMs === null && cfg.toMs === null} /> Inside the window</label>}
              {tab === 'timeline' && (['M', 'A', 'C', 'B'] as const).map((l) => <label key={l} className="flex items-center gap-1.5"><input type="checkbox" checked={letters[l]} onChange={(e) => setLetters({ ...letters, [l]: e.target.checked })} /> {l === 'M' ? 'Modified' : l === 'A' ? 'Accessed' : l === 'C' ? 'Changed' : 'Created'}</label>)}
            </div>
          )}

          {tab === 'overview' && (
            <div className="space-y-4">
              <SeverityStats by={an.bySeverity} />
              <div className="grid gap-4 lg:grid-cols-2">
                <TopTable title="Types" head={['Type', 'Entries']} rows={Object.entries(an.stats.types).sort((x, y) => y[1] - x[1])} />
                <TopTable title="Most common directories" head={['Directory', 'Entries']} rows={topDirs} />
              </div>
              <p className="text-xs text-muted">A listing says nothing about file contents. Hash and inspect anything flagged with the other tools before drawing conclusions, and compare against the package database (dpkg -V, rpm -V) for system files.</p>
            </div>
          )}

          {tab === 'entries' && (
            <Panel title={`Entries (${num(rows.length)}${rows.length !== an.rows.length ? ` of ${num(an.rows.length)}` : ''})`} actions={
              <button className="btn btn-sm" disabled={rows.length === 0} onClick={() => downloadCsv(['path', 'target', 'type', 'mode', 'owner', 'group', 'size', 'inode', 'modified_utc', 'accessed_utc', 'changed_utc', 'created_utc', 'times_assumed', 'in_window', 'severity', 'source_line'], rows.map((x) => [x.e.path, x.e.target ?? '', x.e.type ?? '', x.e.mode !== null ? (x.e.mode & 0o7777).toString(8).padStart(4, '0') : '', x.e.user ?? x.e.uid ?? '', x.e.group ?? x.e.gid ?? '', x.e.size ?? '', x.e.inode ?? '', ts(x.t.m), ts(x.t.a), ts(x.t.c), ts(x.t.b), x.assumed ? 'yes' : '', x.inWindow ? 'yes' : '', sevByEntry.get(x.e.id) ?? '', x.e.line]), `file-metadata-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>
            }>
              <VirtualTable rows={rows} columns={columns} getKey={(x) => x.e.id} height={440} scrollX empty="No entries match." />
              <p className="mt-2 text-xs text-muted">"?" after a time means it was printed without enough information to place it on the UTC axis. * marks a year or zone you supplied. An ls listing shows one time only.</p>
            </Panel>
          )}

          {tab === 'timeline' && (
            <Panel title={`MACB timeline (${num(macbRows.length)})`} actions={
              <>
                <button className="btn btn-sm" disabled={macbRows.length === 0} onClick={() => downloadCsv(['time_utc', 'macb', 'path', 'mode', 'owner', 'time_assumed'], macbRows.map((m) => { const e = P.entries[m.entry]; return [ts({ sec: m.sec, ns: m.ns }), m.flags, e.path, e.modeText ?? '', `${e.user ?? e.uid ?? '?'}:${e.group ?? e.gid ?? '?'}`, m.assumed ? 'yes' : '']; }), `macb-timeline-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>
                <button className="btn btn-sm btn-primary" disabled={macbRows.length === 0} onClick={() => void toTimeline()}><Save size={13} /> Add {num(Math.min(macbRows.length, TIMELINE_CAP))} to case timeline</button>
              </>
            }>
              <p className="mb-2 text-xs text-muted">One row per path and instant; the letters show which of Modified, Accessed, Changed and Created land on that instant. Access times are off by default because reads (including your own collection) move them. Rows are added to the case timeline in time order, up to {num(TIMELINE_CAP)}.</p>
              <VirtualTable rows={macbRows} columns={macbCols} getKey={(m, i) => `${m.entry}-${m.sec}-${m.flags}-${i}`} height={440} scrollX empty="Nothing to show. Times need to be placed on the UTC axis first." />
            </Panel>
          )}

          {tab === 'findings' && (
            <Panel title={`Findings (${num(findings.length)})`} actions={<button className="btn btn-sm" disabled={findings.length === 0} onClick={() => downloadCsv(['severity', 'rule', 'title', 'path', 'detail'], findings.map((f) => [f.severity, f.rule, f.title, f.path, f.match]), `file-metadata-findings-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
              <div className="mb-3 space-y-2">
                <label className="flex items-center gap-1.5 text-[13px]">Severity <select aria-label="Severity" className="input !w-auto" value={sevFilter} onChange={(e) => setSevFilter(e.target.value as 'all' | Severity)}><option value="all">All</option>{(['critical', 'high', 'medium', 'low', 'info'] as Severity[]).map((s) => <option key={s} value={s}>{s}</option>)}</select></label>
              </div>
              {findings.length === 0 ? <div className="text-[13px] text-muted">No rule matched. That does not mean nothing was changed: only the fixed rules on the Rules tab were applied, and a careful actor sets every time.</div> : (
                <ul className="space-y-2">
                  {findings.slice(0, 300).map((f, i) => (
                    <li key={`${f.rule}-${f.entry}-${i}`} className="rounded-lg border border-line p-2.5 text-[13px]">
                      <div className="flex flex-wrap items-center gap-2"><SeverityBadge severity={f.severity} /><span className="font-medium">{f.title}</span><span className="mono text-xs text-muted">{f.rule}</span></div>
                      <div className="mono mt-1.5 rounded bg-bg2 px-2 py-1 text-xs break-all">{escapeControls(f.match)}</div>
                      <div className="mt-1.5"><span className="text-muted">Why it matters: </span>{f.why}</div>
                      <div className="mt-0.5"><span className="text-muted">Often innocent when: </span>{f.benign}</div>
                      <details className="mt-1"><summary className="cursor-pointer text-xs text-muted">Source line {P.entries[f.entry]?.line}</summary><pre className="mono mt-1 max-h-40 overflow-auto rounded bg-bg2 p-2 text-xs whitespace-pre-wrap break-all">{escapeControls(P.entries[f.entry]?.raw ?? '')}</pre></details>
                    </li>
                  ))}
                </ul>
              )}
              {findings.length > 300 && <div className="mt-2 text-xs text-muted">{num(findings.length - 300)} more are in the CSV export.</div>}
            </Panel>
          )}

          {tab === 'rules' && (
            <>
              <RuleCatalogue rules={FM_RULES} title="File metadata rules" />
              <p className="text-xs text-muted">Severity shown is the base level. Some rules lower or raise it from the data (for example setuid in /tmp is high, a well-known setuid program in /usr/bin is info). The built-in lists are fixed: setuid programs commonly shipped by distributions, standard X11 entries in /tmp, security-relevant paths (account files, sudo, sshd, loader, PAM, cron, systemd, init, shell start-up files and per-user ssh files). They are not read from your system.</p>
            </>
          )}

          {tab === 'input' && (
            <div className="grid gap-4 lg:grid-cols-2">
              <TopTable title="Entry sources" head={['Format', 'Entries']} rows={[['stat', P.counts.stat], ['ls -l', P.counts.ls], ['find -ls (or ls -is)', P.counts.findLs]].filter((x): x is [string, number] => (x[1] as number) > 0)} />
              <TopTable title="Other lines" head={['Kind', 'Lines']} rows={[['blank', P.blankLines], ['total / directory headers', P.skippedLines], ['not understood', P.unparsedCount]].filter((x): x is [string, number] => (x[1] as number) > 0)} />
              {P.unparsed.length > 0 && (
                <Panel title={`First ${P.unparsed.length} of ${num(P.unparsedCount)} lines not understood`}>
                  <ul className="space-y-1 text-[13px]">{P.unparsed.map((u) => <li key={u.line}><span className="mono text-muted">line {u.line}</span> <span className="text-muted">{u.reason}:</span> <span className="mono break-all">{escapeControls(u.text)}</span></li>)}</ul>
                </Panel>
              )}
              <p className="text-xs text-muted lg:col-span-2">A pasted ls listing with quoted names (ls on a terminal quotes names with spaces) keeps the quotes as part of the name. Non-English month names, and times printed in other styles, are not read. Times in this view use {r.lsKey === 'm' ? 'modification' : r.lsKey === 'c' ? 'status-change' : 'access'} time for plain ls lines{r.baseDir ? `; names without a directory were placed under ${r.baseDir}` : ''}. Words used: {Object.values(KEY_WORD).join(', ')}.</p>
            </div>
          )}
        </>
      )}
    </div>
  );
}
