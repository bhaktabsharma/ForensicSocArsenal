import { useMemo, useState, type ReactNode } from 'react';
import { CalendarPlus, Download, Save } from 'lucide-react';
import { ActionBar, Badge, KV, Notice, Panel, SeverityBadge, Stat, Tabs } from '../../components/ui';
import { VirtualTable, type Column } from '../../components/VirtualTable';
import { addTimelineEvents } from '../../db/repo';
import { extractIocs } from '../../engine/ioc';
import { escapeControls } from '../../engine/linux/processParse';
import { ipInfo } from '../../engine/logs/ip';
import { analyzeTask, diffTasks, isFlagged, parseTasks, PRIVILEGE_LABEL, TASK_RULES, type TaskAnalysis, type TaskChange, type TaskRecord } from '../../engine/windows/schtasks';
import { WIN_RULE_INFO, type CommandFinding, type Severity } from '../../engine/windows/winCommand';
import { useAnalysis } from '../../hooks/useAnalysis';
import { downloadCsv, fileStamp } from '../../lib/export';
import { errorMessage } from '../../lib/format';
import { notify } from '../../lib/notify';
import { getPrefs } from '../../lib/prefs';
import type { ToolDef } from '../../registry/types';
import { saveIocs, type SaveIoc } from '../email/shared';
import { RunStatus } from '../kit';
import { RuleCatalogue, SeverityStats, SEVERITIES, FindingsDetail } from '../linux/commandViews';
import { TIMELINE_CAP } from '../linux/shared';
import { useDebounced } from '../util/shared';
import { DecodedBlocks, loadNotes, num, OffsetField, useTextSources } from './shared';

type TabId = 'tasks' | 'findings' | 'changes' | 'read' | 'rules';

interface Result {
  tasks: TaskRecord[];
  baseline: TaskRecord[] | null;
  files: { name: string; tasks: number; notes: string[] }[];
  baselineFiles: { name: string; tasks: number; notes: string[] }[];
  loadNotes: string[];
  taskCap: boolean;
}

const MAX_TASKS = 50_000;

function parseAll(loaded: { name: string; text: string }[]): { tasks: TaskRecord[]; files: Result['files']; cap: boolean } {
  const tasks: TaskRecord[] = [];
  const files: Result['files'] = [];
  let cap = false;
  for (const l of loaded) {
    const r = parseTasks(l.text, l.name, tasks.length + 1);
    const room = MAX_TASKS - tasks.length;
    if (r.tasks.length > room) cap = true;
    tasks.push(...r.tasks.slice(0, Math.max(0, room)));
    files.push({ name: l.name, tasks: r.tasks.length, notes: r.notes });
  }
  return { tasks, files, cap };
}

const triggerText = (t: TaskRecord['triggers'][number]): string => {
  const parts = [t.kind];
  if (t.start) parts.push(`from ${t.start}`);
  if (t.note) parts.push(t.note);
  if (t.delay) parts.push(`delay ${t.delay}`);
  if (t.repeatEvery) parts.push(`repeats every ${t.repeatEvery}`);
  if (t.userId) parts.push(`user ${t.userId}`);
  if (!t.enabled) parts.push('(disabled)');
  return parts.join(', ');
};

const actionText = (a: TaskRecord['actions'][number]): string => {
  if (a.kind === 'ComHandler') return `COM handler ${a.classId ?? ''}`.trim();
  if (a.kind === 'Exec') return `${a.command} ${a.args}`.trim() || '(empty)';
  return `${a.kind} ${a.args}`.trim();
};

const fmtMs = (ms: number | undefined): string => (ms === undefined ? '—' : new Date(ms).toISOString().replace('T', ' ').replace(/\.\d+Z$/, 'Z'));

export default function ScheduledTaskTool({ tool }: { tool: ToolDef }) {
  void tool;
  const main = useTextSources({ hint: 'Drop task XML files (for example everything under C:\\Windows\\System32\\Tasks), a schtasks /query /xml export, or schtasks /query /fo csv /v output. UTF-8 and UTF-16 are both read.', pastePlaceholder: '<Task version="1.2" …>' });
  const base = useTextSources({ hint: 'Drop the same kind of export from a known-good machine or an earlier date.', pastePlaceholder: '<Task version="1.2" …>' });
  const [offset, setOffset] = useState<number | null>(null);
  const a = useAnalysis<Result>();
  const [tab, setTab] = useState<TabId>('tasks');
  const [text, setText] = useState('');
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  const [sev, setSev] = useState<'all' | Severity>('all');
  const [sel, setSel] = useState<TaskAnalysis | null>(null);
  const q = useDebounced(text.trim().toLowerCase());

  const run = () =>
    a.run(async (ctx) => {
      const loaded = await main.load(ctx);
      const baseLoaded = base.count > 0 ? await base.load(ctx) : [];
      const cur = parseAll(loaded);
      const bl = baseLoaded.length ? parseAll(baseLoaded) : null;
      setTab('tasks');
      setSel(null);
      return { tasks: cur.tasks, baseline: bl ? bl.tasks : null, files: cur.files, baselineFiles: bl?.files ?? [], loadNotes: loadNotes([...loaded, ...baseLoaded]), taskCap: cur.cap || !!bl?.cap };
    }, { input: `${main.count} file${main.count === 1 ? '' : 's'}${base.count ? ` + ${base.count} baseline` : ''}` });

  const r = a.result;
  const analyses = useMemo(() => (r ? r.tasks.map((t) => analyzeTask(t, { offsetMinutes: offset })) : []), [r, offset]);
  const changes = useMemo<TaskChange[]>(() => (r?.baseline ? diffTasks(r.baseline, r.tasks) : []), [r]);

  const rows = useMemo(
    () =>
      analyses.filter((x) => {
        if (flaggedOnly && !isFlagged(x)) return false;
        if (sev !== 'all' && !x.findings.some((f) => f.severity === sev)) return false;
        if (!q) return true;
        const t = x.task;
        return `${t.uri} ${t.author} ${t.runAs} ${t.actions.map(actionText).join(' ')}`.toLowerCase().includes(q);
      }),
    [analyses, flaggedOnly, sev, q],
  );

  const bySeverity = useMemo(() => {
    const by: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const x of analyses) for (const f of x.findings) by[f.severity]++;
    return by;
  }, [analyses]);

  const findings = useMemo(() => {
    const out: { a: TaskAnalysis; f: CommandFinding }[] = [];
    for (const x of analyses) for (const f of x.findings) if (sev === 'all' || f.severity === sev) out.push({ a: x, f });
    const rank = (s: Severity) => SEVERITIES.length - SEVERITIES.indexOf(s);
    return out.sort((p, c) => rank(c.f.severity) - rank(p.f.severity) || p.a.task.uri.localeCompare(c.a.task.uri));
  }, [analyses, sev]);

  const iocs = useMemo<SaveIoc[]>(() => {
    const seen = new Map<string, SaveIoc>();
    for (const x of analyses) {
      if (!x.findings.some((f) => f.severity === 'high' || f.severity === 'critical' || f.severity === 'medium')) continue;
      const blob = [...x.task.actions.map(actionText), ...x.decoded.map((d) => d.text)].join('\n').slice(0, 20_000);
      for (const m of extractIocs(blob, { types: ['ipv4', 'url', 'domain'], refang: false })) {
        if (m.type === 'ipv4' && !ipInfo(m.value)?.scope.isPublic) continue;
        const k = `${m.type}|${m.key}`;
        if (!seen.has(k)) seen.set(k, { type: m.type, value: m.value, confidence: 'low', notes: `In a flagged scheduled task (${x.task.uri}).` });
      }
    }
    return [...seen.values()].slice(0, 500);
  }, [analyses]);

  const placeable = analyses.filter((x) => x.registeredMs !== undefined);
  const addToTimeline = async () => {
    const take = placeable.slice(0, TIMELINE_CAP);
    try {
      const n = await addTimelineEvents(
        take.map((x) => ({
          caseId: getPrefs().currentCaseId,
          timestamp: x.registeredMs as number,
          originalTimestamp: x.task.date,
          timezone: /(?:Z|[+-]\d{2}:\d{2})$/.test(x.task.date) ? 'as written' : `assumed UTC${offset === null ? '' : offset >= 0 ? '+' : '-'}${offset === null ? '' : `${String(Math.floor(Math.abs(offset) / 60)).padStart(2, '0')}:${String(Math.abs(offset) % 60).padStart(2, '0')}`}`,
          source: `Scheduled Task: ${x.task.file}`,
          category: 'scheduled-task',
          summary: `Task registered: ${x.task.uri} → ${x.task.actions.map(actionText).join('; ').slice(0, 200)}`,
          details: `Runs as ${x.task.runAs || 'not stated'} (${PRIVILEGE_LABEL[x.task.privilege]}). Registration date comes from the task definition (RegistrationInfo/Date), which the creating program writes and which can be altered; it is not file-system or event-log evidence.`,
        })),
      );
      notify('success', 'Added to timeline', `${num(n)} registration time${n === 1 ? '' : 's'} recorded.${placeable.length > take.length ? ` ${num(placeable.length - take.length)} more were left out (limit ${num(TIMELINE_CAP)} per action).` : ''}`);
    } catch (e) {
      notify('error', 'Could not add events', errorMessage(e));
    }
  };

  const columns: Column<TaskAnalysis>[] = [
    { key: 'sev', header: 'Flag', width: '82px', render: (x) => (isFlagged(x) ? <SeverityBadge severity={x.severity} /> : <span className="text-muted">—</span>) },
    { key: 'uri', header: 'Task', width: 'minmax(220px, 0.8fr)', render: (x) => <span className="mono">{escapeControls(x.task.uri)}</span> },
    { key: 'as', header: 'Runs as', width: '150px', render: (x) => <span className="mono">{escapeControls(x.task.runAs || '—')}</span> },
    { key: 'trg', header: 'Starts', width: '150px', render: (x) => escapeControls(x.task.triggers[0]?.kind ?? '—') + (x.task.triggers.length > 1 ? ` +${x.task.triggers.length - 1}` : '') },
    { key: 'act', header: 'Action', width: 'minmax(300px, 1.2fr)', render: (x) => <span className="mono">{escapeControls(x.task.actions.map(actionText).join(' ; '))}</span> },
    { key: 'st', header: 'State', width: '90px', render: (x) => (x.task.enabled ? 'enabled' : 'disabled') },
  ];

  const csv = () =>
    downloadCsv(
      ['task', 'file', 'runs_as', 'privilege', 'enabled', 'hidden', 'author', 'registered_as_written', 'registered_utc', 'triggers', 'actions', 'max_severity', 'rules'],
      rows.map((x) => [x.task.uri, x.task.file, x.task.runAs, x.task.privilege, x.task.enabled, x.task.hidden, x.task.author, x.task.date, x.registeredMs === undefined ? '' : new Date(x.registeredMs).toISOString(), x.task.triggers.map(triggerText).join(' | '), x.task.actions.map(actionText).join(' | '), isFlagged(x) ? x.severity : '', x.findings.map((f) => f.rule).join(' ')]),
      `scheduled-tasks-${fileStamp()}.csv`,
    );

  const flagged = analyses.filter(isFlagged).length;
  const elevated = analyses.filter((x) => ['system', 'service', 'admin', 'elevated'].includes(x.task.privilege)).length;
  const hasCsv = r?.tasks.some((t) => t.origin === 'csv') ?? false;

  return (
    <div className="space-y-4">
      <Notice tone="warn" title="A task definition says what a task does, not that it ran or who made it">
        Findings are leads. Installers, updaters and administrators create tasks constantly, and every rule says when it is innocent. The registration date, author and name inside a task are written by whatever created it and can be forged; they are not event-log evidence. Nothing is executed, resolved or looked up (COM class ids and SIDs are shown as written).
      </Notice>

      <Panel title="Task files">
        <div className="space-y-3">
          {main.ui}
          <details className="rounded-lg border border-line p-3">
            <summary className="cursor-pointer text-[13px] font-medium">Compare with a known-good baseline (optional)</summary>
            <div className="mt-3">{base.ui}</div>
          </details>
          <div className="max-w-sm"><OffsetField value={offset} onChange={setOffset} hint="Registration dates are usually written without a zone. Leave unset to keep them unplaced, or enter the machine's offset (changing it updates the result at once)." /></div>
          <ActionBar onRun={() => void run()} runLabel="Analyze tasks" running={a.running} disabled={main.count === 0} onCancel={a.cancel} onReset={() => { a.reset(); main.clear(); base.clear(); setSel(null); }} />
          <RunStatus a={a} />
        </div>
      </Panel>

      {r && (
        <>
          {r.taskCap && <Notice tone="warn">More than {num(MAX_TASKS)} tasks were supplied; the rest were not kept.</Notice>}
          {r.loadNotes.map((n) => <Notice key={n} tone="accent">{n}</Notice>)}
          {r.tasks.length === 0 && <Notice tone="warn" title="No tasks were found">{r.files.flatMap((f) => f.notes).join(' ') || 'The input contained no task definitions.'}</Notice>}

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
            <Stat label="Tasks" value={num(r.tasks.length)} sub={`${num(r.files.length)} file${r.files.length === 1 ? '' : 's'}`} />
            <Stat label="Flagged" value={num(flagged)} tone={bySeverity.high + bySeverity.critical > 0 ? 'danger' : flagged ? 'warn' : undefined} sub="any rule above info" />
            <Stat label="Elevated" value={num(elevated)} sub="SYSTEM, service, admin" />
            <Stat label="Hidden" value={num(r.tasks.filter((t) => t.hidden).length)} />
            <Stat label="Placed in time" value={num(placeable.length)} sub={offset === null ? 'set a zone to place more' : 'registration dates'} />
          </div>

          <Tabs value={tab} onChange={setTab} tabs={[
            { id: 'tasks', label: `Tasks (${num(r.tasks.length)})` },
            { id: 'findings', label: `Findings (${num(findings.length)})` },
            ...(r.baseline ? [{ id: 'changes' as TabId, label: `Changes (${num(changes.length)})` }] : []),
            { id: 'read', label: 'What was read' },
            { id: 'rules', label: 'Rules' },
          ]} />

          {tab === 'tasks' && (
            <>
              <div className="flex flex-wrap items-center gap-3 text-[13px]">
                <label className="flex items-center gap-1.5">Contains <input className="input !w-56" value={text} onChange={(e) => setText(e.target.value)} placeholder="path, user or command" /></label>
                <label className="flex items-center gap-1.5">Severity <select aria-label="Severity" className="input !w-auto" value={sev} onChange={(e) => setSev(e.target.value as 'all' | Severity)}><option value="all">All</option>{SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}</select></label>
                <label className="flex items-center gap-1.5"><input type="checkbox" checked={flaggedOnly} onChange={(e) => setFlaggedOnly(e.target.checked)} /> Flagged only</label>
              </div>
              <Panel title={`Tasks (${num(rows.length)}${rows.length !== analyses.length ? ` of ${num(analyses.length)}` : ''})`} actions={
                <>
                  <button className="btn btn-sm" disabled={rows.length === 0} onClick={csv}><Download size={13} /> CSV</button>
                  <button className="btn btn-sm" disabled={placeable.length === 0} onClick={() => void addToTimeline()} title="Needs a registration date with a zone, or a zone chosen above"><CalendarPlus size={13} /> Add {num(placeable.length)} registration time{placeable.length === 1 ? '' : 's'} to timeline</button>
                  <button className="btn btn-sm btn-primary" disabled={iocs.length === 0} onClick={() => void saveIocs(iocs, 'Scheduled tasks')}><Save size={13} /> Save {num(iocs.length)} indicator{iocs.length === 1 ? '' : 's'}</button>
                </>
              }>
                <VirtualTable rows={rows} columns={columns} getKey={(x) => x.task.id} onRowClick={(x) => setSel(x)} height={420} scrollX empty="No tasks match." />
                {sel && <TaskDetail x={sel} offset={offset} onClose={() => setSel(null)} />}
              </Panel>
            </>
          )}

          {tab === 'findings' && (
            <div className="space-y-4">
              <SeverityStats by={bySeverity} />
              <Panel title={`Findings (${num(findings.length)})`} actions={<button className="btn btn-sm" disabled={findings.length === 0} onClick={() => downloadCsv(['severity', 'rule', 'title', 'task', 'match'], findings.map(({ a: x, f }) => [f.severity, f.rule, f.title, x.task.uri, f.match]), `scheduled-task-findings-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
                <label className="mb-3 flex items-center gap-1.5 text-[13px]">Severity <select aria-label="Severity" className="input !w-auto" value={sev} onChange={(e) => setSev(e.target.value as 'all' | Severity)}><option value="all">All</option>{SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}</select></label>
                {findings.length === 0 ? <div className="text-[13px] text-muted">No rule matched in the tasks supplied. That is not proof the tasks are safe: see the limits on the Rules tab.</div> : (
                  <ul className="space-y-2">
                    {findings.slice(0, 300).map(({ a: x, f }, i) => (
                      <li key={`${x.task.id}-${f.rule}-${i}`} className="rounded-lg border border-line p-2.5 text-[13px]">
                        <div className="flex flex-wrap items-center gap-2"><SeverityBadge severity={f.severity} /><span className="font-medium">{f.title}</span><span className="mono text-xs text-muted">{f.rule}</span><span className="ml-auto mono text-xs text-muted break-all">{escapeControls(x.task.uri)}</span></div>
                        <div className="mono mt-1.5 rounded bg-bg2 px-2 py-1 text-xs break-all">{escapeControls(f.match)}</div>
                        <div className="mt-1.5"><span className="text-muted">Why it matters: </span>{f.why}</div>
                        <div className="mt-0.5"><span className="text-muted">Often innocent when: </span>{f.benign}</div>
                      </li>
                    ))}
                  </ul>
                )}
                {findings.length > 300 && <div className="mt-2 text-xs text-muted">{num(findings.length - 300)} more are in the CSV export.</div>}
              </Panel>
            </div>
          )}

          {tab === 'changes' && r.baseline && (
            <Panel title={`Changes against the baseline (${num(changes.length)})`} actions={<button className="btn btn-sm" disabled={changes.length === 0} onClick={() => downloadCsv(['change', 'task', 'details'], changes.map((c) => [c.kind, c.uri, c.changes.join(' | ') || (c.current ?? c.baseline)?.actions.map(actionText).join(' | ') || '']), `scheduled-task-changes-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
              <p className="mb-3 text-xs text-muted">{num(r.baseline.length)} baseline tasks compared on task path (case-insensitive) by action, account, enabled state and, for XML, triggers, hidden flag and run level. A new task is not malicious by itself, and a baseline from a different build will differ.</p>
              {changes.length === 0 ? <div className="text-[13px] text-muted">No differences found.</div> : (
                <ul className="space-y-2">
                  {changes.slice(0, 400).map((c, i) => (
                    <li key={`${c.uri}-${i}`} className="rounded-lg border border-line p-2.5 text-[13px]">
                      <div className="flex flex-wrap items-center gap-2"><Badge tone={c.kind === 'added' ? 'warn' : c.kind === 'changed' ? 'accent' : 'neutral'}>{c.kind}</Badge><span className="mono break-all">{escapeControls(c.uri)}</span></div>
                      {c.kind === 'added' && c.current && <div className="mono mt-1.5 text-xs break-all">{escapeControls(c.current.actions.map(actionText).join(' ; '))} <span className="text-muted">as {escapeControls(c.current.runAs || 'not stated')}</span></div>}
                      {c.kind === 'removed' && c.baseline && <div className="mono mt-1.5 text-xs break-all text-muted">{escapeControls(c.baseline.actions.map(actionText).join(' ; '))}</div>}
                      {c.changes.map((t, k) => <div key={k} className="mono mt-1 text-xs break-all">{escapeControls(t)}</div>)}
                    </li>
                  ))}
                </ul>
              )}
              {changes.length > 400 && <div className="mt-2 text-xs text-muted">{num(changes.length - 400)} more are in the CSV export.</div>}
            </Panel>
          )}

          {tab === 'read' && (
            <Panel title="What was read">
              <div className="overflow-auto">
                <table className="w-full min-w-[640px] text-[13px]">
                  <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">File</th><th className="pr-3">Tasks</th><th>Notes</th></tr></thead>
                  <tbody>
                    {[...r.files.map((f) => ({ ...f, set: 'input' })), ...r.baselineFiles.map((f) => ({ ...f, set: 'baseline' }))].map((f, i) => (
                      <tr key={i} className="border-t border-line/50 align-top"><td className="py-1.5 pr-3 mono break-all">{escapeControls(f.name)} {f.set === 'baseline' && <Badge>baseline</Badge>}</td><td className="pr-3">{num(f.tasks)}</td><td className="text-muted">{f.notes.length ? f.notes.map((n, k) => <div key={k}>{n}</div>) : '—'}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="mt-4 border-t border-line/50 pt-3">
                <div className="mb-1 text-[13px] font-medium">Not covered</div>
                <ul className="list-disc space-y-0.5 pl-5 text-[13px] text-muted">
                  <li>The registry copy of tasks (TaskCache Tree and Tasks keys) and the binary Actions blob. A task that exists only in the registry, or whose file was removed, will not appear here.</li>
                  <li>Whether a task ran: use Task Scheduler operational events (106, 129, 200, 201) from the event log.</li>
                  <li>COM handler class ids are not resolved to DLLs.</li>
                  {hasCsv && <li>CSV exports carry no hidden flag, run level, trigger detail or registration date, and only English column names are recognised.</li>}
                </ul>
              </div>
            </Panel>
          )}

          {tab === 'rules' && (
            <>
              <RuleCatalogue rules={[...TASK_RULES, ...WIN_RULE_INFO]} title="Scheduled task rules and the shared Windows command-line rules applied to every action" />
              <p className="text-xs text-muted">Rule lists are fixed and short. Whether a path is "user-writable" is judged from its name only (Temp, AppData, Public, ProgramData and similar), not from real permissions, so a locked-down folder can still be reported. The task rules were written from Microsoft's documented task schema and tested on synthetic task definitions, not on a corpus of real tasks.</p>
            </>
          )}
        </>
      )}
    </div>
  );
}

function TaskDetail({ x, offset, onClose }: { x: TaskAnalysis; offset: number | null; onClose: () => void }) {
  const t = x.task;
  const rows: [string, ReactNode][] = [
    ['Task path', <span key="u" className="mono break-all">{escapeControls(t.uri)}</span>],
    ['From', <span key="f" className="mono break-all">{escapeControls(t.file)} ({t.origin === 'xml' ? 'task XML' : 'schtasks CSV'})</span>],
    ['Author', escapeControls(t.author) || '—'],
    ['Registered (as written)', t.date ? <span key="d" className="mono">{escapeControls(t.date)}</span> : '—'],
    ['Registered (UTC)', x.registeredMs !== undefined ? <span key="r" className="mono">{fmtMs(x.registeredMs)}{!/(?:Z|[+-]\d{2}:\d{2})$/.test(t.date) ? ` (assumed zone, offset ${offset} min)` : ''}</span> : t.date ? 'not placed: the date has no zone and none was chosen' : '—'],
    ['Runs as', <span key="a">{escapeControls(t.runAs) || '—'} <Badge>{PRIVILEGE_LABEL[t.privilege]}</Badge>{t.runLevel && <> <Badge>{t.runLevel}</Badge></>}</span>],
    ['State', `${t.enabled ? 'Enabled' : 'Disabled'}${t.hidden ? ', hidden' : ''}`],
    ['Description', escapeControls(t.description) || '—'],
    ...(t.origin === 'csv' ? ([['Last run / result', `${t.lastRun ?? '—'} / ${t.lastResult ?? '—'}`]] as [string, ReactNode][]) : []),
  ];
  return (
    <div className="mt-3 rounded-lg border border-line p-3 text-[13px]">
      <div className="mb-2 flex items-center justify-between"><span className="font-semibold">Task details</span><button className="btn btn-sm" onClick={onClose}>Close</button></div>
      <KV rows={rows} />
      <div className="mt-3">
        <div className="mb-1 font-medium">Triggers ({t.triggers.length})</div>
        {t.triggers.length === 0 ? <div className="text-muted">None listed. A task without a trigger only runs when started by hand.</div> : <ul className="list-disc space-y-0.5 pl-5">{t.triggers.map((g, i) => <li key={i} className="mono text-xs break-all">{escapeControls(triggerText(g))}</li>)}</ul>}
      </div>
      <div className="mt-3">
        <div className="mb-1 font-medium">Actions ({t.actions.length})</div>
        <ul className="space-y-1">{t.actions.map((g, i) => <li key={i} className="mono rounded bg-bg2 px-2 py-1 text-xs break-all">{escapeControls(actionText(g))}{g.workingDir && <span className="text-muted"> (start in {escapeControls(g.workingDir)})</span>}</li>)}</ul>
      </div>
      <DecodedBlocks blocks={x.decoded} undecoded={x.undecoded} />
      <div className="mt-3"><FindingsDetail findings={x.findings} /></div>
    </div>
  );
}
