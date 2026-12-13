import { useMemo, useState } from 'react';
import { CalendarPlus, Download, Save } from 'lucide-react';
import { ActionBar, Badge, KV, Notice, Panel, SeverityBadge, Stat, Tabs } from '../../components/ui';
import { VirtualTable, type Column } from '../../components/VirtualTable';
import { addTimelineEvents } from '../../db/repo';
import type { Severity } from '../../engine/linux/commandRules';
import { escapeControls } from '../../engine/linux/processParse';
import { analyzeDefender, ASR_RULES, DEF_EVENTS, DEFENDER_RULES, parseDefenderEvents, type DefEvent, type DefFinding } from '../../engine/windows/defender';
import { useAnalysis } from '../../hooks/useAnalysis';
import { downloadCsv, fileStamp } from '../../lib/export';
import { errorMessage } from '../../lib/format';
import { notify } from '../../lib/notify';
import { getPrefs } from '../../lib/prefs';
import type { ToolDef } from '../../registry/types';
import { saveIocs, type SaveIoc } from '../email/shared';
import { RunStatus } from '../kit';
import { RuleCatalogue, SeverityStats, SEVERITIES } from '../linux/commandViews';
import { TIMELINE_CAP } from '../linux/shared';
import { useDebounced } from '../util/shared';
import { loadNotes, num, useTextSources, type LoadedText } from './shared';

type TabId = 'findings' | 'threats' | 'changes' | 'events' | 'read' | 'rules';
interface Result {
  loaded: LoadedText[];
  loadNotes: string[];
}

const when = (ms?: number) => (ms === undefined ? '—' : `${new Date(ms).toISOString().slice(0, 19).replace('T', ' ')}Z`);
const MAX_SHOWN = 300;
const detail = (e: DefEvent) => {
  const rule = e.ruleId ? ASR_RULES[e.ruleId] ?? `rule ${e.ruleId}` : '';
  return [e.threat, e.severityName && `[${e.severityName}]`, e.path, e.process && `process ${e.process}`, e.user && `user ${e.user}`, e.action && `action ${e.action}`, e.status, rule, e.newValue && !e.threat ? e.newValue : ''].filter(Boolean).join(' · ');
};

export default function DefenderTool({ tool }: { tool: ToolDef }) {
  void tool;
  const src = useTextSources({ hint: 'Drop event XML exports of Microsoft-Windows-Windows Defender/Operational. Make them with wevtutil qe "Microsoft-Windows-Windows Defender/Operational" /f:xml or Get-WinEvent … | ForEach-Object ToXml(). UTF-8 and UTF-16 are both read.', pastePlaceholder: '<Event xmlns="…">…</Event>' });
  const a = useAnalysis<Result>();
  const [tab, setTab] = useState<TabId>('findings');
  const [sev, setSev] = useState<'all' | Severity>('all');
  const [text, setText] = useState('');
  const [group, setGroup] = useState('all');
  const q = useDebounced(text.trim().toLowerCase());

  const run = () =>
    a.run(async (ctx) => {
      const loaded = await src.load(ctx);
      setTab('findings');
      return { loaded, loadNotes: loadNotes(loaded) };
    }, { input: `${src.count} file${src.count === 1 ? '' : 's'}` });

  const r = a.result;
  const parsed = useMemo(() => {
    if (!r) return null;
    const events: DefEvent[] = [];
    const files: { name: string; used: number; notes: string[]; ignored: { why: string; n: number }[] }[] = [];
    const computers = new Set<string>();
    for (const l of r.loaded) {
      const p = parseDefenderEvents(l.text, l.name);
      events.push(...p.events);
      files.push({ name: l.name, used: p.events.length, notes: p.notes, ignored: p.ignored });
      for (const c of p.computers) computers.add(c);
    }
    return { events, files, computers };
  }, [r]);
  const an = useMemo(() => (parsed ? analyzeDefender(parsed.events) : null), [parsed]);
  const events = an?.events ?? [];

  const findings = useMemo(() => (an?.findings ?? []).filter((f) => sev === 'all' || f.severity === sev), [an, sev]);
  const bySeverity = useMemo(() => {
    const by: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of an?.findings ?? []) by[f.severity]++;
    return by;
  }, [an]);

  const rows = useMemo(
    () =>
      events.filter((e) => {
        if (group !== 'all' && e.group !== group) return false;
        return !q || `${e.threat} ${e.path} ${e.process} ${e.user} ${e.computer} ${e.action} ${e.newValue}`.toLowerCase().includes(q);
      }),
    [events, group, q],
  );

  const iocs = useMemo<SaveIoc[]>(() => {
    const seen = new Map<string, SaveIoc>();
    for (const f of an?.findings ?? []) {
      if (f.rule !== 'def.detection-severe' || !f.path || !/^[a-z]:\\|^\\\\/i.test(f.path)) continue;
      if (!seen.has(f.path.toLowerCase())) seen.set(f.path.toLowerCase(), { type: 'filepath', value: f.path, confidence: 'low', notes: `Path of a severe Defender detection (${f.threat ?? 'unnamed'}).` });
    }
    return [...seen.values()].slice(0, 500);
  }, [an]);

  const placeable = (an?.findings ?? []).filter((f) => f.startMs !== undefined);
  const addToTimeline = async () => {
    const take = placeable.slice(0, TIMELINE_CAP);
    try {
      const n = await addTimelineEvents(take.map((f) => ({
        caseId: getPrefs().currentCaseId,
        timestamp: f.startMs as number,
        originalTimestamp: new Date(f.startMs as number).toISOString(),
        timezone: 'UTC (event SystemTime)',
        source: 'Windows Defender logs',
        category: 'antivirus',
        summary: f.title,
        details: `${f.match}. Rule ${f.rule}.${f.computer ? ` Host ${f.computer}.` : ''}`,
      })));
      notify('success', 'Added to timeline', `${num(n)} finding${n === 1 ? '' : 's'} recorded.${placeable.length > take.length ? ` ${num(placeable.length - take.length)} more were left out (limit ${num(TIMELINE_CAP)} per action).` : ''}`);
    } catch (e) {
      notify('error', 'Could not add events', errorMessage(e));
    }
  };

  const columns: Column<DefEvent>[] = [
    { key: 't', header: 'Time (UTC)', width: '170px', render: (e) => <span className="mono">{when(e.ms)}</span> },
    { key: 'k', header: 'Event', width: '290px', render: (e) => (e.group === 'detection' || e.group === 'failed-action' ? <Badge tone="warn">{e.label}</Badge> : e.label) },
    { key: 'h', header: 'Host', width: '140px', render: (e) => <span className="mono">{escapeControls(e.computer || '—')}</span> },
    { key: 'd', header: 'Detail', width: 'minmax(360px, 1fr)', render: (e) => <span className="mono">{escapeControls(detail(e))}</span> },
  ];

  const groups = [...new Set(events.map((e) => e.group))];
  const protectionOff = events.filter((e) => [5001, 5010, 5012].includes(e.eventId)).length;
  const exclusions = (an?.changes ?? []).filter((c) => c.kind === 'exclusion-added').length;

  return (
    <div className="space-y-4">
      <Notice tone="warn" title="Defender's log shows what Defender saw and did, and it can be cleared">
        A detection means Defender matched a file or behaviour, not that the machine was compromised; "action taken" means Defender acted, not that nothing else ran first. Someone with administrator rights can turn the log off or clear it, so a quiet log proves little. Nothing is looked up: threat names are shown as written for you to research.
      </Notice>

      <Panel title="Defender event logs">
        <div className="space-y-3">
          {src.ui}
          <ActionBar onRun={() => void run()} runLabel="Analyze logs" running={a.running} disabled={src.count === 0} onCancel={a.cancel} onReset={() => { a.reset(); src.clear(); }} />
          <RunStatus a={a} />
        </div>
      </Panel>

      {r && parsed && an && (
        <>
          {r.loadNotes.map((n) => <Notice key={n} tone="accent">{n}</Notice>)}
          {parsed.files.flatMap((f) => f.notes.map((n) => `${f.name}: ${n}`)).slice(0, 8).map((n) => <Notice key={n} tone="accent">{n}</Notice>)}
          {events.length === 0 && <Notice tone="warn" title="No Defender events were found">The files held no events this tool reads. See "What was read" for what was skipped.</Notice>}
          {an.untimed > 0 && <Notice tone="accent">{num(an.untimed)} event{an.untimed === 1 ? ' has' : 's have'} no timestamp, so before/after checks (action after detection, re-enable after disable) cannot use {an.untimed === 1 ? 'it' : 'them'}.</Notice>}

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
            <Stat label="Defender events" value={num(events.length)} sub={`${num(parsed.computers.size)} host${parsed.computers.size === 1 ? '' : 's'}`} />
            <Stat label="Detections" value={num(events.filter((e) => e.group === 'detection').length)} sub={`${num(an.threats.length)} distinct threat${an.threats.length === 1 ? '' : 's'}`} tone={an.threats.length > 0 ? 'warn' : undefined} />
            <Stat label="Protection switched off" value={num(protectionOff)} tone={protectionOff > 0 ? 'danger' : undefined} />
            <Stat label="Exclusions added" value={num(exclusions)} tone={exclusions > 0 ? 'warn' : undefined} />
            <Stat label="Findings" value={num(an.findings.length)} tone={bySeverity.high + bySeverity.critical > 0 ? 'danger' : an.findings.length ? 'warn' : undefined} />
          </div>

          <Tabs value={tab} onChange={setTab} tabs={[
            { id: 'findings', label: `Findings (${num(an.findings.length)})` },
            { id: 'threats', label: `Threats (${num(an.threats.length)})` },
            { id: 'changes', label: `Settings changes (${num(an.changes.length)})` },
            { id: 'events', label: `Events (${num(events.length)})` },
            { id: 'read', label: 'What was read' },
            { id: 'rules', label: 'Rules' },
          ]} />

          {tab === 'findings' && (
            <div className="space-y-4">
              <SeverityStats by={bySeverity} />
              <Panel title={`Findings (${num(findings.length)})`} actions={
                <>
                  <button className="btn btn-sm" disabled={findings.length === 0} onClick={() => downloadCsv(['severity', 'rule', 'title', 'host', 'threat', 'path', 'time_utc', 'count', 'detail'], findings.map((f) => [f.severity, f.rule, f.title, f.computer ?? '', f.threat ?? '', f.path ?? '', f.startMs === undefined ? '' : new Date(f.startMs).toISOString(), f.count ?? '', f.match]), `defender-findings-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>
                  <button className="btn btn-sm" disabled={placeable.length === 0} onClick={() => void addToTimeline()}><CalendarPlus size={13} /> Add {num(placeable.length)} to timeline</button>
                  <button className="btn btn-sm btn-primary" disabled={iocs.length === 0} onClick={() => void saveIocs(iocs, 'Defender logs')} title="Paths of severe detections"><Save size={13} /> Save {num(iocs.length)} path{iocs.length === 1 ? '' : 's'}</button>
                </>
              }>
                <label className="mb-3 flex items-center gap-1.5 text-[13px]">Severity <select aria-label="Severity" className="input !w-auto" value={sev} onChange={(e) => setSev(e.target.value as 'all' | Severity)}><option value="all">All</option>{SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}</select></label>
                {findings.length === 0 ? <div className="text-[13px] text-muted">No rule matched. See "What was read" and the limits on the Rules tab.</div> : (
                  <ul className="space-y-2">{findings.slice(0, MAX_SHOWN).map((f, i) => <FindingItem key={`${f.rule}-${i}`} f={f} events={events} />)}</ul>
                )}
                {findings.length > MAX_SHOWN && <div className="mt-2 text-xs text-muted">{num(findings.length - MAX_SHOWN)} more are in the CSV export.</div>}
              </Panel>
            </div>
          )}

          {tab === 'threats' && (
            <Panel title="Detected threats" actions={<button className="btn btn-sm" disabled={an.threats.length === 0} onClick={() => downloadCsv(['threat', 'severity', 'category', 'detections', 'failed_actions', 'actions', 'first_utc', 'last_utc', 'hosts', 'paths'], an.threats.map((t) => [t.threat, t.severityName, t.category, t.count, t.failed, t.actions.join(' '), t.firstMs === undefined ? '' : new Date(t.firstMs).toISOString(), t.lastMs === undefined ? '' : new Date(t.lastMs).toISOString(), t.computers.join(' '), t.paths.join(' | ')]), `defender-threats-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
              {an.threats.length === 0 ? <div className="text-[13px] text-muted">No detection events (1006, 1116) were found.</div> : (
                <div className="overflow-auto">
                  <table className="w-full min-w-[820px] text-[13px]">
                    <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Threat</th><th className="pr-3">Severity</th><th className="pr-3">Detections</th><th className="pr-3">Actions</th><th className="pr-3">First seen</th><th>Paths</th></tr></thead>
                    <tbody>
                      {an.threats.slice(0, 500).map((t, i) => (
                        <tr key={i} className="border-t border-line/50 align-top">
                          <td className="py-1.5 pr-3"><div className="mono break-all">{escapeControls(t.threat || '(no name)')}</div><div className="text-xs text-muted">{escapeControls(t.category)}</div></td>
                          <td className="pr-3">{escapeControls(t.severityName || '—')}</td>
                          <td className="pr-3">{num(t.count)}{t.failed > 0 && <Badge tone="danger">{num(t.failed)} failed action{t.failed === 1 ? '' : 's'}</Badge>}</td>
                          <td className="pr-3">{escapeControls(t.actions.join(', ') || 'none seen')}</td>
                          <td className="pr-3 mono">{when(t.firstMs)}</td>
                          <td className="mono break-all">{escapeControls(t.paths.slice(0, 3).join(' | '))}{t.paths.length > 3 ? ` … +${t.paths.length - 3}` : ''}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>
          )}

          {tab === 'changes' && (
            <Panel title="Settings changes (event 5007)">
              {an.changes.length === 0 ? <div className="text-[13px] text-muted">No configuration-change events were found.</div> : (
                <div className="overflow-auto">
                  <table className="w-full min-w-[760px] text-[13px]">
                    <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Time (UTC)</th><th className="pr-3">Change</th><th className="pr-3">What</th><th>Value</th></tr></thead>
                    <tbody>
                      {an.changes.slice(0, 500).map((c, i) => (
                        <tr key={i} className="border-t border-line/50 align-top">
                          <td className="py-1.5 pr-3 mono">{when(c.event.ms)}</td>
                          <td className="pr-3">{c.kind === 'exclusion-added' ? <Badge tone={c.risky ? 'danger' : 'warn'}>{c.risky ? 'risky exclusion added' : 'exclusion added'}</Badge> : c.kind === 'exclusion-removed' ? 'exclusion removed' : c.kind === 'disable-set' ? <Badge tone="danger">protection setting turned off</Badge> : 'other setting'}</td>
                          <td className="pr-3">{escapeControls(c.what || '—')}</td>
                          <td className="mono break-all">{escapeControls(c.value.slice(0, 400))}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>
          )}

          {tab === 'events' && (
            <>
              <div className="flex flex-wrap items-center gap-3 text-[13px]">
                <label className="flex items-center gap-1.5">Contains <input className="input !w-56" value={text} onChange={(e) => setText(e.target.value)} placeholder="threat, path, process, host" /></label>
                <label className="flex items-center gap-1.5">Kind <select aria-label="Kind" className="input !w-auto" value={group} onChange={(e) => setGroup(e.target.value)}><option value="all">All</option>{groups.map((g) => <option key={g} value={g}>{g}</option>)}</select></label>
              </div>
              <Panel title={`Events (${num(rows.length)}${rows.length !== events.length ? ` of ${num(events.length)}` : ''})`} actions={<button className="btn btn-sm" disabled={rows.length === 0} onClick={() => downloadCsv(['file', 'time_utc', 'event_id', 'event', 'host', 'threat', 'severity', 'category', 'path', 'process', 'user', 'action', 'status', 'old_value', 'new_value'], rows.map((e) => [e.file, e.ms === undefined ? '' : new Date(e.ms).toISOString(), e.eventId, e.label, e.computer, e.threat, e.severityName, e.category, e.path, e.process, e.user, e.action, e.status, e.oldValue, e.newValue]), `defender-events-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
                <VirtualTable rows={rows} columns={columns} getKey={(e) => e.id} height={440} scrollX empty="No events match." />
              </Panel>
            </>
          )}

          {tab === 'read' && (
            <div className="space-y-4">
              <Panel title="Files">
                <div className="overflow-auto">
                  <table className="w-full min-w-[640px] text-[13px]">
                    <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">File</th><th className="pr-3">Defender events used</th><th>Read but not used</th></tr></thead>
                    <tbody>
                      {parsed.files.map((f, i) => (
                        <tr key={i} className="border-t border-line/50 align-top"><td className="py-1.5 pr-3 mono break-all">{escapeControls(f.name)}</td><td className="pr-3">{num(f.used)}</td><td className="text-muted">{f.ignored.length ? f.ignored.slice(0, 10).map((x) => `${x.why}: ${num(x.n)}`).join('; ') : '—'}</td></tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Panel>
              <Panel title="Events by ID">
                <div className="flex flex-wrap gap-2">{[...an.counts.entries()].sort((p, c) => p[0] - c[0]).map(([id, n]) => <Badge key={id} tone="neutral" >{id}: {num(n)}</Badge>)}</div>
                <KV rows={[['Read', `${Object.keys(DEF_EVENTS).length} event IDs: detections, actions, quarantine, history, protection state, settings, ASR, controlled folder access, scans and updates.`]]} />
              </Panel>
              <Panel title="Not covered">
                <ul className="list-disc space-y-0.5 pl-5 text-[13px] text-muted">
                  <li>Other products' logs (this reads Microsoft Defender Antivirus only), the MPLog and MpCmdRun text logs, the quarantine folder and the detection-history files on disk.</li>
                  <li>Settings changed in ways that are not logged as 5007, or before the log's earliest event. Cleared or rolled-over logs leave nothing.</li>
                  <li>What the detected file did before or after detection, and whether other tools were run first.</li>
                  <li>Exclusions set by Group Policy or Intune may appear as 5007 changes on every refresh, or not at all.</li>
                </ul>
              </Panel>
            </div>
          )}

          {tab === 'rules' && (
            <>
              <RuleCatalogue rules={DEFENDER_RULES} title="Defender rules" />
              <p className="text-xs text-muted">Severity names come from Defender itself (Severe, High, Moderate, Low). Before/after checks use a 24-hour window and need timestamps. ASR rule names come from Microsoft's published list of rule GUIDs; unknown GUIDs are shown as written. Written from the documented event formats and tested on synthetic logs, not on a corpus of real ones.</p>
            </>
          )}
        </>
      )}
    </div>
  );
}

function FindingItem({ f, events }: { f: DefFinding; events: DefEvent[] }) {
  const [open, setOpen] = useState(false);
  const ev = open ? f.evidence.slice(0, 20).map((id) => events[id - 1]).filter(Boolean) : [];
  return (
    <li className="rounded-lg border border-line p-2.5 text-[13px]">
      <div className="flex flex-wrap items-center gap-2"><SeverityBadge severity={f.severity} /><span className="font-medium">{f.title}</span><span className="mono text-xs text-muted">{f.rule}</span>{f.computer && <span className="ml-auto mono text-xs text-muted">{escapeControls(f.computer)}</span>}</div>
      <div className="mono mt-1.5 rounded bg-bg2 px-2 py-1 text-xs break-all">{escapeControls(f.match)}</div>
      <div className="mt-1.5"><span className="text-muted">Why it matters: </span>{f.why}</div>
      <div className="mt-0.5"><span className="text-muted">Often innocent when: </span>{f.benign}</div>
      {f.evidence.length > 0 && (
        <div className="mt-1.5">
          <button className="btn btn-sm" onClick={() => setOpen(!open)} aria-expanded={open}>{open ? 'Hide' : 'Show'} supporting events ({num(f.evidence.length)})</button>
          {open && (
            <div className="mt-2 overflow-auto">
              <KV rows={ev.map((e) => [`#${e.id} ${when(e.ms)}`, <span key={e.id} className="mono break-all">{escapeControls(`${e.label} · ${detail(e)}`)}</span>])} />
              {f.evidence.length > 20 && <div className="mt-1 text-xs text-muted">First 20 of {num(f.evidence.length)} shown.</div>}
            </div>
          )}
        </div>
      )}
    </li>
  );
}
