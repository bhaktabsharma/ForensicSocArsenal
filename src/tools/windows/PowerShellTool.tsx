import { useMemo, useState, type ReactNode } from 'react';
import { CalendarPlus, Download, Save } from 'lucide-react';
import { ActionBar, Badge, KV, Notice, Panel, SeverityBadge, Stat, Tabs } from '../../components/ui';
import { VirtualTable, type Column } from '../../components/VirtualTable';
import { addTimelineEvents } from '../../db/repo';
import { extractIocs } from '../../engine/ioc';
import { escapeControls } from '../../engine/linux/processParse';
import { ipInfo } from '../../engine/logs/ip';
import { ALL_PS_RULES, analyzePsItem, detectPsKind, isFlagged, parsePs, PS_KIND_LABEL, PS_SOURCE_LABEL, psTimeText, transcriptTimeMs, type PsAnalysis, type PsKind } from '../../engine/windows/powershell';
import { WIN_RULE_INFO, type CommandFinding, type Severity } from '../../engine/windows/winCommand';
import { useAnalysis } from '../../hooks/useAnalysis';
import { downloadCsv, fileStamp } from '../../lib/export';
import { errorMessage } from '../../lib/format';
import { notify } from '../../lib/notify';
import { getPrefs } from '../../lib/prefs';
import type { ToolDef } from '../../registry/types';
import { saveIocs, type SaveIoc } from '../email/shared';
import { RunStatus } from '../kit';
import { FindingsDetail, RuleCatalogue, SeverityStats, SEVERITIES } from '../linux/commandViews';
import { TIMELINE_CAP } from '../linux/shared';
import { useDebounced } from '../util/shared';
import { DecodedBlocks, loadNotes, num, OffsetField, useTextSources, type LoadedText } from './shared';

type TabId = 'items' | 'findings' | 'decoded' | 'overview' | 'rules';

interface Result {
  loaded: LoadedText[];
  loadNotes: string[];
}

const SHOW_CHARS = 20_000;
const MAX_DETAIL_FINDINGS = 300;
const oneLine = (s: string, n = 220) => escapeControls(s.replace(/\s+/g, ' ').trim().slice(0, n));

export default function PowerShellTool({ tool }: { tool: ToolDef }) {
  void tool;
  const src = useTextSources({ hint: 'Drop PowerShell logs: event XML exports (Microsoft-Windows-PowerShell/Operational, classic Windows PowerShell), Start-Transcript files, ConsoleHost_history.txt, or .ps1 scripts. UTF-8 and UTF-16 are both read.', pastePlaceholder: 'PS C:\\> whoami' });
  const [offset, setOffset] = useState<number | null>(null);
  const [override, setOverride] = useState<Record<string, PsKind | 'auto'>>({});
  const a = useAnalysis<Result>();
  const [tab, setTab] = useState<TabId>('items');
  const [text, setText] = useState('');
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  const [sev, setSev] = useState<'all' | Severity>('all');
  const [source, setSource] = useState('all');
  const [sel, setSel] = useState<PsAnalysis | null>(null);
  const q = useDebounced(text.trim().toLowerCase());

  const run = () =>
    a.run(async (ctx) => {
      const loaded = await src.load(ctx);
      setTab('items');
      setSel(null);
      return { loaded, loadNotes: loadNotes(loaded) };
    }, { input: `${src.count} file${src.count === 1 ? '' : 's'}` });

  const r = a.result;
  const parsed = useMemo(() => {
    if (!r) return null;
    const items: PsAnalysis[] = [];
    const files: { name: string; kind: PsKind; reason: string; items: number; notes: string[] }[] = [];
    const eventCounts = new Map<number, number>();
    const computers = new Set<string>();
    let id = 1;
    for (const l of r.loaded) {
      const det = detectPsKind(l.name, l.text);
      const o = override[l.key];
      const kind = o && o !== 'auto' ? o : det.kind;
      const p = parsePs(kind, l.text, l.name, id);
      id += p.items.length;
      for (const it of p.items) items.push(analyzePsItem(it));
      for (const [k, v] of p.eventCounts) eventCounts.set(k, (eventCounts.get(k) ?? 0) + v);
      for (const c of p.computers) computers.add(c);
      files.push({ name: l.name, kind, reason: o && o !== 'auto' ? 'chosen by you' : det.reason, items: p.items.length, notes: p.notes });
    }
    return { items, files, eventCounts, computers };
  }, [r, override]);

  const analyses = parsed?.items ?? [];
  const timeOf = (x: PsAnalysis): number | undefined => x.item.timeMs ?? transcriptTimeMs(x.item.timeText, offset);

  const rows = useMemo(
    () =>
      analyses.filter((x) => {
        if (flaggedOnly && !isFlagged(x)) return false;
        if (sev !== 'all' && !x.findings.some((f) => f.severity === sev)) return false;
        if (source !== 'all' && x.item.source !== source) return false;
        if (!q) return true;
        return `${x.item.text} ${x.item.user ?? ''} ${x.item.computer ?? ''} ${x.item.hostApp ?? ''} ${x.item.path ?? ''}`.toLowerCase().includes(q);
      }),
    [analyses, flaggedOnly, sev, source, q],
  );

  const bySeverity = useMemo(() => {
    const by: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const x of analyses) for (const f of x.findings) by[f.severity]++;
    return by;
  }, [analyses]);

  const findings = useMemo(() => {
    const out: { x: PsAnalysis; f: CommandFinding }[] = [];
    for (const x of analyses) for (const f of x.findings) if (sev === 'all' || f.severity === sev) out.push({ x, f });
    const rank = (s: Severity) => SEVERITIES.length - SEVERITIES.indexOf(s);
    return out.sort((p, c) => rank(c.f.severity) - rank(p.f.severity) || p.x.item.id - c.x.item.id);
  }, [analyses, sev]);

  const decodedAll = useMemo(() => analyses.flatMap((x) => x.decoded.map((d) => ({ x, d }))), [analyses]);
  const warnings = analyses.filter((x) => x.item.level === 3 && x.item.source === 'script-block').length;
  const flagged = analyses.filter(isFlagged).length;

  const timeSpan = useMemo(() => {
    let lo = Infinity;
    let hi = -Infinity;
    for (const x of analyses) {
      const t = x.item.timeMs;
      if (t === undefined) continue;
      lo = Math.min(lo, t);
      hi = Math.max(hi, t);
    }
    return Number.isFinite(lo) ? `${new Date(lo).toISOString().slice(0, 19)}Z → ${new Date(hi).toISOString().slice(0, 19)}Z` : null;
  }, [analyses]);

  const iocs = useMemo<SaveIoc[]>(() => {
    const seen = new Map<string, SaveIoc>();
    for (const x of analyses) {
      if (!x.findings.some((f) => f.severity === 'high' || f.severity === 'critical' || f.severity === 'medium')) continue;
      const blob = [x.item.text.slice(0, 50_000), ...x.decoded.map((d) => d.text)].join('\n');
      for (const m of extractIocs(blob, { types: ['ipv4', 'url', 'domain'], refang: false })) {
        if (m.type === 'ipv4' && !ipInfo(m.value)?.scope.isPublic) continue;
        const k = `${m.type}|${m.key}`;
        if (!seen.has(k)) seen.set(k, { type: m.type, value: m.value, confidence: 'low', notes: `In a flagged PowerShell ${PS_SOURCE_LABEL[x.item.source]} (${x.item.file}, ${x.item.ref}).` });
      }
    }
    return [...seen.values()].slice(0, 500);
  }, [analyses]);

  const placeable = analyses.filter((x) => isFlagged(x) && timeOf(x) !== undefined);
  const addToTimeline = async () => {
    const take = placeable.slice(0, TIMELINE_CAP);
    try {
      const n = await addTimelineEvents(
        take.map((x) => ({
          caseId: getPrefs().currentCaseId,
          timestamp: timeOf(x) as number,
          originalTimestamp: x.item.timeText ?? (x.item.timeMs !== undefined ? new Date(x.item.timeMs).toISOString() : ''),
          timezone: x.item.timeMs !== undefined ? 'UTC (event SystemTime)' : 'assumed offset chosen by the analyst',
          source: `PowerShell: ${x.item.file}`,
          category: 'powershell',
          summary: `${PS_SOURCE_LABEL[x.item.source]}: ${oneLine(x.item.text, 160)}`,
          details: `${x.item.ref}. Flagged by: ${x.findings.filter((f) => f.severity !== 'info').map((f) => f.rule).join(', ')}.${x.item.user ? ` User ${x.item.user}.` : ''}`,
        })),
      );
      notify('success', 'Added to timeline', `${num(n)} flagged item${n === 1 ? '' : 's'} recorded.${placeable.length > take.length ? ` ${num(placeable.length - take.length)} more were left out (limit ${num(TIMELINE_CAP)} per action).` : ''}`);
    } catch (e) {
      notify('error', 'Could not add events', errorMessage(e));
    }
  };

  const columns: Column<PsAnalysis>[] = [
    { key: 'sev', header: 'Flag', width: '82px', render: (x) => (isFlagged(x) ? <SeverityBadge severity={x.severity} /> : <span className="text-muted">—</span>) },
    { key: 'time', header: 'Time', width: '190px', render: (x) => <span className="mono">{x.item.timeMs !== undefined || x.item.timeText ? psTimeText(x.item) : '—'}</span> },
    { key: 'src', header: 'Source', width: '170px', render: (x) => PS_SOURCE_LABEL[x.item.source] },
    { key: 'user', header: 'User', width: '150px', render: (x) => <span className="mono">{escapeControls(x.item.user ?? '—')}</span> },
    { key: 'txt', header: 'Text', width: 'minmax(360px, 1fr)', render: (x) => <span className="mono">{oneLine(x.item.text)}</span> },
  ];

  const csv = () =>
    downloadCsv(
      ['file', 'ref', 'source', 'event_id', 'level', 'time_utc', 'time_as_written', 'user', 'computer', 'host_application', 'script_path', 'script_block_id', 'parts', 'max_severity', 'rules', 'text'],
      rows.map((x) => { const i = x.item; return [i.file, i.ref, PS_SOURCE_LABEL[i.source], i.eventId ?? '', i.level ?? '', i.timeMs === undefined ? '' : new Date(i.timeMs).toISOString(), i.timeText ?? '', i.user ?? '', i.computer ?? '', i.hostApp ?? '', i.path ?? '', i.scriptBlockId ?? '', i.parts ? `${i.parts.have}/${i.parts.total}` : '', isFlagged(x) ? x.severity : '', x.findings.map((f) => f.rule).join(' '), i.text.slice(0, 32_000)]; }),
      `powershell-items-${fileStamp()}.csv`,
    );

  const kindOptions = Object.keys(PS_KIND_LABEL) as PsKind[];

  return (
    <div className="space-y-4">
      <Notice tone="warn" title="Logs show what PowerShell recorded, which is less than what ran">
        Script-block logging, module logging and transcription must have been switched on before the activity; history files can be cleared; the v2 engine skips all of them. Findings are leads: administrators run long, dense, download-heavy scripts too, and every rule says when it is innocent. Nothing is executed; encoded commands are decoded as plain text only.
      </Notice>

      <Panel title="PowerShell logs">
        <div className="space-y-3">
          {src.ui}
          {src.count > 0 && (
            <div className="overflow-auto">
              <table className="w-full min-w-[640px] text-[13px]">
                <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">File</th><th className="pr-3">Read as</th><th>Why</th></tr></thead>
                <tbody>
                  {src.sources.map((s) => {
                    const f = parsed?.files[r?.loaded.findIndex((l) => l.key === s.key) ?? -1];
                    return (
                      <tr key={s.key} className="border-t border-line/50 align-top">
                        <td className="py-1.5 pr-3 mono break-all">{escapeControls(s.name)}</td>
                        <td className="pr-3">
                          <select aria-label={`Type of ${s.name}`} className="input !w-auto !py-1" value={override[s.key] ?? 'auto'} onChange={(e) => setOverride({ ...override, [s.key]: e.target.value as PsKind | 'auto' })}>
                            <option value="auto">{f ? `Auto: ${PS_KIND_LABEL[f.kind]}` : 'Auto-detect'}</option>
                            {kindOptions.map((k) => <option key={k} value={k}>{PS_KIND_LABEL[k]}</option>)}
                          </select>
                        </td>
                        <td className="text-muted">{f ? f.reason : 'detected when analysed'}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <div className="max-w-sm"><OffsetField value={offset} onChange={setOffset} label="Time zone for transcript times" hint="Transcript times carry no zone. Leave unset to keep them as written, or choose the machine's offset. Event times already carry UTC." /></div>
          <ActionBar onRun={() => void run()} runLabel="Analyze logs" running={a.running} disabled={src.count === 0} onCancel={a.cancel} onReset={() => { a.reset(); src.clear(); setOverride({}); setSel(null); }} />
          <RunStatus a={a} />
        </div>
      </Panel>

      {r && parsed && (
        <>
          {r.loadNotes.map((n) => <Notice key={n} tone="accent">{n}</Notice>)}
          {parsed.files.flatMap((f) => f.notes.map((n) => `${f.name}: ${n}`)).slice(0, 8).map((n) => <Notice key={n} tone="accent">{n}</Notice>)}
          {analyses.length === 0 && <Notice tone="warn" title="No PowerShell items were found">Check the type chosen for each file above.</Notice>}

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
            <Stat label="Items" value={num(analyses.length)} sub={`${num(parsed.files.length)} file${parsed.files.length === 1 ? '' : 's'}`} />
            <Stat label="Flagged" value={num(flagged)} tone={bySeverity.high + bySeverity.critical > 0 ? 'danger' : flagged ? 'warn' : undefined} sub="any rule above info" />
            <Stat label="Logged as suspicious" value={num(warnings)} sub="4104 at Warning level" tone={warnings > 0 ? 'warn' : undefined} />
            <Stat label="Decoded blocks" value={num(decodedAll.length)} />
            <Stat label="Hosts" value={num(parsed.computers.size)} sub={timeSpan ?? 'no event times'} />
          </div>

          <Tabs value={tab} onChange={setTab} tabs={[
            { id: 'items', label: `Items (${num(analyses.length)})` },
            { id: 'findings', label: `Findings (${num(findings.length)})` },
            { id: 'decoded', label: `Decoded (${num(decodedAll.length)})` },
            { id: 'overview', label: 'Overview' },
            { id: 'rules', label: 'Rules' },
          ]} />

          {tab === 'items' && (
            <>
              <div className="flex flex-wrap items-center gap-3 text-[13px]">
                <label className="flex items-center gap-1.5">Contains <input className="input !w-56" value={text} onChange={(e) => setText(e.target.value)} placeholder="text, user or host" /></label>
                <label className="flex items-center gap-1.5">Source <select aria-label="Source" className="input !w-auto" value={source} onChange={(e) => setSource(e.target.value)}><option value="all">All</option>{[...new Set(analyses.map((x) => x.item.source))].map((s) => <option key={s} value={s}>{PS_SOURCE_LABEL[s]}</option>)}</select></label>
                <label className="flex items-center gap-1.5">Severity <select aria-label="Severity" className="input !w-auto" value={sev} onChange={(e) => setSev(e.target.value as 'all' | Severity)}><option value="all">All</option>{SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}</select></label>
                <label className="flex items-center gap-1.5"><input type="checkbox" checked={flaggedOnly} onChange={(e) => setFlaggedOnly(e.target.checked)} /> Flagged only</label>
              </div>
              <Panel title={`Items (${num(rows.length)}${rows.length !== analyses.length ? ` of ${num(analyses.length)}` : ''})`} actions={
                <>
                  <button className="btn btn-sm" disabled={rows.length === 0} onClick={csv}><Download size={13} /> CSV</button>
                  <button className="btn btn-sm" disabled={placeable.length === 0} onClick={() => void addToTimeline()} title="Flagged items that have a time (event times, or transcript times once a zone is chosen)"><CalendarPlus size={13} /> Add {num(placeable.length)} flagged to timeline</button>
                  <button className="btn btn-sm btn-primary" disabled={iocs.length === 0} onClick={() => void saveIocs(iocs, 'PowerShell logs')}><Save size={13} /> Save {num(iocs.length)} indicator{iocs.length === 1 ? '' : 's'}</button>
                </>
              }>
                <VirtualTable rows={rows} columns={columns} getKey={(x) => x.item.id} onRowClick={(x) => setSel(x)} height={420} scrollX empty="No items match." />
                {sel && <ItemDetail x={sel} offset={offset} onClose={() => setSel(null)} />}
              </Panel>
            </>
          )}

          {tab === 'findings' && (
            <div className="space-y-4">
              <SeverityStats by={bySeverity} />
              <Panel title={`Findings (${num(findings.length)})`} actions={<button className="btn btn-sm" disabled={findings.length === 0} onClick={() => downloadCsv(['severity', 'rule', 'title', 'file', 'ref', 'match'], findings.map(({ x, f }) => [f.severity, f.rule, f.title, x.item.file, x.item.ref, f.match]), `powershell-findings-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
                <label className="mb-3 flex items-center gap-1.5 text-[13px]">Severity <select aria-label="Severity" className="input !w-auto" value={sev} onChange={(e) => setSev(e.target.value as 'all' | Severity)}><option value="all">All</option>{SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}</select></label>
                {findings.length === 0 ? <div className="text-[13px] text-muted">No rule matched. That does not mean the activity was harmless: see the limits on the Rules tab.</div> : (
                  <ul className="space-y-2">
                    {findings.slice(0, MAX_DETAIL_FINDINGS).map(({ x, f }, i) => (
                      <li key={`${x.item.id}-${f.rule}-${i}`} className="rounded-lg border border-line p-2.5 text-[13px]">
                        <div className="flex flex-wrap items-center gap-2"><SeverityBadge severity={f.severity} /><span className="font-medium">{f.title}</span><span className="mono text-xs text-muted">{f.rule}</span><span className="ml-auto mono text-xs text-muted break-all">{escapeControls(x.item.file)} · {x.item.ref}</span></div>
                        <div className="mono mt-1.5 rounded bg-bg2 px-2 py-1 text-xs break-all">{escapeControls(f.match)}</div>
                        <div className="mt-1.5"><span className="text-muted">Why it matters: </span>{f.why}</div>
                        <div className="mt-0.5"><span className="text-muted">Often innocent when: </span>{f.benign}</div>
                      </li>
                    ))}
                  </ul>
                )}
                {findings.length > MAX_DETAIL_FINDINGS && <div className="mt-2 text-xs text-muted">{num(findings.length - MAX_DETAIL_FINDINGS)} more are in the CSV export.</div>}
              </Panel>
            </div>
          )}

          {tab === 'decoded' && (
            <Panel title={`Decoded content (${num(decodedAll.length)})`}>
              {decodedAll.length === 0 ? <div className="text-[13px] text-muted">No base64-encoded commands or strings that decode to text were found.</div> : (
                <ul className="space-y-3">
                  {decodedAll.slice(0, 200).map(({ x, d }, i) => (
                    <li key={i} className="rounded-lg border border-line p-2.5 text-[13px]">
                      <div className="text-xs text-muted">{PS_SOURCE_LABEL[x.item.source]} · <span className="mono">{escapeControls(x.item.file)} · {x.item.ref}</span> · {d.via}</div>
                      <pre className="mono mt-1.5 max-h-48 overflow-auto rounded bg-bg2 p-2 text-xs whitespace-pre-wrap break-all">{escapeControls(d.text)}</pre>
                      {d.findings.length > 0 && <div className="mt-1.5 text-xs text-muted">Rules matched: {d.findings.map((f) => f.rule).join(', ')}</div>}
                    </li>
                  ))}
                </ul>
              )}
              {decodedAll.length > 200 && <div className="mt-2 text-xs text-muted">Showing the first 200 of {num(decodedAll.length)}.</div>}
            </Panel>
          )}

          {tab === 'overview' && (
            <div className="space-y-4">
              <Panel title="Files and how each was read">
                <div className="overflow-auto">
                  <table className="w-full min-w-[640px] text-[13px]">
                    <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">File</th><th className="pr-3">Read as</th><th className="pr-3">Items</th><th>Notes</th></tr></thead>
                    <tbody>
                      {parsed.files.map((f, i) => (
                        <tr key={i} className="border-t border-line/50 align-top"><td className="py-1.5 pr-3 mono break-all">{escapeControls(f.name)}</td><td className="pr-3">{PS_KIND_LABEL[f.kind]}</td><td className="pr-3">{num(f.items)}</td><td className="text-muted">{f.notes.length ? f.notes.map((n, k) => <div key={k}>{n}</div>) : '—'}</td></tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Panel>
              {parsed.eventCounts.size > 0 && (
                <Panel title="Events by ID">
                  <div className="flex flex-wrap gap-2">
                    {[...parsed.eventCounts.entries()].sort((p, c) => p[0] - c[0]).map(([id, n]) => <Badge key={id} tone={[4103, 4104, 400].includes(id) ? 'accent' : 'neutral'}>{id}: {num(n)}</Badge>)}
                  </div>
                  <p className="mt-2 text-xs text-muted">Highlighted IDs are analysed (4104 script blocks, 4103 module logging, 400 engine start). Other IDs are counted only.</p>
                </Panel>
              )}
              <Panel title="Not covered">
                <ul className="list-disc space-y-0.5 pl-5 text-[13px] text-muted">
                  <li>Activity from before logging was enabled, from PowerShell hosts that bypass the logs, from the v2 engine, or from other languages (cmd, WMI, .NET programs).</li>
                  <li>Script contents that were never logged: a script run from disk appears only if script-block logging was on.</li>
                  <li>Compressed (Deflate/Gzip) payloads are flagged but not unpacked; encoded blocks that decode to binary or non-Latin text are counted but not shown.</li>
                  <li>SIDs are shown as written, not translated to account names.</li>
                </ul>
              </Panel>
            </div>
          )}

          {tab === 'rules' && (
            <>
              <RuleCatalogue rules={[...ALL_PS_RULES, ...WIN_RULE_INFO]} title="PowerShell rules and the shared Windows command-line rules applied to every item" />
              <p className="text-xs text-muted">Rule lists are fixed and short and are matched as text, with backticks and carets also removed. Variables, string building at run time and scripts loaded from elsewhere defeat them. Only the first 100,000 characters of each item are analysed (reported when cut). Written from the documented event formats and tested on synthetic logs, not on a corpus of real ones.</p>
            </>
          )}
        </>
      )}
    </div>
  );
}

function ItemDetail({ x, offset, onClose }: { x: PsAnalysis; offset: number | null; onClose: () => void }) {
  const i = x.item;
  const placed = i.timeMs ?? transcriptTimeMs(i.timeText, offset);
  const rows: [string, ReactNode][] = [
    ['Source', PS_SOURCE_LABEL[i.source]],
    ['From', <span key="f" className="mono break-all">{escapeControls(i.file)} · {i.ref}</span>],
    ['Time', <span key="t" className="mono">{psTimeText(i)}{i.timeMs === undefined && placed !== undefined ? ` → ${new Date(placed).toISOString().slice(0, 19)}Z with the chosen offset` : ''}</span>],
    ['User', <span key="u" className="mono">{escapeControls(i.user ?? '—')}</span>],
    ['Computer', escapeControls(i.computer ?? '—')],
    ...(i.hostApp ? ([['Host application', <span key="h" className="mono break-all">{escapeControls(i.hostApp)}</span>]] as [string, ReactNode][]) : []),
    ...(i.engineVersion ? ([['Engine version', i.engineVersion]] as [string, ReactNode][]) : []),
    ...(i.path ? ([['Script path', <span key="p" className="mono break-all">{escapeControls(i.path)}</span>]] as [string, ReactNode][]) : []),
    ...(i.scriptBlockId ? ([['Script block ID', <span key="b" className="mono">{escapeControls(i.scriptBlockId)}</span>]] as [string, ReactNode][]) : []),
    ...(i.parts ? ([['Parts', `${i.parts.have} of ${i.parts.total}`]] as [string, ReactNode][]) : []),
    ...(i.level !== undefined ? ([['Event level', String(i.level)]] as [string, ReactNode][]) : []),
  ];
  return (
    <div className="mt-3 rounded-lg border border-line p-3 text-[13px]">
      <div className="mb-2 flex items-center justify-between"><span className="font-semibold">Item details</span><button className="btn btn-sm" onClick={onClose}>Close</button></div>
      <KV rows={rows} />
      <pre className="mono mt-3 max-h-72 overflow-auto rounded bg-bg2 p-2 text-xs whitespace-pre-wrap break-all">{escapeControls(i.text.slice(0, SHOW_CHARS))}</pre>
      {i.text.length > SHOW_CHARS && <div className="mt-1 text-xs text-muted">Showing the first {num(SHOW_CHARS)} of {num(i.text.length)} characters; the CSV export has up to 32,000.</div>}
      {x.truncated && <div className="mt-1 text-xs text-muted">Only the first 100,000 characters were analysed by the rules.</div>}
      <DecodedBlocks blocks={x.decoded} undecoded={x.undecoded} />
      <div className="mt-3"><FindingsDetail findings={x.findings} /></div>
    </div>
  );
}
