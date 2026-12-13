import { useMemo, useState } from 'react';
import { Download, Plus, Save, X } from 'lucide-react';
import { FileDropzone } from '../../components/FileDropzone';
import { ActionBar, Badge, Field, Notice, Panel, SeverityBadge, Stat, Tabs } from '../../components/ui';
import { VirtualTable, type Column } from '../../components/VirtualTable';
import { formatBytes } from '../../engine/bytes';
import { extractIocs } from '../../engine/ioc';
import { MAX_COMMAND_CHARS, severityRank, type Severity } from '../../engine/linux/commandRules';
import { ALL_PERSIST_RULES, analyzePersistence, detectKind, KIND_LABEL, KIND_ORDER, MAX_ITEMS, type Detected, type PersistItem, type PersistKind } from '../../engine/linux/persistence';
import { escapeControls } from '../../engine/linux/processParse';
import { ipInfo } from '../../engine/logs/ip';
import { readLines } from '../../engine/logs/lines';
import { useAnalysis } from '../../hooks/useAnalysis';
import { useLoadedFiles } from '../../hooks/useLoadedFiles';
import { downloadCsv, fileStamp } from '../../lib/export';
import type { ToolDef } from '../../registry/types';
import { saveIocs, type SaveIoc } from '../email/shared';
import { RunStatus } from '../kit';
import { useDebounced } from '../util/shared';
import { RuleCatalogue, SeverityStats } from './commandViews';
import { num } from './shared';

type TabId = 'overview' | 'entries' | 'findings' | 'rules';

const MAX_FILE_BYTES = 8 * 1024 * 1024;
const MAX_FILE_LINES = 200_000;

interface Source {
  key: string;
  name: string;
  size: number;
  /** A File, or pasted text. */
  src: Blob | string;
}

interface Loaded {
  key: string;
  name: string;
  size: number;
  lines: string[];
  detected: Detected;
  cut: boolean;
}

interface Result {
  loaded: Loaded[];
}

const KIND_OPTIONS = KIND_ORDER.filter((k) => k !== 'ignore');

export default function PersistenceTool({ tool }: { tool: ToolDef }) {
  void tool;
  const files = useLoadedFiles({ multiple: true });
  const [pasted, setPasted] = useState<{ key: string; name: string; text: string }[]>([]);
  const [pName, setPName] = useState('');
  const [pText, setPText] = useState('');
  const [override, setOverride] = useState<Record<string, PersistKind | 'auto'>>({});
  const a = useAnalysis<Result>();
  const [tab, setTab] = useState<TabId>('overview');
  const [text, setText] = useState('');
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  const [kindFilter, setKindFilter] = useState<'all' | PersistKind>('all');
  const [sevFilter, setSevFilter] = useState<'all' | Severity>('all');
  const [sel, setSel] = useState<PersistItem | null>(null);
  const q = useDebounced(text.trim().toLowerCase());

  const sources: Source[] = [
    ...files.files.map((f) => ({ key: f.id, name: f.file.name, size: f.file.size, src: f.file as Blob })),
    ...pasted.map((p) => ({ key: p.key, name: p.name, size: p.text.length, src: p.text })),
  ];

  const addPasted = () => {
    if (pText.trim() === '') return;
    const n = pasted.length + 1;
    setPasted([...pasted, { key: `paste-${Date.now()}-${n}`, name: pName.trim() || `pasted text ${n}`, text: pText }]);
    setPName('');
    setPText('');
  };

  const run = () =>
    a.run(async (ctx) => {
      const loaded: Loaded[] = [];
      let done = 0;
      for (const s of sources) {
        const lines: string[] = [];
        const read = await readLines(s.src, (l) => void lines.push(l), { signal: ctx.signal, maxLines: MAX_FILE_LINES, maxLineChars: 16_384, maxBytes: MAX_FILE_BYTES });
        loaded.push({ key: s.key, name: s.name, size: s.size, lines, detected: { kind: 'ignore', reason: '' }, cut: read.stoppedEarly !== null || read.truncatedLines > 0 });
        ctx.progress(++done, sources.length);
      }
      // Detect twice: the second pass knows the account names from any passwd file, which settles user versus system crontabs.
      for (const l of loaded) l.detected = detectKind(l.name, l.lines);
      const known = new Set<string>();
      for (const l of loaded) if (l.detected.kind === 'passwd') for (const ln of l.lines) { const n = ln.split(':')[0]; if (n && !n.startsWith('#')) known.add(n); }
      if (known.size > 0) for (const l of loaded) l.detected = detectKind(l.name, l.lines, { knownUsers: known });
      setTab('overview');
      setSel(null);
      return { loaded };
    }, { input: `${sources.length} file${sources.length === 1 ? '' : 's'}` });

  const r = a.result;
  const kindOf = (l: Loaded): PersistKind => {
    const o = override[l.key];
    return o && o !== 'auto' ? o : l.detected.kind;
  };
  const an = useMemo(() => (r ? analyzePersistence(r.loaded.map((l) => ({ name: l.name, lines: l.lines, kind: kindOf(l) }))) : null), [r, override]); // eslint-disable-line react-hooks/exhaustive-deps

  const items = useMemo(() => {
    if (!an) return [];
    return an.items.filter((i) => {
      if (flaggedOnly && (i.severity === null || i.severity === 'info')) return false;
      if (kindFilter !== 'all' && i.kind !== kindFilter) return false;
      if (sevFilter !== 'all' && i.severity !== sevFilter) return false;
      if (!q) return true;
      return `${i.fileName} ${i.summary} ${i.raw}`.toLowerCase().includes(q);
    });
  }, [an, flaggedOnly, kindFilter, sevFilter, q]);

  const findings = useMemo(() => {
    if (!an) return [];
    const out: { item: PersistItem; f: PersistItem['findings'][number] }[] = [];
    for (const item of an.items) for (const f of item.findings) if (sevFilter === 'all' || f.severity === sevFilter) out.push({ item, f });
    return out.sort((x, y) => severityRank(y.f.severity) - severityRank(x.f.severity) || x.item.fileName.localeCompare(y.item.fileName) || x.item.line - y.item.line);
  }, [an, sevFilter]);

  const iocs = useMemo<SaveIoc[]>(() => {
    if (!an) return [];
    const seen = new Map<string, SaveIoc>();
    for (const it of an.items) {
      if (it.severity === null || severityRank(it.severity) < severityRank('medium') || it.kind === 'shadow') continue;
      for (const m of extractIocs(it.raw.slice(0, MAX_COMMAND_CHARS), { types: ['ipv4', 'url', 'domain'], refang: false })) {
        if (m.type === 'ipv4' && !ipInfo(m.value)?.scope.isPublic) continue;
        const k = `${m.type}|${m.key}`;
        if (!seen.has(k)) seen.set(k, { type: m.type, value: m.value, confidence: 'low', notes: `In a flagged ${KIND_LABEL[it.kind]} entry (${it.fileName}, line ${it.line}).` });
      }
    }
    return [...seen.values()].slice(0, 500);
  }, [an]);

  const worstSev = (i: PersistItem) => (i.severity ? <SeverityBadge severity={i.severity} /> : <span className="text-muted">—</span>);
  const columns: Column<PersistItem>[] = [
    { key: 'sev', header: 'Flag', width: '82px', render: worstSev },
    { key: 'kind', header: 'Mechanism', width: '210px', render: (i) => KIND_LABEL[i.kind].replace(' (contents never shown)', '') },
    { key: 'file', header: 'File', width: '170px', render: (i) => <span className="mono">{escapeControls(i.fileName)}:{i.line}</span> },
    { key: 'sum', header: 'Entry', width: 'minmax(420px, 1fr)', render: (i) => <span className="mono">{escapeControls(i.summary)}</span> },
    { key: 'n', header: 'Rules', width: '70px', render: (i) => (i.findings.length ? num(i.findings.length) : '—') },
  ];

  const suppliedCount = an ? an.coverage.filter((c) => c.supplied).length : 0;
  const flaggedItems = an ? an.items.filter((i) => i.severity !== null && i.severity !== 'info').length : 0;

  return (
    <div className="space-y-4">
      <Notice tone="warn" title="This reads only the files you give it, so it can only speak for those">
        Persistence hides in many places. The Overview lists which mechanisms your files covered and which this tool never reads, so an empty result is not a clean bill of health. Nothing is executed or looked up. Findings are leads: administrators use cron, services, sudo rules and keys too, and each finding says when it is innocent. Password hashes in shadow-format files are never displayed or exported.
      </Notice>

      <Panel title="Files">
        <div className="space-y-3">
          <FileDropzone api={files} hint="Drop the collected configuration files: crontabs, systemd units, .bashrc and profile files, ld.so.preload, passwd, shadow, group, authorized_keys, sshd_config, sudoers, udev rules, .desktop files, PAM files, rc.local. Up to 200 files; each is read as text (first 8 MB)." />
          <details className="rounded-lg border border-line p-3">
            <summary className="cursor-pointer text-[13px] font-medium">Add pasted text as a file</summary>
            <div className="mt-3 space-y-3">
              <Field label="File name or path (helps the tool recognise the type)" hint="For example /etc/sudoers, /home/bob/.bashrc or /etc/cron.d/backup.">
                <input className="input mono" value={pName} onChange={(e) => setPName(e.target.value)} placeholder="/etc/sudoers" />
              </Field>
              <Field label="Contents">
                <textarea className="input mono" rows={6} value={pText} onChange={(e) => setPText(e.target.value)} spellCheck={false} />
              </Field>
              <button className="btn btn-sm" disabled={pText.trim() === ''} onClick={addPasted}><Plus size={13} /> Add to the list</button>
            </div>
          </details>

          {sources.length > 0 && (
            <div className="overflow-auto">
              <table className="w-full min-w-[640px] text-[13px]">
                <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">File</th><th className="pr-3">Size</th><th className="pr-3">Type</th><th /></tr></thead>
                <tbody>
                  {sources.map((s) => {
                    const l = r?.loaded.find((x) => x.key === s.key);
                    const auto = l ? `Auto: ${KIND_LABEL[l.detected.kind]}` : 'Auto-detect';
                    return (
                      <tr key={s.key} className="border-t border-line/50">
                        <td className="py-1.5 pr-3 mono break-all">{escapeControls(s.name)}</td>
                        <td className="pr-3 whitespace-nowrap">{typeof s.src === 'string' ? `${num(s.size)} chars` : formatBytes(s.size)}</td>
                        <td className="pr-3">
                          <select aria-label={`Type of ${s.name}`} className="input !w-auto !py-1" value={override[s.key] ?? 'auto'} onChange={(e) => setOverride({ ...override, [s.key]: e.target.value as PersistKind | 'auto' })}>
                            <option value="auto">{auto}</option>
                            {KIND_OPTIONS.map((k) => <option key={k} value={k}>{KIND_LABEL[k]}</option>)}
                            <option value="ignore">Do not analyse</option>
                          </select>
                        </td>
                        <td>{pasted.some((p) => p.key === s.key) && <button className="btn btn-sm" aria-label="Remove" onClick={() => setPasted(pasted.filter((p) => p.key !== s.key))}><X size={13} /></button>}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <p className="text-xs text-muted">Changing a type after the analysis re-runs it immediately. Detection reasons are shown on the Overview.</p>
          <ActionBar onRun={() => void run()} runLabel="Analyze files" running={a.running} disabled={sources.length === 0} onCancel={a.cancel} onReset={() => { a.reset(); files.clear(); setPasted([]); setOverride({}); }} />
          <RunStatus a={a} />
        </div>
      </Panel>

      {r && an && (
        <>
          {an.itemOverflow > 0 && <Notice tone="warn">{num(an.itemOverflow)} entries beyond the {num(MAX_ITEMS)} limit were not kept.</Notice>}
          {r.loaded.some((l) => l.cut) && <Notice tone="warn">Some files were cut at 8 MB, {num(MAX_FILE_LINES)} lines or 16,384 characters per line; the rest was not read.</Notice>}
          {r.loaded.some((l) => kindOf(l) === 'ignore' && l.detected.kind === 'ignore' && (override[l.key] ?? 'auto') === 'auto') && <Notice tone="accent" title="Some files were not recognised">{r.loaded.filter((l) => kindOf(l) === 'ignore').map((l) => l.name).join(', ')}: choose a type in the list above if you know what they are.</Notice>}

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
            <Stat label="Files" value={num(an.files.length)} sub={`${num(an.files.filter((f) => f.kind !== 'ignore').length)} analysed`} />
            <Stat label="Entries" value={num(an.items.length)} />
            <Stat label="Flagged entries" value={num(flaggedItems)} tone={an.bySeverity.high + an.bySeverity.critical > 0 ? 'danger' : flaggedItems ? 'warn' : undefined} />
            <Stat label="Findings" value={num(Object.values(an.bySeverity).reduce((x, y) => x + y, 0))} />
            <Stat label="Mechanisms covered" value={`${suppliedCount} of ${an.coverage.length}`} sub="of those this tool reads" tone={suppliedCount < an.coverage.length ? 'warn' : undefined} />
          </div>

          <Tabs value={tab} onChange={setTab} tabs={[
            { id: 'overview', label: 'Overview' },
            { id: 'entries', label: `Entries (${num(an.items.length)})` },
            { id: 'findings', label: `Findings (${num(findings.length)})` },
            { id: 'rules', label: 'Rules' },
          ]} />

          {tab === 'overview' && (
            <div className="space-y-4">
              <SeverityStats by={an.bySeverity} />
              <Panel title="Coverage">
                <p className="mb-3 text-xs text-muted">Which persistence mechanisms your files cover. A mechanism marked "not supplied" was not looked at, so nothing can be said about it.</p>
                <ul className="grid gap-2 sm:grid-cols-2">
                  {an.coverage.map((c) => (
                    <li key={c.id} className="flex items-start gap-2 text-[13px]">
                      <Badge tone={c.supplied ? 'ok' : 'warn'}>{c.supplied ? 'supplied' : 'not supplied'}</Badge>
                      <span><span className="font-medium">{c.label}</span>{c.files.length > 0 && <span className="mono block text-xs text-muted break-all">{c.files.map(escapeControls).join(', ')}</span>}</span>
                    </li>
                  ))}
                </ul>
                <div className="mt-4 border-t border-line/50 pt-3">
                  <div className="mb-1 text-[13px] font-medium">Never covered by this tool</div>
                  <ul className="list-disc space-y-0.5 pl-5 text-[13px] text-muted">{an.notCovered.map((n) => <li key={n}>{n}</li>)}</ul>
                </div>
              </Panel>
              <Panel title="Files and how each was read">
                <div className="overflow-auto">
                  <table className="w-full min-w-[720px] text-[13px]">
                    <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">File</th><th className="pr-3">Read as</th><th className="pr-3">Why</th><th className="pr-3">Entries</th><th>Flagged</th></tr></thead>
                    <tbody>
                      {an.files.map((f, i) => {
                        const l = r.loaded[i];
                        const overridden = (override[l.key] ?? 'auto') !== 'auto';
                        return (
                          <tr key={l.key} className="border-t border-line/50 align-top">
                            <td className="py-1.5 pr-3 mono break-all">{escapeControls(f.name)}</td>
                            <td className="pr-3">{KIND_LABEL[f.kind]}</td>
                            <td className="pr-3 text-muted">{overridden ? 'chosen by you' : l.detected.reason}{f.notes.map((n, k) => <div key={k}>{n}</div>)}</td>
                            <td className="pr-3">{num(f.items)}</td>
                            <td>{num(f.flagged)}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </Panel>
            </div>
          )}

          {tab === 'entries' && (
            <>
              <div className="flex flex-wrap items-center gap-3 text-[13px]">
                <label className="flex items-center gap-1.5">Contains <input className="input !w-56" value={text} onChange={(e) => setText(e.target.value)} placeholder="file, entry or command" /></label>
                <label className="flex items-center gap-1.5">Mechanism <select aria-label="Mechanism" className="input !w-auto" value={kindFilter} onChange={(e) => setKindFilter(e.target.value as 'all' | PersistKind)}><option value="all">All</option>{[...new Set(an.items.map((i) => i.kind))].map((k) => <option key={k} value={k}>{KIND_LABEL[k]}</option>)}</select></label>
                <label className="flex items-center gap-1.5">Severity <select aria-label="Severity" className="input !w-auto" value={sevFilter} onChange={(e) => setSevFilter(e.target.value as 'all' | Severity)}><option value="all">All</option>{(['critical', 'high', 'medium', 'low', 'info'] as Severity[]).map((s) => <option key={s} value={s}>{s}</option>)}</select></label>
                <label className="flex items-center gap-1.5"><input type="checkbox" checked={flaggedOnly} onChange={(e) => setFlaggedOnly(e.target.checked)} /> Flagged only</label>
              </div>
              <Panel title={`Entries (${num(items.length)}${items.length !== an.items.length ? ` of ${num(an.items.length)}` : ''})`} actions={
                <>
                  <button className="btn btn-sm" disabled={items.length === 0} onClick={() => downloadCsv(['file', 'line', 'mechanism', 'severity', 'entry', 'rules'], items.map((i) => [i.fileName, i.line, KIND_LABEL[i.kind], i.severity ?? '', i.summary, i.findings.map((f) => f.rule).join(' ')]), `persistence-entries-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>
                  <button className="btn btn-sm btn-primary" disabled={iocs.length === 0} onClick={() => void saveIocs(iocs, 'Persistence files')}><Save size={13} /> Save {num(iocs.length)} indicator{iocs.length === 1 ? '' : 's'}</button>
                </>
              }>
                <VirtualTable rows={items} columns={columns} getKey={(i) => i.id} onRowClick={(i) => setSel(i)} height={420} scrollX empty="No entries match." />
                {sel && (
                  <div className="mt-3 rounded-lg border border-line p-3 text-[13px]">
                    <div className="mb-2 flex items-center justify-between"><span className="font-semibold">{KIND_LABEL[sel.kind]}: <span className="mono">{escapeControls(sel.fileName)}:{sel.line}</span></span><button className="btn btn-sm" onClick={() => setSel(null)}>Close</button></div>
                    <div className="mono mb-2 rounded bg-bg2 px-2 py-1 text-xs break-all">{escapeControls(sel.summary)}</div>
                    {sel.raw && <pre className="mono mb-2 max-h-40 overflow-auto rounded bg-bg2 p-2 text-xs whitespace-pre-wrap break-all">{escapeControls(sel.raw)}</pre>}
                    {sel.findings.length === 0 ? <div className="text-muted">No rule matched this entry. It is listed so you can see everything that persists.</div> : sel.findings.map((f, k) => (
                      <div key={k} className="mt-2 border-t border-line/50 pt-2"><div className="flex items-center gap-2"><SeverityBadge severity={f.severity} /><span className="font-medium">{f.title}</span><span className="mono text-xs text-muted">{f.rule}</span></div><div className="mt-1"><span className="text-muted">Why it matters: </span>{f.why}</div><div><span className="text-muted">Often innocent when: </span>{f.benign}</div></div>
                    ))}
                  </div>
                )}
              </Panel>
            </>
          )}

          {tab === 'findings' && (
            <Panel title={`Findings (${num(findings.length)})`} actions={<button className="btn btn-sm" disabled={findings.length === 0} onClick={() => downloadCsv(['severity', 'rule', 'title', 'file', 'line', 'match'], findings.map(({ item, f }) => [f.severity, f.rule, f.title, item.fileName, item.line, f.match]), `persistence-findings-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
              <div className="mb-3 space-y-2">
                <label className="flex items-center gap-1.5 text-[13px]">Severity <select aria-label="Severity" className="input !w-auto" value={sevFilter} onChange={(e) => setSevFilter(e.target.value as 'all' | Severity)}><option value="all">All</option>{(['critical', 'high', 'medium', 'low', 'info'] as Severity[]).map((s) => <option key={s} value={s}>{s}</option>)}</select></label>
              </div>
              {findings.length === 0 ? <div className="text-[13px] text-muted">No rule matched in the files supplied. See the coverage list on the Overview for what was not looked at.</div> : (
                <ul className="space-y-2">
                  {findings.slice(0, 300).map(({ item, f }, i) => (
                    <li key={`${item.id}-${f.rule}-${i}`} className="rounded-lg border border-line p-2.5 text-[13px]">
                      <div className="flex flex-wrap items-center gap-2"><SeverityBadge severity={f.severity} /><span className="font-medium">{f.title}</span><span className="mono text-xs text-muted">{f.rule}</span><span className="ml-auto mono text-xs text-muted">{escapeControls(item.fileName)}:{item.line}</span></div>
                      <div className="mono mt-1.5 rounded bg-bg2 px-2 py-1 text-xs break-all">{escapeControls(f.match)}</div>
                      <div className="mt-1.5"><span className="text-muted">Why it matters: </span>{f.why}</div>
                      <div className="mt-0.5"><span className="text-muted">Often innocent when: </span>{f.benign}</div>
                    </li>
                  ))}
                </ul>
              )}
              {findings.length > 300 && <div className="mt-2 text-xs text-muted">{num(findings.length - 300)} more are in the CSV export.</div>}
            </Panel>
          )}

          {tab === 'rules' && (
            <>
              <RuleCatalogue rules={ALL_PERSIST_RULES} title="Persistence rules (including the cron and systemd rules and the shared command-line rules applied to every command)" />
              <p className="text-xs text-muted">The built-in lists are fixed and short: shell programs that can escape from sudo, common PAM modules, standard sftp programs, and the privileged group names. They are not read from your system, so an unfamiliar-but-legitimate entry can be reported (see "Often innocent when"). Compare with the package database (dpkg -V, rpm -V) and the distribution\'s defaults.</p>
            </>
          )}
        </>
      )}
    </div>
  );
}
