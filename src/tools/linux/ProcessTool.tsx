import { useMemo, useState } from 'react';
import { Download, Save } from 'lucide-react';
import { ActionBar, Badge, KV, Notice, Panel, SeverityBadge, Stat, Tabs } from '../../components/ui';
import { VirtualTable, type Column } from '../../components/VirtualTable';
import { extractIocs } from '../../engine/ioc';
import { MAX_COMMAND_CHARS, severityRank, type Severity } from '../../engine/linux/commandRules';
import { analyzeProcesses, commandLine, PROC_RULES, type ProcAnalysis } from '../../engine/linux/process';
import { escapeControls, KIND_LABEL, MAX_PROCESSES, parseProcessText, type ProcParse, type ProcRecord, type SocketRecord } from '../../engine/linux/processParse';
import { ipInfo } from '../../engine/logs/ip';
import { readLines } from '../../engine/logs/lines';
import { useAnalysis } from '../../hooks/useAnalysis';
import { downloadCsv, fileStamp } from '../../lib/export';
import type { ToolDef } from '../../registry/types';
import { saveIocs, type SaveIoc } from '../email/shared';
import { RunStatus } from '../kit';
import { useDebounced } from '../util/shared';
import { RuleCatalogue, SeverityStats } from './commandViews';
import { num, TopTable, useLogInput } from './shared';

type TabId = 'processes' | 'sockets' | 'findings' | 'inputs' | 'rules';
const MAX_LINES = 1_000_000;

interface Result {
  parse: ProcParse;
  an: ProcAnalysis;
  name: string;
  read: { lines: number; bytes: number; stoppedEarly: string | null; truncatedLines: number };
}

/** Depth-first order from PPID links, so children sit under their parents. Cycles and missing parents are tolerated. */
function treeOrder(list: ProcRecord[]): { p: ProcRecord; depth: number }[] {
  const byPid = new Map(list.filter((p) => !p.unattributed).map((p) => [p.pid, p]));
  const kids = new Map<number, ProcRecord[]>();
  const roots: ProcRecord[] = [];
  for (const p of list) {
    const parent = p.ppid !== null && p.ppid !== p.pid ? byPid.get(p.ppid) : undefined;
    if (parent && !p.unattributed) kids.set(parent.pid, [...(kids.get(parent.pid) ?? []), p]);
    else roots.push(p);
  }
  const out: { p: ProcRecord; depth: number }[] = [];
  const seen = new Set<ProcRecord>();
  const walk = (p: ProcRecord, depth: number) => {
    if (seen.has(p)) return;
    seen.add(p);
    out.push({ p, depth: Math.min(depth, 40) });
    for (const k of kids.get(p.pid) ?? []) walk(k, depth + 1);
  };
  const stack = [...roots];
  for (const r of stack) walk(r, 0);
  for (const p of list) if (!seen.has(p)) walk(p, 0); // members of a PPID cycle
  return out;
}

export default function ProcessTool({ tool }: { tool: ToolDef }) {
  void tool;
  const inp = useLogInput({
    label: 'Process and socket output',
    placeholder: 'USER  PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND\nroot    1  0.0  0.1 …  ?  Ss  Nov30  0:03 /sbin/init',
    fileHint: 'Output of ps aux / ps -ef / ps -eo …, /proc/<pid>/status, cmdline, environ, ls -l /proc/*/exe, /proc/net/tcp, ss -tulpn or netstat -tulpn. Several can be in one file.',
    rows: 10,
  });
  const a = useAnalysis<Result>();
  const [tab, setTab] = useState<TabId>('processes');
  const [text, setText] = useState('');
  const [flagged, setFlagged] = useState(false);
  const [tree, setTree] = useState(true);
  const [sel, setSel] = useState<ProcRecord | null>(null);
  const [sevFilter, setSevFilter] = useState<'all' | Severity>('all');
  const q = useDebounced(text.trim().toLowerCase());

  const run = () =>
    a.run(async (ctx) => {
      const s = inp.source();
      const lines: string[] = [];
      const read = await readLines(s.src, (l) => void lines.push(l), { signal: ctx.signal, maxLines: MAX_LINES, maxLineChars: 65_536, maxBytes: 64 * 1024 * 1024, onProgress: (d, t) => ctx.progress(d, t) });
      const parse = parseProcessText(lines);
      setTab('processes');
      setSel(null);
      return { parse, an: analyzeProcesses(parse), name: s.name, read: { lines: read.lines, bytes: read.bytes, stoppedEarly: read.stoppedEarly, truncatedLines: read.truncatedLines } };
    }, { input: inp.mode === 'file' ? 'file' : `${inp.text.length.toLocaleString()} characters` });

  const r = a.result;
  const P = r?.parse ?? null;
  const worst = (pid: number): Severity | null => {
    let w: Severity | null = null;
    for (const f of r?.an.findings ?? []) if (f.pid === pid && (w === null || severityRank(f.severity) > severityRank(w))) w = f.severity;
    return w;
  };
  const worstMap = useMemo(() => {
    const m = new Map<number, Severity>();
    for (const f of r?.an.findings ?? []) if (f.pid !== null) {
      const cur = m.get(f.pid);
      if (!cur || severityRank(f.severity) > severityRank(cur)) m.set(f.pid, f.severity);
    }
    return m;
  }, [r]);
  void worst;

  const rows = useMemo(() => {
    if (!P) return [];
    const base = tree ? treeOrder(P.processes) : P.processes.map((p) => ({ p, depth: 0 }));
    return base.filter(({ p }) => {
      if (flagged && !(r?.an.flaggedPids.has(p.pid))) return false;
      if (!q) return true;
      return `${p.pid} ${p.user ?? ''} ${commandLine(p)} ${p.exe ?? ''} ${p.status?.name ?? ''}`.toLowerCase().includes(q);
    });
  }, [P, tree, flagged, q, r]);

  const sockets = useMemo(() => {
    if (!P) return [];
    return q ? P.sockets.filter((s) => `${s.proto} ${s.state} ${s.localAddr}:${s.localPortText} ${s.remoteAddr}:${s.remotePortText} ${s.owners.map((o) => `${o.name} ${o.pid}`).join(' ')}`.toLowerCase().includes(q)) : P.sockets;
  }, [P, q]);

  const findings = useMemo(() => (r?.an.findings ?? []).filter((f) => sevFilter === 'all' || f.severity === sevFilter), [r, sevFilter]);

  const iocs = useMemo<SaveIoc[]>(() => {
    if (!P || !r) return [];
    const seen = new Map<string, SaveIoc>();
    for (const s of P.sockets) {
      if (s.state !== 'ESTABLISHED' && s.state !== 'SYN_SENT') continue;
      const info = ipInfo(s.remoteAddr);
      if (!info?.scope.isPublic) continue;
      const k = `ip|${info.ip}`;
      if (!seen.has(k)) seen.set(k, { type: info.version === 4 ? 'ipv4' : 'ipv6', value: info.ip, confidence: 'low', notes: `Remote end of a ${s.state} ${s.proto} connection (${s.owners.map((o) => o.name).join(', ') || 'owner unknown'}) in ${r.name}. A snapshot connection is not evidence of wrongdoing by itself.` });
    }
    const flagged = new Set(r.an.findings.filter((f) => severityRank(f.severity) >= severityRank('medium') && f.pid !== null).map((f) => f.pid));
    for (const p of P.processes) {
      if (!flagged.has(p.pid)) continue;
      for (const m of extractIocs(commandLine(p).slice(0, MAX_COMMAND_CHARS), { types: ['ipv4', 'url', 'domain'], refang: false })) {
        if (m.type === 'ipv4' && !ipInfo(m.value)?.scope.isPublic) continue;
        const k = `${m.type}|${m.key}`;
        if (!seen.has(k)) seen.set(k, { type: m.type, value: m.value, confidence: 'low', notes: `On the command line of flagged process ${p.pid} in ${r.name}.` });
      }
    }
    return [...seen.values()].slice(0, 500);
  }, [P, r]);

  const sevCell = (p: ProcRecord) => { const s = worstMap.get(p.pid); return s ? <SeverityBadge severity={s} /> : <span className="text-muted">—</span>; };
  const columns: Column<{ p: ProcRecord; depth: number }>[] = [
    { key: 'sev', header: 'Flag', width: '82px', render: ({ p }) => sevCell(p) },
    { key: 'pid', header: 'PID', width: '70px', render: ({ p }) => <span className="mono">{p.unattributed ? '?' : p.pid}</span> },
    { key: 'ppid', header: 'PPID', width: '70px', render: ({ p }) => <span className="mono text-muted">{p.ppid ?? '—'}</span> },
    { key: 'user', header: 'User', width: '100px', render: ({ p }) => p.user ?? (p.euid !== null ? `uid ${p.euid}` : '—') },
    { key: 'cmd', header: 'Command', width: 'minmax(420px, 1fr)', render: ({ p, depth }) => <span className="mono" style={{ paddingLeft: depth * 14 }}>{depth > 0 && <span className="text-muted">└ </span>}{escapeControls(commandLine(p) || p.status?.name || p.exe || '(no command)')}</span> },
    { key: 'exe', header: 'Executable', width: '200px', render: ({ p }) => <span className="mono">{p.exe ? escapeControls(p.exe) : '—'}{p.exeDeleted ? ' (deleted)' : ''}</span> },
  ];
  const sockCols: Column<SocketRecord>[] = [
    { key: 'src', header: 'From', width: '78px', render: (s) => KIND_LABEL[s.source === 'proc-net' ? 'proc-net' : s.source].split(' ')[0] },
    { key: 'proto', header: 'Proto', width: '64px', render: (s) => s.proto || '—' },
    { key: 'state', header: 'State', width: '110px', render: (s) => s.state || '—' },
    { key: 'local', header: 'Local', width: '200px', render: (s) => <span className="mono">{s.localAddr}:{s.localPortText}</span> },
    { key: 'remote', header: 'Remote', width: '220px', render: (s) => <span className="mono">{s.remoteAddr}:{s.remotePortText}</span> },
    { key: 'own', header: 'Owner', width: 'minmax(200px, 1fr)', render: (s) => s.owners.length ? s.owners.map((o) => `${o.name}${o.pid !== null ? `[${o.pid}]` : ''}`).join(', ') : s.uid !== null ? `uid ${s.uid}` : '—' },
  ];

  return (
    <div className="space-y-4">
      <Notice tone="warn" title="A process listing is a snapshot from a system that may be compromised">
        The output was produced by tools on the host itself: a rootkit can hide processes or sockets, the collecting binaries may have been replaced, and PIDs are reused. This tool only reads text you give it; nothing is executed, fetched or looked up. Findings are heuristics with an innocent explanation, and rules only fire when the data they need (PPID, exe, sockets with owners) was collected.
      </Notice>

      <Panel title="Input">
        <div className="space-y-3">
          {inp.ui}
          <ActionBar onRun={() => void run()} runLabel="Parse and analyze" running={a.running} disabled={!inp.ready} onCancel={a.cancel} onReset={() => { a.reset(); inp.clear(); }} />
          <RunStatus a={a} />
        </div>
      </Panel>

      {P && r && (
        <>
          {P.processes.length === 0 && P.sockets.length === 0 && <Notice tone="warn" title="Nothing recognised">No ps header, /proc content or socket table was found in {num(r.read.lines)} lines. Each artefact needs its header line (for example the "USER PID … COMMAND" line of ps, or a "==&gt; /proc/123/status &lt;==" marker line).</Notice>}
          {r.read.stoppedEarly !== null && <Notice tone="warn">Reading stopped at the line or size limit; the rest of the input was not read.</Notice>}
          {r.read.truncatedLines > 0 && <Notice tone="warn">{num(r.read.truncatedLines)} very long lines were cut at 65,536 characters.</Notice>}
          {P.psTruncationHint && <Notice tone="warn" title="Commands may be cut short">{P.psTruncationHint}</Notice>}
          {P.processOverflow > 0 && <Notice tone="warn">{num(P.processOverflow)} processes beyond the {num(MAX_PROCESSES)} limit were counted but not kept.</Notice>}
          {P.socketOverflow > 0 && <Notice tone="warn">{num(P.socketOverflow)} sockets beyond the limit were counted but not kept.</Notice>}
          {P.conflicts.length > 0 && <Notice tone="warn" title="Sources disagree">{P.conflicts.slice(0, 5).map((c) => `PID ${c.pid}: ${c.what} is ${c.a} but ${c.b}`).join('; ')}{P.conflicts.length > 5 ? ` (and ${P.conflicts.length - 5} more)` : ''}. Collected at different times, or one was altered.</Notice>}
          {P.duplicateCount > 0 && <Notice tone="accent">{num(P.duplicateCount)} rows repeated a PID that was already listed and were not merged (a second snapshot, or threads).</Notice>}
          {r.an.truncatedCommands > 0 && <Notice tone="warn">{num(r.an.truncatedCommands)} command lines were longer than {num(MAX_COMMAND_CHARS)} characters; only the first part was checked by the command rules.</Notice>}

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
            <Stat label="Processes" value={num(P.processes.length)} sub={`${num(r.read.lines)} lines read`} />
            <Stat label="Sockets" value={num(P.sockets.length)} />
            <Stat label="Findings" value={num(r.an.findings.length)} tone={r.an.bySeverity.high + r.an.bySeverity.critical > 0 ? 'danger' : r.an.findings.length ? 'warn' : undefined} />
            <Stat label="Flagged processes" value={num(r.an.flaggedPids.size)} />
            <Stat label="Not understood" value={num(P.unparsedCount)} tone={P.unparsedCount ? 'warn' : undefined} sub={`${num(P.skippedCount)} deliberately skipped`} />
            <Stat label="Artefacts" value={num(P.blocks.length)} sub={`${new Set(P.blocks.map((b) => b.label)).size} kind(s)`} />
          </div>

          <Tabs value={tab} onChange={setTab} tabs={[
            { id: 'processes', label: `Processes (${num(P.processes.length)})` },
            { id: 'sockets', label: `Sockets (${num(P.sockets.length)})` },
            { id: 'findings', label: `Findings (${num(r.an.findings.length)})` },
            { id: 'inputs', label: 'What was read' },
            { id: 'rules', label: 'Rules' },
          ]} />

          {(tab === 'processes' || tab === 'sockets') && (
            <div className="flex flex-wrap items-center gap-3 text-[13px]">
              <label className="flex items-center gap-1.5">Contains <input className="input !w-64" value={text} onChange={(e) => setText(e.target.value)} placeholder="text in PID, user, command, name" /></label>
              {tab === 'processes' && <label className="flex items-center gap-1.5"><input type="checkbox" checked={flagged} onChange={(e) => setFlagged(e.target.checked)} /> Flagged only</label>}
              {tab === 'processes' && <label className="flex items-center gap-1.5"><input type="checkbox" checked={tree} onChange={(e) => setTree(e.target.checked)} /> Tree by PPID</label>}
            </div>
          )}

          {tab === 'processes' && (
            <Panel title={`Processes (${num(rows.length)}${rows.length !== P.processes.length ? ` of ${num(P.processes.length)}` : ''})`} actions={
              <button className="btn btn-sm" disabled={rows.length === 0} onClick={() => downloadCsv(['pid', 'ppid', 'user', 'command', 'exe', 'exe_deleted', 'severity', 'rules'], rows.map(({ p }) => [p.pid, p.ppid ?? '', p.user ?? '', commandLine(p), p.exe ?? '', p.exeDeleted ? 'yes' : '', worstMap.get(p.pid) ?? '', r.an.findings.filter((f) => f.pid === p.pid).map((f) => f.rule).join(' ')]), `processes-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>
            }>
              {!P.psHasPpid && P.processes.length > 0 && <p className="mb-2 text-xs text-muted">This input has no PPID column, so the tree and the parent rules are not available (ps -ef or ps axjf include it).</p>}
              <VirtualTable rows={rows} columns={columns} getKey={(x, i) => `${x.p.pid}-${i}`} onRowClick={(x) => setSel(x.p)} height={420} scrollX empty="No processes match." />
              {sel && <ProcessDetail p={sel} an={r.an} onClose={() => setSel(null)} />}
            </Panel>
          )}

          {tab === 'sockets' && (
            <Panel title={`Sockets (${num(sockets.length)})`} actions={
              <>
                <button className="btn btn-sm" disabled={sockets.length === 0} onClick={() => downloadCsv(['source', 'proto', 'state', 'local', 'remote', 'uid', 'inode', 'owners'], sockets.map((s) => [s.source, s.proto, s.state, `${s.localAddr}:${s.localPortText}`, `${s.remoteAddr}:${s.remotePortText}`, s.uid ?? '', s.inode ?? '', s.owners.map((o) => `${o.name}[${o.pid ?? ''}]`).join(' ')]), `sockets-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>
                <button className="btn btn-sm btn-primary" disabled={iocs.length === 0} onClick={() => void saveIocs(iocs, `Process listing: ${r.name}`)}><Save size={13} /> Save {num(iocs.length)} indicator{iocs.length === 1 ? '' : 's'}</button>
              </>
            }>
              {P.fdSockets.length > 0 && <p className="mb-2 text-xs text-muted">{num(P.fdSockets.length)} socket file descriptors were listed with inode numbers; /proc/net rows are matched to them by inode only when both are present.</p>}
              <VirtualTable rows={sockets} columns={sockCols} getKey={(s) => s.n} height={420} scrollX empty="No sockets in the input." />
              <p className="mt-2 text-xs text-muted">Remote public addresses of established connections and addresses on flagged command lines are saved with low confidence. A connection in a snapshot is not evidence by itself.</p>
            </Panel>
          )}

          {tab === 'findings' && (
            <Panel title={`Findings (${num(findings.length)})`} actions={<button className="btn btn-sm" disabled={findings.length === 0} onClick={() => downloadCsv(['severity', 'rule', 'title', 'pid', 'match'], findings.map((f) => [f.severity, f.rule, f.title, f.pid ?? '', f.match]), `process-findings-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
              <div className="mb-3 space-y-2">
                <SeverityStats by={r.an.bySeverity} />
                <label className="flex items-center gap-1.5 text-[13px]">Severity <select aria-label="Severity" className="input !w-auto" value={sevFilter} onChange={(e) => setSevFilter(e.target.value as 'all' | Severity)}><option value="all">All</option>{(['critical', 'high', 'medium', 'low', 'info'] as Severity[]).map((s) => <option key={s} value={s}>{s}</option>)}</select></label>
              </div>
              {findings.length === 0 ? <div className="text-[13px] text-muted">No rule matched. That does not mean the host is clean: hidden processes are not listed, and only the fixed rules on the Rules tab were applied.</div> : (
                <ul className="space-y-2">
                  {findings.slice(0, 300).map((f, i) => (
                    <li key={`${f.rule}-${f.pid}-${i}`} className="rounded-lg border border-line p-2.5 text-[13px]">
                      <div className="flex flex-wrap items-center gap-2"><SeverityBadge severity={f.severity} /><span className="font-medium">{f.title}</span><span className="mono text-xs text-muted">{f.rule}</span>{f.pid !== null && <button className="btn btn-sm ml-auto" onClick={() => { setSel(P.processes.find((p) => p.pid === f.pid) ?? null); setTab('processes'); }}>PID {f.pid}</button>}</div>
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

          {tab === 'inputs' && (
            <div className="grid gap-4 lg:grid-cols-2">
              <TopTable title="Artefacts found" head={['Kind', 'Rows']} rows={Object.entries(P.blocks.reduce<Record<string, number>>((m, b) => ({ ...m, [b.label]: (m[b.label] ?? 0) + b.rows }), {}))} />
              <TopTable title="Deliberately skipped" head={['Reason', 'Lines']} rows={P.skipped.map((s) => [s.reason, s.count])} />
              {P.unparsed.length > 0 && (
                <Panel title={`First ${P.unparsed.length} of ${num(P.unparsedCount)} lines not understood`}>
                  <ul className="space-y-1 text-[13px]">{P.unparsed.map((u) => <li key={u.line}><span className="mono text-muted">line {u.line}</span> <Badge>{u.reason}</Badge> <span className="mono break-all">{escapeControls(u.text)}</span></li>)}</ul>
                </Panel>
              )}
            </div>
          )}

          {tab === 'rules' && <RuleCatalogue rules={PROC_RULES} title="Process rules (plus the shared command-line rules, applied to each command line)" />}
        </>
      )}
    </div>
  );
}

function ProcessDetail({ p, an, onClose }: { p: ProcRecord; an: ProcAnalysis; onClose: () => void }) {
  const st = p.status;
  const socks = an.socketsByPid.get(p.pid) ?? [];
  return (
    <div className="mt-3 rounded-lg border border-line p-3 text-[13px]">
      <div className="mb-2 flex items-center justify-between"><span className="font-semibold">PID {p.unattributed ? '(unknown)' : p.pid}</span><button className="btn btn-sm" onClick={onClose}>Close</button></div>
      <KV rows={[
        ['Command', <span className="mono break-all">{escapeControls(commandLine(p) || '—')}</span>],
        ['Arguments', p.argv ? <span className="mono break-all">{p.argv.map((x) => JSON.stringify(escapeControls(x))).join(' ')}</span> : p.cmdlineJoined !== null ? 'Joined text only: argument boundaries unknown' : '—'],
        ['Executable / cwd', <span className="mono break-all">{p.exe ?? '—'}{p.exeDeleted ? ' (deleted)' : ''} / {p.cwd ?? '—'}</span>],
        ['User / effective uid', `${p.user ?? '—'} / ${p.euid ?? '—'}`],
        ['Parent', p.ppid === null ? '—' : `${p.ppid} (from ${p.parentFrom === 'forest' ? 'the ps tree drawing' : 'PPID'})`],
        ...(p.ps ? [['ps fields', `CPU ${p.ps.cpu ?? '—'}%, MEM ${p.ps.mem ?? '—'}%, RSS ${p.ps.rss ?? '—'}, TTY ${p.ps.tty ?? '—'}, STAT ${p.ps.stat ?? '—'}, start ${p.ps.start ?? '—'} (as printed, no zone)`] as [string, string]] : []),
        ...(st ? [
          ['Status', `${st.name ?? '—'}, state ${st.state ?? '—'}, threads ${st.threads ?? '—'}, TracerPid ${st.tracerPid ?? '—'}, NoNewPrivs ${st.noNewPrivs ?? '—'}, Seccomp ${st.seccomp ?? '—'}`] as [string, string],
          ['Effective capabilities', st.capEff ? (st.capEff.full ? 'All known capabilities (an unrestricted root process)' : st.capEff.names.join(', ') || 'none') : '—'] as [string, string],
        ] : []),
        ...(socks.length ? [['Sockets', <span className="mono break-all">{socks.map((s) => `${s.proto} ${s.state} ${s.localAddr}:${s.localPortText} → ${s.remoteAddr}:${s.remotePortText}`).join(' | ')}</span>] as [string, React.ReactNode]] : []),
      ]} />
      {p.env && (
        <details className="mt-2"><summary className="cursor-pointer text-muted">Environment ({p.env.length}{p.envTruncated ? ', cut' : ''}{p.envApprox ? ', split on spaces (approximate)' : ''})</summary>
          <p className="mt-1 text-xs text-muted">Values of names that look like secrets are hidden.</p>
          <ul className="mono mt-1 max-h-56 overflow-auto text-xs">{p.env.map((e, i) => <li key={i} className="break-all">{escapeControls(e.name)}={e.secretLike ? '••• hidden' : escapeControls(e.value)}</li>)}</ul>
        </details>
      )}
      <details className="mt-2"><summary className="cursor-pointer text-muted">Source lines ({p.sources.length})</summary>
        {p.sources.map((s, i) => <div key={i} className="mt-1"><span className="text-xs text-muted">{KIND_LABEL[s.kind]}, line {s.line}{s.endLine !== s.line ? `-${s.endLine}` : ''}</span><pre className="mono max-h-40 overflow-auto rounded bg-bg2 p-2 text-xs whitespace-pre-wrap break-all">{escapeControls(s.raw)}</pre></div>)}
      </details>
    </div>
  );
}
