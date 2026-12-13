import { useMemo, useState, type ReactNode } from 'react';
import { Download, Save } from 'lucide-react';
import { ActionBar, Badge, KV, Notice, Panel, SeverityBadge, Stat, Tabs } from '../../components/ui';
import { VirtualTable, type Column } from '../../components/VirtualTable';
import { extractIocs } from '../../engine/ioc';
import { MAX_COMMAND_CHARS, RULE_INFO, type CommandFinding, type Severity } from '../../engine/linux/commandRules';
import { analyzeUnit, parseUnit, UNIT_RULES, type UnitDirective, type UnitScope } from '../../engine/linux/systemd';
import { ipInfo } from '../../engine/logs/ip';
import { readLines, type ReadLinesResult } from '../../engine/logs/lines';
import { useAnalysis } from '../../hooks/useAnalysis';
import { downloadCsv, fileStamp } from '../../lib/export';
import type { ToolDef } from '../../registry/types';
import { saveIocs, type SaveIoc } from '../email/shared';
import { RunStatus, Segmented } from '../kit';
import { FindingsDetail, maxSeverity, RuleCatalogue, RulesPanel, SeverityStats, sevRank, type CatalogueRule } from './commandViews';
import { num, useLogInput } from './shared';

const MAX_UNIT_LINES = 20_000;

interface Result {
  lines: string[];
  read: ReadLinesResult;
  name: string;
}

type TabId = 'summary' | 'commands' | 'directives' | 'findings' | 'rules';

const oneLine = (s: string) => s.replace(/\s+/g, ' ');
const dash = (v: string | null | undefined) => (v === null || v === undefined || v === '' ? '—' : v);
const list = (v: string[]): ReactNode => (v.length === 0 ? '—' : <div className="space-y-0.5">{v.map((x, i) => <div key={i} className="mono break-all">{x}</div>)}</div>);

export default function SystemdTool({ tool }: { tool: ToolDef }) {
  void tool;
  const inp = useLogInput({
    label: 'Unit file',
    placeholder: '[Unit]\nDescription=Example\n\n[Service]\nExecStart=/tmp/.x/run\nRestart=always\n\n[Install]\nWantedBy=multi-user.target',
    fileHint: 'One .service, .timer, .socket or .path file, or a drop-in such as override.conf, from /etc/systemd/system, /usr/lib/systemd/system or ~/.config/systemd/user.',
    rows: 14,
  });
  const a = useAnalysis<Result>();
  const [scope, setScope] = useState<UnitScope>('system');
  const [tab, setTab] = useState<TabId>('summary');
  const [sel, setSel] = useState<number | null>(null);
  const [rule, setRule] = useState('');

  const run = () =>
    a.run(async (ctx) => {
      const s = inp.source();
      const lines: string[] = [];
      const read = await readLines(s.src, (l) => void lines.push(l), { signal: ctx.signal, maxLines: MAX_UNIT_LINES, maxLineChars: 16_384, maxBytes: 16 * 1024 * 1024, onProgress: (d, t) => ctx.progress(d, t) });
      setTab('summary');
      setSel(null);
      setRule('');
      return { lines, read, name: s.name };
    }, { input: inp.mode === 'file' ? 'file' : `${inp.text.length.toLocaleString()} characters` });

  const r = a.result;
  // Re-analysed when the scope changes: "runs as root" is a statement about system units only.
  const an = useMemo(() => (r ? analyzeUnit(parseUnit(r.lines), scope) : null), [r, scope]);
  const parse = an?.parse ?? null;
  const sum = an?.summary ?? null;

  const lineFindings = (line: number): CommandFinding[] => an?.findings.get(line) ?? [];
  const selectedDirective = parse && sel !== null ? parse.directives.find((d) => d.line === sel) ?? null : null;
  const shown = useMemo(() => (parse && an ? (rule ? parse.directives.filter((d) => (an.findings.get(d.line) ?? []).some((f) => f.rule === rule)) : parse.directives) : []), [parse, an, rule]);

  const dirColumns: Column<UnitDirective>[] = [
    { key: 'line', header: 'Line', width: '64px', render: (d) => <span className="mono">{d.line}</span> },
    { key: 'section', header: 'Section', width: '110px', render: (d) => <span className="mono">{d.section || '—'}</span> },
    { key: 'key', header: 'Setting', width: '200px', render: (d) => <span className="mono">{d.key}</span> },
    {
      key: 'sev', header: 'Rules', width: '110px',
      render: (d) => {
        const f = an?.findings.get(d.line);
        const m = maxSeverity(f);
        return m ? <span className="inline-flex items-center gap-1"><SeverityBadge severity={m} /><span className="text-xs text-muted">{f!.length}</span></span> : <span className="text-muted">—</span>;
      },
    },
    { key: 'val', header: 'Value', width: 'minmax(360px, 1fr)', render: (d) => <span className="mono" title={d.value.slice(0, 500)}>{oneLine(d.value) || '(empty)'}</span> },
  ];

  const exportFindings = () => {
    if (!an) return;
    const out: unknown[][] = [];
    for (const [line, fs] of [...an.findings.entries()].sort((x, y) => x[0] - y[0])) {
      for (const f of fs) out.push([line, f.severity, f.rule, f.title, f.match, (r?.lines[line - 1] ?? '').slice(0, 2000)]);
    }
    downloadCsv(['line', 'severity', 'rule', 'title', 'matched_text', 'source_line'], out, `unit-findings-${fileStamp()}.csv`);
  };

  const iocCandidates = useMemo(() => {
    if (!an || !r) return [] as SaveIoc[];
    const seen = new Map<string, SaveIoc>();
    for (const ex of an.parse.execs) {
      const strong = (an.findings.get(ex.line) ?? []).filter((x) => sevRank(x.severity) >= sevRank('medium'));
      if (strong.length === 0) continue;
      for (const m of extractIocs(ex.command.slice(0, MAX_COMMAND_CHARS), { types: ['ipv4', 'url', 'domain'], refang: false })) {
        if (m.type === 'ipv4' && !ipInfo(m.value)?.scope.isPublic) continue;
        const id = `${m.type}|${m.key}`;
        if (seen.has(id)) continue;
        seen.set(id, { type: m.type, value: m.value, confidence: 'low', notes: `Seen in ${ex.key} on line ${ex.line} of unit file ${r.name}, in a command that matched: ${strong.map((x) => x.rule).join(', ')}. The file shows what would run; the host may be legitimate.` });
        if (seen.size >= 500) return [...seen.values()];
      }
    }
    return [...seen.values()];
  }, [an, r]);

  const catalogue: CatalogueRule[] = [
    ...UNIT_RULES,
    ...RULE_INFO.filter((x) => x.contexts.includes('systemd')).map((x) => ({ id: x.id, category: x.category, severity: x.severity, title: x.title, why: x.why, benign: x.benign })),
  ];

  return (
    <div className="space-y-4">
      <Notice tone="warn" title="One file is not the effective configuration">
        systemd merges the main unit file with drop-ins (override.conf and *.d/ directories), may mask or template it, and a timer or socket starts a different unit than the file you open. This tool reads only the text you give it and does not resolve any of that, so run `systemctl cat &lt;unit&gt;` on a live system for the merged result. systemd does not interpret shell syntax (pipes, &amp;&amp;, redirects) in Exec lines unless the program is a shell started with -c. A unit file shows what would run, not what did. Matches are heuristic leads with an innocent explanation next to each; no match never means safe. Runs entirely in your browser; nothing is executed.
      </Notice>

      <Panel title="Input">
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-3 text-[13px]">
            <span className="text-muted">Unit scope</span>
            <Segmented label="Unit scope" value={scope} onChange={setScope} options={[{ id: 'system', label: 'System unit (runs as root unless User= is set)' }, { id: 'user', label: 'User unit (~/.config/systemd/user)' }]} />
            <span className="text-xs text-muted">Changing this re-reads the loaded file.</span>
          </div>
          {inp.ui}
          <ActionBar onRun={() => void run()} runLabel="Analyze unit file" running={a.running} disabled={!inp.ready} onCancel={a.cancel} onReset={() => { a.reset(); inp.clear(); }} />
          <RunStatus a={a} />
        </div>
      </Panel>

      {r && an && parse && sum && (
        <>
          {r.read.stoppedEarly && <Notice tone="warn" title="Only part of the file was read">The reader stops after {num(MAX_UNIT_LINES)} lines or 16 MiB; the rest was not analysed. A real unit file is far smaller than that.</Notice>}
          {(r.read.truncatedLines > 0 || r.read.replacementChars > 0) && (
            <Notice tone="warn" title="Some text was altered while reading">
              {r.read.truncatedLines > 0 ? `${num(r.read.truncatedLines)} line${r.read.truncatedLines === 1 ? ' was' : 's were'} longer than 16,384 characters and cut. ` : ''}
              {r.read.replacementChars > 0 ? `${num(r.read.replacementChars)} byte sequence${r.read.replacementChars === 1 ? ' was' : 's were'} not valid UTF-8 and shown as �.` : ''}
            </Notice>
          )}
          {parse.directives.length === 0 && parse.sections.length === 0 && <Notice tone="accent" title="No unit settings found">The text has no [Section] headers or Setting=value lines, so it does not look like a unit file.</Notice>}
          {parse.resets > 0 && <Notice tone="accent" title="Empty ExecStart= (reset)">{num(parse.resets)} empty Exec line{parse.resets === 1 ? '' : 's'}. In a drop-in, an empty ExecStart= clears the command from the main unit file before the next ExecStart= sets a new one. That is how an override replaces a command, and what it replaced is not in this file.</Notice>}
          {an.truncated > 0 && <Notice tone="warn" title="Very long commands">{num(an.truncated)} Exec line{an.truncated === 1 ? ' is' : 's are'} longer than {num(MAX_COMMAND_CHARS)} characters; only the first {num(MAX_COMMAND_CHARS)} were checked.</Notice>}
          {parse.invalid.length > 0 && (
            <Panel title={`Lines that are not valid unit syntax (${parse.invalid.length})`}>
              <p className="mb-2 text-xs text-muted">systemd logs a warning and skips lines like these. A pasted shell command or a stray character is the usual reason.</p>
              <table className="w-full text-[13px]">
                <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Line</th><th className="pr-3">Why</th><th>Text as written</th></tr></thead>
                <tbody>
                  {parse.invalid.slice(0, 200).map((x) => <tr key={x.line} className="border-t border-line/50 align-top"><td className="mono py-1.5 pr-3">{x.line}</td><td className="pr-3">{x.reason}</td><td className="mono text-xs break-all whitespace-pre-wrap">{x.text}</td></tr>)}
                </tbody>
              </table>
              {parse.invalid.length > 200 && <div className="mt-2 text-xs text-muted">{num(parse.invalid.length - 200)} more not shown.</div>}
            </Panel>
          )}

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
            <Stat label="Unit type" value={<span className="text-lg capitalize">{parse.kind}</span>} sub={`${num(parse.lines)} lines`} />
            <Stat label="Runs as" value={<span className="text-sm">{sum.runsAs.split(' (')[0]}</span>} sub={scope === 'user' ? 'user unit' : sum.user ? 'User= in this file' : 'no User= in this file'} />
            <Stat label="Exec commands" value={num(parse.execs.length)} />
            <Stat label="Settings" value={num(parse.directives.length)} sub={`${num(parse.sections.length)} sections`} />
            <Stat label="Flagged lines" value={num(an.flagged)} sub="low severity and above" tone={an.flagged > 0 ? 'warn' : undefined} />
          </div>
          <SeverityStats by={an.bySeverity} />

          <Tabs
            value={tab}
            onChange={setTab}
            tabs={[
              { id: 'summary', label: 'Summary' },
              { id: 'commands', label: `Commands (${num(parse.execs.length)})` },
              { id: 'directives', label: `All settings (${num(parse.directives.length)})` },
              { id: 'findings', label: `Findings (${an.rules.length})` },
              { id: 'rules', label: 'Rules' },
            ]}
          />

          {tab === 'summary' && (
            <Panel title="What the file says">
              <KV
                rows={[
                  ['Description', dash(sum.description)],
                  ['Type of unit', parse.kind],
                  ['Runs as', sum.runsAs],
                  ['Group', dash(sum.group)],
                  ['Service type (Type=)', dash(sum.type)],
                  ['Restart / RestartSec', `${dash(sum.restart)} / ${dash(sum.restartSec)}`],
                  ['Started by (WantedBy / RequiredBy)', list(sum.wantedBy)],
                  ...(parse.kind === 'timer'
                    ? ([
                        ['Calendar schedule (OnCalendar=, shown as written)', list(sum.timer.calendar)],
                        ['After boot or activation', list(sum.timer.afterBoot)],
                        ['Repeat interval', list(sum.timer.interval)],
                        ['Persistent (runs missed jobs after downtime)', dash(sum.timer.persistent)],
                        ['Unit it starts (Unit=)', sum.timer.unit ?? 'same name as the timer (not resolved here)'],
                      ] as [string, ReactNode][])
                    : []),
                  ...(parse.kind === 'socket'
                    ? ([
                        ['Listens on', list(sum.listen)],
                        ['Accept=', dash(sum.accept)],
                      ] as [string, ReactNode][])
                    : []),
                  ['Environment=', list(sum.environment)],
                  ['EnvironmentFile=', list(sum.environmentFiles)],
                ]}
              />
              {parse.kind === 'timer' && <p className="mt-3 text-xs text-muted">OnCalendar expressions are shown as written and not expanded into run times; only the clearest every-minute forms are recognised as frequent. The service that the timer starts is a different file.</p>}
            </Panel>
          )}

          {tab === 'commands' && (
            <Panel title={`Exec commands (${num(parse.execs.length)})`}>
              {parse.execs.length === 0 ? <div className="text-[13px] text-muted">No ExecStart, ExecStartPre, ExecStop… lines in this file.</div> : (
                <div className="space-y-3">
                  {parse.execs.map((ex, i) => {
                    const f = lineFindings(ex.line);
                    return (
                      <div key={`${ex.line}-${i}`} className="rounded-lg border border-line p-3 text-[13px]">
                        <div className="mb-1 flex flex-wrap items-center gap-2">
                          <span className="mono font-medium">{ex.key}</span>
                          <span className="text-xs text-muted">line {ex.line}</span>
                          {ex.prefix && <Badge>prefix {ex.prefix}</Badge>}
                          {f.length > 0 ? <SeverityBadge severity={maxSeverity(f)!} /> : <span className="text-xs text-muted">no rule matched</span>}
                          {ex.command.length > MAX_COMMAND_CHARS && <Badge tone="warn">only first {num(MAX_COMMAND_CHARS)} characters checked</Badge>}
                        </div>
                        <pre className="mono mb-2 max-h-40 overflow-auto rounded bg-bg2 p-2 text-xs whitespace-pre-wrap break-all">{ex.command.length > 20000 ? `${ex.command.slice(0, 20000)}\n… (${num(ex.command.length - 20000)} more characters not shown)` : ex.command || '(empty)'}</pre>
                        <FindingsDetail findings={f} />
                      </div>
                    );
                  })}
                </div>
              )}
            </Panel>
          )}

          {tab === 'directives' && (
            <Panel title={`All settings (${num(shown.length)}${shown.length !== parse.directives.length ? ` of ${num(parse.directives.length)}` : ''})`} actions={<button className="btn btn-sm" disabled={shown.length === 0} onClick={() => downloadCsv(['line', 'section', 'setting', 'value', 'rules'], shown.map((d) => [d.line, d.section, d.key, d.value, lineFindings(d.line).map((x) => x.rule).join(' ')]), `unit-settings-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
              <div className="space-y-3">
                {rule && <div className="flex items-center gap-2 text-[13px]"><span className="text-muted">Showing only lines that matched</span><span className="mono">{rule}</span><button className="btn btn-sm" onClick={() => { setRule(''); setSel(null); }}>Clear</button></div>}
                <VirtualTable rows={shown} columns={dirColumns} getKey={(d) => `${d.line}-${d.key}`} onRowClick={(d) => setSel(d.line)} height={360} scrollX empty="No settings." />
                {selectedDirective && (
                  <div className="rounded-lg border border-line p-3 text-[13px]">
                    <div className="mb-2 flex items-center justify-between gap-2">
                      <span className="font-semibold">Line {sel}</span>
                      <button className="btn btn-sm" onClick={() => setSel(null)}>Close</button>
                    </div>
                    <div className="mb-1 text-xs text-muted">As written (continuation lines joined; evidence, otherwise unchanged)</div>
                    <pre className="mono mb-3 max-h-40 overflow-auto rounded bg-bg2 p-2 text-xs whitespace-pre-wrap break-all">{selectedDirective ? `${selectedDirective.key}=${selectedDirective.value}`.slice(0, 20000) : ''}</pre>
                    <FindingsDetail findings={sel !== null ? lineFindings(sel) : []} />
                  </div>
                )}
              </div>
            </Panel>
          )}

          {tab === 'findings' && (
            <>
              <RulesPanel rules={an.rules} itemLabel="Lines" onShow={(id) => { setRule(id); setSel(null); setTab('directives'); }} intro="Show lists the lines behind a rule on the All settings tab. Exec commands with their full explanations are on the Commands tab." />
              <div className="flex flex-wrap gap-2">
                <button className="btn btn-sm" disabled={an.findings.size === 0} onClick={exportFindings}><Download size={13} /> Findings CSV</button>
                <button className="btn btn-sm btn-primary" disabled={iocCandidates.length === 0} onClick={() => void saveIocs(iocCandidates, `Unit file: ${r.name}`)}>
                  <Save size={13} /> Save {num(iocCandidates.length)} indicator{iocCandidates.length === 1 ? '' : 's'} from medium-or-higher commands
                </button>
                <span className="self-center text-xs text-muted">Public IPv4 addresses, URLs and domains, saved with low confidence. Review before blocking. A unit file has no event times, so nothing is added to the timeline.</span>
              </div>
            </>
          )}

          {tab === 'rules' && <RuleCatalogue rules={catalogue} />}
        </>
      )}
    </div>
  );
}
