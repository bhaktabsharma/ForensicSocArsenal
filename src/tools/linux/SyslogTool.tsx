import { useMemo } from 'react';
import { ActionBar, Notice, Panel } from '../../components/ui';
import { loadLog, topN, topPatterns, type LoadedLog } from '../../engine/logs/load';
import { useAnalysis } from '../../hooks/useAnalysis';
import type { ToolDef } from '../../registry/types';
import { RunStatus } from '../kit';
import { ActivityChart, EventExplorer, LogSummary, num, TopTable, useLogInput, useTimeInputs, withRollovers } from './shared';

type View = 'syslog' | 'journal' | 'timeline';

interface Result {
  log: LoadedLog;
  name: string;
  evidenceId?: string;
}

const COPY: Record<View, { intro: string; label: string; placeholder: string; fileHint: string; run: string; kind: string }> = {
  syslog: {
    intro: 'Parses syslog text (/var/log/syslog, messages, auth.log, kern.log, rsyslog with RFC 3164, RFC 5424 or ISO 8601 timestamps). Every line that cannot be parsed is counted and listed, not dropped.',
    label: 'Syslog text',
    placeholder: 'Dec  1 09:00:01 web01 sshd[812]: Failed password for root from 203.0.113.5 port 52113 ssh2',
    fileHint: 'A plain-text or .gz log file. Large files are streamed, not loaded whole.',
    run: 'Analyze log',
    kind: 'syslog',
  },
  journal: {
    intro: 'Reads journalctl output: -o export (binary-safe, exact UTC microsecond timestamps), -o json (one object per line) or -o short-iso text. Binary *.journal files are not read; export them with journalctl on the source system first.',
    label: 'journalctl output',
    placeholder: 'Paste journalctl -o short-iso, or -o json lines…',
    fileHint: 'journalctl export (-o export), JSON lines (-o json) or short-iso text. Export files up to 256 MiB are read in memory.',
    run: 'Analyze journal',
    kind: 'journal',
  },
  timeline: {
    intro: 'Turns the events of one log into timeline entries. Each entry keeps the original timestamp text, the zone basis and the source line; events whose time cannot be resolved are not added (nothing is guessed).',
    label: 'Log text',
    placeholder: 'Paste syslog / auth.log lines or journalctl output…',
    fileHint: 'A syslog-style log, journalctl output, or .gz text log. One file per run.',
    run: 'Load events',
    kind: 'log timeline',
  },
};

export default function SyslogTool({ tool }: { tool: ToolDef }) {
  const view = ((tool.params?.view as View | undefined) ?? 'syslog') as View;
  const c = COPY[view];
  const inp = useLogInput({ label: c.label, placeholder: c.placeholder, fileHint: c.fileHint, rows: 10 });
  const time = useTimeInputs();
  const a = useAnalysis<Result>();

  const run = () =>
    a.run(async (ctx) => {
      const s = inp.source();
      const log = await loadLog(s.src, { signal: ctx.signal, onProgress: ctx.progress });
      return { log, name: s.name, evidenceId: s.evidenceId };
    }, { input: inp.mode === 'file' ? 'file' : `${inp.text.length.toLocaleString()} characters` });

  const r = a.result;
  const assume = useMemo(() => withRollovers(time.base, r?.log ?? null), [time.base, r]);
  const log = r?.log ?? null;

  const units = useMemo(() => {
    if (!log || view !== 'journal') return [];
    const m = new Map<string, number>();
    for (const e of log.events) {
      const u = e.fields?._SYSTEMD_UNIT || e.fields?._COMM || '(none)';
      m.set(u, (m.get(u) ?? 0) + 1);
    }
    return topN(m, 15);
  }, [log, view]);

  return (
    <div className="space-y-4">
      <Notice tone="warn" title="Counts describe the file, they do not judge it">
        {c.intro} Runs entirely in your browser; nothing is uploaded. Log lines are attacker-influenced text: they are shown as plain text and never interpreted.
      </Notice>
      <Panel title="Input">
        <div className="space-y-3">
          {inp.ui}
          <ActionBar onRun={() => void run()} runLabel={c.run} running={a.running} disabled={!inp.ready} onCancel={a.cancel} onReset={() => { a.reset(); inp.clear(); }} />
          <RunStatus a={a} />
        </div>
      </Panel>
      {time.ui}
      {r && log && (
        <>
          <LogSummary log={log} assume={assume} />
          {log.eventCount === 0 ? (
            <Notice tone="danger" title="No events could be parsed">
              None of the {num(log.lines)} lines starts with a timestamp this tool recognises (classic syslog, RFC 3164/5424, ISO 8601, epoch seconds, journal). Check the lines listed above; other formats are not supported by this tool.
            </Notice>
          ) : (
            <>
              <ActivityChart log={log} />
              {view !== 'timeline' && (
                <div className="grid gap-4 lg:grid-cols-2">
                  <TopTable title="Processes" head={['Process', 'Events']} rows={topN(log.stats.byTag, 15)} />
                  {view === 'journal' ? <TopTable title={`Systemd units${log.capped ? ` (first ${num(log.events.length)} events)` : ''}`} head={['Unit', 'Events']} rows={units} /> : <TopTable title="Hosts" head={['Host', 'Events']} rows={topN(log.stats.byHost, 15)} />}
                </div>
              )}
              {view !== 'timeline' && log.stats.bySeverity.size > 0 && <TopTable title="Severity (only lines that state one)" head={['Severity', 'Events']} rows={topN(log.stats.bySeverity, 8)} />}
              {view !== 'timeline' && <Patterns log={log} />}
              <EventExplorer
                log={log}
                assume={assume}
                name={r.name}
                evidenceId={r.evidenceId}
                kindLabel={c.kind}
                defaultSort={view === 'timeline' ? 'time' : 'file'}
                title={view === 'timeline' ? 'Timeline candidates' : 'Events'}
              />
            </>
          )}
        </>
      )}
    </div>
  );
}

function Patterns({ log }: { log: LoadedLog }) {
  const rows = useMemo(() => topPatterns(log.stats, 20), [log]);
  return (
    <Panel title="Most frequent message patterns">
      <p className="mb-2 text-xs text-muted">Numbers, hex strings and IPv4 addresses are replaced by placeholders so repeated messages group together. A rare pattern can matter more than a frequent one.</p>
      <div className="overflow-auto">
        <table className="w-full min-w-[640px] text-[13px]">
          <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3 text-right">Count</th><th className="pr-3">Pattern</th><th>First seen at line</th></tr></thead>
          <tbody>
            {rows.map((p) => (
              <tr key={p.pattern} className="border-t border-line/50 align-top">
                <td className="py-1 pr-3 text-right tabular-nums">{num(p.count)}</td>
                <td className="mono break-all pr-3" title={p.sample}>{p.pattern.slice(0, 220)}</td>
                <td className="mono">{p.line}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {log.stats.patternOverflow > 0 && <p className="mt-2 text-xs text-muted">{num(log.stats.patternOverflow)} events belong to patterns beyond the 20,000 distinct patterns that are tracked.</p>}
    </Panel>
  );
}
