import { useMemo, useState } from 'react';
import { Download, Save } from 'lucide-react';
import { ActionBar, Badge, Field, KV, Notice, Panel, SeverityBadge, Stat, Tabs } from '../../components/ui';
import { VirtualTable, type Column } from '../../components/VirtualTable';
import { addTimelineEvents } from '../../db/repo';
import { formatBytes } from '../../engine/bytes';
import { DEFAULT_NET_CONFIG, detect, loadNetlog, NET_RULES, SENSITIVE_PORTS, type Counter, type NetConfig, type NetLoad, type NetRec } from '../../engine/linux/netlog';
import { describeFlow } from '../../engine/linux/netlogParse';
import { histogram } from '../../engine/logs/histogram';
import { resolveTime } from '../../engine/logs/syslog';
import { useAnalysis } from '../../hooks/useAnalysis';
import { downloadCsv, fileStamp } from '../../lib/export';
import { errorMessage } from '../../lib/format';
import { notify } from '../../lib/notify';
import { getPrefs } from '../../lib/prefs';
import type { ToolDef } from '../../registry/types';
import { saveIocs, type SaveIoc } from '../email/shared';
import { RunStatus } from '../kit';
import { useDebounced } from '../util/shared';
import { RuleCatalogue } from './commandViews';
import { fmtResolved, num, TIMELINE_CAP, TopTable, useLogInput, useTimeInputs } from './shared';

type TabId = 'overview' | 'sources' | 'ports' | 'findings' | 'events' | 'rules';

const NUM_FIELDS: { key: keyof NetConfig; label: string; hint: string }[] = [
  { key: 'windowMin', label: 'Window (minutes)', hint: 'Used by the scan, sweep, SYN and ICMP rules.' },
  { key: 'scanPorts', label: 'Ports to one host', hint: 'Different destination ports from one source to one host.' },
  { key: 'sweepHosts', label: 'Hosts for one port', hint: 'Different destination hosts for one port from one source.' },
  { key: 'synVolume', label: 'SYN-only packets', hint: 'From one source inside the window.' },
  { key: 'sensitiveHits', label: 'Sensitive-port blocks', hint: 'Blocked inbound packets to the fixed sensitive-service list.' },
  { key: 'icmpVolume', label: 'ICMP packets', hint: 'From one source inside the window.' },
  { key: 'periodicMin', label: 'Packets before regularity', hint: 'To one destination and port; gaps must be 10 s to 1 h.' },
  { key: 'egressMin', label: 'Blocked outbound packets', hint: 'To one public destination.' },
];

const rows = (c: Counter, n = 15): [string, number][] => c.top(n);

export default function NetLogTool({ tool }: { tool: ToolDef }) {
  void tool;
  const inp = useLogInput({
    label: 'Firewall log',
    placeholder: 'Dec  1 09:00:00 host kernel: [UFW BLOCK] IN=eth0 OUT= MAC=… SRC=203.0.113.9 DST=198.51.100.10 LEN=44 … PROTO=TCP SPT=40000 DPT=22 WINDOW=1024 RES=0x00 SYN URGP=0',
    fileHint: '/var/log/ufw.log, kern.log, syslog or messages (plain or .gz), or `journalctl -k` text. One file per run.',
    rows: 10,
  });
  const time = useTimeInputs();
  const a = useAnalysis<{ load: NetLoad; name: string; evidenceId?: string }>();
  const [tab, setTab] = useState<TabId>('overview');
  const [cfgText, setCfgText] = useState<Record<keyof NetConfig, string>>(() => Object.fromEntries(Object.entries(DEFAULT_NET_CONFIG).map(([k, v]) => [k, String(v)])) as Record<keyof NetConfig, string>);
  const [text, setText] = useState('');
  const [action, setAction] = useState('');
  const [dir, setDir] = useState('');
  const [lineSet, setLineSet] = useState<{ title: string; lines: Set<number> } | null>(null);
  const q = useDebounced(text.trim().toLowerCase());

  const cfg = useMemo<NetConfig>(() => {
    const out = { ...DEFAULT_NET_CONFIG };
    for (const k of Object.keys(out) as (keyof NetConfig)[]) {
      const n = Number(cfgText[k]);
      if (Number.isFinite(n) && n >= 1 && n <= 1_000_000) out[k] = Math.floor(n);
    }
    return out;
  }, [cfgText]);
  const cfgInvalid = (k: keyof NetConfig) => cfgText[k].trim() !== '' && !(Number.isFinite(Number(cfgText[k])) && Number(cfgText[k]) >= 1 && Number(cfgText[k]) <= 1_000_000);

  const run = () =>
    a.run(async (ctx) => {
      const s = inp.source();
      const load = await loadNetlog(s.src, { signal: ctx.signal, onProgress: (d, t) => ctx.progress(d, t) });
      setTab('overview');
      setLineSet(null);
      setText('');
      return { load, name: s.name, evidenceId: s.evidenceId };
    }, { input: inp.mode === 'file' ? 'file' : `${inp.text.length.toLocaleString()} characters` });

  const r = a.result;
  const L = r?.load ?? null;
  const findings = useMemo(() => (L ? detect(L.collector, cfg) : []), [L, cfg]);
  const classic = !!L && L.recs.some((x) => x.ev.exactMs === null);
  const assume = useMemo(() => ({ ...time.base, totalRollovers: L?.rollovers ?? 0 }), [time.base, L]);

  const events = useMemo(() => {
    if (!L) return [];
    return L.recs.filter(({ ev, pkt }) => {
      if (lineSet && !lineSet.lines.has(ev.line)) return false;
      if (action && pkt.action !== action) return false;
      if (dir && pkt.direction !== dir) return false;
      return !q || ev.raw.toLowerCase().includes(q);
    });
  }, [L, q, action, dir, lineSet]);

  const sources = useMemo(() => (L ? [...L.collector.sources.values()].sort((x, y) => y.packets - x.packets).slice(0, 200) : []), [L]);
  const hist = useMemo(() => {
    if (!L) return null;
    const m = new Map<number, number>();
    for (const { ev } of L.recs) m.set(Math.floor(ev.t / 60_000), (m.get(Math.floor(ev.t / 60_000)) ?? 0) + 1);
    return histogram(m, 60);
  }, [L]);

  const iocs = useMemo<SaveIoc[]>(() => {
    if (!L || !r) return [];
    const seen = new Map<string, SaveIoc>();
    for (const f of findings) {
      for (const ip of f.sources) {
        const s = L.collector.sources.get(ip);
        if (!s?.isPublic || seen.has(ip)) continue;
        seen.set(ip, { type: s.family === 4 ? 'ipv4' : 'ipv6', value: ip, confidence: 'low', notes: `Matched "${f.title}" in firewall log ${r.name}. Source addresses of blocked inbound packets can be spoofed (UDP, SYN) or shared (NAT, proxy): this is a lead, not attribution.` });
      }
    }
    return [...seen.values()].slice(0, 500);
  }, [findings, L, r]);

  const columns: Column<NetRec>[] = [
    { key: 'line', header: 'Line', width: '64px', render: ({ ev }) => <span className="mono text-muted">{ev.line}</span> },
    { key: 'ts', header: 'Time as written', width: '150px', render: ({ ev }) => <span className="mono">{ev.tsText}{ev.zoneText ? ` ${ev.zoneText}` : ''}</span> },
    { key: 'utc', header: 'UTC (resolved)', width: '180px', render: ({ ev }) => <span className="mono">{fmtResolved(resolveTime(ev, assume))}</span> },
    { key: 'act', header: 'Action', width: '84px', render: ({ pkt }) => <Badge tone={pkt.action === 'block' ? 'danger' : pkt.action === 'allow' ? 'ok' : 'neutral'} title={pkt.label}>{pkt.action}</Badge> },
    { key: 'dir', header: 'Dir', width: '78px', render: ({ pkt }) => pkt.direction },
    { key: 'flow', header: 'Flow', width: 'minmax(360px, 1fr)', render: ({ pkt }) => <span className="mono">{describeFlow(pkt)}</span> },
    { key: 'if', header: 'In / out', width: '120px', render: ({ pkt }) => `${pkt.inIf || '—'} / ${pkt.outIf || '—'}` },
    { key: 'fl', header: 'Flags', width: '110px', render: ({ pkt }) => pkt.flags.join('+') },
  ];

  const [sel, setSel] = useState<NetRec | null>(null);

  const exportEvents = () =>
    downloadCsv(
      ['line', 'time_as_written', 'utc', 'time_basis', 'label', 'action', 'direction', 'proto', 'src', 'spt', 'dst', 'dpt', 'in_if', 'out_if', 'flags', 'len', 'ttl'],
      events.map(({ ev, pkt }) => {
        const t = resolveTime(ev, assume);
        return [ev.line, `${ev.tsText}${ev.zoneText ? ` ${ev.zoneText}` : ''}`, t.ms === null ? '' : new Date(t.ms).toISOString(), t.kind === 'assumed' ? `assumed (${t.zone})` : t.kind, pkt.label, pkt.action, pkt.direction, pkt.proto, pkt.src, pkt.spt ?? '', pkt.dst, pkt.dpt ?? '', pkt.inIf, pkt.outIf, pkt.flags.join('+'), pkt.len ?? '', pkt.ttl ?? ''];
      }),
      `firewall-events-${fileStamp()}.csv`,
    );

  const exportFindings = () =>
    downloadCsv(['severity', 'rule', 'title', 'subject', 'detail', 'packets', 'first_lines'], findings.map((f) => [f.severity, f.rule, f.title, f.subject, f.detail, f.count, f.lines.join(' ')]), `firewall-findings-${fileStamp()}.csv`);

  const addable = useMemo(() => events.filter((e) => resolveTime(e.ev, assume).ms !== null).length, [events, assume]);
  const toTimeline = async () => {
    if (!r) return;
    const out = [];
    for (const { ev, pkt } of [...events].sort((x, y) => x.ev.t - y.ev.t || x.ev.line - y.ev.line)) {
      const t = resolveTime(ev, assume);
      if (t.ms === null) continue;
      out.push({
        caseId: getPrefs().currentCaseId,
        timestamp: t.ms,
        originalTimestamp: `${ev.tsText}${ev.zoneText ? ` ${ev.zoneText}` : ''}`,
        timezone: t.zone,
        source: `Firewall log: ${r.name}`,
        category: 'network',
        summary: `${pkt.action.toUpperCase()} ${pkt.direction} ${describeFlow(pkt)}`.slice(0, 300),
        details: `Line ${ev.line}. ${t.kind === 'assumed' ? `Year and zone were supplied by the analyst (${t.zone}); the log line does not contain them. ` : ''}Raw: ${ev.raw.slice(0, 600)}`,
        evidenceId: r.evidenceId ?? null,
      });
      if (out.length >= TIMELINE_CAP) break;
    }
    try {
      const n = await addTimelineEvents(out);
      notify('success', 'Added to timeline', `${num(n)} event${n === 1 ? '' : 's'} recorded with the original timestamp text and the zone basis.`);
    } catch (e) {
      notify('error', 'Could not add events', errorMessage(e));
    }
  };

  const showLines = (title: string, lines: number[]) => {
    setLineSet({ title, lines: new Set(lines) });
    setText('');
    setAction('');
    setDir('');
    setSel(null);
    setTab('events');
  };

  const c = L?.collector;
  const blocked = c?.byAction.map.get('block') ?? 0;
  const allowed = c?.byAction.map.get('allow') ?? 0;
  const label = (ms: number) => new Date(ms).toISOString().slice(5, 16).replace('T', ' ');

  return (
    <div className="space-y-4">
      <Notice tone="warn" title="A firewall log shows what the firewall chose to write down">
        Rules only log if the administrator asked them to (the UFW log level, a LOG rule), so an empty or quiet log never means there was no traffic. Source addresses on blocked inbound packets are unauthenticated: UDP and SYN packets are easily spoofed, and NAT, proxies and Tor share addresses, so a source is a lead, not an attacker. Thresholds are configurable heuristics. Runs entirely in your browser; nothing is looked up or sent.
      </Notice>

      <Panel title="Input">
        <div className="space-y-3">
          {inp.ui}
          {time.ui}
          <details className="rounded-lg border border-line p-3 text-[13px]">
            <summary className="cursor-pointer font-medium">Detection thresholds</summary>
            <p className="mt-2 mb-3 text-xs text-muted">Changing a value re-runs the detections on the loaded log. Defaults are common starting points, not standards; a busy network needs higher values.</p>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {NUM_FIELDS.map((f) => (
                <Field key={f.key} label={f.label} hint={cfgInvalid(f.key) ? 'Enter a whole number from 1 to 1,000,000 (the default is used meanwhile).' : f.hint}>
                  <input className="input" inputMode="numeric" value={cfgText[f.key]} aria-invalid={cfgInvalid(f.key)} onChange={(e) => setCfgText((s) => ({ ...s, [f.key]: e.target.value }))} />
                </Field>
              ))}
            </div>
          </details>
          <ActionBar onRun={() => void run()} runLabel="Analyze firewall log" running={a.running} disabled={!inp.ready} onCancel={a.cancel} onReset={() => { a.reset(); inp.clear(); }} />
          <RunStatus a={a} />
        </div>
      </Panel>

      {L && c && r && (
        <>
          {c.packets === 0 && <Notice tone="warn" title="No firewall lines found">{num(L.read.lines)} lines were read, but none had the netfilter fields (IN=, OUT=, SRC=, DST=). Check that the log is the firewall log, and that the prefix/logging is enabled on the host.</Notice>}
          {L.read.stoppedEarly && <Notice tone="warn" title="Reading stopped early">The line or size limit was reached; the rest of the file was not read, so every count is a lower bound.</Notice>}
          {L.read.truncatedLines > 0 && <Notice tone="warn">{num(L.read.truncatedLines)} very long lines were cut at 65,536 characters.</Notice>}
          {L.read.replacementChars > 0 && <Notice tone="warn">{num(L.read.replacementChars)} bytes were not valid UTF-8 and were shown as �.</Notice>}
          {L.repeatedLines > 0 && <Notice tone="warn" title="Counts are lower bounds">The log says "last message repeated N times" on {num(L.repeatedLines)} lines; those repeated lines were never written, so the real packet counts are higher.</Notice>}
          {c.sourcesOverflow > 0 && <Notice tone="warn">{num(c.sourcesOverflow)} packets came from sources beyond the 20,000-address limit and are counted in the totals but not per source.</Notice>}
          {L.capped && <Notice tone="warn" title="The events table shows only the first packets">{num(c.packets)} firewall lines were parsed; the first {num(L.maxRetained)} are kept for the table, CSV and timeline. Counters, sources and detections cover all of them (up to 20,000 packets per source).</Notice>}
          {classic && !time.base.year && <Notice tone="accent" title="Times are shown as written">These lines have no year and zone, so no UTC time exists for them. Enter a year and zone above to resolve them; derived times are marked * as assumed. Detection windows use the differences between lines and are not affected.</Notice>}

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
            <Stat label="Firewall lines" value={num(c.packets)} sub={`${num(L.read.lines)} lines, ${formatBytes(L.read.bytes)}`} />
            <Stat label="Blocked" value={num(blocked)} />
            <Stat label="Allowed" value={num(allowed)} sub="only if allow rules log" />
            <Stat label="Sources" value={num(c.sources.size)} sub={`${num([...c.sources.values()].filter((s) => s.isPublic).length)} public`} />
            <Stat label="Findings" value={num(findings.length)} tone={findings.some((f) => f.severity === 'high' || f.severity === 'critical') ? 'danger' : findings.length ? 'warn' : undefined} />
            <Stat label="Not usable" value={num(L.unparsedCount)} tone={L.unparsedCount > 0 ? 'warn' : undefined} sub={`${num(L.otherLines)} other log lines`} />
          </div>

          <Tabs
            value={tab}
            onChange={setTab}
            tabs={[
              { id: 'overview', label: 'Overview' },
              { id: 'sources', label: `Sources (${num(c.sources.size)})` },
              { id: 'ports', label: 'Ports and protocols' },
              { id: 'findings', label: `Findings (${findings.length})` },
              { id: 'events', label: `Events (${num(L.recs.length)})` },
              { id: 'rules', label: 'Rules' },
            ]}
          />

          {tab === 'overview' && (
            <div className="space-y-4">
              {hist && (
                <Panel title={`Activity (${hist.binMinutes >= 60 ? `${hist.binMinutes / 60} h` : `${hist.binMinutes} min`} per bar, ${num(hist.total)} packets)`}>
                  <div role="img" aria-label={`Firewall lines over time, busiest bar ${num(hist.max)}`} className="flex h-24 items-end gap-px">
                    {hist.bins.map((b) => <div key={b.startMinute} className="min-w-px flex-1 rounded-t-sm bg-accent" style={{ height: `${b.count === 0 ? 0 : Math.max(2, (b.count / hist.max) * 100)}%` }} title={`${label(b.startMinute * 60_000)}: ${num(b.count)}`} />)}
                  </div>
                  <p className="mt-2 text-xs text-muted">{classic ? 'Axis shows the time as written with a placeholder year; only distances matter. ' : 'Axis shows UTC. '}Covers the retained packets (up to {num(L.maxRetained)}).</p>
                </Panel>
              )}
              <Panel title="What was read">
                <KV rows={[
                  ['First / last firewall line', <span className="mono">{L.first ? `${L.first.tsText}${L.first.zoneText ? ` ${L.first.zoneText}` : ''}` : '—'} → {L.last ? `${L.last.tsText}${L.last.zoneText ? ` ${L.last.zoneText}` : ''}` : '—'}</span>],
                  ['First line resolved (UTC)', <span className="mono">{L.first ? fmtResolved(resolveTime(L.first, assume)) : '—'}</span>],
                  ['Rule prefixes', rows(c.byLabel, 6).map(([k, n]) => `${k} ×${num(n)}`).join(', ') || '—'],
                  ['Direction', rows(c.byDirection).map(([k, n]) => `${k} ${num(n)}`).join(', ') || '—'],
                  ['TCP flag sets', rows(c.byFlags, 6).map(([k, n]) => `${k} ${num(n)}`).join(', ') || '—'],
                ]} />
              </Panel>
              {L.unparsed.length > 0 && (
                <details className="text-[13px]">
                  <summary className="cursor-pointer text-muted">First {L.unparsed.length} of {num(L.unparsedCount)} lines that could not be used</summary>
                  <ul className="mt-2 space-y-1">{L.unparsed.map((u) => <li key={u.line}><span className="mono text-muted">line {u.line}</span> <Badge>{u.reason}</Badge> <span className="mono break-all">{u.text}</span></li>)}</ul>
                </details>
              )}
            </div>
          )}

          {tab === 'sources' && (
            <Panel title={`Top sources by packets (${num(sources.length)} of ${num(c.sources.size)})`} actions={<button className="btn btn-sm" onClick={() => downloadCsv(['source', 'scope', 'packets', 'blocked', 'allowed', 'distinct_ports', 'distinct_hosts', 'first_seen_as_written_line'], sources.map((s) => [s.ip, s.scope, s.packets, s.blocked, s.allowed, s.dports.size, s.dhosts.size, s.firstLine]), `firewall-sources-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
              <div className="overflow-auto">
                <table className="w-full min-w-[760px] text-[13px]">
                  <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Source</th><th className="pr-3">Scope</th><th className="pr-3 text-right">Packets</th><th className="pr-3 text-right">Blocked</th><th className="pr-3 text-right">Allowed</th><th className="pr-3 text-right">Ports</th><th className="pr-3 text-right">Hosts</th><th /></tr></thead>
                  <tbody>
                    {sources.map((s) => (
                      <tr key={s.ip} className="border-t border-line/50">
                        <td className="mono py-1.5 pr-3 break-all">{s.ip}</td>
                        <td className="pr-3">{s.scope}</td>
                        <td className="pr-3 text-right tabular-nums">{num(s.packets)}</td>
                        <td className="pr-3 text-right tabular-nums">{num(s.blocked)}</td>
                        <td className="pr-3 text-right tabular-nums">{num(s.allowed)}</td>
                        <td className="pr-3 text-right tabular-nums">{num(s.dports.size)}{s.dports.size >= 2000 ? '+' : ''}</td>
                        <td className="pr-3 text-right tabular-nums">{num(s.dhosts.size)}{s.dhosts.size >= 500 ? '+' : ''}</td>
                        <td><button className="btn btn-sm" onClick={() => showLines(`Source ${s.ip}`, s.lines)}>First lines</button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="mt-2 text-xs text-muted">Ports are capped at 2,000 and hosts at 500 per source (a "+" marks a capped value).</p>
            </Panel>
          )}

          {tab === 'ports' && (
            <div className="grid gap-4 lg:grid-cols-2">
              <TopTable title="Destination ports" head={['Protocol / port', 'Packets']} rows={rows(c.byDport, 20).map(([k, n]) => [`${k}${SENSITIVE_PORTS[Number(k.split('/')[1])] ? ` (${SENSITIVE_PORTS[Number(k.split('/')[1])]})` : ''}`, n])} />
              <TopTable title="Protocols" head={['Protocol', 'Packets']} rows={rows(c.byProto)} />
              <TopTable title="Inbound interfaces" head={['Interface', 'Packets']} rows={rows(c.byInIf)} />
              <TopTable title="ICMP types" head={['Type', 'Packets']} rows={rows(c.byIcmp)} />
            </div>
          )}

          {tab === 'findings' && (
            <Panel title={`Findings (${findings.length})`} actions={
              <>
                <button className="btn btn-sm" disabled={findings.length === 0} onClick={exportFindings}><Download size={13} /> CSV</button>
                <button className="btn btn-sm btn-primary" disabled={iocs.length === 0} onClick={() => void saveIocs(iocs, `Firewall log: ${r.name}`)}><Save size={13} /> Save {num(iocs.length)} public source{iocs.length === 1 ? '' : 's'}</button>
              </>
            }>
              {findings.length === 0 ? (
                <div className="text-[13px] text-muted">No rule matched at the current thresholds. That does not mean the traffic was harmless: only logged packets are visible, slow scans below the thresholds are not seen, and the rules are the fixed list on the Rules tab.</div>
              ) : (
                <ul className="space-y-2">
                  {findings.slice(0, 300).map((f, i) => (
                    <li key={`${f.rule}-${i}`} className="rounded-lg border border-line p-2.5 text-[13px]">
                      <div className="flex flex-wrap items-center gap-2"><SeverityBadge severity={f.severity} /><span className="font-medium">{f.title}</span><span className="mono text-xs text-muted">{f.rule}</span><span className="ml-auto text-xs text-muted">{num(f.count)} packet{f.count === 1 ? '' : 's'}</span></div>
                      <div className="mono mt-1.5 rounded bg-bg2 px-2 py-1 text-xs break-all">{f.subject}</div>
                      <div className="mt-1.5">{f.detail}</div>
                      <div className="mt-1.5"><span className="text-muted">Why it matters: </span>{f.why}</div>
                      <div className="mt-0.5"><span className="text-muted">Often innocent when: </span>{f.benign}</div>
                      {f.lines.length > 0 && <button className="btn btn-sm mt-2" onClick={() => showLines(`${f.title}: ${f.subject}`, f.lines)}>Show the first {f.lines.length} log lines</button>}
                    </li>
                  ))}
                </ul>
              )}
              {findings.length > 300 && <div className="mt-2 text-xs text-muted">{num(findings.length - 300)} more findings are in the CSV export.</div>}
              <p className="mt-3 text-xs text-muted">Public source addresses are saved with low confidence. Review before blocking: they can be spoofed or shared. A firewall log has times only for the packets it logged, so findings are not added to the timeline automatically (use the Events tab for that).</p>
            </Panel>
          )}

          {tab === 'events' && (
            <Panel
              title={`Events (${num(events.length)}${events.length !== L.recs.length ? ` of ${num(L.recs.length)}` : ''})`}
              actions={
                <>
                  <button className="btn btn-sm" disabled={events.length === 0} onClick={exportEvents}><Download size={13} /> CSV</button>
                  <button className="btn btn-sm btn-primary" disabled={addable === 0} onClick={() => void toTimeline()}><Save size={13} /> Add {num(Math.min(addable, TIMELINE_CAP))} to timeline</button>
                </>
              }
            >
              <div className="space-y-3">
                {lineSet && <Notice tone="accent" title={`Showing the lines behind: ${lineSet.title}`}>Only lines kept in the table can be shown (the first {num(L.maxRetained)}). <button className="btn btn-sm ml-2" onClick={() => setLineSet(null)}>Show all</button></Notice>}
                <div className="flex flex-wrap items-center gap-3 text-[13px]">
                  <label className="flex items-center gap-1.5">Contains <input className="input !w-56" value={text} onChange={(e) => setText(e.target.value)} placeholder="text in the line (not a regex)" /></label>
                  <label className="flex items-center gap-1.5">Action
                    <select aria-label="Action" className="input !w-auto" value={action} onChange={(e) => setAction(e.target.value)}><option value="">Any</option><option value="block">block</option><option value="allow">allow</option><option value="audit">audit</option><option value="unknown">unknown</option></select>
                  </label>
                  <label className="flex items-center gap-1.5">Direction
                    <select aria-label="Direction" className="input !w-auto" value={dir} onChange={(e) => setDir(e.target.value)}><option value="">Any</option><option value="in">in</option><option value="out">out</option><option value="forward">forward</option><option value="loopback">loopback</option></select>
                  </label>
                </div>
                {addable < events.length && events.length > 0 && <div className="text-xs text-muted">{num(events.length - addable)} of the listed events have no resolved time and will not be added to the timeline.</div>}
                <VirtualTable rows={events} columns={columns} getKey={(e) => e.ev.line} onRowClick={setSel} height={420} scrollX empty="No events match the filters." />
                {sel && (
                  <div className="rounded-lg border border-line p-3 text-[13px]">
                    <div className="mb-2 flex items-center justify-between"><span className="font-semibold">Line {sel.ev.line}</span><button className="btn btn-sm" onClick={() => setSel(null)}>Close</button></div>
                    <div className="mb-1 text-xs text-muted">Raw line (evidence, unchanged)</div>
                    <pre className="mono mb-3 max-h-40 overflow-auto rounded bg-bg2 p-2 text-xs whitespace-pre-wrap break-all">{sel.ev.raw}</pre>
                    <KV rows={[
                      ['Time as written / resolved', <span className="mono">{sel.ev.tsText}{sel.ev.zoneText ? ` ${sel.ev.zoneText}` : ''} → {fmtResolved(resolveTime(sel.ev, assume))}</span>],
                      ['Prefix and action', `${sel.pkt.label || '(none)'} → ${sel.pkt.action}`],
                      ['Flow', <span className="mono">{describeFlow(sel.pkt)}</span>],
                      ['Scope (src / dst)', `${sel.pkt.srcScope} / ${sel.pkt.dstScope}`],
                      ['Interfaces', `in ${sel.pkt.inIf || '—'}, out ${sel.pkt.outIf || '—'}${sel.pkt.physIn ? `, physin ${sel.pkt.physIn}` : ''}`],
                      ...(sel.pkt.mac ? [['MAC (dst / src / type)', <span className="mono">{sel.pkt.mac.dst} / {sel.pkt.mac.src} / {sel.pkt.mac.ethertypeName}</span>] as [string, React.ReactNode]] : []),
                      ['Length / TTL / window', `${sel.pkt.len ?? '—'} / ${sel.pkt.ttl ?? '—'} / ${sel.pkt.window ?? '—'}`],
                      ...(sel.pkt.icmpType !== null ? [['ICMP', `type ${sel.pkt.icmpType}, code ${sel.pkt.icmpCode ?? '—'}`] as [string, string]] : []),
                      ...(sel.pkt.inner ? [['Packet quoted in the ICMP error', <span className="mono break-all">{Object.entries(sel.pkt.inner).map(([k, v]) => `${k}=${v}`).join(' ')}</span>] as [string, React.ReactNode]] : []),
                      ...(sel.pkt.issues.length ? [['Parser notes', sel.pkt.issues.join('; ')] as [string, string]] : []),
                    ]} />
                  </div>
                )}
              </div>
            </Panel>
          )}

          {tab === 'rules' && (
            <>
              <RuleCatalogue rules={NET_RULES} title="Detection rules" />
              <Panel title="Sensitive services (fixed list)">
                <p className="text-[13px]">{Object.entries(SENSITIVE_PORTS).map(([p, n]) => `${n} (${p})`).join(', ')}.</p>
                <p className="mt-2 text-xs text-muted">Packets from private, link-local, CGNAT and documentation ranges are not flagged as impossible sources, because they are normal on internal interfaces and in examples.</p>
              </Panel>
            </>
          )}
        </>
      )}
    </div>
  );
}
