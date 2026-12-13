import { useMemo, useState } from 'react';
import { CalendarPlus, Download, Save } from 'lucide-react';
import { ActionBar, Badge, KV, Notice, Panel, SeverityBadge, Stat, Tabs } from '../../components/ui';
import { VirtualTable, type Column } from '../../components/VirtualTable';
import { addTimelineEvents } from '../../db/repo';
import { escapeControls } from '../../engine/linux/processParse';
import { analyzeRdp, DEFAULT_RDP_OPTIONS, FAIL_REASON, parseRdpEvents, RDP_KIND_LABEL, RDP_RULES, type RdpEvent, type RdpFinding, type RdpOptions } from '../../engine/windows/rdp';
import { useAnalysis } from '../../hooks/useAnalysis';
import { downloadCsv, fileStamp } from '../../lib/export';
import { errorMessage } from '../../lib/format';
import { notify } from '../../lib/notify';
import { getPrefs } from '../../lib/prefs';
import type { ToolDef } from '../../registry/types';
import { saveIocs, type SaveIoc } from '../email/shared';
import { RunStatus } from '../kit';
import { RuleCatalogue, SeverityStats, SEVERITIES } from '../linux/commandViews';
import type { Severity } from '../../engine/linux/commandRules';
import { TIMELINE_CAP } from '../linux/shared';
import { useDebounced } from '../util/shared';
import { loadNotes, num, useTextSources, type LoadedText } from './shared';

type TabId = 'findings' | 'sources' | 'users' | 'events' | 'read' | 'rules';

interface Result {
  loaded: LoadedText[];
  loadNotes: string[];
}

const when = (ms?: number) => (ms === undefined ? '—' : `${new Date(ms).toISOString().slice(0, 19).replace('T', ' ')}Z`);
const MAX_SHOWN_FINDINGS = 300;

export default function RdpTool({ tool }: { tool: ToolDef }) {
  void tool;
  const src = useTextSources({ hint: 'Drop event XML exports: Security (4624, 4625, 4634, 4647, 4778, 4779) and the Terminal Services logs (RemoteConnectionManager 1149, LocalSessionManager 21–25, RdpCoreTS 131). Make them with wevtutil qe <log> /f:xml or Get-WinEvent … | ForEach-Object ToXml().', pastePlaceholder: '<Event xmlns="…">…</Event>' });
  const a = useAnalysis<Result>();
  const [tab, setTab] = useState<TabId>('findings');
  const [opts, setOpts] = useState<RdpOptions>(DEFAULT_RDP_OPTIONS);
  const [sev, setSev] = useState<'all' | Severity>('all');
  const [text, setText] = useState('');
  const [kind, setKind] = useState('all');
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
    const events: RdpEvent[] = [];
    const files: { name: string; used: number; notes: string[]; ignored: { why: string; n: number }[] }[] = [];
    const ignored = new Map<string, number>();
    const computers = new Set<string>();
    for (const l of r.loaded) {
      const p = parseRdpEvents(l.text, l.name);
      events.push(...p.events);
      files.push({ name: l.name, used: p.events.length, notes: p.notes, ignored: p.ignored });
      for (const i of p.ignored) ignored.set(i.why, (ignored.get(i.why) ?? 0) + i.n);
      for (const c of p.computers) computers.add(c);
    }
    return { events, files, ignored, computers };
  }, [r]);

  const analysis = useMemo(() => (parsed ? analyzeRdp(parsed.events, opts) : null), [parsed, opts]);
  const events = analysis?.events ?? [];

  const findings = useMemo(() => (analysis?.findings ?? []).filter((f) => sev === 'all' || f.severity === sev), [analysis, sev]);
  const bySeverity = useMemo(() => {
    const by: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of analysis?.findings ?? []) by[f.severity]++;
    return by;
  }, [analysis]);

  const rows = useMemo(
    () =>
      events.filter((e) => {
        if (kind !== 'all' && e.kind !== kind) return false;
        if (!q) return true;
        return `${e.user} ${e.domain} ${e.ip} ${e.clientName} ${e.computer}`.toLowerCase().includes(q);
      }),
    [events, kind, q],
  );

  const failures = events.filter((e) => e.kind === 'logon-failed').length;
  const successes = events.filter((e) => e.kind === 'logon-success' || e.kind === 'lsm-logon').length;
  const publicSources = (analysis?.sources ?? []).filter((s) => s.isPublic);

  const iocs = useMemo<SaveIoc[]>(() => {
    const out: SaveIoc[] = [];
    const flagged = new Set((analysis?.findings ?? []).filter((f) => f.ip && (f.severity === 'high' || f.severity === 'medium')).map((f) => f.ip as string));
    for (const s of analysis?.sources ?? []) {
      if (!s.isPublic || !flagged.has(s.ip)) continue;
      out.push({ type: s.ip.includes(':') ? 'ipv6' : 'ipv4', value: s.ip, confidence: 'low', notes: `Remote Desktop source: ${s.failures} failed and ${s.successes} successful logons in the loaded logs.` });
    }
    return out.slice(0, 500);
  }, [analysis]);

  const placeable = (analysis?.findings ?? []).filter((f) => f.startMs !== undefined);
  const addToTimeline = async () => {
    const take = placeable.slice(0, TIMELINE_CAP);
    try {
      const n = await addTimelineEvents(
        take.map((f) => ({
          caseId: getPrefs().currentCaseId,
          timestamp: f.startMs as number,
          originalTimestamp: new Date(f.startMs as number).toISOString(),
          timezone: 'UTC (event SystemTime)',
          source: 'Windows RDP logs',
          category: 'remote-access',
          summary: `${f.title}${f.ip ? ` (${f.ip})` : ''}`,
          details: `${f.match}. Rule ${f.rule}.`,
        })),
      );
      notify('success', 'Added to timeline', `${num(n)} finding${n === 1 ? '' : 's'} recorded.${placeable.length > take.length ? ` ${num(placeable.length - take.length)} more were left out (limit ${num(TIMELINE_CAP)} per action).` : ''}`);
    } catch (e) {
      notify('error', 'Could not add events', errorMessage(e));
    }
  };

  const eventColumns: Column<RdpEvent>[] = [
    { key: 't', header: 'Time (UTC)', width: '170px', render: (e) => <span className="mono">{when(e.ms)}</span> },
    { key: 'k', header: 'Event', width: '250px', render: (e) => (e.kind === 'logon-failed' ? <Badge tone="warn">{RDP_KIND_LABEL[e.kind]}</Badge> : RDP_KIND_LABEL[e.kind]) },
    { key: 'u', header: 'Account', width: '180px', render: (e) => <span className="mono">{escapeControls(e.user ? `${e.domain ? e.domain + '\\' : ''}${e.user}` : '—')}</span> },
    { key: 'ip', header: 'Source', width: '170px', render: (e) => <span className="mono">{escapeControls(e.ip || '—')}</span> },
    { key: 'c', header: 'Client name', width: '150px', render: (e) => <span className="mono">{escapeControls(e.clientName || '—')}</span> },
    { key: 'h', header: 'Host', width: '150px', render: (e) => <span className="mono">{escapeControls(e.computer || '—')}</span> },
    { key: 'n', header: 'Detail', width: 'minmax(260px, 1fr)', render: (e) => <span className="text-muted">{escapeControls([e.status ? FAIL_REASON[e.subStatus ?? ''] ?? FAIL_REASON[e.status] ?? `status ${e.status}${e.subStatus ? '/' + e.subStatus : ''}` : '', e.note ?? ''].filter(Boolean).join(' · '))}</span> },
  ];

  const csvEvents = () =>
    downloadCsv(['file', 'time_utc', 'event_id', 'kind', 'computer', 'domain', 'user', 'source_ip', 'client_name', 'logon_type', 'logon_id', 'status', 'sub_status', 'note'], rows.map((e) => [e.file, e.ms === undefined ? '' : new Date(e.ms).toISOString(), e.eventId, RDP_KIND_LABEL[e.kind], e.computer, e.domain, e.user, e.ip, e.clientName, e.logonType ?? '', e.logonId ?? '', e.status ?? '', e.subStatus ?? '', e.note ?? '']), `rdp-events-${fileStamp()}.csv`);

  const num2 = (v: string, min: number, max: number, d: number) => {
    const n = Math.floor(Number(v));
    return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : d;
  };

  return (
    <div className="space-y-4">
      <Notice tone="warn" title="Remote Desktop logs show attempts and sessions, not intent">
        A burst of failures is a lead: shared office, VPN and NAT addresses make many people look like one source, and the client name in an event is whatever the client sent. Event 1149 means the network-level login succeeded, not that a desktop session started. Nothing is looked up or resolved; addresses are classified from their numeric range only.
      </Notice>

      <Panel title="Event logs">
        <div className="space-y-3">
          {src.ui}
          <div className="grid gap-3 sm:grid-cols-3">
            <label className="block text-[13px]">Failures that make a burst<input className="input mt-1" inputMode="numeric" value={opts.failThreshold} onChange={(e) => setOpts({ ...opts, failThreshold: num2(e.target.value, 2, 10000, 10) })} /></label>
            <label className="block text-[13px]">Window (minutes)<input className="input mt-1" inputMode="numeric" value={opts.windowMinutes} onChange={(e) => setOpts({ ...opts, windowMinutes: num2(e.target.value, 1, 1440, 10) })} /></label>
            <label className="block text-[13px]">Account names that make spraying<input className="input mt-1" inputMode="numeric" value={opts.sprayUsers} onChange={(e) => setOpts({ ...opts, sprayUsers: num2(e.target.value, 2, 1000, 5) })} /></label>
          </div>
          <ActionBar onRun={() => void run()} runLabel="Analyze logs" running={a.running} disabled={src.count === 0} onCancel={a.cancel} onReset={() => { a.reset(); src.clear(); }} />
          <RunStatus a={a} />
        </div>
      </Panel>

      {r && parsed && analysis && (
        <>
          {r.loadNotes.map((n) => <Notice key={n} tone="accent">{n}</Notice>)}
          {parsed.files.flatMap((f) => f.notes.map((n) => `${f.name}: ${n}`)).slice(0, 8).map((n) => <Notice key={n} tone="accent">{n}</Notice>)}
          {events.length === 0 && <Notice tone="warn" title="No Remote Desktop events were found">The files held no events this tool reads. See "What was read" for what was skipped and why.</Notice>}
          {analysis.untimed > 0 && <Notice tone="accent">{num(analysis.untimed)} event{analysis.untimed === 1 ? ' has' : 's have'} no timestamp and {analysis.untimed === 1 ? 'is' : 'are'} left out of the burst and spraying rules.</Notice>}

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
            <Stat label="RDP events" value={num(events.length)} sub={`${num(parsed.computers.size)} host${parsed.computers.size === 1 ? '' : 's'}`} />
            <Stat label="Failed logons" value={num(failures)} tone={failures > 0 ? 'warn' : undefined} />
            <Stat label="Logons" value={num(successes)} />
            <Stat label="Source addresses" value={num(analysis.sources.length)} sub={`${num(publicSources.length)} public`} tone={publicSources.length > 0 ? 'warn' : undefined} />
            <Stat label="Findings" value={num(analysis.findings.length)} tone={bySeverity.high + bySeverity.critical > 0 ? 'danger' : analysis.findings.length ? 'warn' : undefined} />
          </div>

          <Tabs value={tab} onChange={setTab} tabs={[
            { id: 'findings', label: `Findings (${num(analysis.findings.length)})` },
            { id: 'sources', label: `Sources (${num(analysis.sources.length)})` },
            { id: 'users', label: `Accounts (${num(analysis.users.length)})` },
            { id: 'events', label: `Events (${num(events.length)})` },
            { id: 'read', label: 'What was read' },
            { id: 'rules', label: 'Rules' },
          ]} />

          {tab === 'findings' && (
            <div className="space-y-4">
              <SeverityStats by={bySeverity} />
              <Panel title={`Findings (${num(findings.length)})`} actions={
                <>
                  <button className="btn btn-sm" disabled={findings.length === 0} onClick={() => downloadCsv(['severity', 'rule', 'title', 'source_ip', 'account', 'host', 'start_utc', 'end_utc', 'count', 'detail'], findings.map((f) => [f.severity, f.rule, f.title, f.ip ?? '', f.user ?? '', f.computer ?? '', f.startMs === undefined ? '' : new Date(f.startMs).toISOString(), f.endMs === undefined ? '' : new Date(f.endMs).toISOString(), f.count ?? '', f.match]), `rdp-findings-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>
                  <button className="btn btn-sm" disabled={placeable.length === 0} onClick={() => void addToTimeline()}><CalendarPlus size={13} /> Add {num(placeable.length)} to timeline</button>
                  <button className="btn btn-sm btn-primary" disabled={iocs.length === 0} onClick={() => void saveIocs(iocs, 'RDP logs')} title="Public addresses with a medium or high finding"><Save size={13} /> Save {num(iocs.length)} address{iocs.length === 1 ? '' : 'es'}</button>
                </>
              }>
                <label className="mb-3 flex items-center gap-1.5 text-[13px]">Severity <select aria-label="Severity" className="input !w-auto" value={sev} onChange={(e) => setSev(e.target.value as 'all' | Severity)}><option value="all">All</option>{SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}</select></label>
                {findings.length === 0 ? <div className="text-[13px] text-muted">No rule matched. That does not mean nothing happened: see "What was read" and the limits on the Rules tab.</div> : (
                  <ul className="space-y-2">
                    {findings.slice(0, MAX_SHOWN_FINDINGS).map((f, i) => <FindingItem key={`${f.rule}-${i}`} f={f} events={events} />)}
                  </ul>
                )}
                {findings.length > MAX_SHOWN_FINDINGS && <div className="mt-2 text-xs text-muted">{num(findings.length - MAX_SHOWN_FINDINGS)} more are in the CSV export.</div>}
              </Panel>
            </div>
          )}

          {tab === 'sources' && (
            <Panel title="Source addresses" actions={<button className="btn btn-sm" disabled={analysis.sources.length === 0} onClick={() => downloadCsv(['ip', 'scope', 'failures', 'successes', 'failed_accounts', 'successful_accounts', 'first_utc', 'last_utc', 'client_names'], analysis.sources.map((s) => [s.ip, s.scope, s.failures, s.successes, s.failedUsers.join(' '), s.successUsers.join(' '), s.firstMs === undefined ? '' : new Date(s.firstMs).toISOString(), s.lastMs === undefined ? '' : new Date(s.lastMs).toISOString(), s.clientNames.join(' ')]), `rdp-sources-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
              <div className="overflow-auto">
                <table className="w-full min-w-[820px] text-[13px]">
                  <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Address</th><th className="pr-3">Range</th><th className="pr-3">Failed</th><th className="pr-3">Logons</th><th className="pr-3">Account names tried</th><th className="pr-3">First seen</th><th>Last seen</th></tr></thead>
                  <tbody>
                    {analysis.sources.slice(0, 500).map((s) => (
                      <tr key={s.ip} className="border-t border-line/50 align-top">
                        <td className="py-1.5 pr-3 mono">{escapeControls(s.ip)}</td>
                        <td className="pr-3">{s.isPublic ? <Badge tone="warn">{s.scope}</Badge> : s.scope}</td>
                        <td className="pr-3">{num(s.failures)}</td>
                        <td className="pr-3">{num(s.successes)}</td>
                        <td className="pr-3 mono break-all">{escapeControls(s.failedUsers.slice(0, 8).join(', '))}{s.failedUsers.length > 8 ? ` … +${s.failedUsers.length - 8}` : ''}{s.failedUsers.length === 0 ? '—' : ''}</td>
                        <td className="pr-3 mono">{when(s.firstMs)}</td>
                        <td className="mono">{when(s.lastMs)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {analysis.sources.length > 500 && <div className="mt-2 text-xs text-muted">Showing the first 500 of {num(analysis.sources.length)}; the CSV has all of them.</div>}
              {analysis.sources.length === 0 && <div className="text-[13px] text-muted">No event carried a source address.</div>}
              <p className="mt-2 text-xs text-muted">"Range" is worked out from the address alone (private, loopback, public and so on). Nothing is looked up, so it says nothing about who owns an address.</p>
            </Panel>
          )}

          {tab === 'users' && (
            <Panel title="Accounts" actions={<button className="btn btn-sm" disabled={analysis.users.length === 0} onClick={() => downloadCsv(['domain', 'account', 'failures', 'logons', 'source_addresses'], analysis.users.map((u) => [u.domain, u.user, u.failures, u.successes, u.ips.join(' ')]), `rdp-accounts-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
              <div className="overflow-auto">
                <table className="w-full min-w-[640px] text-[13px]">
                  <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Account</th><th className="pr-3">Failed</th><th className="pr-3">Logons</th><th>Source addresses</th></tr></thead>
                  <tbody>
                    {analysis.users.slice(0, 500).map((u, i) => (
                      <tr key={i} className="border-t border-line/50 align-top"><td className="py-1.5 pr-3 mono break-all">{escapeControls(`${u.domain ? u.domain + '\\' : ''}${u.user}`)}</td><td className="pr-3">{num(u.failures)}</td><td className="pr-3">{num(u.successes)}</td><td className="mono break-all">{escapeControls(u.ips.slice(0, 6).join(', '))}{u.ips.length > 6 ? ` … +${u.ips.length - 6}` : ''}{u.ips.length === 0 ? '—' : ''}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {analysis.users.length > 500 && <div className="mt-2 text-xs text-muted">Showing the first 500 of {num(analysis.users.length)}; the CSV has all of them.</div>}
            </Panel>
          )}

          {tab === 'events' && (
            <>
              <div className="flex flex-wrap items-center gap-3 text-[13px]">
                <label className="flex items-center gap-1.5">Contains <input className="input !w-56" value={text} onChange={(e) => setText(e.target.value)} placeholder="account, address, host" /></label>
                <label className="flex items-center gap-1.5">Event <select aria-label="Event" className="input !w-auto" value={kind} onChange={(e) => setKind(e.target.value)}><option value="all">All</option>{[...new Set(events.map((e) => e.kind))].map((k) => <option key={k} value={k}>{RDP_KIND_LABEL[k]}</option>)}</select></label>
              </div>
              <Panel title={`Events (${num(rows.length)}${rows.length !== events.length ? ` of ${num(events.length)}` : ''})`} actions={<button className="btn btn-sm" disabled={rows.length === 0} onClick={csvEvents}><Download size={13} /> CSV</button>}>
                <VirtualTable rows={rows} columns={eventColumns} getKey={(e) => e.id} height={440} scrollX empty="No events match." />
              </Panel>
            </>
          )}

          {tab === 'read' && (
            <div className="space-y-4">
              <Panel title="Files">
                <div className="overflow-auto">
                  <table className="w-full min-w-[640px] text-[13px]">
                    <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">File</th><th className="pr-3">RDP events used</th><th>Read but not used</th></tr></thead>
                    <tbody>
                      {parsed.files.map((f, i) => (
                        <tr key={i} className="border-t border-line/50 align-top"><td className="py-1.5 pr-3 mono break-all">{escapeControls(f.name)}</td><td className="pr-3">{num(f.used)}</td><td className="text-muted">{f.ignored.length ? f.ignored.slice(0, 10).map((x) => `${x.why}: ${num(x.n)}`).join('; ') : '—'}</td></tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Panel>
              <Panel title="Not covered">
                <ul className="list-disc space-y-0.5 pl-5 text-[13px] text-muted">
                  <li>Logs that were cleared, rolled over or never enabled: failed-logon auditing (4625) must be on, and the Terminal Services logs keep little history by default.</li>
                  <li>RDP through a gateway or load balancer shows the gateway's address, not the client's. Network-level authentication produces type 3 failures, which this tool cannot tell from other network logon failures.</li>
                  <li>Session activity after logon (what was run, files copied, clipboard or drive redirection) is not in these logs.</li>
                  <li>Firewall, network-capture and RDP-gateway logs, and the RDP bitmap cache, are not read.</li>
                </ul>
              </Panel>
            </div>
          )}

          {tab === 'rules' && (
            <>
              <RuleCatalogue rules={RDP_RULES} title="Remote Desktop rules" />
              <p className="text-xs text-muted">Thresholds above are yours to change; the defaults (10 failures in 10 minutes, 5 account names) are common starting points, not a standard. Time windows use event times, which carry UTC. Written from the documented event formats and tested on synthetic logs, not on a corpus of real ones.</p>
            </>
          )}
        </>
      )}
    </div>
  );
}

function FindingItem({ f, events }: { f: RdpFinding; events: RdpEvent[] }) {
  const [open, setOpen] = useState(false);
  const ev = open ? f.evidence.slice(0, 20).map((id) => events[id - 1]).filter(Boolean) : [];
  return (
    <li className="rounded-lg border border-line p-2.5 text-[13px]">
      <div className="flex flex-wrap items-center gap-2"><SeverityBadge severity={f.severity} /><span className="font-medium">{f.title}</span><span className="mono text-xs text-muted">{f.rule}</span></div>
      <div className="mono mt-1.5 rounded bg-bg2 px-2 py-1 text-xs break-all">{escapeControls(f.match)}</div>
      <div className="mt-1.5"><span className="text-muted">Why it matters: </span>{f.why}</div>
      <div className="mt-0.5"><span className="text-muted">Often innocent when: </span>{f.benign}</div>
      {f.evidence.length > 0 && (
        <div className="mt-1.5">
          <button className="btn btn-sm" onClick={() => setOpen(!open)} aria-expanded={open}>{open ? 'Hide' : 'Show'} supporting events ({num(f.evidence.length)})</button>
          {open && (
            <div className="mt-2 overflow-auto">
              <KV rows={ev.map((e) => [`#${e.id} ${when(e.ms)}`, <span key={e.id} className="mono break-all">{escapeControls(`${RDP_KIND_LABEL[e.kind]} · ${e.domain ? e.domain + '\\' : ''}${e.user || '—'} · ${e.ip || '—'}${e.status ? ' · ' + (FAIL_REASON[e.subStatus ?? ''] ?? FAIL_REASON[e.status] ?? e.status) : ''}`)}</span>])} />
              {f.evidence.length > 20 && <div className="mt-1 text-xs text-muted">First 20 of {num(f.evidence.length)} shown.</div>}
            </div>
          )}
        </div>
      )}
    </li>
  );
}
