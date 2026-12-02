import { useMemo, useState, type ReactNode } from 'react';
import { Download, Save } from 'lucide-react';
import { ActionBar, Badge, Field, Notice, Panel, SeverityBadge, Stat, Tabs } from '../../components/ui';
import { VirtualTable, type Column } from '../../components/VirtualTable';
import { analyzeAuth, DEFAULT_AUTH_OPTIONS, type AuthEvent, type AuthFinding, type AuthOptions, type AuthReport, type IpRow, type UserRow } from '../../engine/logs/auth';
import { ipInfo } from '../../engine/logs/ip';
import { loadLog, type LoadedLog } from '../../engine/logs/load';
import { resolveTime, type LogEvent, type TimeAssumptions } from '../../engine/logs/syslog';
import { useAnalysis } from '../../hooks/useAnalysis';
import { downloadCsv, fileStamp } from '../../lib/export';
import { errorMessage } from '../../lib/format';
import type { ToolDef } from '../../registry/types';
import { saveIocs, type SaveIoc } from '../email/shared';
import { RunStatus } from '../kit';
import { useDebounced } from '../util/shared';
import { fmtResolved, LogSummary, num, useLogInput, useTimeInputs, withRollovers } from './shared';

type View = 'auth' | 'ssh' | 'failed' | 'brute';
type TabId = 'findings' | 'ips' | 'users' | 'attempts' | 'failures' | 'logins' | 'sudo' | 'keys' | 'changes' | 'events';

interface ViewCfg {
  title: string;
  run: string;
  intro: string;
  tabs: TabId[];
  sshOnly: boolean;
  /** Finding codes shown in this view (all when absent). */
  codes?: string[];
  kind: string;
}

const VIEWS: Record<View, ViewCfg> = {
  auth: {
    title: 'Authentication log',
    run: 'Analyze auth log',
    intro: 'Reads /var/log/auth.log, /var/log/secure or journal output and reports SSH logins and failures, sudo and su use, PAM failures and account changes.',
    tabs: ['findings', 'ips', 'users', 'attempts', 'logins', 'sudo', 'keys', 'changes', 'events'],
    sshOnly: false,
    kind: 'auth log',
  },
  ssh: {
    title: 'SSH log',
    run: 'Analyze SSH activity',
    intro: 'Looks at sshd (and PAM lines that sshd triggered) only: who logged in, how (password, public key, …), from where, and which attempts failed.',
    tabs: ['findings', 'ips', 'users', 'attempts', 'logins', 'keys', 'events'],
    sshOnly: true,
    kind: 'ssh log',
  },
  failed: {
    title: 'Log with failed logins',
    run: 'Summarise failed logins',
    intro: 'Summarises failed logins by source address and account, and lists every failed attempt with its raw line.',
    tabs: ['ips', 'users', 'attempts', 'failures', 'findings'],
    sshOnly: false,
    kind: 'failed logins',
  },
  brute: {
    title: 'Authentication log',
    run: 'Detect brute force',
    intro: 'Applies the rate-based rules below to the failed attempts. The thresholds are heuristics you can change; a hit is a lead to check, not proof of an attack.',
    tabs: ['findings', 'ips'],
    sshOnly: false,
    codes: ['brute-force', 'password-spraying', 'distributed-attack', 'user-enumeration', 'success-after-failures'],
    kind: 'brute-force detection',
  },
};

const TAB_LABEL: Record<TabId, string> = {
  findings: 'Findings',
  ips: 'Source addresses',
  users: 'Accounts',
  attempts: 'Failed attempts',
  failures: 'All failure lines',
  logins: 'SSH logins',
  sudo: 'sudo / su',
  keys: 'SSH keys',
  changes: 'Account changes',
  events: 'All auth events',
};

interface Result {
  log: LoadedLog;
  name: string;
  evidenceId?: string;
  events: AuthEvent[];
  report: AuthReport;
  opts: AuthOptions;
}

const isSsh = (a: AuthEvent) => a.service === 'sshd' || a.service === 'pam:sshd';

const OPT_FIELDS: { key: keyof AuthOptions; label: string; hint: string; max: number }[] = [
  { key: 'windowSeconds', label: 'Window (seconds)', hint: 'Time span the rate rules look at.', max: 604_800 },
  { key: 'bruteForceAttempts', label: 'Brute force: attempts', hint: 'Failed attempts from one address inside the window.', max: 1_000_000 },
  { key: 'sprayAccounts', label: 'Spraying: accounts', hint: 'Different account names from one address inside the window.', max: 1_000_000 },
  { key: 'distributedAddresses', label: 'Distributed: addresses', hint: 'Different addresses failing against one account inside the window.', max: 1_000_000 },
  { key: 'failuresBeforeSuccess', label: 'Success after: failures', hint: 'Failures from an address in the window before one of its successful logins.', max: 1_000_000 },
  { key: 'enumerationNames', label: 'Enumeration: unknown names', hint: 'Non-existent account names tried from one address (whole log).', max: 1_000_000 },
];

function parseOpts(draft: Record<keyof AuthOptions, string>): AuthOptions {
  const out = { ...DEFAULT_AUTH_OPTIONS };
  for (const f of OPT_FIELDS) {
    const raw = draft[f.key].trim();
    if (!/^\d+$/.test(raw) || Number(raw) < 1 || Number(raw) > f.max) throw new Error(`${f.label}: enter a whole number from 1 to ${num(f.max)}.`);
    out[f.key] = Number(raw);
  }
  return out;
}

const defaultsAsText = (): Record<keyof AuthOptions, string> => Object.fromEntries(OPT_FIELDS.map((f) => [f.key, String(DEFAULT_AUTH_OPTIONS[f.key])])) as Record<keyof AuthOptions, string>;

interface Evidence {
  title: string;
  note: string;
  events: AuthEvent[];
}

export default function AuthTool({ tool }: { tool: ToolDef }) {
  const view = ((tool.params?.view as View | undefined) ?? 'auth') as View;
  const cfg = VIEWS[view];
  const inp = useLogInput({
    label: `${cfg.title} text`,
    placeholder: 'Dec  1 09:00:01 web01 sshd[812]: Failed password for invalid user admin from 91.200.12.34 port 52113 ssh2',
    fileHint: 'A plain-text or .gz log file (auth.log, secure, journal output). Large files are streamed, not loaded whole.',
    rows: 10,
  });
  const time = useTimeInputs();
  const a = useAnalysis<Result>();
  const [draft, setDraft] = useState(defaultsAsText);
  const [applied, setApplied] = useState<AuthOptions | null>(null);
  const [tab, setTab] = useState<TabId>(cfg.tabs[0]);
  const [evidence, setEvidence] = useState<Evidence | null>(null);
  const [thresholdError, setThresholdError] = useState<string | null>(null);

  const run = () =>
    a.run(async (ctx) => {
      const opts = parseOpts(draft);
      const s = inp.source();
      const log = await loadLog(s.src, { wantAuth: true, signal: ctx.signal, onProgress: ctx.progress });
      const all = log.auth?.events ?? [];
      const events = cfg.sshOnly ? all.filter(isSsh) : all;
      const report = analyzeAuth(events, opts);
      setApplied(null);
      setEvidence(null);
      setTab(cfg.tabs[0]);
      return { log, name: s.name, evidenceId: s.evidenceId, events, report, opts };
    }, { input: inp.mode === 'file' ? 'file' : `${inp.text.length.toLocaleString()} characters` });

  const r = a.result;
  const assume = useMemo(() => withRollovers(time.base, r?.log ?? null), [time.base, r]);
  const report = useMemo(() => (r ? (applied ? analyzeAuth(r.events, applied) : r.report) : null), [r, applied]);
  const opts = applied ?? r?.opts ?? DEFAULT_AUTH_OPTIONS;

  const lineMap = useMemo(() => {
    const m = new Map<number, LogEvent>();
    if (r) for (const e of r.events) m.set(e.ev.line, e.ev);
    return m;
  }, [r]);

  const apply = () => {
    try {
      setApplied(parseOpts(draft));
      setEvidence(null);
      setThresholdError(null);
    } catch (e) {
      setThresholdError(errorMessage(e));
    }
  };

  const findings = useMemo(() => (report ? report.findings.filter((f) => !cfg.codes || cfg.codes.includes(f.code)) : []), [report, cfg]);
  const failureLines = useMemo(() => (r ? r.events.filter((e) => e.outcome === 'failure') : []), [r]);

  const count = (t: TabId): number | null => {
    if (!report) return null;
    switch (t) {
      case 'findings': return findings.length;
      case 'ips': return report.byIp.length;
      case 'users': return report.byUser.length;
      case 'attempts': return report.attempts.length;
      case 'failures': return failureLines.length;
      case 'logins': return report.successes.length;
      case 'sudo': return report.sudo.length;
      case 'keys': return report.keys.length;
      case 'changes': return report.accountChanges.length;
      case 'events': return r?.events.length ?? 0;
    }
  };

  const serious = findings.filter((f) => f.severity === 'critical' || f.severity === 'high').length;

  return (
    <div className="space-y-4">
      <Notice tone="warn" title="Leads, not verdicts">
        {cfg.intro} Runs entirely in your browser; nothing is uploaded and no address is looked up. A source address is only what the log recorded: it can be a shared NAT, proxy, VPN or Tor exit, and activity from an address is not attribution.
      </Notice>
      <Panel title="Input">
        <div className="space-y-3">
          {inp.ui}
          <ActionBar onRun={() => void run()} runLabel={cfg.run} running={a.running} disabled={!inp.ready} onCancel={a.cancel} onReset={() => { a.reset(); inp.clear(); setApplied(null); setEvidence(null); }} />
          <RunStatus a={a} />
        </div>
      </Panel>
      {time.ui}
      <Panel title="Detection thresholds">
        <div className="space-y-3">
          <div className="grid gap-3 sm:grid-cols-3">
            {OPT_FIELDS.map((f) => (
              <Field key={f.key} label={f.label} hint={f.hint}>
                <input className="input" inputMode="numeric" value={draft[f.key]} onChange={(e) => { setDraft({ ...draft, [f.key]: e.target.value }); setThresholdError(null); }} />
              </Field>
            ))}
          </div>
          {thresholdError && <Notice tone="danger" title="Threshold not applied">{thresholdError}</Notice>}
          <div className="flex flex-wrap items-center gap-2">
            <button className="btn btn-sm" disabled={!r} onClick={apply}>Apply to the loaded log</button>
            <button className="btn btn-sm" onClick={() => setDraft(defaultsAsText())}>Reset to defaults</button>
            <span className="text-xs text-muted">Thresholds are applied when you run the analysis; with a log loaded, "Apply" recomputes without re-reading the file. They are heuristics, not standards: tune them to the host's normal noise.</span>
          </div>
          <details className="text-[13px]">
            <summary className="cursor-pointer text-muted">How attempts are counted and what each rule means</summary>
            <ul className="mt-2 list-disc space-y-1 pl-5 text-muted">
              <li>One SSH login attempt can write several lines (<span className="mono">Failed password</span>, <span className="mono">Invalid user</span>, a PAM failure). Attempts are counted per connection (same host and sshd process): every <span className="mono">Failed …</span> line is one attempt, and a connection with only other failure evidence counts once.</li>
              <li><b>Brute force</b>: at least {num(opts.bruteForceAttempts)} failed attempts from one address within {num(opts.windowSeconds)} s.</li>
              <li><b>Password spraying</b>: at least {num(opts.sprayAccounts)} different account names from one address within {num(opts.windowSeconds)} s.</li>
              <li><b>Distributed</b>: one account failing from at least {num(opts.distributedAddresses)} addresses within {num(opts.windowSeconds)} s (and at least {num(opts.bruteForceAttempts)} attempts).</li>
              <li><b>Success after failures</b>: a successful SSH login from an address that had at least {num(opts.failuresBeforeSuccess)} failures in the {num(opts.windowSeconds)} s before. A mistyped password followed by the right one looks the same; check the method and whether the address is expected.</li>
              <li><b>Enumeration</b>: at least {num(opts.enumerationNames)} non-existent account names tried from one address.</li>
              <li>Windows are measured on log time. For classic syslog lines (no year) only the distances between lines are used, so a missing year does not affect the rules.</li>
            </ul>
          </details>
        </div>
      </Panel>
      {r && report && (
        <>
          <LogSummary log={r.log} assume={assume} />
          <Coverage log={r.log} events={r.events} sshOnly={cfg.sshOnly} />
          {r.events.length > 0 && (
            <>
              <div className="grid gap-3 sm:grid-cols-4">
                <Stat label="Failed attempts" value={num(report.attempts.length)} sub="de-duplicated per connection" tone={report.attempts.length > 0 ? 'warn' : undefined} />
                <Stat label="Successful SSH logins" value={num(report.successes.length)} />
                <Stat label="Source addresses" value={num(report.byIp.length)} sub="with attempts, logins or probes" />
                <Stat label="Findings" value={num(findings.length)} sub={`${num(serious)} critical or high`} tone={serious > 0 ? 'danger' : findings.length > 0 ? 'warn' : undefined} />
              </div>
              <div className="space-y-3">
                <Tabs tabs={cfg.tabs.map((t) => ({ id: t, label: `${TAB_LABEL[t]}${count(t) !== null ? ` (${num(count(t)!)})` : ''}` }))} value={tab} onChange={(t) => { setTab(t); setEvidence(null); }} />
                {tab === 'findings' && <FindingsTab findings={findings} lineMap={lineMap} assume={assume} events={r.events} onEvidence={setEvidence} opts={opts} />}
                {tab === 'ips' && <IpTab rows={report.byIp} opts={opts} fileName={r.name} onEvidence={setEvidence} events={r.events} />}
                {tab === 'users' && <UserTab rows={report.byUser} onEvidence={setEvidence} events={r.events} />}
                {tab === 'attempts' && <AuthEventTable events={report.attempts} assume={assume} csvName="failed-attempts" empty="No failed attempts were recognised." />}
                {tab === 'failures' && <AuthEventTable events={failureLines} assume={assume} csvName="failure-lines" empty="No failure lines were recognised." note="Every recognised line that reports a failure. One SSH attempt can appear several times here; use the Failed attempts tab for de-duplicated counts." />}
                {tab === 'logins' && <AuthEventTable events={report.successes} assume={assume} csvName="ssh-logins" empty="No successful SSH logins were recognised." />}
                {tab === 'sudo' && <SudoTab report={report} />}
                {tab === 'keys' && <KeysTab report={report} />}
                {tab === 'changes' && <AuthEventTable events={report.accountChanges} assume={assume} csvName="account-changes" empty="No account changes (useradd, usermod, groupadd, passwd, …) were recognised." />}
                {tab === 'events' && <AuthEventTable events={r.events} assume={assume} csvName="auth-events" empty="No events." />}
                {evidence && <EvidencePanel ev={evidence} assume={assume} onClose={() => setEvidence(null)} />}
              </div>
            </>
          )}
        </>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Coverage

function Coverage({ log, events, sshOnly }: { log: LoadedLog; events: AuthEvent[]; sshOnly: boolean }) {
  const c = log.auth;
  if (!c) return null;
  const unrec = c.unrecognised(12);
  const pct = c.sshdLines > 0 ? Math.round((c.sshdRecognised / c.sshdLines) * 100) : null;
  return (
    <Panel title="Coverage: what the tool did and did not understand">
      <div className="space-y-2 text-[13px]">
        <div>
          Recognised <b>{num(events.length)}</b> authentication events{sshOnly ? ' (sshd only)' : ''} out of {num(log.eventCount)} log events.
          {c.sshdLines > 0 && <> sshd wrote {num(c.sshdLines)} lines; {num(c.sshdRecognised)}{pct !== null ? ` (${pct}%)` : ''} matched a known message format.</>}
        </div>
        {events.length === 0 && (
          <Notice tone="danger" title="No authentication events were recognised">
            This tool reads English OpenSSH, sudo, su, login, PAM (pam_unix), shadow-utils and systemd-logind messages. Other formats (non-English locales, custom log formats, auditd records, other daemons) are not parsed, so an empty result does not mean there were no logins.
          </Notice>
        )}
        {c.repeatedLines > 0 && <Notice tone="warn">The log says "last message repeated N times" for {num(c.repeatedLines)} lines that were not written individually. Every count here is therefore a lower bound.</Notice>}
        {c.dropped > 0 && <Notice tone="warn">{num(c.dropped)} authentication events were not kept because the collector's limit ({num(c.maxEvents)}) was reached; counts are lower bounds.</Notice>}
        {unrec.length > 0 && (
          <details>
            <summary className="cursor-pointer text-muted">sshd messages that were not recognised ({unrec.length} most frequent patterns)</summary>
            <ul className="mt-2 space-y-1">
              {unrec.map((u) => <li key={u.pattern}><span className="mono text-muted">{num(u.count)}×, first at line {u.line}</span> <span className="mono break-all">{u.sample}</span></li>)}
            </ul>
          </details>
        )}
      </div>
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// Findings

function FindingsTab({ findings, lineMap, assume, events, onEvidence, opts }: { findings: AuthFinding[]; lineMap: Map<number, LogEvent>; assume: TimeAssumptions; events: AuthEvent[]; onEvidence: (e: Evidence) => void; opts: AuthOptions }) {
  const show = (f: AuthFinding) => {
    const match = events.filter((e) => {
      if (f.ip && e.srcIp !== f.ip) return false;
      if (f.user && !f.ip && e.user !== f.user) return false;
      return f.ip || f.user ? e.ev.t >= f.firstT && e.ev.t <= f.lastT : e.ev.line >= f.firstLine && e.ev.line <= f.lastLine;
    });
    const who = f.ip ? `address ${f.ip}` : f.user ? `account "${f.user}"` : `lines ${f.firstLine}–${f.lastLine}`;
    onEvidence({ title: `Evidence: ${f.title}`, note: `Every recognised authentication event for ${who} between line ${f.firstLine} and line ${f.lastLine} (first ${Math.min(match.length, 200)} of ${num(match.length)} shown, all kinds, including events that did not count towards the finding).`, events: match });
  };
  return (
    <Panel
      title={`Findings (${findings.length})`}
      actions={<button className="btn btn-sm" disabled={findings.length === 0} onClick={() => downloadCsv(['severity', 'rule', 'title', 'address', 'account', 'count', 'first_line', 'last_line', 'first_as_written', 'last_as_written', 'message'], findings.map((f) => [f.severity, f.code, f.title, f.ip ?? '', f.user ?? '', f.count, f.firstLine, f.lastLine, f.firstTs, f.lastTs, f.message]), `auth-findings-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}
    >
      {findings.length === 0 ? (
        <div className="text-[13px] text-muted">No rule fired with the current thresholds (window {num(opts.windowSeconds)} s). That does not mean there was no attack: slow attempts below the thresholds, other services and unrecognised message formats are not covered.</div>
      ) : (
        <div className="overflow-auto">
          <table className="w-full min-w-[820px] text-[13px]">
            <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Severity</th><th className="pr-3">Finding</th><th className="pr-3 text-right">Count</th><th className="pr-3">First (as written → UTC)</th><th className="pr-3">Lines</th><th /></tr></thead>
            <tbody>
              {findings.map((f, i) => {
                const first = lineMap.get(f.firstLine);
                return (
                  <tr key={i} className="border-t border-line/50 align-top">
                    <td className="py-1.5 pr-3"><SeverityBadge severity={f.severity} /></td>
                    <td className="pr-3"><div className="font-medium">{f.title}</div><div className="text-xs text-muted">{f.message}</div></td>
                    <td className="pr-3 text-right tabular-nums">{num(f.count)}</td>
                    <td className="mono min-w-44 pr-3 text-xs">{f.firstTs}{first ? <> → {fmtResolved(resolveTime(first, assume))}</> : null}<div className="text-muted">to {f.lastTs}</div></td>
                    <td className="mono pr-3 text-xs">{f.firstLine}–{f.lastLine}</td>
                    <td><button className="btn btn-sm whitespace-nowrap" onClick={() => show(f)}>Show lines</button></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// Source addresses

function ScopeBadge({ ip }: { ip: string }) {
  const i = ipInfo(ip);
  if (!i) return <Badge>unparsed</Badge>;
  return i.scope.isPublic ? <Badge tone="warn" title={i.scope.description}>public</Badge> : <Badge title={i.scope.description}>{i.scope.scope}</Badge>;
}

function IpTab({ rows, opts, fileName, onEvidence, events }: { rows: IpRow[]; opts: AuthOptions; fileName: string; onEvidence: (e: Evidence) => void; events: AuthEvent[] }) {
  const [text, setText] = useState('');
  const [onlyPublic, setOnlyPublic] = useState(false);
  const [minAttempts, setMinAttempts] = useState(String(opts.bruteForceAttempts));
  const q = useDebounced(text.trim().toLowerCase());
  const shown = useMemo(() => rows.filter((r) => (!q || r.ip.toLowerCase().includes(q)) && (!onlyPublic || ipInfo(r.ip)?.scope.isPublic)), [rows, q, onlyPublic]);

  const min = /^\d+$/.test(minAttempts.trim()) ? Number(minAttempts.trim()) : null;
  const offenders = useMemo(() => (min === null ? [] : rows.filter((r) => r.attempts >= min && ipInfo(r.ip)?.scope.isPublic)), [rows, min]);
  const privateSkipped = useMemo(() => (min === null ? 0 : rows.filter((r) => r.attempts >= min && !ipInfo(r.ip)?.scope.isPublic).length), [rows, min]);

  const save = () => {
    const list: SaveIoc[] = offenders.map((r) => {
      const i = ipInfo(r.ip)!;
      return {
        type: i.version === 4 ? 'ipv4' : 'ipv6',
        value: i.ip,
        confidence: 'low',
        notes: `${r.attempts} failed SSH attempt${r.attempts === 1 ? '' : 's'}${r.successes > 0 ? `, ${r.successes} successful login${r.successes === 1 ? '' : 's'}` : ''} from this address between "${r.firstTs}" and "${r.lastTs}" (times as written in the log). The address is as logged; it may be shared (NAT, proxy, VPN, Tor) and is not attribution.`,
      };
    });
    void saveIocs(list, `Auth log analysis: ${fileName}`);
  };

  const columns: Column<IpRow>[] = [
    { key: 'ip', header: 'Address', width: 'minmax(150px, 1.2fr)', render: (r) => <span className="mono">{r.ip}</span> },
    { key: 'scope', header: 'Scope', width: '110px', render: (r) => <ScopeBadge ip={r.ip} /> },
    { key: 'att', header: 'Failed', width: '70px', render: (r) => <span className="tabular-nums">{num(r.attempts)}</span> },
    { key: 'ok', header: 'Logins', width: '70px', render: (r) => <span className="tabular-nums">{num(r.successes)}</span> },
    { key: 'pr', header: 'Probes', width: '70px', render: (r) => <span className="tabular-nums">{num(r.probes)}</span> },
    { key: 'users', header: 'Accounts', width: 'minmax(120px, 1fr)', render: (r) => <span title={r.users.join(', ')}>{r.users.length}{r.invalidUsers.length ? ` (${r.invalidUsers.length} unknown)` : ''}</span> },
    { key: 'first', header: 'First (as written)', width: '150px', render: (r) => <span className="mono">{r.firstTs}</span> },
    { key: 'last', header: 'Last (as written)', width: '150px', render: (r) => <span className="mono">{r.lastTs}</span> },
  ];

  return (
    <Panel
      title={`Source addresses (${num(shown.length)}${shown.length !== rows.length ? ` of ${num(rows.length)}` : ''})`}
      actions={<button className="btn btn-sm" disabled={shown.length === 0} onClick={() => downloadCsv(['address', 'scope', 'failed_attempts', 'logins', 'probes', 'accounts', 'unknown_accounts', 'first_as_written', 'last_as_written'], shown.map((r) => [r.ip, ipInfo(r.ip)?.scope.scope ?? '', r.attempts, r.successes, r.probes, r.users.length, r.invalidUsers.length, r.firstTs, r.lastTs]), `source-addresses-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}
    >
      <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-3 text-[13px]">
          <label className="flex items-center gap-1.5">Address contains <input className="input !w-44" value={text} onChange={(e) => setText(e.target.value)} placeholder="e.g. 91.200" /></label>
          <label className="flex items-center gap-1.5"><input type="checkbox" checked={onlyPublic} onChange={(e) => setOnlyPublic(e.target.checked)} /> Public addresses only</label>
          <span className="text-xs text-muted">Click a row to list its lines.</span>
        </div>
        <VirtualTable rows={shown} columns={columns} getKey={(r) => r.ip} height={380} scrollX empty="No addresses." onRowClick={(r) => {
          const match = events.filter((e) => e.srcIp === r.ip);
          onEvidence({ title: `Events from ${r.ip}`, note: `All recognised authentication events from this address (first ${Math.min(match.length, 200)} of ${num(match.length)} shown).`, events: match });
        }} />
        <div className="flex flex-wrap items-center gap-3 rounded-lg border border-line p-3 text-[13px]">
          <label className="flex items-center gap-1.5">Save addresses with at least <input className="input !w-20" inputMode="numeric" value={minAttempts} onChange={(e) => setMinAttempts(e.target.value)} aria-label="Minimum failed attempts" /> failed attempts</label>
          <button className="btn btn-sm btn-primary" disabled={offenders.length === 0} onClick={save}><Save size={13} /> Save {num(offenders.length)} public address{offenders.length === 1 ? '' : 'es'} to IOC manager</button>
          <span className="text-xs text-muted">Saved with low confidence. Private, loopback and reserved addresses are never saved{privateSkipped > 0 ? ` (${num(privateSkipped)} skipped)` : ''}. Review before blocking: addresses may be shared.</span>
        </div>
      </div>
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// Accounts, sudo, keys

function UserTab({ rows, onEvidence, events }: { rows: UserRow[]; onEvidence: (e: Evidence) => void; events: AuthEvent[] }) {
  const columns: Column<UserRow>[] = [
    { key: 'user', header: 'Account', width: 'minmax(140px, 1fr)', render: (r) => <span className="mono">{r.user}</span> },
    { key: 'inv', header: 'Exists?', width: '110px', render: (r) => (r.invalid ? <Badge tone="warn" title="Only ever seen as an invalid user: the account does not exist on the host">no such account</Badge> : <Badge tone="ok">seen valid</Badge>) },
    { key: 'att', header: 'Failed', width: '70px', render: (r) => <span className="tabular-nums">{num(r.attempts)}</span> },
    { key: 'ok', header: 'Logins', width: '70px', render: (r) => <span className="tabular-nums">{num(r.successes)}</span> },
    { key: 'ips', header: 'Addresses', width: '90px', render: (r) => <span title={r.ips.join(', ')}>{r.ips.length}</span> },
    { key: 'm', header: 'Methods', width: 'minmax(120px, 1fr)', render: (r) => r.methods.join(', ') },
    { key: 'last', header: 'Last login (as written)', width: '170px', render: (r) => <span className="mono">{r.lastSuccessTs}</span> },
  ];
  return (
    <Panel
      title={`Accounts (${num(rows.length)})`}
      actions={<button className="btn btn-sm" disabled={rows.length === 0} onClick={() => downloadCsv(['account', 'seen_as_valid', 'failed_attempts', 'logins', 'addresses', 'methods', 'last_login_as_written'], rows.map((r) => [r.user, r.invalid ? 'no' : 'yes', r.attempts, r.successes, r.ips.length, r.methods.join(' '), r.lastSuccessTs]), `accounts-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}
    >
      <div className="space-y-2">
        <p className="text-xs text-muted">"no such account" means the log only ever called it an invalid user. Click a row to list its lines.</p>
        <VirtualTable rows={rows} columns={columns} getKey={(r) => r.user} height={380} scrollX empty="No accounts." onRowClick={(r) => {
          const match = events.filter((e) => e.user === r.user || e.actor === r.user);
          onEvidence({ title: `Events for account "${r.user}"`, note: `All recognised authentication events naming this account (first ${Math.min(match.length, 200)} of ${num(match.length)} shown).`, events: match });
        }} />
      </div>
    </Panel>
  );
}

function SudoTab({ report }: { report: AuthReport }) {
  return (
    <Panel title={`sudo and su (${report.sudo.length} actor/target pairs)`}>
      {report.sudo.length === 0 ? <div className="text-[13px] text-muted">No sudo activity was recognised.</div> : (
        <div className="overflow-auto">
          <table className="w-full min-w-[640px] text-[13px]">
            <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Who</th><th className="pr-3">As</th><th className="pr-3 text-right">Commands</th><th className="pr-3 text-right">Failures</th><th>Example commands</th></tr></thead>
            <tbody>
              {report.sudo.slice(0, 500).map((s, i) => (
                <tr key={i} className="border-t border-line/50 align-top">
                  <td className="mono py-1 pr-3">{s.actor}</td><td className="mono pr-3">{s.target}</td><td className="pr-3 text-right tabular-nums">{num(s.commands)}</td><td className="pr-3 text-right tabular-nums">{num(s.failures)}</td>
                  <td className="mono break-all text-xs">{s.samples.join(' | ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="mt-2 text-xs text-muted">sudo logs the command line as typed by the user; it does not prove what the command did. The full sudo, su and PAM session lines are in the All auth events tab.</p>
    </Panel>
  );
}

function KeysTab({ report }: { report: AuthReport }) {
  return (
    <Panel title={`SSH public keys used to log in (${report.keys.length})`}>
      {report.keys.length === 0 ? <div className="text-[13px] text-muted">No public-key logins with a key fingerprint were recognised.</div> : (
        <div className="overflow-auto">
          <table className="w-full min-w-[640px] text-[13px]">
            <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Account</th><th className="pr-3">Key type</th><th className="pr-3">Fingerprint</th><th className="pr-3 text-right">Logins</th><th>Addresses</th></tr></thead>
            <tbody>
              {report.keys.slice(0, 500).map((k, i) => (
                <tr key={i} className="border-t border-line/50 align-top">
                  <td className="mono py-1 pr-3">{k.user}</td><td className="pr-3">{k.keyType}</td><td className="mono break-all pr-3 text-xs">{k.fingerprint}</td><td className="pr-3 text-right tabular-nums">{num(k.logins)}</td><td className="mono text-xs">{k.ips.slice(0, 8).join(', ')}{k.ips.length > 8 ? ` +${k.ips.length - 8}` : ''}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="mt-2 text-xs text-muted">The log shows which key fingerprint was accepted, not who holds the private key. Compare fingerprints with the authorized_keys files of the host (<span className="mono">ssh-keygen -lf</span>); a fingerprint nobody can account for deserves attention.</p>
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// Event tables

function AuthEventTable({ events, assume, csvName, empty, note }: { events: AuthEvent[]; assume: TimeAssumptions; csvName: string; empty: string; note?: string }) {
  const [text, setText] = useState('');
  const [kind, setKind] = useState('');
  const [sel, setSel] = useState<AuthEvent | null>(null);
  const q = useDebounced(text.trim().toLowerCase());
  const kinds = useMemo(() => [...new Set(events.map((e) => e.kind))].sort(), [events]);
  const rows = useMemo(() => events.filter((e) => (!kind || e.kind === kind) && (!q || e.ev.raw.toLowerCase().includes(q))), [events, kind, q]);

  const columns: Column<AuthEvent>[] = [
    { key: 'line', header: 'Line', width: '64px', render: (e) => <span className="mono text-muted">{e.ev.line}</span> },
    { key: 'ts', header: 'Time as written', width: '150px', render: (e) => <span className="mono">{e.ev.tsText}{e.ev.zoneText ? ` ${e.ev.zoneText}` : ''}</span> },
    { key: 'utc', header: 'UTC (resolved)', width: '190px', render: (e) => <span className="mono">{fmtResolved(resolveTime(e.ev, assume))}</span> },
    { key: 'kind', header: 'Kind', width: '140px', render: (e) => e.kind },
    { key: 'out', header: 'Outcome', width: '70px', render: (e) => (e.outcome === 'failure' ? <Badge tone="warn">failure</Badge> : e.outcome === 'success' ? <Badge tone="ok">success</Badge> : <Badge>info</Badge>) },
    { key: 'user', header: 'Account', width: '110px', render: (e) => e.user },
    { key: 'src', header: 'Source', width: '150px', render: (e) => (e.srcIp ? `${e.srcIp}${e.port ? `:${e.port}` : ''}` : '') },
    { key: 'raw', header: 'Log line (raw)', width: 'minmax(320px, 1fr)', render: (e) => e.ev.raw },
  ];

  return (
    <Panel
      title={`Events (${num(rows.length)}${rows.length !== events.length ? ` of ${num(events.length)}` : ''})`}
      actions={<button className="btn btn-sm" disabled={rows.length === 0} onClick={() => downloadCsv(['line', 'time_as_written', 'utc', 'time_basis', 'service', 'kind', 'outcome', 'account', 'actor', 'source_address', 'port', 'method', 'detail', 'raw'], rows.map((e) => { const r = resolveTime(e.ev, assume); return [e.ev.line, e.ev.tsText, r.ms === null ? '' : new Date(r.ms).toISOString(), r.kind === 'assumed' ? `assumed (${r.zone})` : r.kind, e.service, e.kind, e.outcome, e.user, e.actor ?? '', e.srcIp ?? '', e.port ?? '', e.method ?? '', e.detail, e.ev.raw]; }), `${csvName}-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}
    >
      <div className="space-y-3">
        {note && <p className="text-xs text-muted">{note}</p>}
        <div className="flex flex-wrap items-center gap-3 text-[13px]">
          <label className="flex items-center gap-1.5">Contains <input className="input !w-56" value={text} onChange={(e) => setText(e.target.value)} placeholder="text in the raw line" /></label>
          {kinds.length > 1 && (
            <label className="flex items-center gap-1.5">Kind
              <select className="input !w-auto" value={kind} onChange={(e) => setKind(e.target.value)}>
                <option value="">All</option>
                {kinds.map((k) => <option key={k} value={k}>{k}</option>)}
              </select>
            </label>
          )}
        </div>
        <VirtualTable rows={rows} columns={columns} getKey={(e) => `${e.ev.line}-${e.kind}`} height={380} scrollX empty={empty} onRowClick={setSel} />
        {sel && (
          <div className="rounded-lg border border-line p-3 text-[13px]">
            <div className="mb-1 flex items-center justify-between"><span className="text-xs text-muted">Raw line {sel.ev.line} (evidence, unchanged)</span><button className="btn btn-sm" onClick={() => setSel(null)}>Close</button></div>
            <pre className="mono max-h-40 overflow-auto rounded bg-bg2 p-2 text-xs whitespace-pre-wrap break-all">{sel.ev.raw}</pre>
          </div>
        )}
      </div>
    </Panel>
  );
}

function EvidencePanel({ ev, assume, onClose }: { ev: Evidence; assume: TimeAssumptions; onClose: () => void }): ReactNode {
  const list = ev.events.slice(0, 200);
  return (
    <Panel title={ev.title} actions={<button className="btn btn-sm" onClick={onClose}>Close</button>}>
      <p className="mb-2 text-xs text-muted">{ev.note}</p>
      <div className="max-h-96 overflow-auto">
        <table className="w-full min-w-[720px] text-[13px]">
          <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Line</th><th className="pr-3">Time (as written → UTC)</th><th className="pr-3">Kind</th><th>Raw line</th></tr></thead>
          <tbody>
            {list.map((e, i) => (
              <tr key={`${e.ev.line}-${i}`} className="border-t border-line/50 align-top">
                <td className="mono py-1 pr-3">{e.ev.line}</td>
                <td className="mono pr-3 text-xs whitespace-nowrap">{e.ev.tsText} → {fmtResolved(resolveTime(e.ev, assume))}</td>
                <td className="pr-3 whitespace-nowrap">{e.kind}</td>
                <td className="mono break-all text-xs">{e.ev.raw.slice(0, 400)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}
