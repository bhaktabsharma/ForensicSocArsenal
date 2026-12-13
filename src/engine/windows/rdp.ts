/**
 * Remote Desktop activity from Windows event XML exports.
 *
 * Sources understood (by provider/channel and event ID, with the field names Windows documents for them):
 *  - Security: 4624 (logon), 4625 (failed logon), 4634 (logoff), 4647 (user-initiated logoff), 4778 (session reconnected), 4779 (session disconnected)
 *  - TerminalServices-RemoteConnectionManager/Operational: 1149 (user authentication succeeded)
 *  - TerminalServices-LocalSessionManager/Operational: 21, 22, 23, 24, 25 (logon, shell start, logoff, disconnect, reconnect), 39, 40 (disconnect reasons)
 *  - RdpCoreTS/Operational: 131 (a TCP connection from a client was accepted)
 *
 * What it does not know: 1149 means authentication at the network layer succeeded, not that a desktop logon followed;
 * a 4625 of logon type 3 is a network logon that RDP with NLA also produces, so it cannot be separated from other
 * network failures by the event alone. Counts and windows are thresholds for leads, not verdicts: a shared office or VPN
 * address looks like one noisy source. Nothing here is looked up or resolved.
 */
import { severityRank, type Category, type CommandFinding, type Severity } from '../linux/commandRules';
import { ipInfo } from '../logs/ip';
import { EventReader, type WinEvent } from './events';

export type RdpKind =
  | 'logon-success'
  | 'logon-failed'
  | 'logoff'
  | 'user-logoff'
  | 'reconnect'
  | 'disconnect'
  | 'rcm-auth'
  | 'lsm-logon'
  | 'lsm-shell'
  | 'lsm-logoff'
  | 'lsm-disconnect'
  | 'lsm-reconnect'
  | 'lsm-reason'
  | 'conn-attempt';

export const RDP_KIND_LABEL: Record<RdpKind, string> = {
  'logon-success': 'Logon succeeded (4624)',
  'logon-failed': 'Logon failed (4625)',
  logoff: 'Logoff (4634)',
  'user-logoff': 'User logoff (4647)',
  reconnect: 'Session reconnected (4778)',
  disconnect: 'Session disconnected (4779)',
  'rcm-auth': 'Network authentication succeeded (1149)',
  'lsm-logon': 'Session logon succeeded (21)',
  'lsm-shell': 'Shell start (22)',
  'lsm-logoff': 'Session logoff (23)',
  'lsm-disconnect': 'Session disconnected (24)',
  'lsm-reconnect': 'Session reconnected (25)',
  'lsm-reason': 'Disconnect reason (39/40)',
  'conn-attempt': 'TCP connection accepted (131)',
};

export interface RdpEvent {
  /** Order in the input after sorting by time. */
  id: number;
  file: string;
  kind: RdpKind;
  eventId: number;
  ms?: number;
  computer: string;
  recordId?: number;
  user: string;
  domain: string;
  /** Source address as written, brackets/ports removed; '' when the event has none or says "-". */
  ip: string;
  /** Workstation or client name the event reports. */
  clientName: string;
  logonType?: number;
  logonId?: string;
  sessionId?: string;
  /** 4625 status codes (lower-case hex with 0x). */
  status?: string;
  subStatus?: string;
  reason?: string;
  authPackage?: string;
  /** Free text kept for display (session name, reason code, etc.). */
  note?: string;
}

export interface RdpParse {
  events: RdpEvent[];
  /** Events read but not used, by reason. */
  ignored: { why: string; n: number }[];
  notes: string[];
  computers: Set<string>;
}

export const FAIL_REASON: Record<string, string> = {
  '0xc000006a': 'Wrong password for a valid account',
  '0xc0000064': 'The account name does not exist',
  '0xc000006d': 'Bad user name or authentication information (generic)',
  '0xc000006f': 'Logon outside the permitted hours',
  '0xc0000070': 'Logon from a workstation the account is not allowed to use',
  '0xc0000071': 'Password expired',
  '0xc0000072': 'Account disabled',
  '0xc0000133': 'Clock difference between the machines is too large',
  '0xc000015b': 'The logon type is not granted to the account (for example no "Allow log on through Remote Desktop")',
  '0xc0000193': 'Account expired',
  '0xc0000224': 'Password must be changed at next logon',
  '0xc0000234': 'Account locked out',
};

const cleanIp = (s: string | undefined): string => {
  if (!s) return '';
  let v = s.trim();
  if (v === '' || v === '-' || v === '::' || /^n\/a$/i.test(v)) return '';
  // 1.2.3.4:5678 (RdpCoreTS) and [v6]:port
  const br = /^\[([^\]]+)\](?::\d+)?$/.exec(v);
  if (br) v = br[1];
  else if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(v)) v = v.slice(0, v.lastIndexOf(':'));
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(v);
  return mapped ? mapped[1] : v;
};

const hex = (s: string | undefined): string | undefined => (s && /^0x[0-9a-f]+$/i.test(s.trim()) ? s.trim().toLowerCase() : undefined);
const dash = (s: string | undefined): string => (!s || s === '-' ? '' : s.trim());
const splitAccount = (s: string): { domain: string; user: string } => {
  const i = s.indexOf('\\');
  return i < 0 ? { domain: '', user: s } : { domain: s.slice(0, i), user: s.slice(i + 1) };
};

function toRdp(e: WinEvent, file: string): RdpEvent | { skip: string } {
  const d = e.data;
  const u = e.userData;
  const base = { file, eventId: e.eventId, ms: e.ms, computer: e.computer, recordId: e.recordId, id: 0 };
  const sec = /security-auditing/i.test(e.provider) || /^security$/i.test(e.channel);
  if (sec) {
    if (e.eventId === 4624 || e.eventId === 4625) {
      const lt = Number(d.LogonType);
      const rdpish = e.eventId === 4624 ? lt === 10 || lt === 12 || (lt === 7 && cleanIp(d.IpAddress) !== '') : lt === 10 || lt === 3 || (lt === 7 && cleanIp(d.IpAddress) !== '');
      if (!rdpish) return { skip: `${e.eventId} with logon type ${Number.isFinite(lt) ? lt : '?'} (not RDP-related)` };
      const failed = e.eventId === 4625;
      return {
        ...base,
        kind: failed ? 'logon-failed' : 'logon-success',
        user: dash(d.TargetUserName),
        domain: dash(d.TargetDomainName),
        ip: cleanIp(d.IpAddress),
        clientName: dash(d.WorkstationName),
        logonType: lt,
        logonId: d.TargetLogonId,
        status: hex(d.Status),
        subStatus: hex(d.SubStatus),
        authPackage: dash(d.AuthenticationPackageName),
        note: [d.LogonProcessName && `process ${d.LogonProcessName}`, lt === 3 && failed ? 'network logon (RDP with NLA also appears this way)' : '', lt === 7 ? 'type 7: unlock or reconnect' : ''].filter(Boolean).join('; ') || undefined,
      };
    }
    if (e.eventId === 4634) {
      const lt = Number(d.LogonType);
      if (lt !== 10 && lt !== 12) return { skip: `4634 with logon type ${Number.isFinite(lt) ? lt : '?'} (not RDP)` };
      return { ...base, kind: 'logoff', user: dash(d.TargetUserName), domain: dash(d.TargetDomainName), ip: '', clientName: '', logonType: lt, logonId: d.TargetLogonId };
    }
    if (e.eventId === 4647) return { ...base, kind: 'user-logoff', user: dash(d.TargetUserName), domain: dash(d.TargetDomainName), ip: '', clientName: '', logonId: d.TargetLogonId };
    if (e.eventId === 4778 || e.eventId === 4779) {
      return { ...base, kind: e.eventId === 4778 ? 'reconnect' : 'disconnect', user: dash(d.AccountName), domain: dash(d.AccountDomain), ip: cleanIp(d.ClientAddress), clientName: dash(d.ClientName), logonId: d.LogonID, note: dash(d.SessionName) ? `session ${d.SessionName}` : undefined };
    }
    return { skip: `Security ${e.eventId}` };
  }
  if (/RemoteConnectionManager/i.test(e.provider + e.channel) && e.eventId === 1149) {
    return { ...base, kind: 'rcm-auth', user: u.Param1 ?? '', domain: u.Param2 ?? '', ip: cleanIp(u.Param3), clientName: '', note: 'network-level authentication only; a desktop logon may not have followed' };
  }
  if (/LocalSessionManager/i.test(e.provider + e.channel)) {
    const map: Record<number, RdpKind> = { 21: 'lsm-logon', 22: 'lsm-shell', 23: 'lsm-logoff', 24: 'lsm-disconnect', 25: 'lsm-reconnect', 39: 'lsm-reason', 40: 'lsm-reason' };
    const kind = map[e.eventId];
    if (!kind) return { skip: `LocalSessionManager ${e.eventId}` };
    const acct = splitAccount(u.User ?? '');
    const addr = (u.Address ?? '').trim();
    const local = /^local$/i.test(addr) || addr === '';
    return { ...base, kind, user: acct.user, domain: acct.domain, ip: local ? '' : cleanIp(addr), clientName: local ? '' : '', sessionId: u.SessionID, reason: u.Reason, note: [local ? 'console / local session' : '', u.Reason ? `reason ${u.Reason}` : '', u.TargetSession ? `by session ${u.TargetSession}` : ''].filter(Boolean).join('; ') || undefined };
  }
  if (/RdpCoreTS/i.test(e.provider + e.channel) && e.eventId === 131) {
    const ip = cleanIp(d.ClientIP ?? u.ClientIP);
    return { ...base, kind: 'conn-attempt', user: '', domain: '', ip, clientName: '', note: d.ConnType ? `connection type ${d.ConnType}` : undefined };
  }
  return { skip: `${e.provider || e.channel || 'event'} ${e.eventId}` };
}

export function parseRdpEvents(text: string, file: string): RdpParse {
  const reader = new EventReader();
  reader.push(text);
  const res = reader.finish();
  const events: RdpEvent[] = [];
  const ign = new Map<string, number>();
  const computers = new Set<string>();
  for (const e of res.events) {
    const r = toRdp(e, file);
    if ('skip' in r) {
      ign.set(r.skip, (ign.get(r.skip) ?? 0) + 1);
      continue;
    }
    if (e.computer) computers.add(e.computer);
    events.push(r);
  }
  const notes = [...res.notes];
  if (res.skipped > 0) notes.push(`${res.skipped} event chunk(s) had no usable System/EventID and were skipped.`);
  const ignored = [...ign.entries()].map(([why, n]) => ({ why, n }));
  return { events, ignored, notes, computers };
}

// ---------------------------------------------------------------------------
// Analysis

export interface RdpOptions {
  /** Failures from one address inside the window that make a burst. */
  failThreshold: number;
  /** Window length in minutes for bursts and spraying. */
  windowMinutes: number;
  /** Distinct account names tried by one address inside the window that make spraying. */
  sprayUsers: number;
}

export const DEFAULT_RDP_OPTIONS: RdpOptions = { failThreshold: 10, windowMinutes: 10, sprayUsers: 5 };

export interface RdpFinding extends CommandFinding {
  ip?: string;
  user?: string;
  computer?: string;
  startMs?: number;
  endMs?: number;
  count?: number;
  /** Event ids (RdpEvent.id) that support the finding, capped. */
  evidence: number[];
}

export interface SourceSummary {
  ip: string;
  scope: string;
  isPublic: boolean;
  successes: number;
  failures: number;
  /** Distinct account names with a failure from this address. */
  failedUsers: string[];
  /** Distinct account names with a success. */
  successUsers: string[];
  firstMs?: number;
  lastMs?: number;
  clientNames: string[];
}

export interface UserSummary {
  user: string;
  domain: string;
  successes: number;
  failures: number;
  ips: string[];
}

export interface RdpAnalysis {
  events: RdpEvent[];
  sources: SourceSummary[];
  users: UserSummary[];
  findings: RdpFinding[];
  /** Events with no timestamp: excluded from time-window rules. */
  untimed: number;
}

const SUCCESS: RdpKind[] = ['logon-success', 'lsm-logon', 'rcm-auth', 'reconnect', 'lsm-reconnect'];
const isSuccess = (k: RdpKind) => SUCCESS.includes(k);

interface Rule {
  id: string;
  category: Category;
  severity: Severity;
  title: string;
  why: string;
  benign: string;
}

export const RDP_RULES: Rule[] = [
  { id: 'rdp.failure-burst', category: 'credential-access', severity: 'medium', title: 'Burst of failed logons from one address', why: 'Many failed logons from one source in a short window is the signature of password guessing against an exposed Remote Desktop service.', benign: 'A user or service with an old saved password, or a monitoring tool, retrying. A shared NAT or VPN address makes many users look like one source.' },
  { id: 'rdp.success-after-failures', category: 'credential-access', severity: 'high', title: 'Successful logon from an address right after failures', why: 'A guessing attack that ends in a success from the same address is the pattern of a compromised account.', benign: 'A user who mistyped a password several times and then got it right, especially from a shared address.' },
  { id: 'rdp.spray', category: 'credential-access', severity: 'medium', title: 'One address tried many different account names', why: 'Trying many user names, usually with few passwords each, is password spraying or account enumeration.', benign: 'A shared office address, a gateway or a scanner run by your own security team.' },
  { id: 'rdp.public-source', category: 'persistence', severity: 'medium', title: 'Successful Remote Desktop logon from a public address', why: 'A session that arrives from the internet means RDP (or a gateway) is reachable from outside, which is a common initial-access route.', benign: 'Remote staff or vendors connecting directly, or a gateway/NAT that shows its own public address.' },
  { id: 'rdp.loopback-source', category: 'defense-evasion', severity: 'high', title: 'Remote Desktop session arriving from localhost', why: 'A session whose source is 127.0.0.1 or ::1 usually comes through a tunnel or port forward on the same machine (SSH, plink, a reverse proxy), which hides the real origin.', benign: 'Local testing, some connection brokers and bastion software that terminate on the host.' },
  { id: 'rdp.admin-logon', category: 'privilege-escalation', severity: 'low', title: 'Built-in Administrator logged on over Remote Desktop', why: 'The built-in Administrator account is the best-known target for guessing; using it remotely means any weakness in its password is exposed.', benign: 'Small environments and break-glass use.' },
  { id: 'rdp.client-hostname', category: 'discovery', severity: 'low', title: 'Client name looks like an attacker VM or an unconfigured Windows host', why: 'Names such as "kali" or Windows\' default WIN-XXXXXXXXXXX names show up when the source machine was not set up by your organisation. The client name is sent by the client and can be set to anything.', benign: 'New or lab virtual machines of your own.' },
];
const RM = new Map(RDP_RULES.map((r) => [r.id, r]));
const mk = (id: string, match: string, extra: Partial<RdpFinding>): RdpFinding => {
  const r = RM.get(id) as Rule;
  return { rule: r.id, category: r.category, severity: r.severity, title: r.title, why: r.why, benign: r.benign, match, evidence: [], ...extra };
};

const SUSPECT_CLIENT = /^(?:kali|parrot|attacker|hacker|pentest|win-[a-z0-9]{8,12}|desktop-[a-z0-9]{7})$/i;
const isAdminName = (u: string) => /^administrator$/i.test(u);

const fmt = (ms: number) => new Date(ms).toISOString().replace('T', ' ').replace(/\.\d+Z$/, 'Z');

export function analyzeRdp(input: RdpEvent[], opts: RdpOptions = DEFAULT_RDP_OPTIONS): RdpAnalysis {
  const events = [...input].sort((a, b) => (a.ms ?? Infinity) - (b.ms ?? Infinity) || a.id - b.id);
  events.forEach((e, i) => (e.id = i + 1));
  const W = opts.windowMinutes * 60_000;

  const srcMap = new Map<string, SourceSummary>();
  const userMap = new Map<string, UserSummary & { ipSet: Set<string> }>();
  const src = (ip: string): SourceSummary => {
    let s = srcMap.get(ip);
    if (!s) {
      const info = ipInfo(ip);
      s = { ip, scope: info?.scope.scope ?? 'unparsed', isPublic: info?.scope.isPublic ?? false, successes: 0, failures: 0, failedUsers: [], successUsers: [], clientNames: [] };
      srcMap.set(ip, s);
    }
    return s;
  };

  let untimed = 0;
  for (const e of events) {
    if (e.ms === undefined) untimed++;
    const name = e.user.toLowerCase();
    if (e.ip) {
      const s = src(e.ip);
      if (e.ms !== undefined) {
        s.firstMs = Math.min(s.firstMs ?? Infinity, e.ms);
        s.lastMs = Math.max(s.lastMs ?? -Infinity, e.ms);
      }
      if (e.clientName && !s.clientNames.includes(e.clientName)) s.clientNames.push(e.clientName);
      if (e.kind === 'logon-failed') {
        s.failures++;
        if (name && !s.failedUsers.includes(e.user)) s.failedUsers.push(e.user);
      } else if (e.kind === 'logon-success' || e.kind === 'lsm-logon' || e.kind === 'rcm-auth') {
        s.successes++;
        if (name && !s.successUsers.includes(e.user)) s.successUsers.push(e.user);
      }
    }
    if (name && (e.kind === 'logon-success' || e.kind === 'logon-failed' || e.kind === 'lsm-logon' || e.kind === 'rcm-auth')) {
      const k = `${e.domain.toLowerCase()}\\${name}`;
      let u = userMap.get(k);
      if (!u) {
        u = { user: e.user, domain: e.domain, successes: 0, failures: 0, ips: [], ipSet: new Set() };
        userMap.set(k, u);
      }
      if (e.kind === 'logon-failed') u.failures++;
      else u.successes++;
      if (e.ip) u.ipSet.add(e.ip);
    }
  }

  const findings: RdpFinding[] = [];

  // --- failure bursts, spraying, success after failures, per source address (and per computer)
  const failsBy = new Map<string, RdpEvent[]>();
  for (const e of events) if (e.kind === 'logon-failed' && e.ip && e.ms !== undefined) {
    const k = `${e.computer}\u0000${e.ip}`;
    const l = failsBy.get(k);
    if (l) l.push(e);
    else failsBy.set(k, [e]);
  }
  for (const [k, fails] of failsBy) {
    const [computer, ip] = k.split('\u0000');
    // mark failures that sit in any window holding >= threshold failures
    const marked = new Array<boolean>(fails.length).fill(false);
    let i = 0;
    for (let j = 0; j < fails.length; j++) {
      while ((fails[j].ms as number) - (fails[i].ms as number) > W) i++;
      if (j - i + 1 >= opts.failThreshold) for (let m = i; m <= j; m++) marked[m] = true;
    }
    // group marked failures into clusters
    let c: RdpEvent[] = [];
    const flush = () => {
      if (c.length === 0) return;
      const start = c[0].ms as number;
      const end = c[c.length - 1].ms as number;
      const users = new Set(c.map((x) => x.user.toLowerCase()).filter(Boolean));
      const f = mk('rdp.failure-burst', `${c.length} failures from ${ip} to ${computer || 'the host'} between ${fmt(start)} and ${fmt(end)}${users.size ? `, ${users.size} account name${users.size === 1 ? '' : 's'}` : ''}`, { ip, computer, startMs: start, endMs: end, count: c.length, user: users.size === 1 ? c[0].user : undefined, evidence: c.slice(0, 50).map((x) => x.id) });
      findings.push(f);
      const after = events.find((x) => x.ip === ip && x.computer === computer && isSuccess(x.kind) && x.kind !== 'rcm-auth' && x.ms !== undefined && x.ms >= start && x.ms <= end + W);
      if (after) findings.push(mk('rdp.success-after-failures', `${RDP_KIND_LABEL[after.kind]} for ${after.domain ? after.domain + '\\' : ''}${after.user || '(no name)'} at ${fmt(after.ms as number)}, ${c.length} failures from ${ip} before it`, { ip, user: after.user, computer, startMs: start, endMs: after.ms, count: c.length, evidence: [...c.slice(0, 20).map((x) => x.id), after.id] }));
      c = [];
    };
    for (let m = 0; m < fails.length; m++) {
      if (!marked[m]) {
        flush();
        continue;
      }
      if (c.length && (fails[m].ms as number) - (c[c.length - 1].ms as number) > W) flush();
      c.push(fails[m]);
    }
    flush();

    // spraying: distinct account names inside one window
    const win: RdpEvent[] = [];
    let best: { users: Set<string>; start: number; end: number; ev: RdpEvent[] } | null = null;
    for (const f of fails) {
      win.push(f);
      while ((f.ms as number) - (win[0].ms as number) > W) win.shift();
      const us = new Set(win.map((x) => x.user.toLowerCase()).filter(Boolean));
      if (us.size >= opts.sprayUsers && (!best || us.size > best.users.size)) best = { users: us, start: win[0].ms as number, end: f.ms as number, ev: [...win] };
    }
    if (best) findings.push(mk('rdp.spray', `${best.users.size} different account names from ${ip} to ${computer || 'the host'} between ${fmt(best.start)} and ${fmt(best.end)}`, { ip, computer, startMs: best.start, endMs: best.end, count: best.users.size, evidence: best.ev.slice(0, 50).map((x) => x.id) }));
  }

  // --- per-event rules on successful sessions
  const seen = new Set<string>();
  const once = (rule: string, key: string) => {
    const k = `${rule}|${key}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  };
  for (const e of events) {
    const success = e.kind === 'logon-success' || e.kind === 'lsm-logon' || e.kind === 'rcm-auth';
    if (!success) continue;
    if (e.ip) {
      const info = ipInfo(e.ip);
      if (info?.scope.isPublic && once('rdp.public-source', `${e.computer}|${info.ip}|${e.user.toLowerCase()}`)) findings.push(mk('rdp.public-source', `${e.domain ? e.domain + '\\' : ''}${e.user || '(no name)'} from ${info.ip} (${info.scope.scope}) via ${RDP_KIND_LABEL[e.kind]}`, { ip: e.ip, user: e.user, computer: e.computer, startMs: e.ms, endMs: e.ms, evidence: [e.id] }));
      if (info && /loopback/.test(info.scope.scope) && once('rdp.loopback-source', `${e.computer}|${e.user.toLowerCase()}`)) findings.push(mk('rdp.loopback-source', `${e.user || '(no name)'} from ${e.ip} via ${RDP_KIND_LABEL[e.kind]}`, { ip: e.ip, user: e.user, computer: e.computer, startMs: e.ms, endMs: e.ms, evidence: [e.id] }));
    }
    if (e.kind !== 'rcm-auth' && isAdminName(e.user) && once('rdp.admin-logon', e.computer)) findings.push(mk('rdp.admin-logon', `${e.domain ? e.domain + '\\' : ''}${e.user} at ${e.ms !== undefined ? fmt(e.ms) : 'an unknown time'}`, { user: e.user, ip: e.ip || undefined, computer: e.computer, startMs: e.ms, endMs: e.ms, evidence: [e.id] }));
  }
  for (const e of events) {
    if ((e.kind === 'logon-success' || e.kind === 'logon-failed') && e.clientName && SUSPECT_CLIENT.test(e.clientName) && once('rdp.client-hostname', e.clientName.toLowerCase())) {
      findings.push(mk('rdp.client-hostname', `${e.clientName}${e.ip ? ` from ${e.ip}` : ''}`, { ip: e.ip || undefined, computer: e.computer, startMs: e.ms, endMs: e.ms, evidence: [e.id] }));
    }
  }

  findings.sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || (a.startMs ?? Infinity) - (b.startMs ?? Infinity));
  const sources = [...srcMap.values()].sort((a, b) => b.failures - a.failures || b.successes - a.successes || a.ip.localeCompare(b.ip));
  const users = [...userMap.values()].map(({ ipSet, ...u }) => ({ ...u, ips: [...ipSet].sort() })).sort((a, b) => b.failures - a.failures || b.successes - a.successes || a.user.localeCompare(b.user));
  return { events, sources, users, findings, untimed };
}
