/**
 * Authentication events from Linux logs (auth.log, secure, syslog, journal text).
 *
 * Recognises the English message formats written by OpenSSH (including the sshd-session split), sudo, su,
 * login, PAM (pam_unix), shadow-utils (useradd/usermod/userdel/groupadd/passwd) and systemd-logind. Translated
 * (non-English) messages or very old/new formats may not match: `AuthCollector` counts sshd lines it could not
 * recognise so the coverage is visible instead of assumed.
 *
 * Counting rule: one failed SSH attempt can be logged several times (Failed password + Invalid user + a PAM
 * failure). Attempts are therefore de-duplicated per connection (same host and sshd PID): every "Failed ..." line
 * is an attempt, and a connection with other failure evidence but no "Failed ..." line counts as one attempt.
 */
import { repeatedCount, type LogEvent } from './syslog';

export type AuthKind =
  | 'ssh-accepted' | 'ssh-failed' | 'ssh-invalid-user' | 'ssh-preauth-close' | 'ssh-disconnect' | 'ssh-maxauth' | 'ssh-probe'
  | 'pam-auth-failure' | 'session-opened' | 'session-closed'
  | 'sudo-command' | 'sudo-failure' | 'sudo-not-allowed' | 'su-success' | 'su-failure'
  | 'user-added' | 'group-added' | 'group-membership' | 'user-modified' | 'user-deleted' | 'password-changed'
  | 'login-failed' | 'root-login' | 'service-event';

export type AuthOutcome = 'success' | 'failure' | 'info';

export interface AuthEvent {
  ev: LogEvent;
  kind: AuthKind;
  outcome: AuthOutcome;
  /** Program that wrote the line: sshd, sudo, su, login, pam:<service>, useradd, ... */
  service: string;
  /** Account the event is about (the account that logged in, the sudo target, the new user, ...). */
  user: string;
  /** Account that performed the action (sudo invoker, su caller, the "by" user of a PAM session). */
  actor?: string;
  srcIp?: string;
  port?: number;
  method?: string;
  invalidUser?: boolean;
  command?: string;
  tty?: string;
  keyType?: string;
  fingerprint?: string;
  detail: string;
}

const base = (ev: LogEvent, kind: AuthKind, outcome: AuthOutcome, service: string, user: string, detail: string, extra: Partial<AuthEvent> = {}): AuthEvent => ({ ev, kind, outcome, service, user, detail, ...extra });

const IPLIKE = '[0-9A-Fa-f.:]+';

const RE = {
  sshAF: new RegExp(`^(Accepted|Failed) (\\S+) for (invalid user )?(.+?) from (${IPLIKE}) port (\\d+)(?: ssh\\d)?(?:: (.*))?$`),
  sshInvalid: new RegExp(`^Invalid user (.*?) from (${IPLIKE})(?: port (\\d+))?$`),
  sshClosedUser: new RegExp(`^(?:Connection closed by|Disconnected from) (authenticating|invalid) user (.+?) (${IPLIKE}) port (\\d+)( \\[preauth\\])?$`),
  sshClosedAnon: new RegExp(`^Connection closed by (${IPLIKE}) port (\\d+)( \\[preauth\\])?$`),
  sshRecvDisc: new RegExp(`^Received disconnect from (${IPLIKE}) port (\\d+):(\\d+): (.*?)( \\[preauth\\])?$`),
  sshDisconnected: new RegExp(`^Disconnected from (${IPLIKE}) port (\\d+)( \\[preauth\\])?$`),
  sshMaxAuth: new RegExp(`^error: maximum authentication attempts exceeded for (invalid user )?(.+?) from (${IPLIKE}) port (\\d+)`),
  sshNoId: new RegExp(`^Did not receive identification string from (${IPLIKE})`),
  sshBadProto: new RegExp(`^Bad protocol version identification '(.*)' from (${IPLIKE})`),
  sshNegotiate: new RegExp(`^Unable to negotiate with (${IPLIKE}) port (\\d+): (.*)`),
  sshBanner: new RegExp(`^banner exchange: Connection from (${IPLIKE}) port (\\d+): (.*)`),
  sshTimeout: new RegExp(`^Timeout before authentication for connection from (${IPLIKE})`),
  sshListen: /^(Server listening on .*|Received signal \d+; terminating\.|Received SIGHUP; restarting\.)$/,
  pamAuthFail: /^pam_unix\(([\w.-]+):auth\): authentication failure; (.*)$/,
  pamMore: /^PAM (\d+) more authentication failures?; (.*)$/,
  pamSession: /^pam_unix\(([\w.-]+):session\): session (opened|closed) for user (\S+?)(?:\(uid=(\d+)\))?(?: by (.*))?$/,
  pamChauthtok: /^pam_unix\(([\w.-]+):chauthtok\): password changed for (\S+)$/,
  sudoCmd: /^(\S+) : (.*)$/,
  suOk: /^Successful su for (\S+) by (\S+)$/,
  suFail: /^FAILED su for (\S+) by (\S+)$/,
  suTo: /^\(to (\S+)\) (\S+) on (\S+)$/,
  suFailTo: /^FAILED SU \(to (\S+)\) (\S+) on (\S+)$/,
  loginFail: /^FAILED LOGIN (?:\((\d+)\) )?on '(.*?)' FOR '(.*?)', (.*)$/,
  rootLogin: /^ROOT LOGIN\s+ON\s+'?(\S+?)'?$/,
  newUser: /^new user: name=([^,]+), UID=(\d+), GID=(\d+), home=([^,]*), shell=(.*)$/,
  newGroup: /^new group: name=([^,]+), GID=(\d+)$/,
  addGroup: /^add '(.+?)' to (?:shadow )?group '(.+?)'$/,
  delGroup: /^delete '(.+?)' from (?:shadow )?group '(.+?)'$|^remove '(.+?)' from (?:shadow )?group '(.+?)'$/,
  changeUser: /^change user '(.+?)' (.*)$/,
  deleteUser: /^delete user '(.+?)'$/,
  logindNew: /^New session (\S+) of user (\S+?)\.?$/,
};

const SHADOW_TAGS = new Set(['useradd', 'groupadd', 'usermod', 'userdel', 'groupdel', 'gpasswd', 'groupmod', 'passwd', 'chpasswd']);

/** `key=value` pairs from a PAM failure line. Values never contain spaces here. */
export function pamKeyVals(s: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of s.matchAll(/(\w+)=(\S*)/g)) out[m[1]] = m[2];
  return out;
}

function parseSshd(ev: LogEvent, m: string): AuthEvent | null {
  let r = RE.sshAF.exec(m);
  if (r) {
    const [, verb, method, inv, user, ip, port, tail] = r;
    if (verb === 'Accepted') {
      const k = tail ? /^(\S+) (SHA256:\S+|MD5:\S+)/.exec(tail) : null;
      return base(ev, 'ssh-accepted', 'success', 'sshd', user, `${method} login${k ? ` with ${k[1]} key ${k[2]}` : ''}`, { srcIp: ip, port: Number(port), method, keyType: k?.[1], fingerprint: k?.[2] });
    }
    return base(ev, 'ssh-failed', 'failure', 'sshd', user, `${method} rejected${inv ? ' (account does not exist)' : ''}`, { srcIp: ip, port: Number(port), method, invalidUser: !!inv });
  }
  r = RE.sshInvalid.exec(m);
  if (r) return base(ev, 'ssh-invalid-user', 'failure', 'sshd', r[1], 'account does not exist', { srcIp: r[2], port: r[3] ? Number(r[3]) : undefined, invalidUser: true });
  r = RE.sshClosedUser.exec(m);
  if (r) return base(ev, 'ssh-preauth-close', 'failure', 'sshd', r[2], `connection ended by ${r[1] === 'invalid' ? 'an invalid' : 'an authenticating'} user${r[5] ? ' before authentication finished' : ''}`, { srcIp: r[3], port: Number(r[4]), invalidUser: r[1] === 'invalid' });
  r = RE.sshMaxAuth.exec(m);
  if (r) return base(ev, 'ssh-maxauth', 'failure', 'sshd', r[2], 'maximum authentication attempts exceeded', { srcIp: r[3], port: Number(r[4]), invalidUser: !!r[1] });
  r = RE.sshClosedAnon.exec(m);
  if (r) return r[3] ? base(ev, 'ssh-probe', 'info', 'sshd', '', 'connection closed before any login was tried', { srcIp: r[1], port: Number(r[2]) }) : base(ev, 'ssh-disconnect', 'info', 'sshd', '', 'connection closed', { srcIp: r[1], port: Number(r[2]) });
  r = RE.sshRecvDisc.exec(m);
  if (r) return base(ev, 'ssh-disconnect', 'info', 'sshd', '', `disconnect: ${r[4]}${r[5] ? ' (before authentication)' : ''}`, { srcIp: r[1], port: Number(r[2]) });
  r = RE.sshDisconnected.exec(m);
  if (r) return base(ev, 'ssh-disconnect', 'info', 'sshd', '', 'disconnected', { srcIp: r[1], port: Number(r[2]) });
  r = RE.sshNoId.exec(m);
  if (r) return base(ev, 'ssh-probe', 'info', 'sshd', '', 'no SSH identification string was sent (port scan or non-SSH client)', { srcIp: r[1] });
  r = RE.sshBadProto.exec(m);
  if (r) return base(ev, 'ssh-probe', 'info', 'sshd', '', `not an SSH client: ${r[1].slice(0, 80)}`, { srcIp: r[2] });
  r = RE.sshNegotiate.exec(m);
  if (r) return base(ev, 'ssh-probe', 'info', 'sshd', '', `no common algorithm: ${r[3].slice(0, 100)}`, { srcIp: r[1], port: Number(r[2]) });
  r = RE.sshBanner.exec(m);
  if (r) return base(ev, 'ssh-probe', 'info', 'sshd', '', `banner exchange: ${r[3].slice(0, 100)}`, { srcIp: r[1], port: Number(r[2]) });
  r = RE.sshTimeout.exec(m);
  if (r) return base(ev, 'ssh-probe', 'info', 'sshd', '', 'timeout before authentication', { srcIp: r[1] });
  if (RE.sshListen.test(m)) return base(ev, 'service-event', 'info', 'sshd', '', m);
  return null;
}

function parsePam(ev: LogEvent, m: string, tag: string): AuthEvent | null {
  let r = RE.pamAuthFail.exec(m);
  if (r) {
    const kv = pamKeyVals(r[2]);
    return base(ev, 'pam-auth-failure', 'failure', `pam:${r[1]}`, kv.user ?? '', 'PAM authentication failure', { actor: kv.ruser || kv.logname || undefined, srcIp: kv.rhost || undefined, tty: kv.tty || undefined });
  }
  r = RE.pamMore.exec(m);
  if (r) {
    const kv = pamKeyVals(r[2]);
    return base(ev, 'pam-auth-failure', 'failure', `pam:${tag || 'sshd'}`, kv.user ?? '', `${r[1]} more authentication failures`, { srcIp: kv.rhost || undefined, tty: kv.tty || undefined });
  }
  r = RE.pamSession.exec(m);
  if (r) {
    const by = r[5] ? /^([^(]*)(?:\(uid=(\d+)\))?$/.exec(r[5].trim()) : null;
    return base(ev, r[2] === 'opened' ? 'session-opened' : 'session-closed', 'info', `pam:${r[1]}`, r[3], `session ${r[2]}${r[4] ? ` (uid ${r[4]})` : ''}`, { actor: by?.[1] || undefined });
  }
  r = RE.pamChauthtok.exec(m);
  if (r) return base(ev, 'password-changed', 'info', `pam:${r[1]}`, r[2], 'password changed');
  return null;
}

function parseSudo(ev: LogEvent, m: string): AuthEvent | null {
  const r = RE.sudoCmd.exec(m);
  if (!r || !/\bCOMMAND=|incorrect password|NOT in sudoers|not allowed/.test(r[2])) return null;
  const actor = r[1];
  const rest = r[2];
  const ci = rest.indexOf('COMMAND=');
  const command = ci >= 0 ? rest.slice(ci + 8) : undefined;
  const head = ci >= 0 ? rest.slice(0, ci) : rest;
  const kv: Record<string, string> = {};
  const prefix: string[] = [];
  for (const seg of head.split(' ; ')) {
    const t = seg.trim().replace(/;$/, '');
    const e = t.indexOf('=');
    if (e > 0 && /^[A-Z]+$/.test(t.slice(0, e))) kv[t.slice(0, e)] = t.slice(e + 1);
    else if (t) prefix.push(t);
  }
  const target = kv.USER ?? 'root';
  const text = prefix.join('; ');
  const common: Partial<AuthEvent> = { actor, command, tty: kv.TTY };
  if (/NOT in sudoers/.test(text)) return base(ev, 'sudo-not-allowed', 'failure', 'sudo', target, 'user is not in sudoers', common);
  if (/command not allowed/.test(text)) return base(ev, 'sudo-not-allowed', 'failure', 'sudo', target, 'command not allowed by sudoers', common);
  if (/incorrect password/.test(text)) return base(ev, 'sudo-failure', 'failure', 'sudo', target, text, common);
  return base(ev, 'sudo-command', 'success', 'sudo', target, `ran as ${target}${kv.PWD ? ` from ${kv.PWD}` : ''}`, common);
}

function parseSu(ev: LogEvent, m: string, tag: string): AuthEvent | null {
  let r = RE.suOk.exec(m);
  if (r) return base(ev, 'su-success', 'success', tag, r[1], 'su succeeded', { actor: r[2] });
  r = RE.suTo.exec(m);
  if (r) return base(ev, 'su-success', 'success', tag, r[1], 'su succeeded', { actor: r[2], tty: r[3] });
  r = RE.suFail.exec(m);
  if (r) return base(ev, 'su-failure', 'failure', tag, r[1], 'su failed', { actor: r[2] });
  r = RE.suFailTo.exec(m);
  if (r) return base(ev, 'su-failure', 'failure', tag, r[1], 'su failed', { actor: r[2], tty: r[3] });
  return null;
}

function parseShadow(ev: LogEvent, m: string, tag: string): AuthEvent | null {
  let r = RE.newUser.exec(m);
  if (r) return base(ev, 'user-added', 'info', tag, r[1], `UID ${r[2]}, GID ${r[3]}, home ${r[4]}, shell ${r[5]}`, { detail: `UID ${r[2]}, GID ${r[3]}, home ${r[4]}, shell ${r[5]}`, command: r[2] });
  r = RE.newGroup.exec(m);
  if (r) return base(ev, 'group-added', 'info', tag, r[1], `new group, GID ${r[2]}`);
  r = RE.addGroup.exec(m);
  if (r) return base(ev, 'group-membership', 'info', tag, r[1], `added to group ${r[2]}`, { command: r[2] });
  r = RE.delGroup.exec(m);
  if (r) return base(ev, 'group-membership', 'info', tag, r[1] ?? r[3], `removed from group ${r[2] ?? r[4]}`);
  r = RE.deleteUser.exec(m);
  if (r) return base(ev, 'user-deleted', 'info', tag, r[1], 'account deleted');
  r = RE.changeUser.exec(m);
  if (r) return base(ev, 'user-modified', 'info', tag, r[1], r[2]);
  return null;
}

export function recognizeAuth(ev: LogEvent): AuthEvent | null {
  const tag = ev.tag.toLowerCase();
  const m = ev.message;
  if (tag.startsWith('sshd')) return parseSshd(ev, m) ?? parsePam(ev, m, 'sshd');
  if (tag === 'sudo') return parseSudo(ev, m) ?? parsePam(ev, m, 'sudo');
  if (tag === 'su' || tag === 'su-l') return parseSu(ev, m, 'su') ?? parsePam(ev, m, tag);
  if (tag === 'login') {
    let r = RE.loginFail.exec(m);
    if (r) return base(ev, 'login-failed', 'failure', 'login', r[3], `failed console login on ${r[2]}`, { tty: r[2] });
    r = RE.rootLogin.exec(m);
    if (r) return base(ev, 'root-login', 'success', 'login', 'root', `root login on ${r[1]}`, { tty: r[1] });
    return parsePam(ev, m, 'login');
  }
  if (SHADOW_TAGS.has(tag)) return parseShadow(ev, m, tag) ?? parsePam(ev, m, tag);
  if (tag === 'systemd-logind') {
    const r = RE.logindNew.exec(m);
    if (r) return base(ev, 'session-opened', 'info', 'systemd-logind', r[2], `new session ${r[1]}`);
    return null;
  }
  if (m.startsWith('pam_unix(')) return parsePam(ev, m, tag);
  return null;
}

// ---------------------------------------------------------------------------
// Collection (streaming)

export interface Unrecognised {
  pattern: string;
  count: number;
  sample: string;
  line: number;
}

export class AuthCollector {
  events: AuthEvent[] = [];
  sshdLines = 0;
  sshdRecognised = 0;
  /** Sum of "last message repeated N times" counts: lines the system did not write. */
  repeatedLines = 0;
  /** Events dropped because the collector was full. */
  dropped = 0;
  private unrec = new Map<string, Unrecognised>();

  constructor(readonly maxEvents = 500_000) {}

  add(ev: LogEvent): AuthEvent | null {
    this.repeatedLines += repeatedCount(ev.message);
    const a = recognizeAuth(ev);
    if (ev.tag.toLowerCase().startsWith('sshd')) {
      this.sshdLines++;
      if (a) this.sshdRecognised++;
      else {
        const key = ev.message.replace(/\d+/g, '<n>').slice(0, 120);
        const u = this.unrec.get(key);
        if (u) u.count++;
        else if (this.unrec.size < 300) this.unrec.set(key, { pattern: key, count: 1, sample: ev.message.slice(0, 200), line: ev.line });
      }
    }
    if (!a) return null;
    if (this.events.length >= this.maxEvents) {
      this.dropped++;
      return null;
    }
    this.events.push(a);
    return a;
  }

  unrecognised(limit = 15): Unrecognised[] {
    return [...this.unrec.values()].sort((a, b) => b.count - a.count).slice(0, limit);
  }
}

// ---------------------------------------------------------------------------
// Analysis

export interface AuthOptions {
  /** Window for rate-based detections, in seconds. */
  windowSeconds: number;
  /** Failed attempts from one address inside the window that count as brute force. */
  bruteForceAttempts: number;
  /** Distinct account names from one address inside the window that count as password spraying. */
  sprayAccounts: number;
  /** Distinct addresses failing against one account (with at least `bruteForceAttempts` attempts) inside the window. */
  distributedAddresses: number;
  /** Failed attempts from an address, inside the window before a successful login from it, that are reported. */
  failuresBeforeSuccess: number;
  /** Distinct non-existent account names tried from one address (anywhere in the log). */
  enumerationNames: number;
}

export const DEFAULT_AUTH_OPTIONS: AuthOptions = { windowSeconds: 600, bruteForceAttempts: 10, sprayAccounts: 5, distributedAddresses: 5, failuresBeforeSuccess: 5, enumerationNames: 5 };

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface AuthFinding {
  severity: FindingSeverity;
  code: string;
  title: string;
  message: string;
  ip?: string;
  user?: string;
  count: number;
  firstLine: number;
  lastLine: number;
  firstTs: string;
  lastTs: string;
  /** Order keys of the first and last event (see syslog.ts). */
  firstT: number;
  lastT: number;
}

export interface IpRow {
  ip: string;
  attempts: number;
  successes: number;
  probes: number;
  users: string[];
  invalidUsers: string[];
  firstTs: string;
  lastTs: string;
  firstT: number;
  lastT: number;
  firstLine: number;
}

export interface UserRow {
  user: string;
  attempts: number;
  successes: number;
  ips: string[];
  methods: string[];
  /** The account never existed on the host (only seen as an invalid user). */
  invalid: boolean;
  lastSuccessTs: string;
}

export interface SudoRow {
  actor: string;
  target: string;
  commands: number;
  failures: number;
  samples: string[];
}

export interface KeyRow {
  user: string;
  keyType: string;
  fingerprint: string;
  logins: number;
  ips: string[];
}

export interface AuthReport {
  attempts: AuthEvent[];
  successes: AuthEvent[];
  byIp: IpRow[];
  byUser: UserRow[];
  sudo: SudoRow[];
  keys: KeyRow[];
  accountChanges: AuthEvent[];
  findings: AuthFinding[];
  counts: Record<string, number>;
}

const PRIV_GROUPS = new Set(['sudo', 'wheel', 'admin', 'root', 'docker', 'lxd', 'shadow', 'disk', 'adm', 'sys', 'staff']);
const FAIL_SIGNAL: ReadonlySet<AuthKind> = new Set(['ssh-invalid-user', 'ssh-preauth-close', 'ssh-maxauth']);

/**
 * Failed-attempt list, de-duplicated per connection (see the file header). Sorted by time.
 */
export function failedAttempts(events: AuthEvent[]): AuthEvent[] {
  const out: AuthEvent[] = [];
  const conn = new Map<string, { failed: boolean; pending: AuthEvent | null }>();
  for (const a of events) {
    const isSsh = a.service === 'sshd' || a.service === 'pam:sshd';
    const isFailedLine = a.kind === 'ssh-failed';
    const isSignal = FAIL_SIGNAL.has(a.kind) || (a.kind === 'pam-auth-failure' && isSsh && !!a.srcIp);
    if (!isFailedLine && !isSignal) continue;
    if (!a.srcIp) continue;
    const key = a.ev.pid !== null ? `${a.ev.host}|${a.ev.pid}` : `line:${a.ev.line}`;
    let c = conn.get(key);
    if (!c) {
      c = { failed: false, pending: null };
      conn.set(key, c);
    }
    if (isFailedLine) {
      c.failed = true;
      out.push(a);
    } else if (!c.pending) c.pending = a;
  }
  for (const c of conn.values()) if (!c.failed && c.pending) out.push(c.pending);
  return out.sort((x, y) => x.ev.t - y.ev.t || x.ev.line - y.ev.line);
}

interface WindowHit {
  i: number;
  j: number;
}

/** Largest number of items within `windowMs`, over a time-sorted list. */
function densestWindow(list: AuthEvent[], windowMs: number): WindowHit {
  let best: WindowHit = { i: 0, j: -1 };
  let i = 0;
  for (let j = 0; j < list.length; j++) {
    while (list[j].ev.t - list[i].ev.t > windowMs) i++;
    if (j - i > best.j - best.i) best = { i, j };
  }
  return best;
}

const sev = (cond: boolean, a: FindingSeverity, b: FindingSeverity): FindingSeverity => (cond ? a : b);

export function analyzeAuth(events: AuthEvent[], optsIn: Partial<AuthOptions> = {}): AuthReport {
  const o = { ...DEFAULT_AUTH_OPTIONS, ...optsIn };
  const W = o.windowSeconds * 1000;
  const attempts = failedAttempts(events);
  const successes = events.filter((e) => e.kind === 'ssh-accepted');
  const counts: Record<string, number> = {};
  for (const e of events) counts[e.kind] = (counts[e.kind] ?? 0) + 1;
  const findings: AuthFinding[] = [];

  // ---- per address
  interface IpAcc { attempts: AuthEvent[]; successes: AuthEvent[]; probes: number; users: Set<string>; invalid: Set<string>; first: AuthEvent; last: AuthEvent }
  const ips = new Map<string, IpAcc>();
  const touch = (a: AuthEvent): IpAcc | null => {
    if (!a.srcIp) return null;
    let r = ips.get(a.srcIp);
    if (!r) {
      r = { attempts: [], successes: [], probes: 0, users: new Set(), invalid: new Set(), first: a, last: a };
      ips.set(a.srcIp, r);
    }
    if (a.ev.t < r.first.ev.t) r.first = a;
    if (a.ev.t > r.last.ev.t) r.last = a;
    return r;
  };
  for (const a of attempts) {
    const r = touch(a);
    if (!r) continue;
    r.attempts.push(a);
    if (a.user) r.users.add(a.user);
  }
  for (const a of events) {
    if (a.kind === 'ssh-accepted') {
      const r = touch(a);
      r?.successes.push(a);
      if (r && a.user) r.users.add(a.user);
    } else if (a.kind === 'ssh-probe') {
      const r = touch(a);
      if (r) r.probes++;
    }
    if ((a.kind === 'ssh-invalid-user' || (a.kind === 'ssh-failed' && a.invalidUser) || (a.kind === 'ssh-preauth-close' && a.invalidUser)) && a.srcIp && a.user) {
      touch(a)?.invalid.add(a.user);
    }
  }

  for (const [ip, r] of ips) {
    // brute force
    if (r.attempts.length >= o.bruteForceAttempts) {
      const w = densestWindow(r.attempts, W);
      const n = w.j - w.i + 1;
      if (n >= o.bruteForceAttempts) {
        const a0 = r.attempts[w.i];
        const a1 = r.attempts[w.j];
        const users = new Set(r.attempts.slice(w.i, w.j + 1).map((x) => x.user));
        findings.push({ severity: 'high', code: 'brute-force', title: 'Brute-force pattern', ip, count: n, firstLine: a0.ev.line, lastLine: a1.ev.line, firstTs: a0.ev.tsText, lastTs: a1.ev.tsText, firstT: a0.ev.t, lastT: a1.ev.t,
          message: `${ip} made ${n} failed attempts within ${o.windowSeconds} s (against ${users.size} account${users.size === 1 ? '' : 's'}; ${r.attempts.length} in total in this log).` });
      }
    }
    // password spraying: many accounts in a window
    if (r.users.size >= o.sprayAccounts) {
      let bestN = 0;
      let bi = 0;
      let bj = -1;
      let lo = 0;
      const win = new Map<string, number>();
      for (let hi = 0; hi < r.attempts.length; hi++) {
        const u = r.attempts[hi].user;
        win.set(u, (win.get(u) ?? 0) + 1);
        while (r.attempts[hi].ev.t - r.attempts[lo].ev.t > W) {
          const lu = r.attempts[lo].user;
          const c = (win.get(lu) ?? 1) - 1;
          if (c === 0) win.delete(lu);
          else win.set(lu, c);
          lo++;
        }
        if (win.size > bestN) {
          bestN = win.size;
          bi = lo;
          bj = hi;
        }
      }
      if (bestN >= o.sprayAccounts) {
        const a0 = r.attempts[bi];
        const a1 = r.attempts[bj];
        findings.push({ severity: 'high', code: 'password-spraying', title: 'Many different accounts tried', ip, count: bestN, firstLine: a0.ev.line, lastLine: a1.ev.line, firstTs: a0.ev.tsText, lastTs: a1.ev.tsText, firstT: a0.ev.t, lastT: a1.ev.t,
          message: `${ip} tried ${bestN} different account names within ${o.windowSeconds} s. Few attempts per account with many accounts is typical of password spraying or a username scan.` });
      }
    }
    if (r.invalid.size >= o.enumerationNames) {
      findings.push({ severity: 'medium', code: 'user-enumeration', title: 'Non-existent account names tried', ip, count: r.invalid.size, firstLine: r.first.ev.line, lastLine: r.last.ev.line, firstTs: r.first.ev.tsText, lastTs: r.last.ev.tsText, firstT: r.first.ev.t, lastT: r.last.ev.t,
        message: `${ip} tried ${r.invalid.size} account names that do not exist on this host (for example ${[...r.invalid].slice(0, 4).join(', ')}).` });
    }
    // success after failures
    for (const s of r.successes) {
      const before = r.attempts.filter((x) => x.ev.t <= s.ev.t && s.ev.t - x.ev.t <= W);
      if (before.length >= o.failuresBeforeSuccess) {
        const a0 = before[0];
        const strong = before.length >= o.bruteForceAttempts;
        findings.push({ severity: sev(strong, 'critical', 'high'), code: 'success-after-failures', title: 'Login succeeded after repeated failures', ip, user: s.user, count: before.length, firstLine: a0.ev.line, lastLine: s.ev.line, firstTs: a0.ev.tsText, lastTs: s.ev.tsText, firstT: a0.ev.t, lastT: s.ev.t,
          message: `${ip} logged in as "${s.user}" (${s.method ?? 'unknown method'}) after ${before.length} failed attempts in the previous ${o.windowSeconds} s. This can be a compromised credential or a user mistyping a password: check the account, the method and whether the address is expected.` });
      }
    }
  }

  // ---- distributed attack on one account
  const byUserAttempts = new Map<string, AuthEvent[]>();
  for (const a of attempts) if (a.user) (byUserAttempts.get(a.user) ?? byUserAttempts.set(a.user, []).get(a.user)!).push(a);
  for (const [user, list] of byUserAttempts) {
    if (list.length < o.bruteForceAttempts) continue;
    let lo = 0;
    const win = new Map<string, number>();
    let bestIps = 0;
    let bi = 0;
    let bj = 0;
    for (let hi = 0; hi < list.length; hi++) {
      const ip = list[hi].srcIp ?? '';
      win.set(ip, (win.get(ip) ?? 0) + 1);
      while (list[hi].ev.t - list[lo].ev.t > W) {
        const lip = list[lo].srcIp ?? '';
        const c = (win.get(lip) ?? 1) - 1;
        if (c === 0) win.delete(lip);
        else win.set(lip, c);
        lo++;
      }
      if (hi - lo + 1 >= o.bruteForceAttempts && win.size > bestIps) {
        bestIps = win.size;
        bi = lo;
        bj = hi;
      }
    }
    if (bestIps >= o.distributedAddresses) {
      const a0 = list[bi];
      const a1 = list[bj];
      findings.push({ severity: 'medium', code: 'distributed-attack', title: 'One account attacked from many addresses', user, count: bestIps, firstLine: a0.ev.line, lastLine: a1.ev.line, firstTs: a0.ev.tsText, lastTs: a1.ev.tsText, firstT: a0.ev.t, lastT: a1.ev.t,
        message: `Account "${user}" had ${bj - bi + 1} failed attempts from ${bestIps} different addresses within ${o.windowSeconds} s.` });
    }
  }

  // ---- single-event findings
  const one = (e: AuthEvent, severity: FindingSeverity, code: string, title: string, message: string): AuthFinding => ({ severity, code, title, message, ip: e.srcIp, user: e.user, count: 1, firstLine: e.ev.line, lastLine: e.ev.line, firstTs: e.ev.tsText, lastTs: e.ev.tsText, firstT: e.ev.t, lastT: e.ev.t });
  for (const e of events) {
    if (e.kind === 'ssh-accepted' && e.user === 'root') {
      findings.push(one(e, e.method === 'password' ? 'high' : 'medium', 'root-ssh-login', 'Direct root login over SSH', `root logged in over SSH from ${e.srcIp} using ${e.method}. ${e.method === 'password' ? 'Password login for root is a common compromise path.' : 'Confirm that direct root login is intended on this host.'}`));
    }
    if (e.kind === 'user-added' && e.command === '0') findings.push(one(e, 'critical', 'new-uid0-account', 'New account with UID 0', `Account "${e.user}" was created with UID 0 (root-equivalent). ${e.detail}.`));
    if (e.kind === 'group-membership' && e.detail.startsWith('added') && e.command && PRIV_GROUPS.has(e.command)) {
      findings.push(one(e, e.command === 'adm' || e.command === 'staff' || e.command === 'sys' ? 'medium' : 'high', 'privileged-group-add', 'Account added to a privileged group', `"${e.user}" was added to the "${e.command}" group.${e.command === 'docker' || e.command === 'lxd' ? ' Membership of this group is effectively root.' : ''}`));
    }
    if (e.kind === 'sudo-not-allowed') findings.push(one(e, 'medium', 'sudo-denied', 'sudo attempt denied', `${e.actor} tried to run a command as ${e.user} via sudo and was refused (${e.detail}): ${e.command ?? ''}`));
  }

  // ---- tables
  const byIp: IpRow[] = [...ips.entries()].map(([ip, r]) => ({
    ip, attempts: r.attempts.length, successes: r.successes.length, probes: r.probes, users: [...r.users].slice(0, 50), invalidUsers: [...r.invalid].slice(0, 50),
    firstTs: r.first.ev.tsText, lastTs: r.last.ev.tsText, firstT: r.first.ev.t, lastT: r.last.ev.t, firstLine: r.first.ev.line,
  })).sort((a, b) => b.attempts - a.attempts || b.probes - a.probes || b.successes - a.successes);

  const users = new Map<string, { attempts: number; successes: number; ips: Set<string>; methods: Set<string>; invalid: boolean; real: boolean; lastSuccess: AuthEvent | null }>();
  const u = (name: string) => users.get(name) ?? users.set(name, { attempts: 0, successes: 0, ips: new Set(), methods: new Set(), invalid: false, real: false, lastSuccess: null }).get(name)!;
  for (const a of attempts) {
    if (!a.user) continue;
    const r = u(a.user);
    r.attempts++;
    if (a.srcIp) r.ips.add(a.srcIp);
    if (a.invalidUser) r.invalid = true;
    else r.real = true;
  }
  for (const a of successes) {
    const r = u(a.user);
    r.successes++;
    r.real = true;
    if (a.srcIp) r.ips.add(a.srcIp);
    if (a.method) r.methods.add(a.method);
    if (!r.lastSuccess || a.ev.t >= r.lastSuccess.ev.t) r.lastSuccess = a;
  }
  const byUser: UserRow[] = [...users.entries()].map(([user, r]) => ({ user, attempts: r.attempts, successes: r.successes, ips: [...r.ips].slice(0, 50), methods: [...r.methods], invalid: r.invalid && !r.real, lastSuccessTs: r.lastSuccess?.ev.tsText ?? '' }))
    .sort((a, b) => b.attempts - a.attempts || b.successes - a.successes);

  const sudoMap = new Map<string, SudoRow>();
  for (const e of events) {
    if (e.kind !== 'sudo-command' && e.kind !== 'sudo-failure' && e.kind !== 'sudo-not-allowed') continue;
    const k = `${e.actor}\u0000${e.user}`;
    const r = sudoMap.get(k) ?? sudoMap.set(k, { actor: e.actor ?? '', target: e.user, commands: 0, failures: 0, samples: [] }).get(k)!;
    if (e.kind === 'sudo-command') {
      r.commands++;
      if (e.command && r.samples.length < 5 && !r.samples.includes(e.command)) r.samples.push(e.command);
    } else r.failures++;
  }
  const keyMap = new Map<string, KeyRow>();
  for (const e of successes) {
    if (!e.fingerprint) continue;
    const k = `${e.user}\u0000${e.fingerprint}`;
    const r = keyMap.get(k) ?? keyMap.set(k, { user: e.user, keyType: e.keyType ?? '', fingerprint: e.fingerprint, logins: 0, ips: [] }).get(k)!;
    r.logins++;
    if (e.srcIp && !r.ips.includes(e.srcIp)) r.ips.push(e.srcIp);
  }
  const accountChanges = events.filter((e) => ['user-added', 'group-added', 'group-membership', 'user-modified', 'user-deleted', 'password-changed'].includes(e.kind));

  const order: Record<FindingSeverity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  findings.sort((a, b) => order[b.severity] - order[a.severity] || b.count - a.count);
  return { attempts, successes, byIp, byUser, sudo: [...sudoMap.values()].sort((a, b) => b.commands - a.commands), keys: [...keyMap.values()].sort((a, b) => b.logins - a.logins), accountChanges, findings, counts };
}
