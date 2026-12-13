/**
 * systemd unit files (.service, .timer, .socket, .path and drop-ins such as override.conf).
 *
 * Only the text of one file is read. Drop-ins, `systemctl cat`, masks, templates (foo@.service) and the unit that a
 * timer or socket triggers are not resolved, so the effective configuration of a real system can differ from the
 * file that is shown. systemd does not interpret shell syntax (pipes, redirects, &&) in Exec lines unless the
 * program is a shell started with -c; rules that look for such syntax are leads, not proof that it would work.
 */
import { analyzeCommand, leadingWord, MAX_COMMAND_CHARS, type CommandFinding } from './commandRules';
import { execPaths, hiddenComponent, isFlag, makeFinding, RuleTally, WRITABLE_PATH, type ExtraRule, type RuleSummary } from './findings';

export type UnitScope = 'system' | 'user';
export type UnitKind = 'service' | 'timer' | 'socket' | 'path' | 'other';

export interface UnitDirective {
  section: string;
  key: string;
  value: string;
  /** First physical line of the directive (continued lines are joined). */
  line: number;
}

export interface UnitExec {
  key: string;
  line: number;
  /** Prefix characters such as - @ + ! : in front of the program. */
  prefix: string;
  /** The command after the prefix, as written. */
  command: string;
}

export interface UnitParse {
  kind: UnitKind;
  sections: { name: string; line: number }[];
  directives: UnitDirective[];
  execs: UnitExec[];
  invalid: { line: number; text: string; reason: string }[];
  lines: number;
  blankLines: number;
  comments: number;
  /** Empty "ExecStart=" lines, which clear commands set by an earlier file (drop-ins). */
  resets: number;
}

const MAX_JOIN_LINES = 500;
const MAX_JOIN_CHARS = 262_144;
function endsWithBackslash(s: string): boolean {
  let k = s.length - 1;
  while (k >= 0 && (s[k] === ' ' || s[k] === '\t')) k--;
  return k >= 0 && s[k] === '\\';
}

const EXEC_KEYS = new Set(['ExecStart', 'ExecStartPre', 'ExecStartPost', 'ExecStop', 'ExecStopPost', 'ExecReload', 'ExecCondition']);

export function parseUnit(rawLines: string[]): UnitParse {
  const lines = rawLines.length > 0 && rawLines[0].charCodeAt(0) === 0xfeff ? [rawLines[0].slice(1), ...rawLines.slice(1)] : rawLines;
  const out: UnitParse = { kind: 'other', sections: [], directives: [], execs: [], invalid: [], lines: lines.length, blankLines: 0, comments: 0, resets: 0 };
  let section = '';

  for (let i = 0; i < lines.length; i++) {
    const first = i + 1;
    // A trailing backslash joins the next line (replaced by a space). The joining is capped so a hostile file cannot make it quadratic.
    const parts: string[] = [lines[i]];
    let size = lines[i].length;
    const isComment = /^\s*[#;]/.test(lines[i]);
    while (!isComment && endsWithBackslash(parts[parts.length - 1]) && i + 1 < lines.length && parts.length < MAX_JOIN_LINES && size < MAX_JOIN_CHARS) {
      parts[parts.length - 1] = parts[parts.length - 1].slice(0, parts[parts.length - 1].lastIndexOf('\\')).trimEnd();
      const next = lines[i + 1].trim();
      parts.push(next);
      size += next.length;
      i++;
    }
    const text = parts.join(' ');
    const t = text.trim();
    if (t === '') {
      out.blankLines++;
      continue;
    }
    if (t[0] === '#' || t[0] === ';') {
      out.comments++;
      continue;
    }
    const sec = /^\[([^\]]+)\]$/.exec(t);
    if (sec) {
      section = sec[1];
      out.sections.push({ name: section, line: first });
      continue;
    }
    const kv = /^([A-Za-z0-9_-]+)\s*=\s*([\s\S]*)$/.exec(t);
    if (!kv) {
      out.invalid.push({ line: first, text: t.slice(0, 300), reason: 'neither a [Section] header nor a Key=Value line' });
      continue;
    }
    if (section === '') {
      out.invalid.push({ line: first, text: t.slice(0, 300), reason: 'assignment before any [Section] header' });
      continue;
    }
    const key = kv[1];
    const value = kv[2].trim();
    out.directives.push({ section, key, value, line: first });
    if (EXEC_KEYS.has(key)) {
      if (value === '') out.resets++;
      else {
        const pm = /^([@\-:+!]+)\s*([\s\S]*)$/.exec(value);
        out.execs.push({ key, line: first, prefix: pm ? pm[1] : '', command: pm ? pm[2] : value });
      }
    }
  }
  const names = new Set(out.sections.map((s) => s.name));
  out.kind = names.has('Service') ? 'service' : names.has('Timer') ? 'timer' : names.has('Socket') ? 'socket' : names.has('Path') ? 'path' : 'other';
  return out;
}

/** Time span as written in systemd.time (`30s`, `5min`, `1h 30min`, `90`) in seconds, or null if it is not understood. */
export function parseSpan(text: string): number | null {
  const t = text.trim();
  if (t === '') return null;
  const UNIT: Record<string, number> = { us: 1e-6, usec: 1e-6, ms: 1e-3, msec: 1e-3, s: 1, sec: 1, second: 1, seconds: 1, m: 60, min: 60, minute: 60, minutes: 60, h: 3600, hr: 3600, hour: 3600, hours: 3600, d: 86400, day: 86400, days: 86400, w: 604800, week: 604800, weeks: 604800, M: 2629800, month: 2629800, months: 2629800, y: 31557600, year: 31557600, years: 31557600 };
  const rx = /(\d+(?:\.\d+)?)\s*([a-zA-Z]*)\s*/y;
  let total = 0;
  let pos = 0;
  while (pos < t.length) {
    rx.lastIndex = pos;
    const m = rx.exec(t);
    if (!m) return null;
    const mult = m[2] === '' ? 1 : UNIT[m[2]];
    if (mult === undefined) return null;
    total += Number(m[1]) * mult;
    pos = rx.lastIndex;
  }
  return total;
}

// ---------------------------------------------------------------------------

export const UNIT_RULES: ExtraRule[] = [
  { id: 'unit-exec-writable-path', category: 'privilege-escalation', severity: 'medium', title: 'Runs as root a file that other users can change', why: 'A system service without User= runs as root; if its program lives under /tmp, /home or a user directory, whoever can write there can run code as root.', benign: 'A directory that only root can write, or a service that really is meant to run from a home directory.' },
  { id: 'unit-hidden-path', category: 'persistence', severity: 'medium', title: 'Runs a file in a hidden directory or with a hidden name', why: 'A leading dot hides the file from plain directory listings.', benign: 'Tools that install under ~/.something (nvm, cargo, pyenv are ignored here).' },
  { id: 'unit-argv0', category: 'defense-evasion', severity: 'medium', title: 'Starts the program under a different process name', why: 'The "@" prefix lets the unit choose argv[0], the name shown by ps and top, so a program can pose as another one.', benign: 'Occasionally used by wrapper programs that care about their own name.' },
  { id: 'unit-exec-full-privileges', category: 'privilege-escalation', severity: 'medium', title: 'Exec line runs with full privileges although User= is set', why: 'The "+" prefix ignores User=, Group= and most sandboxing for that one command, so it runs as root while the rest of the service does not.', benign: 'Services that drop privileges but must prepare a directory or a device as root first (ExecStartPre=+...).' },
  { id: 'unit-capabilities', category: 'privilege-escalation', severity: 'medium', title: 'Grants powerful capabilities', why: 'CAP_SYS_ADMIN, CAP_SETUID/SETGID, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_SYS_PTRACE, CAP_SYS_MODULE and CAP_SYS_RAWIO let an unprivileged service escalate or read anything.', benign: 'Monitoring and container tools sometimes need one of them.' },
  { id: 'unit-env-preload', category: 'persistence', severity: 'high', title: 'Sets LD_PRELOAD or LD_AUDIT for the service', why: 'The named library is loaded into the service process and can hook any of its library calls.', benign: 'Allocators (jemalloc) and some profilers document it.' },
  { id: 'unit-env-library-path', category: 'persistence', severity: 'medium', title: 'LD_LIBRARY_PATH points at a writable or relative location', why: 'Libraries are searched there first, so a planted library replaces a legitimate one.', benign: 'Vendor software installed in its own directory.' },
  { id: 'unit-envfile-writable', category: 'privilege-escalation', severity: 'medium', title: 'Reads environment variables from a writable location', why: 'The file can set LD_PRELOAD, PATH or credentials for the service; anyone who can change it controls the service environment.', benign: 'Per-user services reading a file from their own home.' },
  { id: 'unit-respawn', category: 'persistence', severity: 'info', title: 'Restarts quickly after it stops', why: 'Restart=always (or on-success) or a restart delay of five seconds or less brings the program back right after it is killed.', benign: 'The normal setting for daemons.' },
  { id: 'unit-timer-frequent', category: 'execution', severity: 'info', title: 'Timer fires every minute or more often', why: 'Very short intervals are typical of beaconing and watchdog jobs.', benign: 'Monitoring and queue workers.' },
  { id: 'unit-socket-listen', category: 'execution', severity: 'low', title: 'Opens a listening socket', why: 'A socket unit makes systemd listen on a port or path and start a service for each connection or on the first one; that is how a bind-shell style service can be dressed up as a unit.', benign: 'Ordinary network services and local IPC.' },
];

const U = Object.fromEntries(UNIT_RULES.map((r) => [r.id, r])) as Record<string, ExtraRule>;
const RISKY_CAPS = /\bCAP_(?:SYS_ADMIN|SETUID|SETGID|DAC_OVERRIDE|DAC_READ_SEARCH|SYS_PTRACE|SYS_MODULE|SYS_RAWIO)\b/;
const CALENDAR_FREQUENT = /^(?:minutely|secondly|(?:\*-\*-\*\s+)?\*:\*(?::\*|:00)?|(?:\*-\*-\*\s+)?\*:0\/1(?::\d+)?)$/i;

export interface UnitSummary {
  description: string | null;
  /** What the file says about who runs it. */
  runsAs: string;
  user: string | null;
  group: string | null;
  dynamicUser: boolean;
  type: string | null;
  restart: string | null;
  restartSec: string | null;
  wantedBy: string[];
  timer: { calendar: string[]; afterBoot: string[]; interval: string[]; persistent: string | null; unit: string | null };
  listen: string[];
  accept: string | null;
  environment: string[];
  environmentFiles: string[];
}

export interface UnitAnalysis {
  parse: UnitParse;
  scope: UnitScope;
  summary: UnitSummary;
  /** Findings by line number. */
  findings: Map<number, CommandFinding[]>;
  rules: RuleSummary[];
  bySeverity: RuleTally['bySeverity'];
  flagged: number;
  /** Exec lines longer than MAX_COMMAND_CHARS (only the first part was checked). */
  truncated: number;
}

const last = (d: UnitDirective[], key: string, section?: string) => [...d].reverse().find((x) => x.key === key && (!section || x.section === section))?.value ?? null;
const all = (d: UnitDirective[], key: string) => d.filter((x) => x.key === key && x.value !== '');
const words = (v: string) => v.split(/\s+/).filter(Boolean);

export function analyzeUnit(parse: UnitParse, scope: UnitScope = 'system'): UnitAnalysis {
  const d = parse.directives;
  const user = last(d, 'User', 'Service');
  const dynamic = /^(?:yes|true|1|on)$/i.test(last(d, 'DynamicUser', 'Service') ?? '');
  const rootish = scope === 'system' && !dynamic && (user === null || user === '' || user === 'root' || user === '0');
  const summary: UnitSummary = {
    description: last(d, 'Description'),
    runsAs: scope === 'user' ? 'the user whose manager loads the unit (user unit)' : dynamic ? 'a dynamic user' : rootish ? `root${user ? '' : ' (no User= in this file; check drop-ins)'}` : (user as string),
    user,
    group: last(d, 'Group', 'Service'),
    dynamicUser: dynamic,
    type: last(d, 'Type', 'Service'),
    restart: last(d, 'Restart', 'Service'),
    restartSec: last(d, 'RestartSec', 'Service'),
    wantedBy: all(d, 'WantedBy').flatMap((x) => words(x.value)).concat(all(d, 'RequiredBy').flatMap((x) => words(x.value))),
    timer: {
      calendar: all(d, 'OnCalendar').map((x) => x.value),
      afterBoot: [...all(d, 'OnBootSec'), ...all(d, 'OnStartupSec'), ...all(d, 'OnActiveSec')].map((x) => `${x.key}=${x.value}`),
      interval: [...all(d, 'OnUnitActiveSec'), ...all(d, 'OnUnitInactiveSec')].map((x) => `${x.key}=${x.value}`),
      persistent: last(d, 'Persistent', 'Timer'),
      unit: last(d, 'Unit', 'Timer'),
    },
    listen: ['ListenStream', 'ListenDatagram', 'ListenSequentialPacket', 'ListenFIFO', 'ListenSpecial'].flatMap((k) => all(d, k).map((x) => `${x.key}=${x.value}`)),
    accept: last(d, 'Accept', 'Socket'),
    environment: all(d, 'Environment').map((x) => x.value),
    environmentFiles: all(d, 'EnvironmentFile').map((x) => x.value),
  };

  const findings = new Map<number, CommandFinding[]>();
  const tally = new RuleTally();
  const flaggedLines = new Set<number>();
  let truncated = 0;
  const add = (line: number, f: CommandFinding) => {
    const list = findings.get(line);
    if (list) list.push(f);
    else findings.set(line, [f]);
    tally.add(line, f);
    if (isFlag(f)) flaggedLines.add(line);
  };

  for (const ex of parse.execs) {
    const text = ex.command.length > MAX_COMMAND_CHARS ? ex.command.slice(0, MAX_COMMAND_CHARS) : ex.command;
    if (ex.command.length > MAX_COMMAND_CHARS) truncated++;
    for (const f of analyzeCommand(text, 'systemd')) add(ex.line, f);
    const paths = execPaths(text, leadingWord(text));
    if (rootish) {
      const p = paths.find((x) => WRITABLE_PATH.test(x));
      if (p) add(ex.line, makeFinding(U['unit-exec-writable-path'], p));
    }
    for (const p of paths) {
      const h = hiddenComponent(p);
      if (h) {
        add(ex.line, makeFinding(U['unit-hidden-path'], p));
        break;
      }
    }
    if (ex.prefix.includes('@')) add(ex.line, makeFinding(U['unit-argv0'], `${ex.key}=${ex.prefix}${ex.command}`.slice(0, 120)));
    if (ex.prefix.includes('+') && ((user !== null && user !== '' && user !== 'root' && user !== '0') || dynamic)) add(ex.line, makeFinding(U['unit-exec-full-privileges'], `${ex.key}=${ex.prefix}${ex.command}`.slice(0, 120)));
  }

  for (const x of d) {
    const v = x.value;
    if (x.key === 'AmbientCapabilities' && (RISKY_CAPS.test(v) || v.startsWith('~'))) add(x.line, makeFinding(U['unit-capabilities'], `${x.key}=${v}`));
    if (x.key === 'Environment') {
      if (/(?:^|[\s"'])(?:LD_PRELOAD|LD_AUDIT)=[^\s"']/.test(v)) add(x.line, makeFinding(U['unit-env-preload'], v));
      const lp = /LD_LIBRARY_PATH=([^\s"']*)/.exec(v);
      if (lp && lp[1] !== '' && lp[1].split(':').some((c) => c === '' || c === '.' || /^(?:\/tmp|\/var\/tmp|\/dev\/shm)(?:\/|$)|^\/home\/|^%h\//.test(c))) add(x.line, makeFinding(U['unit-env-library-path'], v));
    }
    if (x.key === 'EnvironmentFile') {
      const p = v.replace(/^-/, '');
      if (WRITABLE_PATH.test(p)) add(x.line, makeFinding(U['unit-envfile-writable'], p));
    }
    if (x.key === 'Restart' && x.section === 'Service') {
      const sec = parseSpan(summary.restartSec ?? '') ?? 0.1;
      const always = /^(?:always|on-success)$/i.test(v);
      const quick = /^(?:on-failure|on-abnormal|on-abort|on-watchdog)$/i.test(v) && sec <= 5;
      if (always || quick) add(x.line, makeFinding(U['unit-respawn'], `Restart=${v}${summary.restartSec ? ` RestartSec=${summary.restartSec}` : ' (default delay 100 ms)'}`));
    }
    if ((x.key === 'OnUnitActiveSec' || x.key === 'OnUnitInactiveSec') && x.section === 'Timer') {
      const s = parseSpan(v);
      if (s !== null && s > 0 && s <= 60) add(x.line, makeFinding(U['unit-timer-frequent'], `${x.key}=${v}`));
    }
    if (x.key === 'OnCalendar' && CALENDAR_FREQUENT.test(v.trim())) add(x.line, makeFinding(U['unit-timer-frequent'], `OnCalendar=${v}`));
    if (/^Listen(?:Stream|Datagram|SequentialPacket)$/.test(x.key) && x.section === 'Socket' && v !== '') add(x.line, makeFinding(U['unit-socket-listen'], `${x.key}=${v}`));
  }

  for (const list of findings.values()) list.sort((a, b) => rank(b) - rank(a));
  return { parse, scope, summary, findings, rules: tally.list(), bySeverity: tally.bySeverity, flagged: flaggedLines.size, truncated };
}

const RANKS = { critical: 4, high: 3, medium: 2, low: 1, info: 0 } as const;
const rank = (f: CommandFinding) => RANKS[f.severity];
