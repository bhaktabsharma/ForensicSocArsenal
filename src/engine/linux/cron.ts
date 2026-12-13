/**
 * Cron tables: user crontabs (`crontab -l`, /var/spool/cron/...) and system crontabs (/etc/crontab, /etc/cron.d/*).
 *
 * Not covered: scripts in /etc/cron.hourly|daily|weekly|monthly (they are programs, not tables), anacrontab, and
 * `at` jobs. Cron runs jobs in the host's local time zone (or CRON_TZ where supported); the table does not say which.
 */
import { analyzeCommand, leadingWord, MAX_COMMAND_CHARS, type CommandFinding } from './commandRules';
import { execPaths, hiddenComponent, isFlag, makeFinding, RuleTally, WRITABLE_PATH, type ExtraRule, type RuleSummary } from './findings';

export type CronMode = 'user' | 'system';

export interface CronEnv {
  line: number;
  name: string;
  value: string;
}

export interface CronJob {
  /** 1-based job number. */
  n: number;
  line: number;
  /** The line exactly as written. */
  raw: string;
  /** '*\/5 * * * *' or '@reboot'. */
  schedule: string;
  special: string | null;
  fields: [string, string, string, string, string] | null;
  /** System crontabs only. */
  user: string | null;
  /** Everything after the schedule (and user), up to the end of the line. */
  command: string;
  /** Text after the first unescaped % (cron feeds it to the command as standard input), or null. */
  stdin: string | null;
  /** The line starts with "-" (some cron implementations then do not log the job). */
  noLog: boolean;
  /** Human reading of the schedule, derived from the fields. */
  description: string;
  /** Runs on a day that matches the schedule (minutes x hours). null for @reboot. */
  runsPerDay: number | null;
  issues: string[];
  /** Environment assignments in effect for this job. */
  env: { shell: string | null; path: string | null; tz: string | null; mailto: string | null };
}

export interface CronParse {
  mode: CronMode;
  jobs: CronJob[];
  env: CronEnv[];
  /** Lines that are neither blank, a comment, an assignment nor a recognisable job. */
  invalid: { line: number; text: string; reason: string }[];
  lines: number;
  blankLines: number;
  comments: number;
}

export const CRON_MONTHS = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];
export const CRON_DAYS = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];
const SPECIAL: Record<string, { text: string; perDay: number | null }> = {
  '@reboot': { text: 'at boot', perDay: null },
  '@hourly': { text: 'hourly (minute 0)', perDay: 24 },
  '@daily': { text: 'daily at 00:00', perDay: 1 },
  '@midnight': { text: 'daily at 00:00', perDay: 1 },
  '@weekly': { text: 'weekly (Sunday 00:00)', perDay: 1 },
  '@monthly': { text: 'monthly (day 1, 00:00)', perDay: 1 },
  '@yearly': { text: 'yearly (1 January, 00:00)', perDay: 1 },
  '@annually': { text: 'yearly (1 January, 00:00)', perDay: 1 },
};

export interface FieldResult {
  values: number[];
  error: string | null;
}

/** Parses one cron field: `*`, numbers, `a-b`, lists, `/step`, and month/day names. */
export function parseCronField(text: string, lo: number, hi: number, names?: string[], nameBase = lo): FieldResult {
  const fail = (error: string): FieldResult => ({ values: [], error });
  if (text === '') return fail('empty');
  const set = new Set<number>();
  const value = (t: string): number | null => {
    if (/^\d+$/.test(t)) return Number(t);
    const i = names ? names.indexOf(t.toLowerCase()) : -1;
    return i >= 0 ? i + nameBase : null;
  };
  for (const part of text.split(',')) {
    const slash = part.split('/');
    if (slash.length > 2) return fail(`"${part}" has two steps`);
    let step = 1;
    if (slash.length === 2) {
      if (!/^\d+$/.test(slash[1]) || Number(slash[1]) < 1) return fail(`step "${slash[1]}" is not a positive number`);
      step = Number(slash[1]);
    }
    const base = slash[0];
    let a: number;
    let b: number;
    if (base === '*') {
      a = lo;
      b = names === CRON_DAYS ? 6 : hi;
    } else if (base.includes('-')) {
      const [x, y, ...rest] = base.split('-');
      const xv = value(x);
      const yv = value(y ?? '');
      if (rest.length > 0 || xv === null || yv === null) return fail(`"${base}" is not a valid range`);
      a = xv;
      b = yv;
      if (a > b) return fail(`range "${base}" runs backwards`);
    } else {
      const v = value(base);
      if (v === null) return fail(`"${base}" is not valid here (only numbers, ranges, lists, steps and names are accepted)`);
      a = v;
      b = slash.length === 2 ? hi : v;
    }
    if (a < lo || b > hi) return fail(`"${part}" is outside ${lo}-${hi}`);
    for (let v = a; v <= b; v += step) set.add(names === CRON_DAYS && v === 7 ? 0 : v);
  }
  return { values: [...set].sort((x, y) => x - y), error: null };
}

const pad2 = (n: number) => String(n).padStart(2, '0');

function describeFields(f: [string, string, string, string, string], mins: number[], hours: number[]): string {
  const [m, h, dom, mon, dow] = f;
  const restStar = dom === '*' && mon === '*' && dow === '*';
  if (restStar && h === '*') {
    if (m === '*') return 'every minute';
    const step = /^(?:\*|0-59)\/(\d+)$/.exec(m);
    if (step) return Number(step[1]) === 1 ? 'every minute' : `every ${step[1]} minutes`;
    if (mins.length === 1) return `hourly, at minute ${mins[0]}`;
  }
  if (restStar && mins.length === 1 && hours.length === 1) return `daily at ${pad2(hours[0])}:${pad2(mins[0])}`;
  if (dom === '*' && mon === '*' && dow !== '*' && mins.length === 1 && hours.length === 1) return `on selected weekdays at ${pad2(hours[0])}:${pad2(mins[0])}`;
  return `${mins.length * hours.length} run${mins.length * hours.length === 1 ? '' : 's'} on each matching day (see the fields)`;
}

function splitPercent(command: string): { command: string; stdin: string | null } {
  for (let i = 0; i < command.length; i++) {
    if (command[i] !== '%') continue;
    let bs = 0;
    for (let k = i - 1; k >= 0 && command[k] === '\\'; k--) bs++;
    if (bs % 2 === 0) return { command: command.slice(0, i), stdin: command.slice(i + 1).replace(/%/g, '\n') };
  }
  return { command, stdin: null };
}

const USER_NAME = /^[A-Za-z_][A-Za-z0-9_.-]*\$?$/;
const unq = (s: string) => (/^(["']).*\1$/.test(s) ? s.slice(1, -1) : s);

export function parseCron(rawLines: string[], mode: CronMode): CronParse {
  const lines = rawLines.length > 0 && rawLines[0].charCodeAt(0) === 0xfeff ? [rawLines[0].slice(1), ...rawLines.slice(1)] : rawLines;
  const out: CronParse = { mode, jobs: [], env: [], invalid: [], lines: lines.length, blankLines: 0, comments: 0 };
  const env = new Map<string, string>();

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const line = i + 1;
    let t = raw.trim();
    if (t === '') {
      out.blankLines++;
      continue;
    }
    if (t.startsWith('#')) {
      out.comments++;
      continue;
    }
    const asg = /^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([\s\S]*)$/.exec(t);
    if (asg) {
      const value = unq(asg[2].trim());
      out.env.push({ line, name: asg[1], value });
      env.set(asg[1], value);
      continue;
    }
    let noLog = false;
    if (t.startsWith('-')) {
      noLog = true;
      t = t.slice(1).trimStart();
    }
    const issues: string[] = [];
    let schedule: string;
    let special: string | null = null;
    let fields: CronJob['fields'] = null;
    let rest: string;
    let description: string;
    let runsPerDay: number | null;

    const sp = /^(@\w+)\s+([\s\S]*)$/.exec(t);
    if (sp) {
      const key = sp[1].toLowerCase();
      const info = SPECIAL[key];
      if (!info) {
        out.invalid.push({ line, text: raw.slice(0, 300), reason: `unknown special schedule ${sp[1]}` });
        continue;
      }
      schedule = key;
      special = key;
      rest = sp[2];
      description = info.text;
      runsPerDay = info.perDay;
    } else {
      const m = /^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+([\s\S]*)$/.exec(t);
      if (!m) {
        out.invalid.push({ line, text: raw.slice(0, 300), reason: 'a job needs five schedule fields (or @keyword) and a command' });
        continue;
      }
      fields = [m[1], m[2], m[3], m[4], m[5]];
      schedule = fields.join(' ');
      rest = m[6];
      const specs: [string, number, number, string[] | undefined, number][] = [['minute', 0, 59, undefined, 0], ['hour', 0, 23, undefined, 0], ['day of month', 1, 31, undefined, 1], ['month', 1, 12, CRON_MONTHS, 1], ['day of week', 0, 7, CRON_DAYS, 0]];
      const parsed = specs.map(([label, lo, hi, names, base], k) => {
        const r = parseCronField(fields![k], lo, hi, names, base);
        if (r.error) issues.push(`${label}: ${r.error}`);
        return r;
      });
      const ok = parsed.every((r) => r.error === null);
      description = ok ? describeFields(fields, parsed[0].values, parsed[1].values) : 'schedule is not valid';
      runsPerDay = ok ? parsed[0].values.length * parsed[1].values.length : null;
      if (ok && fields[2] !== '*' && fields[4] !== '*') issues.push('both day of month and day of week are set: most cron implementations run the job when EITHER matches');
    }

    let user: string | null = null;
    if (mode === 'system') {
      const um = /^(\S+)\s+([\s\S]*)$/.exec(rest);
      if (!um) {
        out.invalid.push({ line, text: raw.slice(0, 300), reason: 'no command after the user field' });
        continue;
      }
      user = um[1];
      rest = um[2];
      if (!USER_NAME.test(user)) issues.push(`"${user}" does not look like a user name (is this a user crontab, without a user column?)`);
    }
    const pc = splitPercent(rest);
    out.jobs.push({
      n: out.jobs.length + 1,
      line,
      raw,
      schedule,
      special,
      fields,
      user,
      command: pc.command.trim(),
      stdin: pc.stdin,
      noLog,
      description,
      runsPerDay,
      issues,
      env: { shell: env.get('SHELL') ?? null, path: env.get('PATH') ?? null, tz: env.get('CRON_TZ') ?? env.get('TZ') ?? null, mailto: env.get('MAILTO') ?? null },
    });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Rules that look at the job rather than at the command text

export const CRON_RULES: ExtraRule[] = [
  { id: 'cron-reboot', category: 'persistence', severity: 'low', title: 'Runs at boot (@reboot)', why: 'The job starts every time the machine boots, a simple way to keep something running after a restart.', benign: 'Very common for starting a user\'s own services.' },
  { id: 'cron-high-frequency', category: 'execution', severity: 'info', title: 'Runs every five minutes or more often', why: 'Short intervals are typical of beaconing, watchdog and "re-infect if removed" jobs.', benign: 'Monitoring, queue workers and sync jobs run this often.' },
  { id: 'cron-root-writable-path', category: 'privilege-escalation', severity: 'medium', title: 'Root runs a file that other users can change', why: 'A root job that executes a file under /tmp or /home lets any user who can write there run code as root.', benign: 'A home directory that only root uses, or a script in a protected sub-directory.' },
  { id: 'cron-hidden-path', category: 'persistence', severity: 'medium', title: 'Runs a file in a hidden directory or with a hidden name', why: 'A leading dot hides the file from plain directory listings.', benign: 'Tools that install under ~/.something (nvm, cargo, pyenv are ignored here).' },
  { id: 'cron-no-log', category: 'defense-evasion', severity: 'medium', title: 'Line starts with "-"', why: 'In some cron implementations (for example cronie) a leading "-" tells cron not to log the execution of that job, so it leaves no trace in the cron log. Check the documentation of the cron on the system in question.', benign: 'Used on purpose to keep very frequent jobs out of the log.' },
  { id: 'cron-padding', category: 'obfuscation', severity: 'medium', title: 'Long run of blanks or control characters', why: 'Dozens of spaces, tabs or control characters can push the real command out of view when the table is listed in a terminal.', benign: 'Hand-aligned columns rarely exceed a few spaces; a stray control character can come from copying.' },
  { id: 'cron-stdin-percent', category: 'execution', severity: 'info', title: 'Contains an unescaped %', why: 'Cron turns the first unescaped % into the end of the command and feeds everything after it to the command as input, so the text after it is not part of the command line (it is analysed here as well, because a shell reads such input as commands).', benign: 'A very common mistake with date +%Y; cron then silently breaks the command.' },
];

export const CRON_ENV_RULES: ExtraRule[] = [
  { id: 'cron-env-preload', category: 'persistence', severity: 'high', title: 'Sets LD_PRELOAD or LD_AUDIT for every job', why: 'Libraries named here are loaded into every program the table starts.', benign: 'Almost never legitimate in a crontab.' },
  { id: 'cron-env-bash-env', category: 'persistence', severity: 'high', title: 'Sets BASH_ENV', why: 'bash runs the named file at the start of every non-interactive shell, so it runs before every job that uses bash.', benign: 'Rare; some sites use it to load a common environment.' },
  { id: 'cron-env-path-writable', category: 'privilege-escalation', severity: 'medium', title: 'PATH contains the current directory or a world-writable directory', why: 'Commands without a full path may be resolved to a file planted in that directory.', benign: 'Sloppy but common; an empty entry (::) or a trailing colon means the current directory.' },
  { id: 'cron-env-shell', category: 'execution', severity: 'medium', title: 'SHELL is not a standard shell', why: 'Every job line is handed to this program; a different program means every command goes through it first.', benign: 'Jobs written for zsh, fish or ksh.' },
];

const byId = (list: ExtraRule[]) => Object.fromEntries(list.map((r) => [r.id, r])) as Record<string, ExtraRule>;
const CR = byId(CRON_RULES);
const CE = byId(CRON_ENV_RULES);
const STD_SHELLS = new Set(['/bin/sh', '/bin/bash', '/bin/dash', '/bin/zsh', '/bin/ksh', '/bin/ash', '/usr/bin/sh', '/usr/bin/bash', '/usr/bin/dash', '/usr/bin/zsh', '/usr/bin/ksh', '/usr/bin/ash', '/usr/local/bin/bash', '/bin/busybox', '/usr/bin/fish', '/bin/fish', '/bin/tcsh', '/usr/bin/tcsh']);
/** Control characters other than tab, including a carriage return inside the line (it moves the cursor back and lets later text overwrite earlier text on screen). */
const CONTROL = /[\u0000-\u0008\u000b-\u001f\u007f]/;

export function cronJobFindings(job: CronJob, mode: CronMode): CommandFinding[] {
  const out: CommandFinding[] = [];
  const text = job.command.length > MAX_COMMAND_CHARS ? job.command.slice(0, MAX_COMMAND_CHARS) : job.command;
  if (job.special === '@reboot') out.push(makeFinding(CR['cron-reboot'], '@reboot'));
  if (job.runsPerDay !== null && job.runsPerDay >= 288) out.push(makeFinding(CR['cron-high-frequency'], `${job.schedule} (${job.runsPerDay} runs per matching day)`));
  const paths = execPaths(text, leadingWord(text));
  if (mode === 'system' && job.user === 'root') {
    const p = paths.find((x) => WRITABLE_PATH.test(x));
    if (p) out.push(makeFinding(CR['cron-root-writable-path'], p));
  }
  for (const p of paths) {
    const h = hiddenComponent(p);
    if (h) {
      out.push(makeFinding(CR['cron-hidden-path'], p));
      break;
    }
  }
  if (job.noLog) out.push(makeFinding(CR['cron-no-log'], job.raw.trim().slice(0, 40)));
  const line = job.raw.replace(/\r$/, '');
  const pad = /[ \t]{40,}/.exec(line.trim());
  const ctl = CONTROL.test(line);
  if (pad || ctl || line.length > 2000) out.push(makeFinding(CR['cron-padding'], pad ? `${pad[0].length} blanks in a row` : ctl ? 'control character in the line' : `line of ${line.length} characters`));
  if (job.stdin !== null) out.push(makeFinding(CR['cron-stdin-percent'], `%${job.stdin.slice(0, 60)}`));
  return out;
}

export function cronEnvFindings(e: CronEnv): CommandFinding[] {
  const out: CommandFinding[] = [];
  const v = e.value;
  if (/^(?:LD_PRELOAD|LD_AUDIT)$/.test(e.name) && v !== '') out.push(makeFinding(CE['cron-env-preload'], `${e.name}=${v}`));
  if (e.name === 'BASH_ENV' && v !== '') out.push(makeFinding(CE['cron-env-bash-env'], `${e.name}=${v}`));
  if (e.name === 'PATH') {
    const parts = v.split(':');
    const bad = parts.find((c) => c === '' || c === '.' || /^\/(?:tmp|var\/tmp|dev\/shm)(?:\/|$)/.test(c));
    if (bad !== undefined) out.push(makeFinding(CE['cron-env-path-writable'], `PATH=${v}`));
  }
  if (e.name === 'SHELL' && v !== '' && !STD_SHELLS.has(v)) out.push(makeFinding(CE['cron-env-shell'], `SHELL=${v}`));
  return out;
}

// ---------------------------------------------------------------------------

export interface CronAnalysis {
  parse: CronParse;
  /** Findings by line number (jobs and environment assignments). */
  findings: Map<number, CommandFinding[]>;
  rules: RuleSummary[];
  bySeverity: RuleTally['bySeverity'];
  flaggedJobs: number;
  /** Jobs whose command is longer than MAX_COMMAND_CHARS (only the first part was checked). */
  truncatedJobs: number;
  jobsByUser: [string, number][];
}

export function analyzeCron(parse: CronParse): CronAnalysis {
  const findings = new Map<number, CommandFinding[]>();
  const tally = new RuleTally();
  let flagged = 0;
  let truncated = 0;
  const users = new Map<string, number>();
  for (const e of parse.env) {
    const f = cronEnvFindings(e);
    if (f.length > 0) {
      findings.set(e.line, f);
      for (const x of f) tally.add(e.line, x);
    }
  }
  for (const job of parse.jobs) {
    if (job.user) users.set(job.user, (users.get(job.user) ?? 0) + 1);
    if (job.command.length > MAX_COMMAND_CHARS) truncated++;
    const text = job.stdin !== null ? `${job.command}\n${job.stdin}` : job.command;
    const f = [...analyzeCommand(text, 'cron'), ...cronJobFindings(job, parse.mode)].sort((a, b) => sevRank(b) - sevRank(a));
    if (f.length > 0) {
      findings.set(job.line, f);
      if (f.some(isFlag)) flagged++;
      for (const x of f) tally.add(job.line, x);
    }
  }
  return {
    parse,
    findings,
    rules: tally.list(),
    bySeverity: tally.bySeverity,
    flaggedJobs: flagged,
    truncatedJobs: truncated,
    jobsByUser: [...users.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])),
  };
}

const RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 } as const;
const sevRank = (f: CommandFinding) => RANK[f.severity];
