/**
 * Scheduled Task analysis from text exports:
 *  - Task XML: files from C:\Windows\System32\Tasks\ (UTF-16 with BOM), `schtasks /query /xml`, Task Scheduler "Export…".
 *  - CSV: `schtasks /query /fo csv /v` (English column names).
 * The registry copy (HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache) is a binary format and is not read.
 *
 * Nothing is run or resolved: a COM handler's class id is shown but not looked up, SIDs are not translated, and a task
 * is judged only by what its definition says. A finding is a lead, never a verdict; each rule carries an innocent explanation.
 */
import { parseCsv } from '../../lib/csv';
import { type ExtraRule, makeFinding } from '../linux/findings';
import { analyzeImagePath, analyzeWinCommand, mergeFindings, splitCommand, type CommandFinding, type DecodedBlock, type Severity } from './winCommand';
import { severityRank } from '../linux/commandRules';
import { findAll, kid, kids, parseXml, textAt, type XmlNode } from './xml';

export interface TaskTrigger {
  kind: string;
  enabled: boolean;
  start?: string;
  end?: string;
  /** ISO-8601 delay text as written (PT30S). */
  delay?: string;
  repeatEvery?: string;
  repeatEverySec?: number;
  userId?: string;
  /** Event trigger subscription text. */
  subscription?: string;
  /** Free text for CSV-derived triggers ("Daily", "At logon time"). */
  note?: string;
}

export interface TaskAction {
  kind: 'Exec' | 'ComHandler' | 'SendEmail' | 'ShowMessage' | 'Other';
  command: string;
  args: string;
  workingDir: string;
  classId?: string;
  data?: string;
}

export type Privilege = 'system' | 'service' | 'admin' | 'elevated' | 'user' | 'unknown';

export interface TaskRecord {
  id: number;
  origin: 'xml' | 'csv';
  /** Name of the file or pasted block the task came from. */
  file: string;
  /** Task path, e.g. \Microsoft\Windows\Defrag\ScheduledDefrag. */
  uri: string;
  author: string;
  /** RegistrationInfo/Date as written (local time of the source machine unless it carries a zone). */
  date: string;
  description: string;
  enabled: boolean;
  hidden: boolean;
  runAs: string;
  runLevel: string;
  logonType: string;
  privilege: Privilege;
  triggers: TaskTrigger[];
  actions: TaskAction[];
  /** CSV only. */
  status?: string;
  lastRun?: string;
  lastResult?: string;
  nextRun?: string;
}

export interface ParseResult {
  tasks: TaskRecord[];
  notes: string[];
}

// ---------------------------------------------------------------------------
// Parsing

const SYSTEM_IDS = new Set(['S-1-5-18', 'SYSTEM', 'NT AUTHORITY\\SYSTEM', 'LOCALSYSTEM', 'NT-AUTORITÄT\\SYSTEM']);
const SERVICE_IDS = new Set(['S-1-5-19', 'S-1-5-20', 'LOCAL SERVICE', 'NETWORK SERVICE', 'LOCALSERVICE', 'NETWORKSERVICE', 'NT AUTHORITY\\LOCAL SERVICE', 'NT AUTHORITY\\NETWORK SERVICE', 'NT AUTHORITY\\LOCALSERVICE', 'NT AUTHORITY\\NETWORKSERVICE']);
const ADMIN_IDS = new Set(['S-1-5-32-544', 'ADMINISTRATORS', 'BUILTIN\\ADMINISTRATORS']);

export function privilegeOf(userId: string, groupId: string, runLevel: string): Privilege {
  const u = userId.trim().toUpperCase();
  const g = groupId.trim().toUpperCase();
  if (SYSTEM_IDS.has(u)) return 'system';
  if (SERVICE_IDS.has(u)) return 'service';
  if (ADMIN_IDS.has(g) || ADMIN_IDS.has(u)) return 'admin';
  if (/^highestavailable$/i.test(runLevel)) return 'elevated';
  if (u || g) return 'user';
  return 'unknown';
}

export const PRIVILEGE_LABEL: Record<Privilege, string> = {
  system: 'SYSTEM',
  service: 'Service account',
  admin: 'Administrators group',
  elevated: 'Highest available rights',
  user: 'User',
  unknown: 'Not stated',
};

const bool = (s: string, dflt: boolean): boolean => (s === '' ? dflt : /^(?:true|1|yes)$/i.test(s));

/** ISO-8601 duration (PT5M, P1D, PT1H30M, PT30S) to seconds. Weeks, months and years are not used by Task Scheduler repetition and give undefined. */
export function parseIsoDuration(s: string | undefined): number | undefined {
  if (!s) return undefined;
  const m = /^P(?:(\d{1,6})D)?(?:T(?:(\d{1,6})H)?(?:(\d{1,6})M)?(?:(\d{1,6}(?:\.\d{1,3})?)S)?)?$/.exec(s.trim());
  if (!m || (m[1] === undefined && m[2] === undefined && m[3] === undefined && m[4] === undefined)) return undefined;
  return Number(m[1] ?? 0) * 86400 + Number(m[2] ?? 0) * 3600 + Number(m[3] ?? 0) * 60 + Number(m[4] ?? 0);
}

/**
 * Epoch milliseconds for a task timestamp. A value with Z or an offset is absolute. One without (the usual form of
 * RegistrationInfo/Date and StartBoundary) is local time on the source machine, so it needs `offsetMinutes` (minutes east of UTC);
 * without it the result is undefined rather than a guess.
 */
export function taskTimeMs(s: string, offsetMinutes: number | null): number | undefined {
  const m = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})?$/.exec(s.trim());
  if (!m) return undefined;
  const frac = (m[3] ?? '').padEnd(3, '0').slice(0, 3);
  if (m[4]) {
    const v = Date.parse(`${m[1]}T${m[2]}.${frac}${m[4]}`);
    return Number.isFinite(v) ? v : undefined;
  }
  if (offsetMinutes === null) return undefined;
  const v = Date.parse(`${m[1]}T${m[2]}.${frac}Z`);
  return Number.isFinite(v) ? v - offsetMinutes * 60_000 : undefined;
}

const TRIGGER_KIND: Record<string, string> = {
  BootTrigger: 'At startup',
  LogonTrigger: 'At logon',
  TimeTrigger: 'One time',
  CalendarTrigger: 'Schedule',
  IdleTrigger: 'When idle',
  EventTrigger: 'On event',
  RegistrationTrigger: 'When the task is registered',
  SessionStateChangeTrigger: 'On session change',
  WnfStateChangeTrigger: 'On system state change',
};

function triggerFrom(n: XmlNode): TaskTrigger {
  const rep = kid(n, 'Repetition');
  const interval = textAt(rep, 'Interval');
  return {
    kind: TRIGGER_KIND[n.name] ?? n.name,
    enabled: bool(textAt(n, 'Enabled'), true),
    start: textAt(n, 'StartBoundary') || undefined,
    end: textAt(n, 'EndBoundary') || undefined,
    delay: textAt(n, 'Delay') || undefined,
    repeatEvery: interval || undefined,
    repeatEverySec: parseIsoDuration(interval),
    userId: textAt(n, 'UserId') || undefined,
    subscription: textAt(n, 'Subscription') || undefined,
  };
}

function actionFrom(n: XmlNode): TaskAction {
  if (n.name === 'Exec') return { kind: 'Exec', command: textAt(n, 'Command'), args: textAt(n, 'Arguments'), workingDir: textAt(n, 'WorkingDirectory') };
  if (n.name === 'ComHandler') return { kind: 'ComHandler', command: '', args: '', workingDir: '', classId: textAt(n, 'ClassId'), data: textAt(n, 'Data') || undefined };
  if (n.name === 'SendEmail') return { kind: 'SendEmail', command: '', args: textAt(n, 'Subject'), workingDir: '' };
  if (n.name === 'ShowMessage') return { kind: 'ShowMessage', command: '', args: textAt(n, 'Title') || textAt(n, 'Body'), workingDir: '' };
  return { kind: 'Other', command: n.name, args: '', workingDir: '' };
}

/** Index of the next `<Task` start tag (not `<Tasks`) at or after `from`, or -1. */
function nextTaskStart(text: string, from: number): number {
  for (let i = text.indexOf('<Task', from); i >= 0; i = text.indexOf('<Task', i + 5)) {
    const ch = text.charCodeAt(i + 5);
    if (ch === 62 || ch === 32 || ch === 9 || ch === 10 || ch === 13 || ch === 47) return i;
  }
  return -1;
}

/** Name from the `<!-- \Path\Task -->` comment that `schtasks /query /xml` puts before each task, in document order (undefined when absent). */
function commentNames(text: string): (string | undefined)[] {
  const names: (string | undefined)[] = [];
  let pos = 0;
  let t = nextTaskStart(text, 0);
  while (t >= 0) {
    // the last comment that ends before this task and has only whitespace between it and the task
    let name: string | undefined;
    // Only a short window before the task is searched, so thousands of comment-less tasks stay linear.
    const from = Math.max(pos, t - 1200);
    const win = text.slice(from, t);
    const ci = win.lastIndexOf('<!--');
    if (ci >= 0) {
      const e = win.indexOf('-->', ci + 4);
      if (e >= 0 && win.slice(e + 3).trim() === '') {
        const body = win.slice(ci + 4, e).trim();
        if (body.startsWith('\\')) name = body;
      }
    }
    names.push(name);
    const close = text.indexOf('</Task>', t);
    if (close < 0) break;
    pos = close + 7;
    t = nextTaskStart(text, pos);
  }
  return names;
}

export function parseTaskXml(text: string, file: string, startId = 1): ParseResult {
  const { root, notes } = parseXml(text);
  const nodes = findAll(root, 'Task').filter((t) => t.children.some((c) => ['RegistrationInfo', 'Triggers', 'Actions', 'Principals', 'Settings'].includes(c.name)));
  const names = commentNames(text);
  const tasks: TaskRecord[] = [];
  nodes.forEach((t, i) => {
    const reg = kid(t, 'RegistrationInfo');
    const principals = kids(kid(t, 'Principals'), 'Principal');
    const p = principals[0];
    const runLevel = textAt(p, 'RunLevel');
    const userId = textAt(p, 'UserId');
    const groupId = textAt(p, 'GroupId');
    const settings = kid(t, 'Settings');
    const actions = kids(kid(t, 'Actions')).map(actionFrom);
    const triggers = kids(kid(t, 'Triggers')).map(triggerFrom);
    const uri = textAt(reg, 'URI') || names[i] || (nodes.length === 1 ? file : `${file} #${i + 1}`);
    tasks.push({
      id: startId + tasks.length,
      origin: 'xml',
      file,
      uri,
      author: textAt(reg, 'Author'),
      date: textAt(reg, 'Date'),
      description: textAt(reg, 'Description'),
      enabled: bool(textAt(settings, 'Enabled'), true),
      hidden: bool(textAt(settings, 'Hidden'), false),
      runAs: userId || groupId,
      runLevel,
      logonType: textAt(p, 'LogonType'),
      privilege: privilegeOf(userId, groupId, runLevel),
      triggers,
      actions,
    });
  });
  const out = [...notes];
  if (tasks.length === 0) out.push('No <Task> definitions were found. This reader accepts Task Scheduler XML (files from C:\\Windows\\System32\\Tasks, schtasks /query /xml, Export…) and schtasks /query /fo csv /v output.');
  return { tasks, notes: out };
}

const CSV_NEED = ['TaskName', 'Task To Run'];

export function parseTaskCsv(text: string, file: string, startId = 1): ParseResult {
  const rows = parseCsv(text);
  const notes: string[] = [];
  const byName = new Map<string, TaskRecord>();
  let header: string[] | null = null;
  let col: Record<string, number> = {};
  for (const row of rows) {
    if (CSV_NEED.every((h) => row.includes(h))) {
      header = row;
      col = Object.fromEntries(row.map((h, i) => [h, i]));
      continue;
    }
    if (!header) continue;
    const g = (name: string) => (row[col[name]] ?? '').trim();
    const uri = g('TaskName');
    if (!uri) continue;
    const toRun = g('Task To Run');
    const runAs = g('Run As User');
    const sched = [g('Schedule Type'), g('Schedule')].filter((s) => s && s !== 'N/A').join(' – ');
    const startTime = g('Start Time');
    const trig: TaskTrigger | null = sched || (startTime && startTime !== 'N/A') ? { kind: sched || 'Schedule', enabled: true, note: [startTime !== 'N/A' ? startTime : '', g('Repeat: Every') !== 'N/A' && g('Repeat: Every') ? `repeat every ${g('Repeat: Every')}` : ''].filter(Boolean).join(', ') || undefined } : null;
    const existing = byName.get(uri.toLowerCase());
    if (existing) {
      if (trig && !existing.triggers.some((t) => t.kind === trig.kind && t.note === trig.note)) existing.triggers.push(trig);
      continue;
    }
    let action: TaskAction;
    if (/^com handler$/i.test(toRun)) action = { kind: 'ComHandler', command: '', args: '', workingDir: g('Start In') === 'N/A' ? '' : g('Start In') };
    else {
      const s = splitCommand(toRun === 'N/A' ? '' : toRun);
      action = { kind: 'Exec', command: s.exe, args: s.args, workingDir: g('Start In') === 'N/A' ? '' : g('Start In') };
    }
    const state = g('Scheduled Task State');
    byName.set(uri.toLowerCase(), {
      id: startId + byName.size,
      origin: 'csv',
      file,
      uri,
      author: g('Author') === 'N/A' ? '' : g('Author'),
      date: '',
      description: g('Comment') === 'N/A' ? '' : g('Comment'),
      enabled: !/^disabled$/i.test(state),
      hidden: false,
      runAs: runAs === 'N/A' ? '' : runAs,
      runLevel: '',
      logonType: g('Logon Mode') === 'N/A' ? '' : g('Logon Mode'),
      privilege: privilegeOf(runAs === 'N/A' ? '' : runAs, '', ''),
      triggers: trig ? [trig] : [],
      actions: [action],
      status: g('Status') || undefined,
      lastRun: g('Last Run Time') || undefined,
      lastResult: g('Last Result') || undefined,
      nextRun: g('Next Run Time') || undefined,
    });
  }
  if (!header) notes.push('No header row with TaskName and Task To Run was found. The CSV reader needs `schtasks /query /fo csv /v` output with English column names.');
  else notes.push('CSV output has no hidden flag, run level, trigger details or registration date, so rules that need them cannot fire for these tasks.');
  return { tasks: [...byName.values()], notes };
}

export type TaskFormat = 'xml' | 'csv' | 'unknown';

export function detectTaskFormat(text: string): TaskFormat {
  const head = text.slice(0, 20_000);
  if (/<Task[\s>]/.test(head) || /<Tasks[\s>]/.test(head)) return 'xml';
  if (head.includes('TaskName') && head.includes('Task To Run')) return 'csv';
  return 'unknown';
}

export function parseTasks(text: string, file: string, startId = 1): ParseResult {
  const f = detectTaskFormat(text);
  if (f === 'xml') return parseTaskXml(text, file, startId);
  if (f === 'csv') return parseTaskCsv(text, file, startId);
  return { tasks: [], notes: ['The input is neither Task Scheduler XML nor `schtasks /query /fo csv /v` output.'] };
}

// ---------------------------------------------------------------------------
// Analysis

export const TASK_RULES: ExtraRule[] = [
  { id: 'st.privileged-writable', category: 'privilege-escalation', severity: 'high', title: 'Elevated task runs a file that ordinary users can write', why: 'If the task runs as SYSTEM, a service account or an administrator and the program sits where any user can replace it (Temp, AppData, Public, ProgramData, a share), whoever can write that file gets those rights the next time the task fires.', benign: 'Software updaters installed per machine into ProgramData, and enterprise tools that run from a share, are built this way; check who can write the folder.' },
  { id: 'st.ms-folder-foreign', category: 'defense-evasion', severity: 'high', title: 'Task in a Microsoft folder runs a program from outside Windows', why: 'Built-in tasks under \\Microsoft\\Windows\\ run Windows components. A task placed there that launches something from elsewhere borrows that folder\'s trusted look.', benign: 'Some vendors (drivers, OEM tools) also register tasks under \\Microsoft\\Windows\\; compare with a known-good machine.' },
  { id: 'st.hidden', category: 'defense-evasion', severity: 'low', title: 'Task is marked hidden', why: 'A hidden task does not appear in the Task Scheduler window by default, so someone browsing it will not see it.', benign: 'Many Windows and vendor tasks are hidden to keep the list tidy.' },
  { id: 'st.frequent-repeat', category: 'execution', severity: 'low', title: 'Repeats every five minutes or faster', why: 'A very short repeat interval is how a task keeps re-launching a payload or checking in with a remote server.', benign: 'Monitoring, sync and licence-check tasks often poll every minute.' },
  { id: 'st.autostart', category: 'persistence', severity: 'info', title: 'Starts at boot, logon or registration', why: 'Boot, logon and registration triggers make the task a persistence mechanism: it runs without anyone starting it.', benign: 'Most updaters and agents start this way.' },
  { id: 'st.event-trigger', category: 'persistence', severity: 'info', title: 'Starts when a specific event is logged', why: 'An event trigger runs the task when a matching Windows event appears, which can be used to run code on a chosen condition.', benign: 'Used by Windows itself and by monitoring tools.' },
  { id: 'st.com-handler', category: 'execution', severity: 'info', title: 'Runs a COM handler', why: 'The action loads a COM class instead of a program path. The class id is shown but not resolved here: look it up under HKCR\\CLSID to see which DLL actually runs.', benign: 'Most built-in Windows tasks use COM handlers.' },
  { id: 'st.deprecated-action', category: 'execution', severity: 'low', title: 'Uses a send-mail or show-message action', why: 'These actions have been deprecated since Windows 8 and are not used by current software, so seeing one suggests an old or hand-crafted definition.', benign: 'Very old tasks migrated from earlier Windows versions.' },
  { id: 'st.no-action', category: 'execution', severity: 'info', title: 'No program to run', why: 'The task has no Exec action with a command, so there is nothing for it to launch as written.', benign: 'Disabled or placeholder tasks.' },
  { id: 'st.disabled', category: 'persistence', severity: 'info', title: 'Task is disabled', why: 'A disabled task does not run now but can be switched back on; leftover tasks of a removed tool or of an intruder look the same.', benign: 'Usually a switched-off feature or a removed product.' },
];

const R = new Map(TASK_RULES.map((r) => [r.id, r]));
const rf = (id: string, match: string): CommandFinding => makeFinding(R.get(id) as ExtraRule, match);

const WRITABLE_RULES = new Set(['win.exec-user-writable', 'win.remote-path-exec']);
const isElevated = (p: Privilege) => p === 'system' || p === 'service' || p === 'admin' || p === 'elevated';

export interface TaskAnalysis {
  task: TaskRecord;
  findings: CommandFinding[];
  decoded: DecodedBlock[];
  undecoded: number;
  severity: Severity;
  /** Registration time in epoch ms when the source carried a zone or an offset was given. */
  registeredMs?: number;
}

export interface AnalyzeTaskOptions {
  /** Minutes east of UTC for timestamps without a zone; null leaves them unplaced. */
  offsetMinutes?: number | null;
}

export function analyzeTask(task: TaskRecord, opts: AnalyzeTaskOptions = {}): TaskAnalysis {
  const lists: CommandFinding[][] = [];
  const decoded: DecodedBlock[] = [];
  let undecoded = 0;
  const own: CommandFinding[] = [];
  const execs = task.actions.filter((a) => a.kind === 'Exec' && a.command.trim() !== '');
  if (execs.length === 0 && !task.actions.some((a) => a.kind === 'ComHandler')) own.push(rf('st.no-action', task.uri));

  for (const a of task.actions) {
    if (a.kind === 'ComHandler') own.push(rf('st.com-handler', a.classId || '(no class id)'));
    if (a.kind === 'SendEmail' || a.kind === 'ShowMessage') own.push(rf('st.deprecated-action', a.kind));
    if (a.kind !== 'Exec' || a.command.trim() === '') continue;
    const full = `${a.command} ${a.args}`.trim();
    const cmd = analyzeWinCommand(full);
    decoded.push(...cmd.decoded);
    undecoded += cmd.undecoded;
    lists.push(cmd.findings, analyzeImagePath(a.command));
    const writable = [...cmd.findings, ...analyzeImagePath(a.command)].find((f) => WRITABLE_RULES.has(f.rule));
    if (writable && isElevated(task.privilege)) own.push(rf('st.privileged-writable', writable.match));
    if (/^\\microsoft\\windows\\/i.test(task.uri)) {
      const img = analyzeImagePath(a.command);
      if (img.some((f) => f.rule === 'win.exec-user-writable' || f.rule === 'win.remote-path-exec' || f.rule === 'win.masquerade') || (/^[a-z]:\\/i.test(a.command) && !/^(?:[a-z]:\\windows\\|[a-z]:\\program files)/i.test(a.command))) own.push(rf('st.ms-folder-foreign', a.command));
    }
  }
  if (task.hidden) own.push(rf('st.hidden', 'Settings/Hidden = true'));
  if (!task.enabled) own.push(rf('st.disabled', 'Settings/Enabled = false'));
  for (const t of task.triggers) {
    if (!t.enabled) continue;
    if (t.kind === 'At startup' || t.kind === 'At logon' || t.kind === 'When the task is registered' || /logon|startup|boot/i.test(t.kind)) own.push(rf('st.autostart', t.kind));
    if (t.kind === 'On event') own.push(rf('st.event-trigger', (t.subscription ?? '').slice(0, 120)));
    if (t.repeatEverySec !== undefined && t.repeatEverySec > 0 && t.repeatEverySec <= 300) own.push(rf('st.frequent-repeat', `every ${t.repeatEvery}`));
  }
  const findings = mergeFindings(own, ...lists);
  const severity = findings.reduce<Severity>((m, f) => (severityRank(f.severity) > severityRank(m) ? f.severity : m), 'info');
  const registeredMs = task.date ? taskTimeMs(task.date, opts.offsetMinutes ?? null) : undefined;
  return { task, findings, decoded, undecoded, severity, registeredMs };
}

/** True when the task has at least one finding above "info". */
export const isFlagged = (a: TaskAnalysis): boolean => a.findings.some((f) => f.severity !== 'info');

// ---------------------------------------------------------------------------
// Baseline comparison

export interface TaskChange {
  uri: string;
  kind: 'added' | 'removed' | 'changed';
  /** What differs, for "changed". */
  changes: string[];
  current?: TaskRecord;
  baseline?: TaskRecord;
}

const norm = (s: string) => s.trim().toLowerCase();
const actionSig = (t: TaskRecord) => t.actions.map((a) => (a.kind === 'ComHandler' ? `com:${norm(a.classId ?? '')}` : `${norm(a.command)} ${norm(a.args)}`.trim())).join(' | ');
const triggerSig = (t: TaskRecord) => t.triggers.map((x) => [x.kind, x.start ?? x.note ?? '', x.repeatEvery ?? '', x.enabled ? '' : 'off'].join(':')).join(' | ');

/** Tasks present only in one set, and tasks whose action, account, triggers or enabled state differ. Keyed on the task path, case-insensitively. */
export function diffTasks(baseline: TaskRecord[], current: TaskRecord[]): TaskChange[] {
  const b = new Map(baseline.map((t) => [norm(t.uri), t]));
  const c = new Map(current.map((t) => [norm(t.uri), t]));
  const out: TaskChange[] = [];
  for (const [k, t] of c) {
    const o = b.get(k);
    if (!o) {
      out.push({ uri: t.uri, kind: 'added', changes: [], current: t });
      continue;
    }
    const ch: string[] = [];
    if (actionSig(o) !== actionSig(t)) ch.push(`Action: “${actionSig(o)}” → “${actionSig(t)}”`);
    if (norm(o.runAs) !== norm(t.runAs) && o.runAs && t.runAs) ch.push(`Runs as: ${o.runAs} → ${t.runAs}`);
    if (o.enabled !== t.enabled) ch.push(`Enabled: ${o.enabled} → ${t.enabled}`);
    if (o.origin === 'xml' && t.origin === 'xml') {
      if (triggerSig(o) !== triggerSig(t)) ch.push(`Triggers: “${triggerSig(o)}” → “${triggerSig(t)}”`);
      if (o.hidden !== t.hidden) ch.push(`Hidden: ${o.hidden} → ${t.hidden}`);
      if (o.runLevel !== t.runLevel) ch.push(`Run level: ${o.runLevel || 'unset'} → ${t.runLevel || 'unset'}`);
    }
    if (ch.length) out.push({ uri: t.uri, kind: 'changed', changes: ch, current: t, baseline: o });
  }
  for (const [k, t] of b) if (!c.has(k)) out.push({ uri: t.uri, kind: 'removed', changes: [], baseline: t });
  const order = { added: 0, changed: 1, removed: 2 } as const;
  return out.sort((x, y) => order[x.kind] - order[y.kind] || x.uri.localeCompare(y.uri));
}
