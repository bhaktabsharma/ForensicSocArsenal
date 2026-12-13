/**
 * PowerShell activity from text artefacts:
 *  - event XML exports of Microsoft-Windows-PowerShell/Operational (4104 script blocks, 4103 module logging) and of the
 *    classic "Windows PowerShell" log (400 engine start, with its HostApplication command line);
 *  - Start-Transcript files; PSReadLine history (ConsoleHost_history.txt); and plain script text.
 *
 * Script blocks that PowerShell split across several 4104 events are reassembled by ScriptBlockId, and a block with
 * missing parts is reported as incomplete rather than analysed as if whole. Nothing is executed; encoded commands are
 * decoded as text only. Findings are leads: administrators write long, dense, download-heavy scripts too.
 */
import { severityRank, type Category, type Severity } from '../linux/commandRules';
import { analyzeWinCommand, mergeFindings, winRule, type CommandFinding, type DecodedBlock, type WinRule } from './winCommand';
import { EventReader, type WinEvent } from './events';

export type PsSource = 'script-block' | 'module-log' | 'engine-start' | 'transcript' | 'history' | 'script-text';

export const PS_SOURCE_LABEL: Record<PsSource, string> = {
  'script-block': 'Script block (4104)',
  'module-log': 'Module logging (4103)',
  'engine-start': 'Engine start (400)',
  transcript: 'Transcript',
  history: 'PSReadLine history',
  'script-text': 'Script text',
};

export interface PsItem {
  id: number;
  source: PsSource;
  file: string;
  /** Where in the file: "record 4821", "line 17", "header". */
  ref: string;
  eventId?: number;
  /** Event level (3 = warning). For 4104, PowerShell logs a block at Warning when it matched its own suspicious-keyword list. */
  level?: number;
  /** Epoch ms when the source carries a zone (event SystemTime). */
  timeMs?: number;
  /** Time as written, when the source has one without a zone (transcripts). */
  timeText?: string;
  user?: string;
  computer?: string;
  /** Host application or path of the script, where the log states it. */
  hostApp?: string;
  engineVersion?: string;
  scriptBlockId?: string;
  path?: string;
  /** For reassembled 4104 blocks: parts present and expected. */
  parts?: { have: number; total: number };
  text: string;
}

export interface PsParse {
  items: PsItem[];
  notes: string[];
  /** Event counts by ID for event exports, including IDs this tool does not analyse. */
  eventCounts: Map<number, number>;
  computers: Set<string>;
}

export const MAX_PS_ITEMS = 200_000;
export const MAX_PS_ANALYZE_CHARS = 100_000;

const empty = (): PsParse => ({ items: [], notes: [], eventCounts: new Map(), computers: new Set() });

// ---------------------------------------------------------------------------
// Events

const ctxField = (ctx: string, name: string): string | undefined => {
  const m = new RegExp(String.raw`^[ \t]*${name}[ \t]*=[ \t]*(.{0,500})$`, 'm').exec(ctx);
  return m ? m[1].trim() : undefined;
};
const kv = (block: string, name: string): string | undefined => {
  const m = new RegExp(String.raw`(?:^|[\r\n\t ])${name}=([^\r\n]{0,2000})`).exec(block);
  return m ? m[1].trim() : undefined;
};

export function parsePsEvents(text: string, file: string, startId = 1, maxItems = MAX_PS_ITEMS): PsParse {
  const reader = new EventReader();
  reader.push(text);
  const res = reader.finish();
  const out = empty();
  out.notes.push(...res.notes);
  if (res.skipped > 0) out.notes.push(`${res.skipped} event chunk(s) had no usable System/EventID and were skipped.`);

  interface Block { first: WinEvent; parts: Map<number, string>; total: number }
  const blocks = new Map<string, Block>();
  const singles: PsItem[] = [];
  let id = startId;

  for (const e of res.events) {
    out.eventCounts.set(e.eventId, (out.eventCounts.get(e.eventId) ?? 0) + 1);
    if (e.computer) out.computers.add(e.computer);
    if (e.eventId === 4104) {
      const sid = e.data.ScriptBlockId || `${e.computer}|${e.recordId ?? e.n}`;
      const key = `${e.computer}|${sid}`;
      const n = Number(e.data.MessageNumber) || 1;
      const total = Number(e.data.MessageTotal) || 1;
      let b = blocks.get(key);
      if (!b) {
        b = { first: e, parts: new Map(), total };
        blocks.set(key, b);
      }
      if (!b.parts.has(n)) b.parts.set(n, e.data.ScriptBlockText ?? '');
      b.total = Math.max(b.total, total);
      if (n < (Number(b.first.data.MessageNumber) || 1)) b.first = e;
    } else if (e.eventId === 4103) {
      const ctx = e.data.ContextInfo ?? '';
      singles.push({
        id: 0,
        source: 'module-log',
        file,
        ref: `record ${e.recordId ?? e.n}`,
        eventId: 4103,
        level: e.level,
        timeMs: e.ms,
        user: ctxField(ctx, 'User') ?? e.userSid,
        computer: e.computer,
        hostApp: ctxField(ctx, 'Host Application'),
        text: [ctxField(ctx, 'Command Name') ? `Command: ${ctxField(ctx, 'Command Name')}` : '', e.data.Payload ?? e.data.UserData ?? ''].filter(Boolean).join('\n'),
      });
    } else if (e.eventId === 400) {
      const detail = e.data.Data3 ?? Object.values(e.data).join('\n');
      const app = kv(detail, 'HostApplication');
      if (app) {
        singles.push({ id: 0, source: 'engine-start', file, ref: `record ${e.recordId ?? e.n}`, eventId: 400, level: e.level, timeMs: e.ms, computer: e.computer, hostApp: app, engineVersion: kv(detail, 'EngineVersion'), user: e.userSid, text: app });
      }
    }
  }

  const items: PsItem[] = [];
  let incomplete = 0;
  for (const b of blocks.values()) {
    const have = b.parts.size;
    const ordered = [...b.parts.entries()].sort((x, y) => x[0] - y[0]).map(([, t]) => t);
    if (have < b.total) incomplete++;
    items.push({
      id: 0,
      source: 'script-block',
      file,
      ref: `record ${b.first.recordId ?? b.first.n}`,
      eventId: 4104,
      level: b.first.level,
      timeMs: b.first.ms,
      user: b.first.userSid,
      computer: b.first.computer,
      scriptBlockId: b.first.data.ScriptBlockId,
      path: b.first.data.Path || undefined,
      parts: { have, total: b.total },
      text: ordered.join(''),
    });
  }
  items.push(...singles);
  items.sort((a, b) => (a.timeMs ?? Infinity) - (b.timeMs ?? Infinity) || a.ref.localeCompare(b.ref, undefined, { numeric: true }));
  for (const it of items) {
    if (out.items.length >= maxItems) {
      out.notes.push(`Stopped keeping items after ${maxItems.toLocaleString()} (cap).`);
      break;
    }
    it.id = id++;
    out.items.push(it);
  }
  if (incomplete) out.notes.push(`${incomplete} script block(s) are missing some of their parts in this export, so they are analysed from the parts present only.`);
  return out;
}

// ---------------------------------------------------------------------------
// Transcripts

const PROMPT = /^PS [^\n>]{1,240}> ?(.*)$/;

export function parseTranscript(text: string, file: string, startId = 1, maxItems = MAX_PS_ITEMS): PsParse {
  const out = empty();
  const lines = text.split(/\r?\n/);
  let id = startId;
  let user = '';
  let machine = '';
  let startTime = '';
  let hostApp = '';
  let cmdTime = '';
  let sessions = 0;

  const push = (it: Omit<PsItem, 'id'>) => {
    if (out.items.length >= maxItems) return false;
    out.items.push({ ...it, id: id++ });
    return true;
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^PowerShell transcript start\s*$/i.test(line) || /^Windows PowerShell transcript start\s*$/i.test(line)) {
      sessions++;
      user = '';
      machine = '';
      startTime = '';
      hostApp = '';
      for (let j = i + 1; j < Math.min(lines.length, i + 30) && !/^\*{10,}$/.test(lines[j]); j++) {
        const m = /^([A-Za-z ]{3,30}):\s*(.*)$/.exec(lines[j]);
        if (!m) continue;
        const k = m[1].toLowerCase();
        if (k === 'username') user = m[2].trim();
        else if (k === 'machine') machine = m[2].replace(/\s*\(.*$/, '').trim();
        else if (k === 'start time') startTime = m[2].trim();
        else if (k === 'host application') hostApp = m[2].trim();
      }
      if (machine) out.computers.add(machine);
      if (hostApp) push({ source: 'transcript', file, ref: `header (line ${i + 1})`, timeText: startTime || undefined, user: user || undefined, computer: machine || undefined, hostApp, text: hostApp });
      continue;
    }
    const ct = /^Command start time:\s*(\d{14})\s*$/.exec(line);
    if (ct) {
      cmdTime = ct[1];
      continue;
    }
    const m = PROMPT.exec(line);
    if (!m) continue;
    let cmd = m[1];
    const startLine = i + 1;
    // continuation lines of a multi-line command are written with a ">> " prompt
    let j = i + 1;
    while (j < lines.length && lines[j].startsWith('>> ')) {
      cmd += '\n' + lines[j].slice(3);
      j++;
    }
    i = j - 1;
    if (cmd.trim() === '') continue;
    const ok = push({ source: 'transcript', file, ref: `line ${startLine}`, timeText: cmdTime || startTime || undefined, user: user || undefined, computer: machine || undefined, hostApp: hostApp || undefined, text: cmd });
    if (!ok) {
      out.notes.push(`Stopped keeping items after ${maxItems.toLocaleString()} (cap).`);
      break;
    }
    cmdTime = '';
  }
  if (sessions === 0 && out.items.length === 0) out.notes.push('No transcript header ("PowerShell transcript start") or "PS …>" prompt lines were found. If this file uses a custom prompt, set the type to "Script text" to analyse it as a block.');
  if (out.items.length > 0 || sessions > 0) out.notes.push('Transcript times are written without a zone (yyyymmddhhmmss, machine local time) and are shown as written. Only the typed commands are analysed, not their output.');
  return out;
}

// ---------------------------------------------------------------------------
// PSReadLine history and plain script text

export function parseHistory(text: string, file: string, startId = 1, maxItems = MAX_PS_ITEMS): PsParse {
  const out = empty();
  const lines = text.split(/\r?\n/);
  let id = startId;
  for (let i = 0; i < lines.length; i++) {
    const first = i;
    let cmd = lines[i];
    // PSReadLine writes a multi-line command with a trailing backtick on every line but the last
    while (cmd.endsWith('`') && i + 1 < lines.length) {
      i++;
      cmd = cmd.slice(0, -1) + '\n' + lines[i];
    }
    if (cmd.trim() === '') continue;
    if (out.items.length >= maxItems) {
      out.notes.push(`Stopped keeping items after ${maxItems.toLocaleString()} (cap).`);
      break;
    }
    out.items.push({ id: id++, source: 'history', file, ref: `line ${first + 1}`, text: cmd });
  }
  out.notes.push('PSReadLine history has no timestamps, no user and no host. It records typed commands only (not scripts they ran), and it can be cleared, disabled or bypassed by the user.');
  return out;
}

export function scriptTextItem(text: string, file: string, startId = 1): PsParse {
  const out = empty();
  if (text.trim()) out.items.push({ id: startId, source: 'script-text', file, ref: 'whole file', path: file, text });
  return out;
}

export type PsKind = 'events' | 'transcript' | 'history' | 'script';

export const PS_KIND_LABEL: Record<PsKind, string> = { events: 'Event XML', transcript: 'Transcript', history: 'PSReadLine history', script: 'Script text (one block)' };

export function detectPsKind(name: string, text: string): { kind: PsKind; reason: string } {
  const head = text.slice(0, 20_000);
  if (/<Event[\s>]/.test(head)) return { kind: 'events', reason: 'contains <Event> elements' };
  if (/PowerShell transcript start/i.test(head)) return { kind: 'transcript', reason: 'has a "PowerShell transcript start" header' };
  if (/consolehost_history/i.test(name)) return { kind: 'history', reason: 'file name is ConsoleHost_history' };
  if (/\.ps(?:1|m1|d1)$/i.test(name)) return { kind: 'script', reason: 'file name ends in .ps1/.psm1' };
  if (/^PS [^\n>]{1,240}> /m.test(head)) return { kind: 'transcript', reason: 'has "PS …>" prompt lines' };
  return { kind: 'history', reason: 'plain text, read as one command per line (change the type if this is a script)' };
}

export function parsePs(kind: PsKind, text: string, file: string, startId = 1): PsParse {
  if (kind === 'events') return parsePsEvents(text, file, startId);
  if (kind === 'transcript') return parseTranscript(text, file, startId);
  if (kind === 'history') return parseHistory(text, file, startId);
  return scriptTextItem(text, file, startId);
}

// ---------------------------------------------------------------------------
// Rules

const R = (id: string, category: Category, severity: Severity, title: string, why: string, benign: string, test: WinRule['test']): WinRule => winRule(`ps.${id}`, category, severity, title, why, benign, test);

export const PS_CONTENT_RULES: WinRule[] = [
  R('offensive-module', 'tooling', 'high', 'Calls a function from a well-known offensive PowerShell toolkit', 'These function names come from public post-exploitation toolkits (PowerSploit, PowerView, PowerUp, Inveigh, Nishang). Seeing one in a script block usually means that toolkit was loaded.', 'Authorised red-team work, training labs and detection testing.', [/\b(?:Invoke-(?:Shellcode|ReflectivePEInjection|TokenManipulation|DCSync|PSInject|Kerberoast|AllChecks|Inveigh|PowerShellTcp|Portscan|ShareFinder|UserHunter|Mimikatz|NinjaCopy|BypassUAC)|Get-GPPPassword|Get-GPPAutologon|Get-DomainUser|Get-DomainComputer|Get-DomainController|Get-NetDomain|Get-NetUser|Get-NetComputer|Find-LocalAdminAccess|Get-ServiceUnquoted|Get-ModifiableServiceFile|Get-Keystrokes|Out-Minidump|Add-Persistence|Install-SSP)\b/i]),
  R('input-capture', 'collection', 'high', 'Captures keystrokes or clipboard', 'GetAsyncKeyState, SetWindowsHookEx and clipboard polling are how a script records what a user types.', 'Accessibility and automation tools sometimes use these APIs.', [/\b(?:getasynckeystate|setwindowshookex|getkeyboardstate|get-clipboard)\b/i]),
  R('screen-capture', 'collection', 'medium', 'Captures the screen', 'CopyFromScreen takes screenshots from a script, which surveillance tooling does quietly.', 'Support and documentation scripts take screenshots.', [/\b(?:copyfromscreen|printwindow)\b/i]),
  R('upload', 'exfiltration', 'medium', 'Uploads data to a URL', 'UploadFile/UploadString and POSTs from a script are how data leaves a machine over HTTP.', 'Telemetry, API clients and backup scripts upload data.', [/\b(?:uploadfile|uploaddata|uploadstring|uploadvalues)\b/i, /\binvoke-(?:webrequest|restmethod)\b[^\n]{0,200}?-method\s+(?:post|put)\b/i]),
  R('add-type', 'execution', 'low', 'Compiles code at run time', 'Add-Type with a C# definition compiles and loads new code inside PowerShell, often to reach Win32 APIs.', 'Modules and admin scripts use it for Win32 calls.', [/\badd-type\b[^\n]{0,120}?-(?:typedefinition|memberdefinition)\b/i]),
  R('string-concat-obfuscation', 'obfuscation', 'medium', 'Builds strings from many pieces', 'A long chain of quoted fragments joined with + reassembles a keyword or URL so simple text search misses it.', 'Generated code and long messages are built this way too.', [/(?:'[^'\n]{0,12}'\s*\+\s*){6,}/, /(?:"[^"\n]{0,12}"\s*\+\s*){6,}/]),
  R('char-codes', 'obfuscation', 'medium', 'Builds text from character codes', 'Strings assembled from [char] numbers hide their content from keyword matching.', 'Rare in hand-written administration scripts.', [/(?:\[char\]\s*\(?\s*(?:0x[0-9a-f]{2,4}|\d{2,3})\s*\)?\s*[+,]?\s*){5,}/i]),
  R('tick-obfuscation', 'obfuscation', 'medium', 'Heavy use of backticks inside words', 'PowerShell ignores a backtick before most letters, so I`E`X is IEX; sprinkling them through words breaks keyword matching. The rules here also match on the text with backticks removed.', 'Almost never written by hand in ordinary scripts.', [
    (t) => {
      const m = t.match(/\w`\w/g);
      return m && m.length >= 6 ? `${m.length} backticks inside words` : null;
    },
  ]),
];

export const PS_EVENT_RULES: WinRule[] = [
  R('engine-v2', 'defense-evasion', 'high', 'PowerShell engine version 2', 'The version 2 engine has no script-block logging and no AMSI, so starting it hides what runs from the telemetry this tool reads.', 'Legacy applications that need the v2 engine (rare).', []),
  R('script-block-warning', 'execution', 'medium', 'PowerShell itself logged this script block as suspicious', 'PowerShell raises the level of a 4104 event to Warning when the script matches its built-in list of risky calls (Invoke-Expression, Add-Type, VirtualAlloc, download methods and similar).', 'The list is keyword-based, so ordinary admin and installer scripts trigger it too.', []),
  R('incomplete-block', 'discovery', 'info', 'Script block is incomplete in this export', 'PowerShell splits large script blocks over several 4104 events. Some parts are missing here, so the text was analysed from the parts present only and may hide the part that matters.', 'The export was filtered or the log wrapped.', []),
];

export const ALL_PS_RULES = [...PS_EVENT_RULES, ...PS_CONTENT_RULES];

const byId = new Map(ALL_PS_RULES.map((r) => [r.id, r]));
const asFinding = (id: string, match: string): CommandFinding => {
  const r = byId.get(id) as WinRule;
  return { rule: r.id, category: r.category, severity: r.severity, title: r.title, why: r.why, benign: r.benign, match: match.slice(0, 160) };
};

// ---------------------------------------------------------------------------
// Analysis

export interface PsAnalysis {
  item: PsItem;
  findings: CommandFinding[];
  decoded: DecodedBlock[];
  undecoded: number;
  severity: Severity;
  /** The text was longer than the analysis limit. */
  truncated: boolean;
}

export function analyzePsItem(item: PsItem): PsAnalysis {
  const own: CommandFinding[] = [];
  if (item.source === 'script-block' && item.level === 3) own.push(asFinding('ps.script-block-warning', 'Event level 3 (Warning)'));
  if (item.parts && item.parts.have < item.parts.total) own.push(asFinding('ps.incomplete-block', `${item.parts.have} of ${item.parts.total} parts`));
  if (item.engineVersion && /^2\.0$/.test(item.engineVersion.trim())) own.push(asFinding('ps.engine-v2', `EngineVersion=${item.engineVersion}`));
  const a = analyzeWinCommand(item.text, { maxChars: MAX_PS_ANALYZE_CHARS, extraRules: PS_CONTENT_RULES });
  const findings = mergeFindings(own, a.findings);
  const severity = findings.reduce<Severity>((m, f) => (severityRank(f.severity) > severityRank(m) ? f.severity : m), 'info');
  return { item, findings, decoded: a.decoded, undecoded: a.undecoded, severity, truncated: a.truncated };
}

export const isFlagged = (a: PsAnalysis): boolean => a.findings.some((f) => f.severity !== 'info');

export function psTimeText(it: PsItem): string {
  if (it.timeMs !== undefined) return new Date(it.timeMs).toISOString().replace('T', ' ').replace(/\.\d+Z$/, 'Z');
  if (it.timeText) {
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})$/.exec(it.timeText);
    return m ? `${m[1]}-${m[2]}-${m[3]} ${m[4]}:${m[5]}:${m[6]} (local, no zone)` : it.timeText;
  }
  return '—';
}

/** Epoch ms for a transcript time (yyyymmddhhmmss, local) given the machine's offset in minutes east of UTC; undefined without one. */
export function transcriptTimeMs(t: string | undefined, offsetMinutes: number | null): number | undefined {
  if (!t || offsetMinutes === null) return undefined;
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})$/.exec(t);
  if (!m) return undefined;
  const v = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
  return Number.isFinite(v) ? v - offsetMinutes * 60_000 : undefined;
}
