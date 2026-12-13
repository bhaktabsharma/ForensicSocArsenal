/**
 * Shell history files (.bash_history, .zsh_history).
 *
 * What a history file is, and is not: the shell keeps commands in memory and writes them to the file when a session
 * ends (bash) or after every command (zsh with INC_APPEND_HISTORY / SHARE_HISTORY). The file therefore misses commands
 * from shells that were killed, from sessions with history disabled, and anything cleared or edited afterwards; the
 * user can edit it freely; and it records what was typed, not what happened. Time stamps exist only when bash had
 * HISTTIMEFORMAT set or zsh had EXTENDED_HISTORY set at the time. Everything below is a reading aid, not proof.
 */
import { abortError } from '../bytes';
import { readLines, type ReadLinesResult } from '../logs/lines';
import { analyzeCommand, chmodExecTargets, leadingWord, MAX_COMMAND_CHARS, mentionsFile, runsFile, type CommandFinding, type Severity } from './commandRules';
import { isFlag, RuleTally, type RuleSummary } from './findings';

export type { RuleSummary };
export type HistoryFormat = 'bash' | 'zsh' | 'plain';

export interface HistoryEntry {
  /** 1-based position among the entries of the file. */
  n: number;
  /** First physical line of the entry. */
  line: number;
  /** Physical lines that make up the entry (more than one for a multi-line command). */
  lineCount: number;
  /** The command text as written (lines joined with a line break), never altered. */
  command: string;
  /** Seconds since the Unix epoch (UTC) as recorded by the shell, or null when the entry has no time stamp. */
  epoch: number | null;
  /** The time stamp exactly as it appears in the file. */
  stamp: string | null;
  /** zsh only: how long the command ran, in seconds. */
  elapsed: number | null;
}

export interface HistoryParse {
  format: HistoryFormat;
  /** Set when the content is a history format this tool does not read (for example fish). No entries are produced then. */
  unsupported: string | null;
  entries: HistoryEntry[];
  lines: number;
  blankLines: number;
  timestamped: number;
  untimestamped: number;
  /** bash time stamp lines that are not followed by a command. */
  orphanStamps: number;
  /** Time-stamped entries whose time is earlier than the time-stamped entry before them. */
  outOfOrder: number;
  /** Entries made of several physical lines. In a bash file this is either one multi-line command or later commands recorded without time stamps; the file does not say which. */
  multiLine: number;
  firstEpoch: number | null;
  lastEpoch: number | null;
  /** Entries longer than MAX_COMMAND_CHARS: only the first part is checked by the rules. */
  truncatedCommands: number;
}

export const HISTORY_MAX_LINES = 250_000;
/** Physical lines that one zsh entry may span; a longer run of continuation lines is split into several entries. */
const MAX_CONTINUATION = 2000;
const BASH_STAMP = /^#(\d{9,10})$/;
const ZSH_EXT = /^: (\d{9,11}):(\d+);([\s\S]*)$/;
const FISH_CMD = /^- cmd: /;
const FISH_WHEN = /^ {2}when: \d+$/;

function trailingBackslashes(s: string): number {
  let n = 0;
  for (let i = s.length - 1; i >= 0 && s[i] === '\\'; i--) n++;
  return n;
}

/** Splits already-read lines into entries. Nothing is dropped silently: blank lines and stray time stamps are counted. */
export function parseHistory(rawLines: string[]): HistoryParse {
  const lines = rawLines.length > 0 && rawLines[0].charCodeAt(0) === 0xfeff ? [rawLines[0].slice(1), ...rawLines.slice(1)] : rawLines;
  const out: HistoryParse = { format: 'plain', unsupported: null, entries: [], lines: lines.length, blankLines: 0, timestamped: 0, untimestamped: 0, orphanStamps: 0, outOfOrder: 0, multiLine: 0, firstEpoch: null, lastEpoch: null, truncatedCommands: 0 };

  let bashStamps = 0;
  let zshExt = 0;
  let fishCmd = 0;
  let fishWhen = 0;
  for (const l of lines) {
    if (l.charCodeAt(0) === 35 && BASH_STAMP.test(l)) bashStamps++;
    else if (l.charCodeAt(0) === 58 && ZSH_EXT.test(l)) zshExt++;
    else if (l.charCodeAt(0) === 45 && FISH_CMD.test(l)) fishCmd++;
    else if (l.charCodeAt(0) === 32 && FISH_WHEN.test(l)) fishWhen++;
  }
  if (fishCmd > 0 && fishWhen > 0 && bashStamps === 0 && zshExt === 0) {
    out.format = 'plain';
    out.unsupported = 'fish';
    return out;
  }
  out.format = zshExt > 0 && zshExt >= bashStamps ? 'zsh' : bashStamps > 0 ? 'bash' : 'plain';

  let prevEpoch: number | null = null;
  const push = (command: string, line: number, lineCount: number, epoch: number | null, stamp: string | null, elapsed: number | null) => {
    const e: HistoryEntry = { n: out.entries.length + 1, line, lineCount, command, epoch, stamp, elapsed };
    out.entries.push(e);
    if (command.length > MAX_COMMAND_CHARS) out.truncatedCommands++;
    if (lineCount > 1) out.multiLine++;
    if (epoch === null) out.untimestamped++;
    else {
      out.timestamped++;
      if (prevEpoch !== null && epoch < prevEpoch) out.outOfOrder++;
      prevEpoch = epoch;
      if (out.firstEpoch === null || epoch < out.firstEpoch) out.firstEpoch = epoch;
      if (out.lastEpoch === null || epoch > out.lastEpoch) out.lastEpoch = epoch;
    }
  };

  if (out.format === 'bash') {
    let cur: { stamp: string; epoch: number; line: number; parts: string[] } | null = null;
    const close = () => {
      if (!cur) return;
      if (cur.parts.length === 0) out.orphanStamps++;
      else push(cur.parts.join('\n'), cur.line, cur.parts.length, cur.epoch, cur.stamp, null);
      cur = null;
    };
    lines.forEach((l, i) => {
      const m = l.charCodeAt(0) === 35 ? BASH_STAMP.exec(l) : null;
      if (m) {
        close();
        cur = { stamp: l, epoch: Number(m[1]), line: i + 1, parts: [] };
      } else if (l.trim() === '') out.blankLines++;
      else if (cur) cur.parts.push(l);
      else push(l, i + 1, 1, null, null, null);
    });
    close();
  } else if (out.format === 'zsh') {
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i];
      const m = l.charCodeAt(0) === 58 ? ZSH_EXT.exec(l) : null;
      if (!m && l.trim() === '') {
        out.blankLines++;
        continue;
      }
      const start = i;
      const parts: string[] = [m ? m[3] : l];
      // zsh writes a line break inside a command as backslash + newline: an odd number of trailing backslashes continues the entry.
      // Capped so that a file made only of continuation lines cannot make the join quadratic.
      while (trailingBackslashes(parts[parts.length - 1]) % 2 === 1 && i + 1 < lines.length && parts.length < MAX_CONTINUATION) {
        parts[parts.length - 1] = parts[parts.length - 1].slice(0, -1);
        parts.push(lines[i + 1]);
        i++;
      }
      push(parts.join('\n'), start + 1, i - start + 1, m ? Number(m[1]) : null, m ? l.slice(0, l.indexOf(';') + 1) : null, m ? Number(m[2]) : null);
    }
  } else {
    lines.forEach((l, i) => {
      if (l.trim() === '') out.blankLines++;
      else push(l, i + 1, 1, null, null, null);
    });
  }
  return out;
}

export async function loadHistory(src: Blob | string, opts: { signal?: AbortSignal; onProgress?: (done: number, total: number) => void } = {}): Promise<{ parse: HistoryParse; read: ReadLinesResult }> {
  const lines: string[] = [];
  const read = await readLines(src, (l) => lines.push(l), { signal: opts.signal, onProgress: opts.onProgress, maxLines: HISTORY_MAX_LINES, maxLineChars: 16_384, maxBytes: 256 * 1024 * 1024 });
  return { parse: parseHistory(lines), read };
}

// ---------------------------------------------------------------------------
// Analysis

export interface Chain {
  kind: 'download-chmod-run';
  file: string;
  /** Entry numbers in order of the steps found. */
  steps: { entry: number; role: 'download' | 'chmod' | 'run' }[];
  /** A later command that starts the file was found. Without it only the download and chmod were seen. */
  complete: boolean;
}

export interface Burst {
  from: number;
  to: number;
  /** Discovery commands inside the span. */
  commands: number;
  /** Different programs among them. */
  programs: string[];
  /** Seconds between the first and last time stamp inside the span, when both ends have one. */
  seconds: number | null;
}

export interface HistoryAnalysis {
  parse: HistoryParse;
  /** Findings per entry number (only entries with at least one). */
  findings: Map<number, CommandFinding[]>;
  rules: RuleSummary[];
  bySeverity: Record<Severity, number>;
  flaggedEntries: number;
  chains: Chain[];
  bursts: Burst[];
  /** Programs by number of entries that start with them. */
  programs: [string, number][];
  /** Whole commands that occur more than once. */
  repeated: [string, number][];
  unique: number;
}

export interface AnalyzeOptions {
  signal?: AbortSignal;
  onProgress?: (done: number, total: number) => void;
}

const tick = () => new Promise<void>((r) => setTimeout(r, 0));
export const CHAIN_WINDOW = 25;
export const BURST_WINDOW = 12;
export const BURST_MIN_COMMANDS = 6;
export const BURST_MIN_PROGRAMS = 4;

/** The program an entry starts: wrappers such as sudo and VAR=value prefixes are skipped; the path is dropped. */
export function programOf(command: string): string {
  const { word, wrapper } = leadingWord(command);
  if (!word) return wrapper || '(empty)';
  if (word.startsWith('#')) return '(comment)';
  const base = word.replace(/^["'(]+/, '').replace(/^.*\//, '');
  return (base || word).slice(0, 60);
}

function findChains(entries: HistoryEntry[]): Chain[] {
  const chains: Chain[] = [];
  const seen = new Set<string>();
  const DL = /\b(?:curl|wget|fetch|tftp|sftp|scp|rsync|ftp|aria2c|git\s+clone)\b/;
  for (let j = 0; j < entries.length; j++) {
    const cmd = entries[j].command;
    if (!cmd.includes('chmod')) continue;
    for (const { target, index } of chmodExecTargets(cmd)) {
      const base = target.replace(/\/+$/, '').replace(/^.*\//, '');
      if (base.length < 3 || /[*?[\]$]/.test(base)) continue;
      const key = `${entries[j].n}|${base}`;
      if (seen.has(key)) continue;
      // The download: this entry (before the chmod) or one of the entries shortly before it.
      let dl = -1;
      for (let i = j; i >= Math.max(0, j - CHAIN_WINDOW); i--) {
        if (DL.test(entries[i].command) && mentionsFile(entries[i].command, base)) {
          dl = i;
          break;
        }
      }
      if (dl < 0) continue;
      let run = -1;
      for (let k = j; k < Math.min(entries.length, j + CHAIN_WINDOW + 1); k++) {
        const at = runsFile(entries[k].command, base);
        if (at >= 0 && (k > j || at > index)) {
          run = k;
          break;
        }
      }
      seen.add(key);
      const steps: Chain['steps'] = [];
      steps.push({ entry: entries[dl].n, role: 'download' }, { entry: entries[j].n, role: 'chmod' });
      if (run >= 0) steps.push({ entry: entries[run].n, role: 'run' });
      chains.push({ kind: 'download-chmod-run', file: base, steps, complete: run >= 0 });
    }
  }
  return chains;
}

function findBursts(entries: HistoryEntry[], discovery: Map<number, string>): Burst[] {
  const pos = [...discovery.keys()].sort((a, b) => a - b); // entry indexes (0-based positions)
  const spans: [number, number][] = [];
  let q = 0;
  for (let p = 0; p < pos.length; p++) {
    if (q < p) q = p;
    while (q + 1 < pos.length && pos[q + 1] - pos[p] < BURST_WINDOW) q++;
    if (q - p + 1 >= BURST_MIN_COMMANDS) {
      const progs = new Set<string>();
      for (let k = p; k <= q; k++) progs.add(discovery.get(pos[k]) as string);
      if (progs.size >= BURST_MIN_PROGRAMS) {
        const last = spans[spans.length - 1];
        if (last && pos[p] <= last[1] + 1) last[1] = Math.max(last[1], pos[q]);
        else spans.push([pos[p], pos[q]]);
      }
    }
  }
  return spans.map(([a, b]) => {
    const progs = new Set<string>();
    let commands = 0;
    for (const [i, name] of discovery) {
      if (i >= a && i <= b) {
        commands++;
        progs.add(name);
      }
    }
    const first = entries.slice(a, b + 1).find((e) => e.epoch !== null);
    const last = [...entries.slice(a, b + 1)].reverse().find((e) => e.epoch !== null);
    return { from: entries[a].n, to: entries[b].n, commands, programs: [...progs].sort(), seconds: first && last && first.epoch !== null && last.epoch !== null ? Math.max(0, last.epoch - first.epoch) : null };
  });
}

/** Runs the rule catalogue over every entry (yielding to the UI while it works) and adds sequence and burst detection. */
export async function analyzeHistory(parse: HistoryParse, opts: AnalyzeOptions = {}): Promise<HistoryAnalysis> {
  const findings = new Map<number, CommandFinding[]>();
  const tally = new RuleTally();
  const discovery = new Map<number, string>();
  const programs = new Map<string, number>();
  const counts = new Map<string, number>();
  let flagged = 0;
  let lastYield = performance.now();
  const entries = parse.entries;

  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (opts.signal?.aborted) throw abortError();
    const prog = programOf(e.command);
    programs.set(prog, (programs.get(prog) ?? 0) + 1);
    counts.set(e.command, (counts.get(e.command) ?? 0) + 1);
    const f = analyzeCommand(e.command, 'shell');
    if (f.length > 0) {
      findings.set(e.n, f);
      if (f.some(isFlag)) flagged++;
      for (const x of f) {
        tally.add(e.n, x);
        if (x.rule === 'discovery-command') discovery.set(i, prog);
      }
    }
    if (performance.now() - lastYield > 30) {
      opts.onProgress?.(i + 1, entries.length);
      await tick();
      lastYield = performance.now();
    }
  }
  opts.onProgress?.(entries.length, entries.length);

  const topPrograms = [...programs.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 25);
  const repeated = [...counts.entries()].filter(([, n]) => n > 1).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 25).map(([c, n]) => [c.slice(0, 300), n] as [string, number]);
  return {
    parse,
    findings,
    rules: tally.list(),
    bySeverity: tally.bySeverity,
    flaggedEntries: flagged,
    chains: findChains(entries),
    bursts: findBursts(entries, discovery),
    programs: topPrograms,
    repeated,
    unique: counts.size,
  };
}
