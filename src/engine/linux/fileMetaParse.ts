/**
 * Parsers for file metadata text: GNU `stat`, `ls -l` (default, long-iso, full-iso and iso time styles, with -i / -s /
 * -R variations) and `find -ls`. Pure text in, records out: nothing is executed, read from disk or looked up.
 *
 * Times are kept exactly as printed (fields, not a Date). Whether a time can be placed on a UTC axis depends on what
 * the line itself says (full-iso and stat carry a zone) and on what the analyst supplies for the rest (see fileMeta.ts).
 * Every pattern is anchored and avoids nested quantifiers, and lines longer than MAX_LINE are counted, not parsed.
 */

export type FmKey = 'a' | 'm' | 'c' | 'b';
export type FmType = 'file' | 'dir' | 'symlink' | 'char' | 'block' | 'fifo' | 'socket' | 'other';

export const MAX_ENTRIES = 100_000;
export const MAX_LINE = 8192;
const UNPARSED_SAMPLE = 25;

/** A time as printed, in fields. Nothing is converted here. */
export interface FmTimeRaw {
  text: string;
  /** null when the line has no year (ls default style for recent files). */
  y: number | null;
  mo: number;
  d: number;
  /** null when only a date was printed (ls default style for old files). */
  h: number | null;
  mi: number | null;
  s: number | null;
  /** Fraction digits exactly as printed ("000000000"), or null when the format has no sub-second part. */
  frac: string | null;
  /** Offset from UTC in minutes when the line prints one, else null. */
  offsetMin: number | null;
}

export interface FmEntry {
  id: number;
  line: number;
  endLine: number;
  source: 'stat' | 'ls' | 'find-ls';
  path: string;
  target: string | null;
  type: FmType | null;
  /** Permission bits including setuid (0o4000), setgid (0o2000) and sticky (0o1000). */
  mode: number | null;
  modeText: string | null;
  links: number | null;
  uid: number | null;
  gid: number | null;
  user: string | null;
  group: string | null;
  size: number | null;
  inode: number | null;
  /** ls and find print one time only; it is stored under the key the analyst said it represents. */
  times: Partial<Record<FmKey, FmTimeRaw>>;
  /** stat printed "Birth: -" (the file system or kernel does not provide it). */
  birthUnavailable: boolean;
  raw: string;
}

export interface FmParse {
  entries: FmEntry[];
  entryOverflow: number;
  lines: number;
  blankLines: number;
  skippedLines: number;
  incompleteStat: number;
  unparsed: { line: number; text: string; reason: string }[];
  unparsedCount: number;
  overlong: number;
  counts: { stat: number; ls: number; findLs: number };
}

export interface FmParseOptions {
  /** Which time a plain ls -l / long-iso line stands for: mtime by default, ctime for ls -lc, atime for ls -lu. */
  lsKey: 'm' | 'c' | 'a';
  /** Directory the listing came from, prefixed to relative names that have no "dir:" header of their own. */
  baseDir: string | null;
}

// ---------------------------------------------------------------------------
// Small helpers

const MONTHS: Record<string, number> = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 };

export function validDate(y: number, mo: number, d: number): boolean {
  if (mo < 1 || mo > 12 || d < 1 || d > 31) return false;
  const t = new Date(Date.UTC(y, mo - 1, d));
  return t.getUTCFullYear() === y && t.getUTCMonth() === mo - 1 && t.getUTCDate() === d;
}

export const isAbsolute = (p: string) => p.startsWith('/');

function joinPath(dir: string | null, name: string): string {
  if (name.startsWith('/') || !dir) return name;
  return `${dir.replace(/\/+$/, '')}/${name}`;
}

function stripQuotes(s: string): string {
  const t = s.trim();
  if (t.length >= 2 && ((t[0] === '\u2018' && t[t.length - 1] === '\u2019') || (t[0] === "'" && t[t.length - 1] === "'"))) return t.slice(1, -1);
  return t;
}

function clipRaw(s: string): string {
  return s.length > 600 ? `${s.slice(0, 600)}...` : s;
}

function nextTok(s: string, pos: number): { t: string; end: number } | null {
  let i = pos;
  while (i < s.length && (s.charCodeAt(i) === 32 || s.charCodeAt(i) === 9)) i++;
  if (i >= s.length) return null;
  let j = i;
  while (j < s.length && s.charCodeAt(j) !== 32 && s.charCodeAt(j) !== 9) j++;
  return { t: s.slice(i, j), end: j };
}

const TYPE_CH: Record<string, FmType> = { '-': 'file', d: 'dir', l: 'symlink', c: 'char', b: 'block', p: 'fifo', s: 'socket' };

const MODE_TOK = /^[-dlcbpsDMCnP?][-r?][-w?][-xsStTl?][-r?][-w?][-xsStTl?][-r?][-w?][-xsStTl?][.+@]?$/;
const LEAD_NUM = /^\d{1,20}$/;
const SIZE_EXACT = /^\d{1,20}$/;
const SIZE_HUMAN = /^\d{1,6}(?:\.\d)?[KMGTPEZY]$/;

/** Symbolic permission string ("-rwsr-xr-x") to type and numeric mode. The string is already checked by MODE_TOK. */
export function modeFromSymbolic(t: string): { type: FmType; mode: number } {
  const type: FmType = TYPE_CH[t[0]] ?? 'other';
  let mode = 0;
  for (let g = 0; g < 3; g++) {
    const r = t[1 + g * 3];
    const w = t[2 + g * 3];
    const x = t[3 + g * 3];
    const shift = 6 - g * 3;
    if (r === 'r') mode |= 4 << shift;
    if (w === 'w') mode |= 2 << shift;
    if (x === 'x' || x === 's' || x === 't') mode |= 1 << shift;
    if (g === 0 && (x === 's' || x === 'S')) mode |= 0o4000;
    if (g === 1 && (x === 's' || x === 'S')) mode |= 0o2000;
    if (g === 2 && (x === 't' || x === 'T')) mode |= 0o1000;
  }
  return { type, mode };
}

// ---------------------------------------------------------------------------
// Times

const STAT_TIME = /^(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)(?:\.(\d{1,9}))? ([+-])(\d\d)(\d\d)$/;

function mkTime(text: string, y: number | null, mo: number, d: number, h: number | null, mi: number | null, s: number | null, frac: string | null, offsetMin: number | null): FmTimeRaw | null {
  if (y !== null && !validDate(y, mo, d)) return null;
  if (y === null && (mo < 1 || mo > 12 || d < 1 || d > 31)) return null;
  if (h !== null && (h > 23 || (mi ?? 0) > 59 || (s ?? 0) > 59)) return null;
  if (offsetMin !== null && Math.abs(offsetMin) > 14 * 60 + 59) return null;
  return { text, y, mo, d, h, mi, s, frac, offsetMin };
}

/** "2026-12-01 09:00:00.123456789 +0000" as printed by stat and ls --time-style=full-iso. */
export function parseFullIso(text: string): FmTimeRaw | null {
  const m = STAT_TIME.exec(text.trim());
  if (!m) return null;
  const off = (m[8] === '-' ? -1 : 1) * (Number(m[9]) * 60 + Number(m[10]));
  return mkTime(text.trim(), Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]), m[7] ?? null, off);
}

/** Time part of an ls or find -ls line, starting at token index i. Returns the time and where the name starts. */
function lsTime(s: string, pos: number): { time: FmTimeRaw; end: number } | null {
  const t1 = nextTok(s, pos);
  if (!t1) return null;
  const a = t1.t;
  if (/^\d{4}-\d\d-\d\d$/.test(a)) {
    const [y, mo, d] = a.split('-').map(Number);
    const t2 = nextTok(s, t1.end);
    if (t2 && /^\d\d:\d\d:\d\d(?:\.\d{1,9})?$/.test(t2.t)) {
      const t3 = nextTok(s, t2.end);
      if (t3 && /^[+-]\d{4}$/.test(t3.t)) {
        const [hms, frac] = t2.t.split('.');
        const [h, mi, sec] = hms.split(':').map(Number);
        const off = (t3.t[0] === '-' ? -1 : 1) * (Number(t3.t.slice(1, 3)) * 60 + Number(t3.t.slice(3)));
        const time = mkTime(`${a} ${t2.t} ${t3.t}`, y, mo, d, h, mi, sec, frac ?? null, off);
        return time ? { time, end: t3.end } : null;
      }
    }
    if (t2 && /^\d\d:\d\d$/.test(t2.t)) {
      const [h, mi] = t2.t.split(':').map(Number);
      const time = mkTime(`${a} ${t2.t}`, y, mo, d, h, mi, null, null, null);
      return time ? { time, end: t2.end } : null;
    }
    const time = mkTime(a, y, mo, d, null, null, null, null, null);
    return time ? { time, end: t1.end } : null;
  }
  const t2 = nextTok(s, t1.end);
  if (!t2) return null;
  if (/^\d\d-\d\d$/.test(a) && /^\d\d:\d\d$/.test(t2.t)) {
    const [mo, d] = a.split('-').map(Number);
    const [h, mi] = t2.t.split(':').map(Number);
    const time = mkTime(`${a} ${t2.t}`, null, mo, d, h, mi, null, null, null);
    return time ? { time, end: t2.end } : null;
  }
  const mon = MONTHS[a.toLowerCase()];
  if (mon && /^\d{1,2}$/.test(t2.t)) {
    const t3 = nextTok(s, t2.end);
    if (!t3) return null;
    if (/^\d\d:\d\d$/.test(t3.t)) {
      const [h, mi] = t3.t.split(':').map(Number);
      const time = mkTime(`${a} ${t2.t} ${t3.t}`, null, mon, Number(t2.t), h, mi, null, null, null);
      return time ? { time, end: t3.end } : null;
    }
    if (/^\d{4}$/.test(t3.t)) {
      const time = mkTime(`${a} ${t2.t} ${t3.t}`, Number(t3.t), mon, Number(t2.t), null, null, null, null, null);
      return time ? { time, end: t3.end } : null;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// stat blocks

const STAT_FILE = /^\s*File:\s(.*)$/;
const STAT_SIZE = /^\s*Size:\s+(\d{1,20})\b(.*)$/;
const STAT_DEV = /^\s*Device:\s/;
const STAT_MODE = /^\s*Access:\s+\((\d{4})\/([-a-zA-Z?]{10})\)\s+Uid:\s+\(\s*(\d{1,10})\/\s*([^)\s]*)\s*\)\s+Gid:\s+\(\s*(\d{1,10})\/\s*([^)\s]*)\s*\)/;
const STAT_TIMELINE = /^\s*(Access|Modify|Change|Birth):\s(.*)$/;
const STAT_OTHER = /^\s*(?:Context|Device type):\s/;
const KEY_OF: Record<string, FmKey> = { Access: 'a', Modify: 'm', Change: 'c', Birth: 'b' };

const STAT_TYPE_WORDS: [RegExp, FmType][] = [
  [/regular(?: empty)? file$/, 'file'],
  [/directory$/, 'dir'],
  [/symbolic link$/, 'symlink'],
  [/character special file$/, 'char'],
  [/block special file$/, 'block'],
  [/fifo$/, 'fifo'],
  [/socket$/, 'socket'],
];

interface StatBlock {
  start: number;
  last: number;
  path: string;
  target: string | null;
  size: number | null;
  type: FmType | null;
  inode: number | null;
  links: number | null;
  mode: number | null;
  modeText: string | null;
  uid: number | null;
  gid: number | null;
  user: string | null;
  group: string | null;
  times: Partial<Record<FmKey, FmTimeRaw>>;
  birthUnavailable: boolean;
  raw: string[];
  badTime: boolean;
}

/** ls and find print "UNKNOWN" for ids that have no name; the numeric id is kept separately. */
const nameOrNull = (s: string) => (s === '' || s === 'UNKNOWN' ? null : s);

export function parseFileMetaText(lines: readonly string[], opts: FmParseOptions): FmParse {
  const out: FmParse = { entries: [], entryOverflow: 0, lines: 0, blankLines: 0, skippedLines: 0, incompleteStat: 0, unparsed: [], unparsedCount: 0, overlong: 0, counts: { stat: 0, ls: 0, findLs: 0 } };
  let block: StatBlock | null = null;
  let curDir: string | null = null;

  const push = (e: Omit<FmEntry, 'id'>) => {
    if (out.entries.length >= MAX_ENTRIES) {
      out.entryOverflow++;
      return;
    }
    out.entries.push({ ...e, id: out.entries.length });
    if (e.source === 'stat') out.counts.stat++;
    else if (e.source === 'ls') out.counts.ls++;
    else out.counts.findLs++;
  };
  const bad = (line: number, text: string, reason: string) => {
    out.unparsedCount++;
    if (out.unparsed.length < UNPARSED_SAMPLE) out.unparsed.push({ line, text: text.slice(0, 200), reason });
  };
  const finish = () => {
    const b = block;
    block = null;
    if (!b) return;
    if (Object.keys(b.times).length === 0 && !b.birthUnavailable) {
      out.incompleteStat++;
      return;
    }
    if (b.badTime) {
      bad(b.start, b.raw[0] ?? '', 'a time in this stat block is not in the "YYYY-MM-DD HH:MM:SS.fffffffff +ZZZZ" form (stat -c formats and non-GNU stat output are not read)');
      return;
    }
    push({ line: b.start, endLine: b.last, source: 'stat', path: joinPath(opts.baseDir, b.path), target: b.target, type: b.type, mode: b.mode, modeText: b.modeText, links: b.links, uid: b.uid, gid: b.gid, user: b.user, group: b.group, size: b.size, inode: b.inode, times: b.times, birthUnavailable: b.birthUnavailable, raw: clipRaw(b.raw.join('\n')) });
  };

  for (let i = 0; i < lines.length; i++) {
    const n = i + 1;
    let text = lines[i];
    out.lines++;
    if (text.trim() === '') {
      out.blankLines++;
      finish();
      continue;
    }
    if (text.length > MAX_LINE) {
      out.overlong++;
      finish();
      continue;
    }
    if (text.endsWith('\r')) text = text.slice(0, -1);

    // ---- stat -------------------------------------------------------------
    const f = STAT_FILE.exec(text);
    if (f) {
      finish();
      let p = f[1];
      let target: string | null = null;
      const arrow = p.indexOf(' -> ');
      if (arrow >= 0) {
        target = stripQuotes(p.slice(arrow + 4));
        p = p.slice(0, arrow);
      }
      block = { start: n, last: n, path: stripQuotes(p), target, size: null, type: null, inode: null, links: null, mode: null, modeText: null, uid: null, gid: null, user: null, group: null, times: {}, birthUnavailable: false, raw: [text], badTime: false };
      continue;
    }
    if (block) {
      const b: StatBlock = block;
      let hit = false;
      const sz = STAT_SIZE.exec(text);
      if (sz) {
        b.size = Number(sz[1]);
        const tail = sz[2].replace(/\s+$/, '');
        const ty = STAT_TYPE_WORDS.find(([re]) => re.test(tail));
        if (ty) b.type = ty[1];
        hit = true;
      } else if (STAT_DEV.test(text)) {
        const ino = /Inode:\s+(\d{1,20})/.exec(text);
        const lk = /Links:\s+(\d{1,10})/.exec(text);
        if (ino) b.inode = Number(ino[1]);
        if (lk) b.links = Number(lk[1]);
        hit = true;
      } else {
        const md = STAT_MODE.exec(text);
        if (md) {
          b.mode = parseInt(md[1], 8);
          b.modeText = md[2];
          b.uid = Number(md[3]);
          b.user = nameOrNull(md[4]);
          b.gid = Number(md[5]);
          b.group = nameOrNull(md[6]);
          if (b.type === null) b.type = TYPE_CH[md[2][0]] ?? 'other';
          hit = true;
        } else {
          const tm = STAT_TIMELINE.exec(text);
          if (tm) {
            const key = KEY_OF[tm[1]];
            const v = tm[2].trim();
            if (key === 'b' && (v === '-' || v === '')) b.birthUnavailable = true;
            else {
              const t = parseFullIso(v);
              if (t) b.times[key] = t;
              else b.badTime = true;
            }
            hit = true;
          } else if (STAT_OTHER.test(text)) hit = true;
        }
      }
      if (hit) {
        b.last = n;
        if (b.raw.length < 12) b.raw.push(text);
        continue;
      }
      finish();
    }

    // ---- ls -l and find -ls -------------------------------------------
    if (/^total\s+\d+\s*$/.test(text)) {
      out.skippedLines++;
      continue;
    }
    const lead: string[] = [];
    let pos = 0;
    let tk = nextTok(text, 0);
    while (tk && lead.length < 2 && !MODE_TOK.test(tk.t) && LEAD_NUM.test(tk.t)) {
      lead.push(tk.t);
      pos = tk.end;
      tk = nextTok(text, pos);
    }
    if (tk && MODE_TOK.test(tk.t)) {
      const modeTxt = tk.t;
      const { type, mode } = modeFromSymbolic(modeTxt);
      pos = tk.end;
      const lk = nextTok(text, pos);
      const ow = lk && nextTok(text, lk.end);
      const gr = ow && nextTok(text, ow.end);
      let sz = gr && nextTok(text, gr.end);
      let size: number | null = null;
      let ok = !!(lk && ow && gr && sz && /^\d{1,10}$/.test(lk.t));
      if (ok && sz) {
        if ((type === 'char' || type === 'block') && /^\d{1,10},$/.test(sz.t)) {
          sz = nextTok(text, sz.end);
          ok = !!sz && /^\d{1,10}$/.test(sz.t);
        } else if (SIZE_EXACT.test(sz.t)) size = Number(sz.t);
        else ok = SIZE_HUMAN.test(sz.t);
      }
      const tm = ok && sz ? lsTime(text, sz.end) : null;
      if (ok && lk && ow && gr && tm) {
        let name = text.slice(tm.end);
        if (name.startsWith(' ') || name.startsWith('\t')) name = name.slice(1);
        let target: string | null = null;
        if (type === 'symlink') {
          const arrow = name.indexOf(' -> ');
          if (arrow >= 0) {
            target = name.slice(arrow + 4);
            name = name.slice(0, arrow);
          }
        }
        if (name === '') {
          bad(n, text, 'the line has a mode and a time but no file name');
          continue;
        }
        const findLs = lead.length === 2;
        const key: FmKey = findLs ? 'm' : opts.lsKey;
        push({
          line: n, endLine: n, source: findLs ? 'find-ls' : 'ls', path: joinPath(curDir ?? opts.baseDir, name), target, type, mode, modeText: modeTxt,
          links: Number(lk.t), uid: /^\d+$/.test(ow.t) ? Number(ow.t) : null, gid: /^\d+$/.test(gr.t) ? Number(gr.t) : null,
          user: /^\d+$/.test(ow.t) ? null : ow.t, group: /^\d+$/.test(gr.t) ? null : gr.t,
          size, inode: lead.length > 0 ? Number(lead[0]) : null, times: { [key]: tm.time }, birthUnavailable: false, raw: clipRaw(text),
        });
        continue;
      }
      bad(n, text, 'looks like an ls line but the owner, size or time fields are not in a supported form (supported: default, iso, long-iso and full-iso English time styles)');
      continue;
    }

    // ls -R directory header
    if (text.endsWith(':') && (text.startsWith('/') || text.startsWith('./') || text.startsWith('../') || text.startsWith('~') || text === '.:' || text === '..:')) {
      curDir = text.slice(0, -1);
      out.skippedLines++;
      continue;
    }
    bad(n, text, 'not a stat block, ls -l line or find -ls line');
  }
  finish();
  return out;
}
