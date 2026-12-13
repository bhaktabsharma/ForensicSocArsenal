/**
 * Parsers for process and socket artefacts collected from a Linux host:
 *   ps listings (aux, -ef, -efH, auxf, axjf, -eo ...), /proc/<pid>/status, cmdline, environ, exe/cwd/fd symlink
 *   listings, /proc/net/{tcp,tcp6,udp,udp6}, `ss -tulpn` and `netstat -tulpn`.
 *
 * One input may hold several artefacts one after another (a triage script's output). Blocks are recognised from their
 * own header lines; nothing is guessed from position, and a line that is not understood is counted and sampled, never
 * dropped. All text is attacker-influenced: it is kept as text, never executed, fetched or rendered as markup.
 *
 * All patterns are anchored or bounded so hostile input stays linear; tests run adversarial strings with a time limit.
 */
import { formatIPv4, formatIPv6 } from '../net';

export const MAX_PROCESSES = 100_000;
export const MAX_SOCKETS = 200_000;
export const MAX_ENV_VARS = 5_000;
export const MAX_ENV_VALUE = 4_096;
export const MAX_ARGS = 5_000;
export const MAX_SAMPLES = 50;
const MAX_RAW = 4_000;

export type ArtefactKind = 'ps' | 'proc-status' | 'proc-cmdline' | 'proc-environ' | 'proc-link' | 'proc-net' | 'ss' | 'netstat';

export const KIND_LABEL: Record<ArtefactKind, string> = {
  ps: 'ps listing',
  'proc-status': '/proc/<pid>/status',
  'proc-cmdline': '/proc/<pid>/cmdline',
  'proc-environ': '/proc/<pid>/environ',
  'proc-link': '/proc/<pid>/exe, cwd, fd links',
  'proc-net': '/proc/net table',
  ss: 'ss output',
  netstat: 'netstat output',
};

// ---------------------------------------------------------------------------
// Capabilities (include/uapi/linux/capability.h). Bit N of CapEff etc. is capability N.

export const CAPABILITIES: readonly string[] = [
  'CAP_CHOWN', 'CAP_DAC_OVERRIDE', 'CAP_DAC_READ_SEARCH', 'CAP_FOWNER', 'CAP_FSETID', 'CAP_KILL', 'CAP_SETGID', 'CAP_SETUID',
  'CAP_SETPCAP', 'CAP_LINUX_IMMUTABLE', 'CAP_NET_BIND_SERVICE', 'CAP_NET_BROADCAST', 'CAP_NET_ADMIN', 'CAP_NET_RAW', 'CAP_IPC_LOCK', 'CAP_IPC_OWNER',
  'CAP_SYS_MODULE', 'CAP_SYS_RAWIO', 'CAP_SYS_CHROOT', 'CAP_SYS_PTRACE', 'CAP_SYS_PACCT', 'CAP_SYS_ADMIN', 'CAP_SYS_BOOT', 'CAP_SYS_NICE',
  'CAP_SYS_RESOURCE', 'CAP_SYS_TIME', 'CAP_SYS_TTY_CONFIG', 'CAP_MKNOD', 'CAP_LEASE', 'CAP_AUDIT_WRITE', 'CAP_AUDIT_CONTROL', 'CAP_SETFCAP',
  'CAP_MAC_OVERRIDE', 'CAP_MAC_ADMIN', 'CAP_SYSLOG', 'CAP_WAKE_ALARM', 'CAP_BLOCK_SUSPEND', 'CAP_AUDIT_READ', 'CAP_PERFMON', 'CAP_BPF', 'CAP_CHECKPOINT_RESTORE',
];

export interface CapSet {
  /** 16 hex digits, as the kernel prints them. */
  hex: string;
  /** Capability names in bit order. Bits beyond the list this tool knows are in `unknownBits`. */
  names: string[];
  unknownBits: number[];
  count: number;
  /** Bits 0..N-1 are all set with N >= 36: what a root process with no restrictions shows on kernels 3.0 and later. */
  full: boolean;
}

/** Decodes a CapInh/CapPrm/CapEff/CapBnd/CapAmb value. Null when the text is not 1-16 hex digits. */
export function decodeCaps(hex: string): CapSet | null {
  if (!/^[0-9a-fA-F]{1,16}$/.test(hex)) return null;
  const bits = BigInt(`0x${hex}`);
  const names: string[] = [];
  const unknownBits: number[] = [];
  for (let i = 0; i < 64; i++) {
    if (((bits >> BigInt(i)) & 1n) === 0n) continue;
    if (i < CAPABILITIES.length) names.push(CAPABILITIES[i]);
    else unknownBits.push(i);
  }
  const count = names.length + unknownBits.length;
  const full = count >= 36 && bits === (1n << BigInt(count)) - 1n;
  return { hex: hex.toLowerCase().padStart(16, '0'), names, unknownBits, count, full };
}

// ---------------------------------------------------------------------------
// Text safety

/** Makes control characters, bidirectional overrides and zero-width characters visible, so a name cannot hide or reorder itself. */
export function escapeControls(s: string): string {
  // eslint-disable-next-line no-control-regex
  return s.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f​-‏‪-‮⁠-⁤⁦-⁩﻿]/gu, (ch) => {
    const c = ch.charCodeAt(0);
    if (c < 0x20) return String.fromCharCode(0x2400 + c);
    if (c === 0x7f) return '␡';
    return `<U+${c.toString(16).toUpperCase().padStart(4, '0')}>`;
  });
}

const SECRET_NAME = /(?:PASS(?:WORD|WD)?|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|AUTH|COOKIE|SESSION)/i;

// ---------------------------------------------------------------------------
// Records

export interface SourceRef {
  kind: ArtefactKind;
  /** 1-based line (or first line of a multi-line block). */
  line: number;
  endLine: number;
  /** Text as read (cut at 4,000 characters). */
  raw: string;
}

export interface EnvVar {
  name: string;
  value: string;
  secretLike: boolean;
  /** The value was cut at MAX_ENV_VALUE characters. */
  truncated: boolean;
  /** The entry had no "=" (malformed or cut). */
  noEquals: boolean;
}

export interface StatusInfo {
  fields: Record<string, string>;
  name: string | null;
  state: string | null;
  pid: number | null;
  ppid: number | null;
  tracerPid: number | null;
  /** real, effective, saved, filesystem */
  uids: number[] | null;
  gids: number[] | null;
  groups: number[] | null;
  capInh: CapSet | null;
  capPrm: CapSet | null;
  capEff: CapSet | null;
  capBnd: CapSet | null;
  capAmb: CapSet | null;
  noNewPrivs: number | null;
  seccomp: number | null;
  threads: number | null;
  vmRssKb: number | null;
  /** NSpid: more than one entry means the process is in a nested PID namespace (a container, usually). */
  nsPid: number[] | null;
}

export interface PsInfo {
  user: string | null;
  cpu: number | null;
  mem: number | null;
  vsz: number | null;
  rss: number | null;
  tty: string | null;
  stat: string | null;
  /** START / STIME / STARTED exactly as printed: partial, with no zone. */
  start: string | null;
  time: string | null;
  elapsed: string | null;
  /** Columns this tool does not interpret, by header name. */
  extra: Record<string, string>;
}

export interface ProcRecord {
  /** The PID, or a negative number for a cmdline/environ block that carried no PID (see `unattributed`). */
  pid: number;
  unattributed: boolean;
  order: number;
  ppid: number | null;
  /** Where the parent came from. */
  parentFrom: 'ppid' | 'forest' | null;
  user: string | null;
  /** Effective UID from /proc status when known. */
  euid: number | null;
  /** ps COMMAND (the unsplit rest of the line, forest drawing removed). */
  command: string | null;
  forestDepth: number;
  zombie: boolean;
  /** argv from /proc/<pid>/cmdline, or null when only a joined text exists. */
  argv: string[] | null;
  /** cmdline text whose argument boundaries are unknown (already joined with spaces by the person who collected it). */
  cmdlineJoined: string | null;
  env: EnvVar[] | null;
  envApprox: boolean;
  envTruncated: boolean;
  status: StatusInfo | null;
  ps: PsInfo | null;
  exe: string | null;
  exeDeleted: boolean;
  cwd: string | null;
  cwdDeleted: boolean;
  sources: SourceRef[];
}

export interface SocketOwner {
  pid: number | null;
  name: string;
  fd: number | null;
}

export interface SocketRecord {
  /** 1-based number in the order read. */
  n: number;
  source: 'ss' | 'netstat' | 'proc-net';
  line: number;
  raw: string;
  /** tcp, tcp6, udp, udp6, raw ... ("" when ss printed no Netid column). */
  proto: string;
  /** Canonical state (LISTEN, ESTABLISHED, SYN_SENT, ... UNCONN) or "". */
  state: string;
  localAddr: string;
  localPort: number | null;
  localPortText: string;
  remoteAddr: string;
  remotePort: number | null;
  remotePortText: string;
  recvQ: number | null;
  sendQ: number | null;
  uid: number | null;
  inode: number | null;
  owners: SocketOwner[];
}

export interface FdSocket {
  pid: number;
  fd: number;
  inode: number;
}

export interface UnparsedLine {
  line: number;
  text: string;
  reason: string;
}

export interface BlockInfo {
  kind: ArtefactKind;
  label: string;
  start: number;
  end: number;
  rows: number;
}

export interface ProcParse {
  processes: ProcRecord[];
  sockets: SocketRecord[];
  fdSockets: FdSocket[];
  lines: number;
  blankLines: number;
  unparsed: UnparsedLine[];
  unparsedCount: number;
  /** Lines of artefacts this tool recognises but deliberately does not read (UNIX sockets, other /proc files, thread rows). */
  skipped: { reason: string; count: number }[];
  skippedCount: number;
  blocks: BlockInfo[];
  blockOverflow: number;
  /** ps rows whose PID was already listed: not merged. */
  duplicates: { pid: number; line: number }[];
  duplicateCount: number;
  /** The same fact read differently by two sources (for example PPID in ps and in /proc status). */
  conflicts: { pid: number; what: string; a: string; b: string }[];
  /** Processes or sockets beyond the caps were counted but not kept. */
  processOverflow: number;
  socketOverflow: number;
  /** ps blocks whose COMMAND column is probably cut at the width the listing was made with. */
  psTruncationHint: string | null;
  psRowCount: number;
  psHasPpid: boolean;
  psHasForest: boolean;
  psHasCpu: boolean;
  psHasUser: boolean;
}

// ---------------------------------------------------------------------------
// Addresses

const TCP_STATES: Record<string, string> = {
  '01': 'ESTABLISHED', '02': 'SYN_SENT', '03': 'SYN_RECV', '04': 'FIN_WAIT1', '05': 'FIN_WAIT2', '06': 'TIME_WAIT',
  '07': 'CLOSE', '08': 'CLOSE_WAIT', '09': 'LAST_ACK', '0A': 'LISTEN', '0B': 'CLOSING', '0C': 'NEW_SYN_RECV',
};

/**
 * Decodes an address from /proc/net/tcp*, udp*. The kernel prints each 32-bit word of the address in the host's byte
 * order, so on a little-endian machine (x86, ARM Linux) the bytes of every word are reversed: `0100007F` is 127.0.0.1.
 * Eight hex digits are IPv4, thirty-two are IPv6 (four such words). Big-endian hosts are not handled.
 */
export function decodeProcNetAddr(hex: string): string | null {
  if (/^[0-9a-fA-F]{8}$/.test(hex)) {
    const b = [hex.slice(6, 8), hex.slice(4, 6), hex.slice(2, 4), hex.slice(0, 2)].map((x) => parseInt(x, 16));
    return formatIPv4(((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0);
  }
  if (/^[0-9a-fA-F]{32}$/.test(hex)) {
    let v = 0n;
    for (let w = 0; w < 4; w++) {
      const word = hex.slice(w * 8, w * 8 + 8);
      const bytes = [word.slice(6, 8), word.slice(4, 6), word.slice(2, 4), word.slice(0, 2)];
      for (const x of bytes) v = (v << 8n) | BigInt(parseInt(x, 16));
    }
    if (v >> 32n === 0xffffn) {
      const m = Number(v & 0xffffffffn);
      return `::ffff:${formatIPv4(m)}`;
    }
    return formatIPv6(v);
  }
  return null;
}

/** Splits "host:port" as ss and netstat print it: [v6]:port, v6:port (last colon), host%iface:port, *:port, host:*. */
export function splitHostPort(s: string): { addr: string; port: number | null; portText: string } | null {
  let hostPart: string;
  let portText: string;
  if (s.startsWith('[')) {
    const close = s.indexOf(']');
    if (close < 0 || s[close + 1] !== ':') return null;
    hostPart = s.slice(1, close);
    portText = s.slice(close + 2);
  } else {
    const i = s.lastIndexOf(':');
    if (i < 0) return null;
    hostPart = s.slice(0, i);
    portText = s.slice(i + 1);
  }
  const pct = hostPart.indexOf('%');
  if (pct >= 0) hostPart = hostPart.slice(0, pct);
  if (hostPart === '' || portText === '' || hostPart.length > 64 || portText.length > 32) return null;
  const port = /^\d{1,5}$/.test(portText) && Number(portText) <= 65535 ? Number(portText) : null;
  return { addr: hostPart, port, portText };
}

export function normState(s: string): string {
  const t = s.toUpperCase().replace(/-/g, '_');
  if (t === 'ESTAB') return 'ESTABLISHED';
  if (t === 'FIN_WAIT_1') return 'FIN_WAIT1';
  if (t === 'FIN_WAIT_2') return 'FIN_WAIT2';
  return t;
}

// ---------------------------------------------------------------------------
// ps

const CMD_COLUMNS = new Set(['COMMAND', 'CMD', 'ARGS', 'COMM']);
const COLUMN_TOKEN = /^[%A-Z][A-Z0-9%_+/<>-]{0,24}$/;

interface PsColumns {
  names: string[];
  keys: string[];
  /** Whitespace-separated tokens each column uses (STARTED, from ps -o lstart, prints five). */
  widths: number[];
  header: string;
}

const PS_KEYS: Record<string, string> = {
  USER: 'user', UID: 'user', EUSER: 'user', RUSER: 'ruser', PID: 'pid', PPID: 'ppid', LWP: 'lwp', TID: 'lwp', '%CPU': 'cpu', PCPU: 'cpu', C: 'cpu', '%MEM': 'mem', PMEM: 'mem',
  VSZ: 'vsz', VSIZE: 'vsz', RSS: 'rss', RSZ: 'rss', TTY: 'tty', TT: 'tty', STAT: 'stat', S: 'stat', STATE: 'stat', START: 'start', STIME: 'start', STARTED: 'start', BSDSTART: 'start',
  TIME: 'time', CPUTIME: 'time', ELAPSED: 'elapsed', ETIME: 'elapsed', ETIMES: 'elapsed',
};

function parsePsHeader(line: string): PsColumns | null {
  const toks = line.trim().split(/\s+/);
  if (toks.length < 2 || toks.length > 40) return null;
  if (!CMD_COLUMNS.has(toks[toks.length - 1]) || !toks.includes('PID')) return null;
  if (!toks.every((t) => COLUMN_TOKEN.test(t))) return null;
  const seen = new Set<string>();
  const keys = toks.map((t, i) => {
    let k = i === toks.length - 1 ? 'command' : (PS_KEYS[t] ?? `x:${t.toLowerCase()}`);
    if (seen.has(k)) k = `x:${t.toLowerCase()}`;
    seen.add(k);
    return k;
  });
  return { names: toks, keys, widths: toks.map((t) => (t === 'STARTED' ? 5 : 1)), header: line };
}

const isSpace = (c: number) => c === 32 || c === 9 || c === 11 || c === 12 || c === 13;

/** Consumes the fixed-token columns of a ps row; the rest of the line is COMMAND. Returns a reason string when the row does not fit the header. */
function splitPsRow(line: string, cols: PsColumns): { fields: Record<string, string>; rest: string } | string {
  const n = line.length;
  let pos = 0;
  const fields: Record<string, string> = {};
  for (let c = 0; c < cols.names.length - 1; c++) {
    const parts: string[] = [];
    for (let k = 0; k < cols.widths[c]; k++) {
      while (pos < n && isSpace(line.charCodeAt(pos))) pos++;
      if (pos >= n) return 'fewer columns than the header';
      const s = pos;
      while (pos < n && !isSpace(line.charCodeAt(pos))) pos++;
      parts.push(line.slice(s, pos));
    }
    fields[cols.keys[c]] = parts.join(' ');
  }
  return { fields, rest: line.slice(pos) };
}

/** Removes the tree drawing `ps f` / `--forest` puts before COMMAND. Depth comes from the position of the first branch glyph (4 columns per level). */
export function stripForest(rest: string): { depth: number; text: string } {
  let i = 0;
  let firstGlyph = -1;
  const n = rest.length;
  while (i < n) {
    const c = rest[i];
    const d = rest[i + 1];
    if (c === '\\' && d === '_') {
      if (firstGlyph < 0) firstGlyph = i;
      i += 2;
    } else if ((c === '└' || c === '├') && d === '─') {
      if (firstGlyph < 0) firstGlyph = i;
      i += 2;
    } else if ((c === '|' || c === '`' || c === '+') && d === '-' && rest[i + 2] === ' ') {
      if (firstGlyph < 0) firstGlyph = i;
      i += 2;
    } else if (c === ' ' || c === '|' || c === '│') i++;
    else break;
  }
  return { depth: firstGlyph < 0 ? 0 : Math.floor(firstGlyph / 4) + 1, text: rest.slice(i).trim() };
}

const num = (s: string | undefined): number | null => (s !== undefined && /^\d{1,18}$/.test(s) ? Number(s) : null);
const flt = (s: string | undefined): number | null => (s !== undefined && /^\d{1,6}(?:\.\d{1,3})?$/.test(s) ? Number(s) : null);

const KTHREAD = /^\[[^\][\s][^\]]{0,63}\]$/;
const ZOMBIE = /^\[[^\]]{1,64}\] <defunct>$/;
export const isKernelThreadName = (command: string) => KTHREAD.test(command);

// ---------------------------------------------------------------------------
// Block recogniser

const HEADER = /^==>\s*(.{1,300}?)\s*<==\s*$/;
const STATUS_START = /^Name:[ \t]*\S/;
const STATUS_PREFIXED = /^\/proc\/(\d{1,10})\/status:([A-Za-z_][A-Za-z0-9_]{0,40}):[ \t]*(.*)$/;
const STATUS_KEY = /^([A-Za-z_][A-Za-z0-9_]{0,40}):[ \t]*(.*)$/;
const NET_HEADER = /^\s*sl\s+local_address\s+rem_address\s+st\b/;
const SS_HEADER = /^\s*(Netid\s+)?State\s+Recv-Q\s+Send-Q\s+Local\s+Address:Port\s+Peer\s+Address:Port\b/;
const NETSTAT_HEADER = /^\s*Proto\s+Recv-Q\s+Send-Q\s+Local\s+Address\s+Foreign\s+Address\b/;
const NETSTAT_UNIX_HEADER = /^\s*Proto\s+RefCnt\s+Flags\b/;
const NETSTAT_BANNER = /^Active\s+Internet\s+connections\b/;
const NETSTAT_UNIX_BANNER = /^Active\s+UNIX\s+domain\s+sockets\b/;
// `ls -l /proc/*/exe`, `find /proc -name exe -ls`, `stat`-quoted and plain "path -> target" lines.
const LINK_LINE = /^(?:l[rwxsStT-]{9}[.+@]?(?:\s+\S+){4,7}\s+)?['"]?\/proc\/(\d{1,10})\/(exe|cwd|root|fd\/\d{1,10})['"]?\s*->\s*['"]?(.{0,4096}?)['"]?\s*$/;
// `for p in /proc/[0-9]*; do echo "$p $(readlink $p/exe)"; done`
const PID_PATH_LINE = /^\/proc\/(\d{1,10})(?:\/exe)?:?\s+(\/\S.{0,4096}|memfd:.{0,200})$/;
const GREP_CONTENT = /^\/proc\/(\d{1,10})\/(cmdline|environ):(.*)$/;
const NUL_MARK = /\u0000|\\x00|\^@|\\0(?![0-7])/i;

type Row = { n: number; text: string };

type ArgsBlock = { kind: 'cmdline' | 'environ' | 'exe' | 'cwd'; pidHint: number | null; start: number; rows: Row[] };

type Block =
  | { kind: 'ps'; cols: PsColumns; start: number; rows: number; stack: number[]; lineLens: number[] }
  | { kind: 'status'; pidHint: number | null; start: number; rows: Row[]; prefixed: boolean }
  | ArgsBlock
  | { kind: 'net'; proto: string | null; headerSeen: boolean; udp: boolean; start: number; rows: number }
  | { kind: 'ss'; hasNetid: boolean; start: number; rows: number }
  | { kind: 'netstat'; ext: boolean; start: number; rows: number }
  | { kind: 'skip'; reason: string; start: number };

const cut = (s: string, n = MAX_RAW) => (s.length > n ? `${s.slice(0, n)}…` : s);

class Collector {
  processes = new Map<number, ProcRecord>();
  sockets: SocketRecord[] = [];
  fdSockets: FdSocket[] = [];
  unparsed: UnparsedLine[] = [];
  unparsedCount = 0;
  skipped = new Map<string, number>();
  skippedCount = 0;
  blocks: BlockInfo[] = [];
  blockOverflow = 0;
  duplicates: { pid: number; line: number }[] = [];
  duplicateCount = 0;
  conflicts: ProcParse['conflicts'] = [];
  processOverflow = 0;
  socketOverflow = 0;
  blankLines = 0;
  totalLines = 0;
  synthetic = -1;
  order = 0;
  socketN = 0;
  psRows = 0;
  psLineLens: number[] = [];
  psHasPpid = false;
  psHasForest = false;
  psHasCpu = false;
  psHasUser = false;
  private threadRows = 0;

  bad(line: number, text: string, reason: string) {
    this.unparsedCount++;
    if (this.unparsed.length < MAX_SAMPLES) this.unparsed.push({ line, text: cut(text, 300), reason });
  }

  skip(line: number, text: string, reason: string) {
    void line;
    void text;
    this.skippedCount++;
    this.skipped.set(reason, (this.skipped.get(reason) ?? 0) + 1);
  }

  noteBlock(kind: ArtefactKind, label: string, start: number, end: number, rows: number) {
    if (this.blocks.length < 200) this.blocks.push({ kind, label, start, end, rows });
    else this.blockOverflow++;
  }

  record(pid: number): ProcRecord | null {
    let r = this.processes.get(pid);
    if (r) return r;
    if (this.processes.size >= MAX_PROCESSES) {
      this.processOverflow++;
      return null;
    }
    r = {
      pid, unattributed: pid < 0, order: this.order++, ppid: null, parentFrom: null, user: null, euid: null, command: null, forestDepth: 0, zombie: false,
      argv: null, cmdlineJoined: null, env: null, envApprox: false, envTruncated: false, status: null, ps: null, exe: null, exeDeleted: false, cwd: null, cwdDeleted: false, sources: [],
    };
    this.processes.set(pid, r);
    return r;
  }

  conflict(pid: number, what: string, a: string, b: string) {
    if (this.conflicts.length < 200) this.conflicts.push({ pid, what, a, b });
  }

  // ----- ps rows

  psRow(b: Extract<Block, { kind: 'ps' }>, n: number, text: string) {
    const split = splitPsRow(text, b.cols);
    if (typeof split === 'string') return this.bad(n, text, split);
    const f = split.fields;
    const pid = num(f.pid);
    if (pid === null) return this.bad(n, text, 'the PID column is not a number');
    if (f.ppid !== undefined && num(f.ppid) === null) return this.bad(n, text, 'the PPID column is not a number');
    if (f.lwp !== undefined && num(f.lwp) !== null && num(f.lwp) !== pid) {
      this.threadRows++;
      this.skip(n, text, 'thread rows (LWP differs from PID): only the main thread of each process is read');
      b.rows++;
      return;
    }
    b.rows++;
    this.psRows++;
    this.psLineLens.push(text.length);
    const fo = stripForest(split.rest);
    const depth = fo.depth;
    const stack = b.stack;
    stack.length = Math.min(stack.length, depth + 1);
    stack[depth] = pid;
    const r = this.record(pid);
    if (!r) return;
    if (r.ps !== null) {
      this.duplicateCount++;
      if (this.duplicates.length < MAX_SAMPLES) this.duplicates.push({ pid, line: n });
      return;
    }
    const ps: PsInfo = {
      user: f.user ?? null, cpu: flt(f.cpu), mem: flt(f.mem), vsz: num(f.vsz), rss: num(f.rss), tty: f.tty ?? null, stat: f.stat ?? null, start: f.start ?? null, time: f.time ?? null, elapsed: f.elapsed ?? null, extra: {},
    };
    for (const [k, v] of Object.entries(f)) if (k.startsWith('x:')) ps.extra[k.slice(2).toUpperCase()] = v;
    r.ps = ps;
    if (ps.user !== null) {
      r.user = ps.user;
      this.psHasUser = true;
    }
    if (ps.cpu !== null) this.psHasCpu = true;
    if (f.ppid !== undefined) {
      this.psHasPpid = true;
      const pp = num(f.ppid);
      if (r.ppid === null) {
        r.ppid = pp;
        r.parentFrom = 'ppid';
      } else if (r.ppid !== pp) this.conflict(pid, 'parent PID', `${pp}`, `${r.ppid}`);
    } else if (depth > 0) {
      this.psHasForest = true;
      const parent = stack[depth - 1];
      if (parent !== undefined && r.ppid === null) {
        r.ppid = parent;
        r.parentFrom = 'forest';
      }
    }
    if (depth > 0) this.psHasForest = true;
    r.forestDepth = depth;
    r.zombie = ZOMBIE.test(fo.text);
    r.command = fo.text.length > 0 ? fo.text : null;
    r.sources.push({ kind: 'ps', line: n, endLine: n, raw: cut(text) });
  }

  // ----- /proc/<pid>/status

  finishStatus(b: Extract<Block, { kind: 'status' }>) {
    if (b.rows.length === 0) return;
    const fields: Record<string, string> = {};
    for (const row of b.rows) {
      const m = STATUS_KEY.exec(row.text);
      if (!m) {
        this.bad(row.n, row.text, 'not a "Key: value" line inside a /proc status block');
        continue;
      }
      if (!(m[1] in fields)) fields[m[1]] = m[2].trim();
    }
    const ints = (k: string): number[] | null => {
      const v = fields[k];
      if (v === undefined) return null;
      const parts = v.split(/\s+/).filter(Boolean);
      if (parts.length === 0 || !parts.every((x) => /^\d{1,10}$/.test(x))) {
        this.bad(b.rows.find((x) => x.text.startsWith(`${k}:`))?.n ?? b.start, `${k}: ${v}`, `malformed ${k} field`);
        return null;
      }
      return parts.map(Number);
    };
    const cap = (k: string): CapSet | null => {
      const v = fields[k];
      if (v === undefined) return null;
      const c = decodeCaps(v.trim());
      if (!c) this.bad(b.rows.find((x) => x.text.startsWith(`${k}:`))?.n ?? b.start, `${k}: ${v}`, `${k} is not a hexadecimal capability mask`);
      return c;
    };
    const one = (k: string): number | null => {
      const v = ints(k);
      return v && v.length > 0 ? v[0] : null;
    };
    const rss = /^(\d{1,15})\s*kB$/i.exec(fields.VmRSS ?? '');
    const st: StatusInfo = {
      fields, name: fields.Name ?? null, state: fields.State ?? null, pid: one('Pid'), ppid: one('PPid'), tracerPid: one('TracerPid'),
      uids: ints('Uid'), gids: ints('Gid'), groups: ints('Groups'), capInh: cap('CapInh'), capPrm: cap('CapPrm'), capEff: cap('CapEff'), capBnd: cap('CapBnd'), capAmb: cap('CapAmb'),
      noNewPrivs: one('NoNewPrivs'), seccomp: one('Seccomp'), threads: one('Threads'), vmRssKb: rss ? Number(rss[1]) : null, nsPid: ints('NSpid'),
    };
    const hinted = b.pidHint;
    if (st.pid !== null && hinted !== null && st.pid !== hinted) this.conflict(st.pid, 'PID', `${st.pid} (Pid: line)`, `${hinted} (file header)`);
    const pid = st.pid ?? hinted ?? this.synthetic--;
    const r = this.record(pid);
    if (!r) return;
    const last = b.rows[b.rows.length - 1].n;
    if (r.status !== null) {
      this.duplicateCount++;
      if (this.duplicates.length < MAX_SAMPLES) this.duplicates.push({ pid, line: b.start });
      return;
    }
    r.status = st;
    r.sources.push({ kind: 'proc-status', line: b.start, endLine: last, raw: cut(b.rows.map((x) => x.text).join('\n')) });
    if (st.uids && st.uids.length >= 2) r.euid = st.uids[1];
    if (st.ppid !== null) {
      if (r.ppid === null) {
        r.ppid = st.ppid;
        r.parentFrom = 'ppid';
      } else if (r.ppid !== st.ppid && r.parentFrom === 'ppid') this.conflict(pid, 'parent PID', `${st.ppid} (/proc status)`, `${r.ppid} (ps)`);
    }
    if (r.user === null && r.euid === 0) r.user = 'root';
    this.noteBlock('proc-status', `/proc/${pid >= 0 ? pid : '?'}/status`, b.start, last, b.rows.length);
  }

  // ----- cmdline / environ

  finishArgs(b: ArgsBlock, extra?: { text: string }) {
    const rows = b.rows;
    const text = extra ? extra.text : rows.map((x) => x.text).join('\n');
    const first = rows.length > 0 ? rows[0].n : b.start;
    const last = rows.length > 0 ? rows[rows.length - 1].n : b.start;
    const marked = NUL_MARK.test(text);
    let kind = b.kind;
    let items: string[];
    let joined: string | null = null;
    let approx = false;
    if (marked) {
      items = text.split(/\u0000|\\x00|\^@|\\0(?![0-7])/i);
      if (items.length > 0 && items[items.length - 1] === '') items.pop();
      if (b.pidHint === null && !extra) {
        // No file header: decide from the content. An environment block is made of NAME=value entries.
        const assigns = items.filter((x) => /^[A-Za-z_][A-Za-z0-9_]{0,255}=/.test(x)).length;
        kind = items.length >= 2 && assigns / items.length >= 0.8 ? 'environ' : 'cmdline';
      }
    } else if (rows.length > 1) items = rows.map((x) => x.text);
    else if (kind === 'environ' && text.length > 0) {
      items = text.split(/ (?=[A-Za-z_][A-Za-z0-9_]{0,255}=)/);
      approx = true;
    } else {
      items = text.length > 0 ? [text] : [];
      if (text.length > 0) joined = text;
    }
    const pid = b.pidHint ?? this.synthetic--;
    const r = this.record(pid);
    if (!r) return;
    const src: SourceRef = { kind: kind === 'environ' ? 'proc-environ' : 'proc-cmdline', line: first, endLine: last, raw: cut(text) };
    if (kind === 'environ') {
      if (items.length > MAX_ENV_VARS) r.envTruncated = true;
      r.env = items.slice(0, MAX_ENV_VARS).map((it) => {
        const eq = it.indexOf('=');
        const name = eq < 0 ? it : it.slice(0, eq);
        const value = eq < 0 ? '' : it.slice(eq + 1);
        return { name: name.slice(0, 256), value: value.slice(0, MAX_ENV_VALUE), secretLike: SECRET_NAME.test(name), truncated: value.length > MAX_ENV_VALUE, noEquals: eq < 0 };
      });
      r.envApprox = approx;
    } else if (joined !== null) {
      r.cmdlineJoined = joined;
    } else {
      r.argv = items.slice(0, MAX_ARGS);
    }
    r.sources.push(src);
    this.noteBlock(src.kind, `/proc/${pid >= 0 ? pid : '?'}/${kind}`, first, last, items.length);
  }

  // ----- exe / cwd / fd links

  link(pid: number, what: string, target: string, n: number, raw: string) {
    if (what.startsWith('fd/')) {
      const m = /^socket:\[(\d{1,20})\]$/.exec(target);
      if (m) {
        this.fdSockets.push({ pid, fd: Number(what.slice(3)), inode: Number(m[1]) });
        return;
      }
      this.skip(n, raw, 'fd links that are not sockets (only socket inodes are used)');
      return;
    }
    const r = this.record(pid);
    if (!r) return;
    const del = / \(deleted\)$/.test(target);
    const path = del ? target.slice(0, -10) : target;
    if (what === 'exe') {
      r.exe = path;
      r.exeDeleted = del;
    } else if (what === 'cwd') {
      r.cwd = path;
      r.cwdDeleted = del;
    } else {
      this.skip(n, raw, '/proc/<pid>/root links (not used)');
      return;
    }
    r.sources.push({ kind: 'proc-link', line: n, endLine: n, raw: cut(raw) });
  }

  // ----- sockets

  addSocket(s: Omit<SocketRecord, 'n'>) {
    if (this.sockets.length >= MAX_SOCKETS) {
      this.socketOverflow++;
      return;
    }
    this.sockets.push({ ...s, n: ++this.socketN });
  }

  netRow(b: Extract<Block, { kind: 'net' }>, n: number, text: string) {
    const m = /^\s*(\d{1,10}):\s+([0-9A-Fa-f]{8}|[0-9A-Fa-f]{32}):([0-9A-Fa-f]{4})\s+([0-9A-Fa-f]{8}|[0-9A-Fa-f]{32}):([0-9A-Fa-f]{4})\s+([0-9A-Fa-f]{2})\s+([0-9A-Fa-f]{8}):([0-9A-Fa-f]{8})\s+\d\d:[0-9A-Fa-f]{8}\s+[0-9A-Fa-f]{8}\s+(\d{1,10})\s+\d{1,10}\s+(\d{1,20})/.exec(text);
    if (!m) return this.bad(n, text, 'not a /proc/net row');
    const la = decodeProcNetAddr(m[2]);
    const ra = decodeProcNetAddr(m[4]);
    if (la === null || ra === null) return this.bad(n, text, 'unreadable address');
    b.rows++;
    const v6 = m[2].length === 32;
    const proto = b.proto ?? `${b.udp ? 'udp' : 'tcp'}${v6 ? '6' : ''}`;
    const code = m[6].toUpperCase();
    let state = TCP_STATES[code] ?? `0x${code}`;
    if (proto.startsWith('udp') || proto.startsWith('raw')) state = code === '07' ? 'UNCONN' : code === '01' ? 'ESTABLISHED' : state;
    this.addSocket({
      source: 'proc-net', line: n, raw: cut(text, 600), proto, state, localAddr: la, localPort: parseInt(m[3], 16), localPortText: String(parseInt(m[3], 16)),
      remoteAddr: ra, remotePort: parseInt(m[5], 16), remotePortText: String(parseInt(m[5], 16)), recvQ: parseInt(m[8], 16), sendQ: parseInt(m[7], 16), uid: Number(m[9]), inode: Number(m[10]) || null, owners: [],
    });
  }

  ssRow(b: Extract<Block, { kind: 'ss' }>, n: number, text: string) {
    const t = text.trim().split(/\s+/);
    let i = 0;
    let netid = '';
    if (b.hasNetid) netid = (t[i++] ?? '').toLowerCase();
    if (b.hasNetid && !/^(?:tcp|udp|raw|sctp|dccp|mptcp|icmp6?|udplite)\d?$/.test(netid)) {
      b.rows++;
      return this.skip(n, text, `ss rows for non-internet socket families (${/^[a-z_]{2,8}$/.test(netid) ? netid : 'unix, netlink, packet'}): not read`);
    }
    const state = t[i++];
    const rq = t[i++];
    const sq = t[i++];
    const local = t[i++];
    const peer = t[i++];
    if (state === undefined || peer === undefined || !/^\d{1,12}$/.test(rq ?? '') || !/^\d{1,12}$/.test(sq ?? '')) return this.bad(n, text, 'fewer or different columns than the ss header');
    const lh = splitHostPort(local);
    const ph = splitHostPort(peer);
    if (!lh || !ph) return this.bad(n, text, 'address:port column not understood');
    b.rows++;
    const rest = t.slice(i).join(' ');
    const owners: SocketOwner[] = [];
    const rx = /\("((?:[^"\\]|\\.){0,256})",pid=(\d{1,10}),fd=(\d{1,10})\)/g;
    for (let mm = rx.exec(rest); mm !== null && owners.length < 64; mm = rx.exec(rest)) owners.push({ pid: Number(mm[2]), name: mm[1].replace(/\\(.)/g, '$1'), fd: Number(mm[3]) });
    const ino = /\bino:(\d{1,20})\b/.exec(rest);
    const uid = /\buid:(\d{1,10})\b/.exec(rest);
    this.addSocket({
      source: 'ss', line: n, raw: cut(text, 1200), proto: netid, state: normState(state), localAddr: lh.addr, localPort: lh.port, localPortText: lh.portText, remoteAddr: ph.addr, remotePort: ph.port, remotePortText: ph.portText,
      recvQ: Number(rq), sendQ: Number(sq), uid: uid ? Number(uid[1]) : null, inode: ino ? Number(ino[1]) : null, owners,
    });
  }

  netstatRow(b: Extract<Block, { kind: 'netstat' }>, n: number, text: string) {
    const t = text.trim().split(/\s+/);
    const proto = (t[0] ?? '').toLowerCase();
    if (!/^(?:tcp|udp|raw|udplite)6?$/.test(proto)) return this.bad(n, text, 'not a netstat internet-socket row');
    if (!/^\d{1,12}$/.test(t[1] ?? '') || !/^\d{1,12}$/.test(t[2] ?? '')) return this.bad(n, text, 'Recv-Q / Send-Q are not numbers');
    const lh = t[3] ? splitHostPort(t[3]) : null;
    const ph = t[4] ? splitHostPort(t[4]) : null;
    if (!lh || !ph) return this.bad(n, text, 'address:port column not understood');
    b.rows++;
    const rest = t.slice(5);
    let state = '';
    if (rest.length > 0 && !/^(?:\d{1,10}\/|-$)/.test(rest[0]) && /^[A-Za-z_]+$/.test(rest[0])) state = normState(rest[0]);
    let uid: number | null = null;
    let inode: number | null = null;
    const owners: SocketOwner[] = [];
    const k = rest.findIndex((x) => /^\d{1,10}\//.test(x));
    if (k >= 0) {
      const joined = rest.slice(k).join(' ');
      const pm = /^(\d{1,10})\/(.{0,256})$/.exec(joined);
      if (pm) owners.push({ pid: Number(pm[1]), name: pm[2].trim(), fd: null });
    }
    if (b.ext) {
      // netstat -e: ... State User Inode PID/Program
      const after = state ? rest.slice(1) : rest;
      if (/^\d{1,10}$/.test(after[0] ?? '')) uid = Number(after[0]);
      if (/^\d{1,20}$/.test(after[1] ?? '')) inode = Number(after[1]) || null;
    }
    this.addSocket({
      source: 'netstat', line: n, raw: cut(text, 1200), proto, state, localAddr: lh.addr, localPort: lh.port, localPortText: lh.portText, remoteAddr: ph.addr, remotePort: ph.port, remotePortText: ph.portText,
      recvQ: Number(t[1]), sendQ: Number(t[2]), uid, inode, owners,
    });
  }

  // ----- block lifecycle

  finalize(b: Block, end: number) {
    switch (b.kind) {
      case 'ps':
        if (b.rows > 0) this.noteBlock('ps', `ps listing (${b.cols.header.trim().slice(0, 80)})`, b.start, end, b.rows);
        return;
      case 'status':
        return this.finishStatus(b);
      case 'cmdline':
      case 'environ':
        return this.finishArgs(b);
      case 'exe':
      case 'cwd': {
        const line = b.rows.find((x) => x.text.trim() !== '');
        if (b.pidHint === null || !line) return this.bad(b.start, `==> /proc/${b.pidHint ?? '?'}/${b.kind} <==`, `no link target after the ${b.kind} header`);
        return this.link(b.pidHint, b.kind, line.text.trim(), line.n, line.text);
      }
      case 'net':
        if (b.rows > 0) this.noteBlock('proc-net', `/proc/net/${b.proto ?? (b.udp ? 'udp' : 'tcp')}`, b.start, end, b.rows);
        return;
      case 'ss':
        if (b.rows > 0) this.noteBlock('ss', 'ss output', b.start, end, b.rows);
        return;
      case 'netstat':
        if (b.rows > 0) this.noteBlock('netstat', 'netstat output', b.start, end, b.rows);
        return;
      case 'skip':
        return;
    }
  }

  get threads() {
    return this.threadRows;
  }
}

function headerBlock(path: string, n: number): Block {
  const f = /^\/proc\/(\d{1,10})\/(status|cmdline|environ|exe|cwd)$/.exec(path);
  if (f && Number(f[1]) <= 2 ** 31) {
    const pidHint = Number(f[1]);
    if (f[2] === 'status') return { kind: 'status', pidHint, start: n, rows: [], prefixed: false };
    return { kind: f[2] as 'cmdline' | 'environ' | 'exe' | 'cwd', pidHint, start: n, rows: [] };
  }
  const net = /^\/proc\/net\/(tcp6?|udp6?|udplite6?|raw6?)$/.exec(path);
  if (net) return { kind: 'net', proto: net[1], headerSeen: false, udp: net[1].startsWith('udp'), start: n, rows: 0 };
  return { kind: 'skip', reason: `files this tool does not read (${escapeControls(path).slice(0, 80)})`, start: n };
}

/** Truncation heuristic: several rows exactly as long as the longest one suggest ps cut COMMAND at the width it was run with. */
function truncationHint(lens: number[]): string | null {
  if (lens.length < 5) return null;
  const max = Math.max(...lens);
  if (max < 60) return null;
  const same = lens.filter((x) => x === max).length;
  if (same < 3) return null;
  return `${same} rows are exactly ${max} characters long, the longest in the listing. That usually means ps cut COMMAND at the terminal width; collect the listing again with "ps auxww" (or "ps -efww") to see full command lines.`;
}

/** Parses the lines of one input. Pure: no DOM, no network, nothing is executed. */
export function parseProcessText(lines: readonly string[]): ProcParse {
  const c = new Collector();
  let block: Block | null = null;
  let lastLine = 0;
  const close = (end: number) => {
    if (block) c.finalize(block, end);
    block = null;
  };

  for (let i = 0; i < lines.length; i++) {
    const n = i + 1;
    const text = lines[i];
    c.totalLines++;
    lastLine = n;
    if (text.trim() === '') {
      c.blankLines++;
      close(n - 1);
      continue;
    }

    // 1. "==> /proc/123/status <==" headers (tail -n +1, head).
    const h = HEADER.exec(text);
    if (h) {
      close(n - 1);
      block = headerBlock(h[1], n);
      continue;
    }

    const dataBlock = block !== null && (block.kind === 'cmdline' || block.kind === 'environ' || block.kind === 'exe' || block.kind === 'cwd' || block.kind === 'skip');

    if (!dataBlock) {
      // 2. Block starts that identify themselves.
      if (STATUS_START.test(text)) {
        if (block && block.kind === 'status' && block.rows.length === 0 && !block.prefixed) {
          block.rows.push({ n, text });
          continue;
        }
        close(n - 1);
        block = { kind: 'status', pidHint: null, start: n, rows: [{ n, text }], prefixed: false };
        continue;
      }
      const sp = STATUS_PREFIXED.exec(text);
      if (sp) {
        const pid = Number(sp[1]);
        if (!(block && block.kind === 'status' && block.prefixed && block.pidHint === pid)) {
          close(n - 1);
          block = { kind: 'status', pidHint: pid, start: n, rows: [], prefixed: true };
        }
        (block as Extract<Block, { kind: 'status' }>).rows.push({ n, text: `${sp[2]}: ${sp[3]}` });
        continue;
      }
      const ph = parsePsHeader(text);
      if (ph) {
        close(n - 1);
        block = { kind: 'ps', cols: ph, start: n, rows: 0, stack: [], lineLens: [] };
        continue;
      }
      if (NET_HEADER.test(text)) {
        if (block && block.kind === 'net' && !block.headerSeen) {
          block.headerSeen = true;
          if (/\bdrops\b/.test(text)) block.udp = true;
          continue;
        }
        close(n - 1);
        block = { kind: 'net', proto: null, headerSeen: true, udp: /\bdrops\b/.test(text), start: n, rows: 0 };
        continue;
      }
      const ss = SS_HEADER.exec(text);
      if (ss) {
        close(n - 1);
        block = { kind: 'ss', hasNetid: !!ss[1], start: n, rows: 0 };
        continue;
      }
      if (NETSTAT_BANNER.test(text)) {
        close(n - 1);
        continue;
      }
      if (NETSTAT_UNIX_BANNER.test(text)) {
        close(n - 1);
        block = { kind: 'skip', reason: 'netstat UNIX domain socket section: not read', start: n };
        continue;
      }
      if (NETSTAT_UNIX_HEADER.test(text)) {
        close(n - 1);
        block = { kind: 'skip', reason: 'netstat UNIX domain socket section: not read', start: n };
        continue;
      }
      if (NETSTAT_HEADER.test(text)) {
        close(n - 1);
        block = { kind: 'netstat', ext: /\bUser\s+Inode\b/.test(text), start: n, rows: 0 };
        continue;
      }

      // 3. Single-line artefacts.
      const lk = LINK_LINE.exec(text);
      if (lk) {
        close(n - 1);
        c.link(Number(lk[1]), lk[2], lk[3], n, text);
        continue;
      }
      const pp = PID_PATH_LINE.exec(text);
      if (pp && !(block && (block.kind === 'ps' || block.kind === 'ss' || block.kind === 'netstat' || block.kind === 'net'))) {
        c.link(Number(pp[1]), 'exe', pp[2], n, text);
        continue;
      }
      const gc = GREP_CONTENT.exec(text);
      if (gc) {
        close(n - 1);
        const kind = gc[2] as 'cmdline' | 'environ';
        c.finishArgs({ kind, pidHint: Number(gc[1]), start: n, rows: [] }, { text: gc[3] });
        continue;
      }
    }

    // 4. A row of the open block.
    if (block) {
      switch (block.kind) {
        case 'ps':
          c.psRow(block, n, text);
          continue;
        case 'status':
          block.rows.push({ n, text });
          continue;
        case 'net':
          c.netRow(block, n, text);
          continue;
        case 'ss':
          c.ssRow(block, n, text);
          continue;
        case 'netstat':
          c.netstatRow(block, n, text);
          continue;
        case 'cmdline':
        case 'environ':
          block.rows.push({ n, text });
          continue;
        case 'exe':
        case 'cwd':
          // A link target is one line; closing here lets the next artefact start without a blank line.
          block.rows.push({ n, text });
          close(n);
          continue;
        case 'skip':
          c.skip(n, text, block.reason);
          continue;
      }
    }

    // 5. NUL-separated content with no header (cat /proc/123/cmdline).
    if (NUL_MARK.test(text)) {
      c.finishArgs({ kind: 'cmdline', pidHint: null, start: n, rows: [{ n, text }] });
      continue;
    }

    c.bad(n, text, 'not part of a recognised artefact (no header line, ps columns, /proc path or NUL-separated content)');
  }
  close(lastLine);

  const processes = [...c.processes.values()].sort((a, b) => a.order - b.order);
  const skipped = [...c.skipped.entries()].map(([reason, count]) => ({ reason, count })).sort((a, b) => b.count - a.count);
  return {
    processes, sockets: c.sockets, fdSockets: c.fdSockets, lines: c.totalLines, blankLines: c.blankLines, unparsed: c.unparsed, unparsedCount: c.unparsedCount, skipped, skippedCount: c.skippedCount,
    blocks: c.blocks, blockOverflow: c.blockOverflow, duplicates: c.duplicates, duplicateCount: c.duplicateCount, conflicts: c.conflicts, processOverflow: c.processOverflow, socketOverflow: c.socketOverflow,
    psTruncationHint: truncationHint(c.psLineLens), psRowCount: c.psRows, psHasPpid: c.psHasPpid, psHasForest: c.psHasForest, psHasCpu: c.psHasCpu, psHasUser: c.psHasUser,
  };
}
