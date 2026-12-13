/**
 * Detections over parsed process and socket artefacts (see processParse.ts for the formats).
 *
 * A process listing is a snapshot taken by tools on the host itself: a rootkit can hide processes, the collector may
 * have been replaced, and PIDs are reused. Every rule below is a lead with an innocent explanation, never a verdict, and
 * rules only fire when the data needed for them was supplied (for example the parent-process rules need PPID).
 */
import { analyzeCommand, MAX_COMMAND_CHARS, severityRank, type Category, type Severity } from './commandRules';
import { hiddenComponent, type ExtraRule } from './findings';
import type { ProcParse, ProcRecord, SocketRecord } from './processParse';
import { isKernelThreadName } from './processParse';

export const PROC_RULES: ExtraRule[] = [
  { id: 'proc.writable-exec', category: 'execution', severity: 'high', title: 'Program runs from a world-writable or hidden location', why: 'Programs started from /tmp, /var/tmp, /dev/shm or a hidden directory are where droppers and miners usually live, because any user can write there.', benign: 'Installers, build and test tools, package managers and some desktop applications unpack and run helpers from /tmp for a short time.' },
  { id: 'proc.deleted-exe', category: 'defense-evasion', severity: 'high', title: 'Running program was deleted from disk', why: 'A process whose executable shows "(deleted)" is running from a file that no longer exists, a common way for malware to remove its tracks after starting.', benign: 'A package upgrade replaced the binary while the old version was still running: the process then shows "(deleted)" until restarted.' },
  { id: 'proc.memfd-exe', category: 'defense-evasion', severity: 'high', title: 'Program runs from anonymous memory (memfd)', why: 'memfd executables have no file on disk; fileless malware uses them to avoid leaving a binary to scan.', benign: 'Some runtimes and sandboxes (container tooling, JIT helpers, systemd) use memfd for legitimate purposes.' },
  { id: 'proc.kthread-masquerade', category: 'defense-evasion', severity: 'medium', title: 'Kernel-thread-looking name with a user-space parent', why: 'Real kernel threads have PID 2 (kthreadd) as parent. A process shown as [kworker/0:1] whose parent is something else set that name itself to hide.', benign: 'In a container or with a namespaced PID view the kernel threads of the host are not visible and the parent chain differs.' },
  { id: 'proc.daemon-wrong-path', category: 'defense-evasion', severity: 'medium', title: 'System daemon name outside the standard directories', why: 'Malware often names itself after a common daemon (sshd, cron, systemd) but runs from a different directory.', benign: 'Software installed under /opt or /usr/local, a distribution that keeps daemons in an unusual directory, and containers.' },
  { id: 'proc.name-mismatch', category: 'defense-evasion', severity: 'low', title: 'Process name differs from its command', why: 'The kernel name (/proc status Name) normally matches the program that was started; a difference can mean the process renamed itself.', benign: 'Scripts started through an interpreter, programs that set their own title (nginx, postgres, Chrome), and names cut at 15 characters.' },
  { id: 'proc.miner', category: 'impact', severity: 'high', title: 'Command line looks like a cryptocurrency miner', why: 'Stratum pool URLs, a donate level or well-known miner names on a command line are how mining software is configured.', benign: 'A deliberate mining or benchmarking setup, or a security tool whose arguments mention these words.' },
  { id: 'proc.shell-socket', category: 'execution', severity: 'high', title: 'Shell or interpreter holds a connection to a public address', why: 'Reverse shells and many backdoors are an interpreter or shell with a socket to the attacker. Ordinary shells do not hold network connections.', benign: 'ssh, curl or a script legitimately talking to a public service, or a monitoring script. Check the remote address and what the script is.' },
  { id: 'proc.listener-writable', category: 'persistence', severity: 'high', title: 'Listening service runs from a writable location', why: 'A listener started from /tmp, /dev/shm or a hidden directory is a likely backdoor or an unmanaged service exposed to the network.', benign: 'A developer test server or an application that unpacks itself to /tmp.' },
  { id: 'proc.root-from-user-shell', category: 'privilege-escalation', severity: 'low', title: 'Root process started by a non-root shell', why: 'A root-owned process whose parent is a shell of another user shows privilege being used or gained from that session.', benign: 'sudo and su do exactly this. It matters when the user should not have root or the command is unexpected.' },
  { id: 'proc.env-preload', category: 'defense-evasion', severity: 'high', title: 'LD_PRELOAD set in the environment', why: 'LD_PRELOAD loads a library into the program before everything else; it is how user-space rootkits hook functions and hide.', benign: 'Debugging and profiling tools (heaptrack, jemalloc, libfaketime) and some compatibility layers set it.' },
  { id: 'proc.env-path', category: 'defense-evasion', severity: 'medium', title: 'Library or program search path includes a writable directory', why: 'LD_LIBRARY_PATH or PATH entries in /tmp, /dev/shm, the current directory or a hidden directory let a planted file replace a trusted one.', benign: 'Developer environments and build systems commonly add directories under /home or /tmp.' },
  { id: 'proc.env-history', category: 'defense-evasion', severity: 'low', title: 'Shell history disabled in the environment', why: 'HISTFILE=/dev/null or HISTSIZE=0 stops commands from being recorded, which attackers do first in a session.', benign: 'Privacy-minded administrators and service accounts that never needed history.' },
  { id: 'proc.capabilities', category: 'privilege-escalation', severity: 'medium', title: 'Non-root process holds powerful capabilities', why: 'Capabilities such as CAP_SYS_ADMIN, CAP_SYS_PTRACE or CAP_SYS_MODULE give most of root\'s power to a process that is not root.', benign: 'Container runtimes, network tools with CAP_NET_ADMIN, and services granted capabilities by their unit file.' },
  { id: 'proc.traced', category: 'defense-evasion', severity: 'medium', title: 'Process is being traced', why: 'A non-zero TracerPid means another process (a debugger or an injector) is attached with ptrace and can read and change its memory.', benign: 'A developer or administrator running strace or gdb.' },
];

const RULE = Object.fromEntries(PROC_RULES.map((r) => [r.id, r])) as Record<string, ExtraRule>;

export interface ProcFinding {
  rule: string;
  severity: Severity;
  category: Category;
  title: string;
  why: string;
  benign: string;
  /** PID the finding is about, or null. */
  pid: number | null;
  /** The text that triggered it. */
  match: string;
  /** Rules from the shared command catalogue carry their own id. */
  fromCommand: boolean;
}

const WRITABLE = /^(?:\/(?:tmp|var\/tmp|dev\/shm|run\/shm)\/)/;
const SYSTEM_DIRS = /^(?:\/usr\/(?:s?bin|libexec|lib(?:64)?\/(?:systemd|openssh|polkit-1|dbus-1\.0))|\/s?bin|\/lib(?:64)?\/systemd|\/usr\/lib(?:64)?\/(?:openssh|systemd)|\/opt\/)/;
const DAEMONS = new Set(['sshd', 'cron', 'crond', 'systemd', 'init', 'rsyslogd', 'dbus-daemon', 'systemd-journald', 'systemd-logind', 'udevd', 'systemd-udevd', 'agetty', 'NetworkManager', 'auditd', 'chronyd', 'ntpd', 'atd', 'polkitd']);
const SHELLS = /^(?:(?:ba|z|da|k|a|fi|c|tc)?sh|python[0-9.]*|perl|ruby|php|node|lua|nc|ncat|netcat|socat|busybox)$/;
const MINER = [/stratum\+(?:tcp|ssl|tls):\/\//i, /--donate-level\b/i, /(?:^|[\s/])(?:xmrig|minerd|cpuminer|ccminer|nbminer|t-rex)(?:[\s-]|$)/i];
const STRONG_CAPS = ['CAP_SYS_ADMIN', 'CAP_SYS_MODULE', 'CAP_SYS_PTRACE', 'CAP_SYS_RAWIO', 'CAP_DAC_OVERRIDE', 'CAP_DAC_READ_SEARCH', 'CAP_SETUID', 'CAP_SETGID'];
const PUBLIC_V4 = (addr: string) => !/^(?:10\.|127\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.|2(?:2[4-9]|[3-5]\d)\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/.test(addr) && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(addr);
const PUBLIC_V6 = (addr: string) => /^[23][0-9a-f]{3}:/i.test(addr) && !/^2001:0?db8:/i.test(addr);
const isPublic = (addr: string) => PUBLIC_V4(addr) || PUBLIC_V6(addr);

/** Last path component; a leading '-' (login shell, as in "-bash") is dropped. */
export const baseName = (p: string) => p.replace(/\/+$/, '').replace(/^.*\//, '').replace(/^-(?=[a-z])/, '');

/** The command line to judge: argv from /proc cmdline (joined with spaces), else the joined text, else the ps COMMAND. */
export function commandLine(p: ProcRecord): string {
  if (p.argv && p.argv.length > 0) return p.argv.join(' ');
  return p.cmdlineJoined ?? p.command ?? '';
}

/** First word of the program path: the executable if known, else argv[0], else the first word of the command. */
export function programPath(p: ProcRecord): string {
  if (p.exe) return p.exe;
  if (p.argv && p.argv.length > 0) return p.argv[0];
  return commandLine(p).split(/\s+/)[0] ?? '';
}

function add(out: ProcFinding[], id: string, pid: number | null, match: string): void {
  const r = RULE[id];
  out.push({ rule: id, severity: r.severity, category: r.category, title: r.title, why: r.why, benign: r.benign, pid, match: match.slice(0, 200), fromCommand: false });
}

export interface ProcAnalysis {
  findings: ProcFinding[];
  bySeverity: Record<Severity, number>;
  /** PIDs with at least one finding above "info". */
  flaggedPids: Set<number>;
  truncatedCommands: number;
  /** pid -> sockets owned (from ss/netstat owners). */
  socketsByPid: Map<number, SocketRecord[]>;
}

export function analyzeProcesses(parse: ProcParse): ProcAnalysis {
  const out: ProcFinding[] = [];
  const byPid = new Map<number, ProcRecord>();
  for (const p of parse.processes) if (!p.unattributed) byPid.set(p.pid, p);
  const socketsByPid = new Map<number, SocketRecord[]>();
  for (const s of parse.sockets) for (const o of s.owners) if (o.pid !== null) {
    const l = socketsByPid.get(o.pid);
    if (l) l.push(s);
    else socketsByPid.set(o.pid, [s]);
  }
  let truncatedCommands = 0;

  for (const p of parse.processes) {
    const pid = p.unattributed ? null : p.pid;
    const cmd = commandLine(p);
    const prog = programPath(p);

    if (p.exe && /^\/?memfd:/.test(p.exe)) add(out, 'proc.memfd-exe', pid, p.exe);
    if (p.exeDeleted) add(out, 'proc.deleted-exe', pid, p.exe ?? prog);
    const paths = [p.exe, p.argv?.[0], cmd.split(/\s+/)[0], p.cwd && /^\s*$/.test(cmd) ? p.cwd : null].filter((x): x is string => !!x && x.startsWith('/'));
    const bad = paths.find((x) => WRITABLE.test(x) || hiddenComponent(x) !== null && /^\/(?:home|root|var|opt|usr|srv|dev|run)\//.test(x));
    if (bad) add(out, 'proc.writable-exec', pid, bad);

    if (cmd) {
      if (cmd.length > MAX_COMMAND_CHARS) truncatedCommands++;
      for (const f of analyzeCommand(cmd.slice(0, MAX_COMMAND_CHARS), 'shell')) {
        out.push({ rule: f.rule, severity: f.severity, category: f.category, title: f.title, why: f.why, benign: f.benign, pid, match: f.match, fromCommand: true });
      }
      if (MINER.some((re) => re.test(cmd))) add(out, 'proc.miner', pid, cmd);
    }

    const st = p.status;
    const name = st?.name ?? null;
    if (p.command && isKernelThreadName(p.command) && p.ppid !== null && p.pid !== 2 && p.ppid !== 2 && p.ppid !== 0) add(out, 'proc.kthread-masquerade', pid, `${p.command} (parent ${p.ppid})`);

    const pathNames = [p.exe, p.argv?.[0], p.argv ? null : cmd.split(/\s+/)[0]].filter((x): x is string => !!x && x.startsWith('/'));
    const daemon = name ?? (p.command ? baseName(p.command.split(/\s+/)[0]) : null);
    if (daemon && DAEMONS.has(daemon) && pathNames.length > 0 && !pathNames.some((x) => SYSTEM_DIRS.test(x))) add(out, 'proc.daemon-wrong-path', pid, pathNames[0]);

    if (name && p.argv && p.argv.length > 0 && p.argv[0] && !p.argv[0].startsWith('[')) {
      const a0 = baseName(p.argv[0].split(/\s+/)[0]);
      const n15 = a0.slice(0, 15);
      if (a0 && name !== n15 && !a0.startsWith(name) && !SHELLS.test(a0) && !/^(?:-|\.)/.test(a0) && !a0.includes(':')) add(out, 'proc.name-mismatch', pid, `Name ${name}; argv[0] ${p.argv[0]}`);
    }

    if (st) {
      if (st.tracerPid !== null && st.tracerPid !== 0) add(out, 'proc.traced', pid, `TracerPid ${st.tracerPid}`);
      const eff = st.capEff;
      if (eff && !eff.full && p.euid !== null && p.euid !== 0) {
        const strong = eff.names.filter((n) => STRONG_CAPS.includes(n));
        if (strong.length > 0) add(out, 'proc.capabilities', pid, strong.join(', '));
      }
    }

    for (const v of p.env ?? []) {
      if (v.name === 'LD_PRELOAD' && v.value.trim() !== '') add(out, 'proc.env-preload', pid, `LD_PRELOAD=${v.value}`);
      else if (v.name === 'LD_LIBRARY_PATH' || v.name === 'PATH') {
        const bad = v.value.split(':').find((d) => WRITABLE.test(`${d}/`) || d === '.' || (d !== '' && hiddenComponent(d.startsWith('/') ? d : `/${d}`) !== null && v.name === 'LD_LIBRARY_PATH'));
        if (bad !== undefined) add(out, 'proc.env-path', pid, `${v.name} contains ${bad || '(empty entry)'}`);
        else if (v.name === 'PATH' && v.value.split(':').includes('')) add(out, 'proc.env-path', pid, 'PATH has an empty entry (means the current directory)');
      } else if ((v.name === 'HISTFILE' && v.value === '/dev/null') || (v.name === 'HISTSIZE' && v.value === '0')) add(out, 'proc.env-history', pid, `${v.name}=${v.value}`);
    }

    if (p.user === 'root' || p.euid === 0) {
      const parent = p.ppid !== null ? byPid.get(p.ppid) : undefined;
      if (parent && parent.user !== null && parent.user !== 'root' && parent.euid !== 0 && SHELLS.test(baseName(programPath(parent).split(/\s+/)[0]))) add(out, 'proc.root-from-user-shell', pid, `parent ${parent.pid} (${parent.user}): ${commandLine(parent).slice(0, 80)}`);
    }

    if (pid !== null && SHELLS.test(baseName(prog.split(/\s+/)[0]))) {
      const conn = (socketsByPid.get(pid) ?? []).find((s) => s.state === 'ESTABLISHED' && isPublic(s.remoteAddr));
      if (conn) add(out, 'proc.shell-socket', pid, `${conn.proto} ${conn.localAddr}:${conn.localPortText} → ${conn.remoteAddr}:${conn.remotePortText}`);
    }
  }

  for (const s of parse.sockets) {
    if (s.state !== 'LISTEN' && s.state !== 'UNCONN') continue;
    for (const o of s.owners) {
      const p = o.pid !== null ? byPid.get(o.pid) : undefined;
      if (!p) continue;
      const bad = [p.exe, p.argv?.[0], commandLine(p).split(/\s+/)[0]].find((x) => !!x && x.startsWith('/') && (WRITABLE.test(x) || (hiddenComponent(x) !== null && /^\/(?:home|root|var|opt|usr|srv|dev|run)\//.test(x))));
      if (bad) add(out, 'proc.listener-writable', p.pid, `${s.proto} ${s.localAddr}:${s.localPortText} by ${bad}`);
    }
  }

  // One finding per (rule, pid, match): the same text can be reached through several fields.
  const seen = new Set<string>();
  const findings = out.filter((f) => {
    const k = `${f.rule}|${f.pid}|${f.match}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  }).sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || a.rule.localeCompare(b.rule) || (a.pid ?? 0) - (b.pid ?? 0));

  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const flaggedPids = new Set<number>();
  for (const f of findings) {
    bySeverity[f.severity]++;
    if (f.pid !== null && f.severity !== 'info') flaggedPids.add(f.pid);
  }
  return { findings, bySeverity, flaggedPids, truncatedCommands, socketsByPid };
}
