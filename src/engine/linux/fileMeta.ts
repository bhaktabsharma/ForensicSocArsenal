/**
 * Detections and a MACB timeline over parsed file metadata (see fileMetaParse.ts for the formats).
 *
 * Metadata is easy to change: touch, cp -p, tar, rsync and package managers all set times, and anyone with root can
 * set any timestamp. So every rule here is a lead with an innocent explanation, never proof of tampering, and each
 * rule only runs when the data it needs was supplied (ctime rules need stat output, location rules need absolute
 * paths, the window and "future" rules need values the analyst enters).
 */
import { severityRank, type Category, type Severity } from './commandRules';
import type { ExtraRule } from './findings';
import { isAbsolute, validDate, type FmEntry, type FmKey, type FmParse, type FmTimeRaw } from './fileMetaParse';

export const FM_RULES: ExtraRule[] = [
  { id: 'fm.suid-sgid', category: 'privilege-escalation', severity: 'medium', title: 'Setuid or setgid file', why: 'A setuid file runs with its owner\'s rights (often root) whatever user starts it, so a planted or modified one is a classic way to keep or regain root.', benign: 'Distributions ship a fixed set of setuid programs (sudo, su, passwd, mount, ping). The tool lowers the severity for a short built-in list of those in system directories; it cannot know your distribution\'s exact set, so compare against the package database.' },
  { id: 'fm.world-writable', category: 'defense-evasion', severity: 'medium', title: 'World-writable file or directory', why: 'Anyone can change a world-writable file, and anyone can add or replace entries in a world-writable directory without the sticky bit, so a program or config there can be swapped by any user.', benign: 'Shared scratch directories, some sockets and drop folders are deliberately open. Directories with the sticky bit (like /tmp) are not reported.' },
  { id: 'fm.sensitive-perms', category: 'privilege-escalation', severity: 'high', title: 'Security-critical file with loose permissions or a non-root owner', why: 'Files such as /etc/passwd, /etc/shadow, sudoers, sshd_config and ssh keys decide who can log in and what they can do. If someone other than root can write them, or read the secret ones, the system\'s access control can be changed or bypassed.', benign: 'Some distributions and hardening guides choose different modes (for example shadow readable by group shadow), containers can run with unusual ownership, and test systems are often loose.' },
  { id: 'fm.exec-in-tmp', category: 'execution', severity: 'medium', title: 'Executable file in /tmp, /var/tmp or /dev/shm', why: 'Any user can write to these locations and they are cleared on reboot (or never backed up), which is why droppers, miners and privilege-escalation exploits are staged there.', benign: 'Installers, build systems, test suites and some desktop applications unpack and run helpers from /tmp.' },
  { id: 'fm.hidden-in-tmp', category: 'defense-evasion', severity: 'medium', title: 'Hidden (dot) file or directory in a temporary directory', why: 'A name starting with a dot is skipped by a plain ls, so attackers hide tools in directories like /tmp/.x or /dev/shm/.cache.', benign: 'X11 and other desktop components create .X11-unix, .ICE-unix and similar (those standard names are not reported); build tools and caches also use dot directories.' },
  { id: 'fm.deceptive-name', category: 'defense-evasion', severity: 'medium', title: 'File name that looks designed to be overlooked or misread', why: 'Names made only of spaces or dots, names with control characters, and names with right-to-left override characters are used to hide a file in a listing or to disguise its type (an executable that displays as a document).', benign: 'Sloppy file creation, scripts that build names from empty variables, and files from other writing systems (right-to-left names are legitimate in Arabic or Hebrew, but the override characters are not usually needed).' },
  { id: 'fm.device-outside-dev', category: 'defense-evasion', severity: 'medium', title: 'Device node outside /dev', why: 'A block or character device file elsewhere can give direct access to disks or kernel memory to anyone who can reach it, bypassing normal file permissions, and is a way to hide a backdoor in plain sight.', benign: 'Container root file systems, chroot jails, initramfs builds and backups of /dev legitimately contain device nodes.' },
  { id: 'fm.history-nulled', category: 'defense-evasion', severity: 'medium', title: 'Shell history file linked to /dev/null', why: 'Pointing .bash_history (or similar) at /dev/null makes the shell discard every command, which is a common first step to avoid leaving a record.', benign: 'Privacy-minded users and hardened service accounts do this on purpose; ask who created the link and when.' },
  { id: 'fm.history-empty', category: 'defense-evasion', severity: 'low', title: 'Shell history file is empty', why: 'An empty history on an account that has been used interactively may mean it was truncated (a common cleanup step).', benign: 'The account may never have had an interactive shell, the shell may not have exited cleanly yet, or history may be disabled by policy.' },
  { id: 'fm.nonroot-system-binary', category: 'defense-evasion', severity: 'medium', title: 'System binary or library not owned by root', why: 'Files under /bin, /sbin, /usr/bin, /usr/sbin and the system library directories are normally owned by root. A different owner means a non-root account can replace them, or something installed as that user.', benign: 'Per-user package managers and some software layouts install into these paths as another user; so do container images built without root.' },
  { id: 'fm.ctime-before-mtime', category: 'defense-evasion', severity: 'medium', title: 'Status-change time is earlier than modification time', why: 'Every write sets the change time (ctime) to the current clock, and the kernel never lets a program set ctime directly. When mtime is later than ctime, mtime was set into the future with touch or utimes, or the clock moved backwards between the two events.', benign: 'A system clock that was set back (a bad NTP step, a virtual machine restored from a snapshot), or a restore that preserved odd times. Check neighbouring files for the same shift.' },
  { id: 'fm.birth-after-change', category: 'defense-evasion', severity: 'medium', title: 'Birth time is later than status-change time', why: 'A file is created before it can be changed, so a creation time later than the last change normally cannot happen; it points to a clock that moved backwards or to copied metadata.', benign: 'Clock changes, and some file systems or backup tools that set the birth time themselves.' },
  { id: 'fm.zero-nanos', category: 'defense-evasion', severity: 'low', title: 'Whole-second modification time on a file system that stores nanoseconds', why: 'Real writes produce a modification time with a non-zero sub-second part. A time of exactly .000000000 next to a change time that has one is what touch -d or a script that sets whole seconds leaves behind (timestomping).', benign: 'Files unpacked from tar or zip archives, installed by a package manager or copied with cp -p/rsync -t from a source that kept only whole seconds are all like this. When most files in the listing look the same the tool reports one summary instead of one finding per file.' },
  { id: 'fm.epoch-time', category: 'defense-evasion', severity: 'low', title: 'Modification time is 1 January 1970 or 1980', why: 'These are the "zero" dates of Unix and of the FAT and zip formats. A file that carries one has had its time reset, either by a tool or by hand.', benign: 'Reproducible builds, Nix and many package formats deliberately set times to the epoch; archives without timestamps produce 1980.' },
  { id: 'fm.future-time', category: 'defense-evasion', severity: 'medium', title: 'A file time is later than when the listing was collected', why: 'A real file cannot have been modified after the moment the listing was taken, so a later time means it was set by hand or the collection time you entered is wrong.', benign: 'The collection time was entered in the wrong zone, or the clock of the machine was fast when the file was written.' },
  { id: 'fm.mtime-cluster', category: 'defense-evasion', severity: 'info', title: 'Many files share one modification time', why: 'Dozens of files with an identical modification time to the nanosecond happen when something sets times in bulk. If their change times are spread over a long period, the modification times were forced to match (for example with touch -r) after the files were written.', benign: 'Archive extraction, package installation, git checkouts and rsync produce identical times; then the change times cluster too. The tool reports the spread so you can tell the cases apart.' },
  { id: 'fm.sensitive-in-window', category: 'persistence', severity: 'medium', title: 'Security-relevant file changed inside your time window', why: 'You entered a window of interest. Files that control logins, privileges, loading of libraries, scheduled jobs, services and shell start-up are the usual targets of persistence, so a change to one of them inside the window deserves a look at its content.', benign: 'Patching, configuration management and ordinary administration change these files too. Compare with the change records for that time.' },
];

const RULE = Object.fromEntries(FM_RULES.map((r) => [r.id, r])) as Record<string, ExtraRule>;

// ---------------------------------------------------------------------------
// Types

export interface Instant {
  /** Seconds since the epoch (UTC). */
  sec: number;
  /** Sub-second part in nanoseconds when the source printed it, else null. */
  ns: number | null;
}

export interface FmAssume {
  year?: number;
  /** Offset from UTC in minutes for times that do not carry a zone. */
  offsetMinutes?: number;
}

export interface FmConfig {
  /** Analyst window (UTC ms). Either end may be null (open). Both null means no window. */
  fromMs: number | null;
  toMs: number | null;
  /** When the listing was collected (UTC ms), if known. Enables the "future" rule and year inference for ls. */
  collectedMs: number | null;
  /** Files sharing one mtime before the cluster rule fires. */
  clusterThreshold: number;
}

export const DEFAULT_FM_CONFIG: FmConfig = { fromMs: null, toMs: null, collectedMs: null, clusterThreshold: 20 };

export interface FmResolved {
  e: FmEntry;
  t: Partial<Record<FmKey, Instant>>;
  /** A year or a zone came from the analyst, not from the listing. */
  assumed: boolean;
  /** Time keys present in the listing that could not be placed on the UTC axis. */
  unresolved: FmKey[];
  inWindow: boolean;
}

export interface FmFinding {
  rule: string;
  severity: Severity;
  category: Category;
  title: string;
  why: string;
  benign: string;
  entry: number;
  path: string;
  match: string;
}

export interface FmStats {
  entries: number;
  withCtime: number;
  absolutePaths: number;
  relativePaths: number;
  resolvedAny: number;
  unresolvedAny: number;
  assumed: number;
  setid: number;
  worldWritable: number;
  duplicatePaths: number;
  types: Record<string, number>;
}

export interface FmAnalysis {
  rows: FmResolved[];
  findings: FmFinding[];
  bySeverity: Record<Severity, number>;
  /** Matches per rule before the per-rule cap. */
  matched: Record<string, number>;
  capped: string[];
  stats: FmStats;
}

export const MAX_PER_RULE = 200;

// ---------------------------------------------------------------------------
// Time resolution

export function resolveRaw(r: FmTimeRaw, a: FmAssume, collectedMs: number | null): { i: Instant; assumed: boolean } | null {
  if (r.h === null) return null;
  const offset = r.offsetMin ?? a.offsetMinutes;
  if (offset === undefined) return null;
  let year = r.y ?? a.year;
  if (year === undefined) return null;
  const assumed = r.y === null || r.offsetMin === null;
  const build = (yy: number) => (validDate(yy, r.mo, r.d) ? Math.floor(Date.UTC(yy, r.mo - 1, r.d, r.h as number, r.mi ?? 0, r.s ?? 0) / 1000) - offset * 60 : null);
  let sec = build(year);
  // ls prints no year for files changed in the six months before the listing: a date that would lie in the future belongs to the year before.
  if (r.y === null && sec !== null && collectedMs !== null && sec * 1000 > collectedMs + 86_400_000) {
    year -= 1;
    sec = build(year);
  }
  if (sec === null) return null;
  return { i: { sec, ns: r.frac !== null ? Number(r.frac.padEnd(9, '0')) : null }, assumed };
}

export const instantMs = (i: Instant) => i.sec * 1000 + Math.floor((i.ns ?? 0) / 1e6);

/** -1, 0 or 1. Sub-second parts are compared only when both sides have them. */
export function cmpInstant(a: Instant, b: Instant): number {
  if (a.sec !== b.sec) return a.sec < b.sec ? -1 : 1;
  if (a.ns === null || b.ns === null || a.ns === b.ns) return 0;
  return a.ns < b.ns ? -1 : 1;
}

const p2 = (n: number) => String(n).padStart(2, '0');
export function fmtInstant(i: Instant): string {
  const d = new Date(i.sec * 1000);
  const base = `${d.getUTCFullYear()}-${p2(d.getUTCMonth() + 1)}-${p2(d.getUTCDate())} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())}`;
  return `${base}${i.ns !== null ? `.${String(i.ns).padStart(9, '0')}` : ''} UTC`;
}

// ---------------------------------------------------------------------------
// Path classification (fixed lists, shown on the Rules tab and in the registry limitations)

const TMP = /^\/(?:tmp|var\/tmp|dev\/shm|run\/shm)\//;
const SYS_CORE = /^\/(?:s?bin|usr\/(?:s?bin|libexec|lib(?:64)?)|lib(?:64)?)\//;
const SYS_LOCAL = /^\/usr\/local\/(?:s?bin|lib(?:64)?|libexec)\//;
const X_DIRS = new Set(['.X11-unix', '.ICE-unix', '.font-unix', '.XIM-unix', '.Test-unix', '.X11', '.dbus', '.s.PGSQL']);
const KNOWN_SETUID = new Set(['sudo', 'sudoedit', 'su', 'passwd', 'chsh', 'chfn', 'newgrp', 'gpasswd', 'mount', 'umount', 'ping', 'ping6', 'pkexec', 'fusermount', 'fusermount3', 'unix_chkpwd', 'chage', 'expiry', 'at', 'crontab', 'ssh-keysign', 'dbus-daemon-launch-helper', 'polkit-agent-helper-1', 'pam_timestamp_check', 'mount.nfs', 'mount.cifs', 'write', 'wall', 'traceroute6.iputils', 'Xorg.wrap', 'newuidmap', 'newgidmap', 'bwrap', 'chrome-sandbox']);
const HISTORY = /^\.(?:bash_history|zsh_history|history|python_history|mysql_history|psql_history|lesshst|viminfo|sh_history)$/;

export type Sens = 'account database' | 'sudo policy' | 'ssh' | 'library loader' | 'pam' | 'scheduled job' | 'service or init' | 'shell start-up' | 'system binary';

const SENS_EXACT: Record<string, Sens> = {
  '/etc/passwd': 'account database', '/etc/shadow': 'account database', '/etc/group': 'account database', '/etc/gshadow': 'account database',
  '/etc/sudoers': 'sudo policy', '/etc/ssh/sshd_config': 'ssh', '/etc/ld.so.preload': 'library loader', '/etc/ld.so.conf': 'library loader',
  '/etc/crontab': 'scheduled job', '/etc/anacrontab': 'scheduled job', '/etc/rc.local': 'service or init', '/etc/profile': 'shell start-up',
  '/etc/bash.bashrc': 'shell start-up', '/etc/environment': 'shell start-up', '/etc/hosts': 'shell start-up',
};
const SENS_PREFIX: [string, Sens][] = [
  ['/etc/sudoers.d/', 'sudo policy'], ['/etc/ssh/sshd_config.d/', 'ssh'], ['/etc/ld.so.conf.d/', 'library loader'], ['/etc/pam.d/', 'pam'],
  ['/lib/security/', 'pam'], ['/usr/lib/security/', 'pam'], ['/lib/x86_64-linux-gnu/security/', 'pam'], ['/lib64/security/', 'pam'],
  ['/etc/cron.d/', 'scheduled job'], ['/etc/cron.hourly/', 'scheduled job'], ['/etc/cron.daily/', 'scheduled job'], ['/etc/cron.weekly/', 'scheduled job'], ['/etc/cron.monthly/', 'scheduled job'], ['/var/spool/cron/', 'scheduled job'],
  ['/etc/systemd/system/', 'service or init'], ['/usr/lib/systemd/system/', 'service or init'], ['/lib/systemd/system/', 'service or init'], ['/etc/init.d/', 'service or init'], ['/etc/rc.d/', 'service or init'], ['/etc/udev/rules.d/', 'service or init'], ['/etc/xdg/autostart/', 'service or init'],
  ['/etc/profile.d/', 'shell start-up'],
];
const SENS_HOME = /^(?:\/home\/[^/]+|\/root)\/(?:(\.bashrc|\.bash_profile|\.bash_login|\.bash_logout|\.profile|\.zshrc|\.zprofile)|(\.ssh\/(?:authorized_keys2?|config|environment|rc))|(\.config\/autostart\/[^/]+))$/;

export function sensitiveKind(path: string): Sens | null {
  const ex = SENS_EXACT[path];
  if (ex) return ex;
  for (const [p, k] of SENS_PREFIX) if (path.startsWith(p) && path.length > p.length) return k;
  const h = SENS_HOME.exec(path);
  if (h) return h[1] ? 'shell start-up' : h[2] ? 'ssh' : 'service or init';
  return null;
}

const SENS_SEVERITY: Record<Sens, Severity> = { 'account database': 'high', 'sudo policy': 'high', ssh: 'high', 'library loader': 'high', pam: 'high', 'scheduled job': 'medium', 'service or init': 'medium', 'shell start-up': 'medium', 'system binary': 'low' };

const base = (p: string) => p.replace(/\/+$/, '').replace(/^.*\//, '');
const isRoot = (e: FmEntry): boolean | null => (e.user !== null ? e.user === 'root' : e.uid !== null ? e.uid === 0 : null);
const modeStr = (e: FmEntry) => (e.mode === null ? '' : `${(e.mode & 0o7777).toString(8).padStart(4, '0')} `);
const owner = (e: FmEntry) => `${e.user ?? e.uid ?? '?'}:${e.group ?? e.gid ?? '?'}`;
const desc = (e: FmEntry) => `${e.modeText ? `${e.modeText} ` : modeStr(e)}${owner(e)} ${e.path}${e.target !== null ? ` -> ${e.target}` : ''}`;

// ---------------------------------------------------------------------------
// Analysis

export function analyzeFileMeta(parse: FmParse, assume: FmAssume, cfg: FmConfig = DEFAULT_FM_CONFIG): FmAnalysis {
  const hasWindow = cfg.fromMs !== null || cfg.toMs !== null;
  const rows: FmResolved[] = [];
  const stats: FmStats = { entries: parse.entries.length, withCtime: 0, absolutePaths: 0, relativePaths: 0, resolvedAny: 0, unresolvedAny: 0, assumed: 0, setid: 0, worldWritable: 0, duplicatePaths: 0, types: {} };
  const seenPaths = new Set<string>();

  for (const e of parse.entries) {
    const t: Partial<Record<FmKey, Instant>> = {};
    const unresolved: FmKey[] = [];
    let assumed = false;
    let inWindow = false;
    for (const k of Object.keys(e.times) as FmKey[]) {
      const raw = e.times[k] as FmTimeRaw;
      const r = resolveRaw(raw, assume, cfg.collectedMs);
      if (!r) {
        unresolved.push(k);
        continue;
      }
      t[k] = r.i;
      if (r.assumed) assumed = true;
      if (hasWindow && k !== 'a') {
        const ms = instantMs(r.i);
        if ((cfg.fromMs === null || ms >= cfg.fromMs) && (cfg.toMs === null || ms <= cfg.toMs)) inWindow = true;
      }
    }
    rows.push({ e, t, assumed, unresolved, inWindow });
    if (e.times.c) stats.withCtime++;
    if (isAbsolute(e.path)) stats.absolutePaths++;
    else stats.relativePaths++;
    if (Object.keys(t).length > 0) stats.resolvedAny++;
    if (unresolved.length > 0) stats.unresolvedAny++;
    if (assumed) stats.assumed++;
    if (e.mode !== null && (e.mode & 0o6000) !== 0 && e.type === 'file') stats.setid++;
    if (e.mode !== null && (e.mode & 0o002) !== 0 && e.type !== 'symlink') stats.worldWritable++;
    const ty = e.type ?? 'unknown';
    stats.types[ty] = (stats.types[ty] ?? 0) + 1;
    if (seenPaths.has(e.path)) stats.duplicatePaths++;
    else seenPaths.add(e.path);
  }

  const findings: FmFinding[] = [];
  const matched: Record<string, number> = {};
  const add = (id: string, e: FmEntry, match: string, severity?: Severity) => {
    matched[id] = (matched[id] ?? 0) + 1;
    if (matched[id] > MAX_PER_RULE) return;
    const r = RULE[id];
    findings.push({ rule: id, severity: severity ?? r.severity, category: r.category, title: r.title, why: r.why, benign: r.benign, entry: e.id, path: e.path, match: match.slice(0, 300) });
  };

  // Entries qualifying for the whole-second rule, for the bulk suppression below.
  const zeroNano: FmResolved[] = [];
  let zeroNanoPool = 0;

  for (const row of rows) {
    const e = row.e;
    const p = e.path;
    const abs = isAbsolute(p);
    const mode = e.mode;
    const bn = base(p);

    // --- permissions and ownership -------------------------------------
    if (mode !== null && e.type === 'file' && (mode & 0o6000) !== 0) {
      const setuid = (mode & 0o4000) !== 0;
      const dirOk = SYS_CORE.test(p) || SYS_LOCAL.test(p);
      const known = KNOWN_SETUID.has(bn) && dirOk;
      const risky = TMP.test(p) || /^\/(?:home\/[^/]+|root)\//.test(p);
      add('fm.suid-sgid', e, `${setuid ? 'setuid' : 'setgid'}: ${desc(e)}`, known ? 'info' : risky ? 'high' : setuid ? 'medium' : 'low');
    }
    if (mode !== null && (mode & 0o002) !== 0 && e.type !== 'symlink') {
      if (e.type === 'dir' && (mode & 0o1000) === 0) add('fm.world-writable', e, `directory without sticky bit: ${desc(e)}`, SYS_CORE.test(`${p}/`) || p === '/etc' || p.startsWith('/etc/') ? 'high' : 'medium');
      else if (e.type === 'file' && abs && !TMP.test(p) && (SYS_CORE.test(p) || p.startsWith('/etc/') || p.startsWith('/boot/') || p.startsWith('/usr/'))) add('fm.world-writable', e, `file: ${desc(e)}`, 'high');
      else if (e.type === 'file' && abs && !TMP.test(p) && sensitiveKind(p) !== null) add('fm.world-writable', e, `file: ${desc(e)}`, 'high');
      else if (e.type === 'file' && abs && !TMP.test(p) && !p.startsWith('/proc/') && !p.startsWith('/sys/')) add('fm.world-writable', e, `file: ${desc(e)}`, 'low');
    }
    if (mode !== null && abs && (e.type === 'file' || e.type === null)) {
      const problems: string[] = [];
      let sev: Severity = 'high';
      const notRoot = isRoot(e) === false;
      if (p === '/etc/shadow' || p === '/etc/gshadow') {
        if (mode & 0o007) problems.push('readable or writable by everyone');
        if (mode & 0o020) problems.push('writable by its group');
        if (mode & 0o002) sev = 'critical';
        if (notRoot) problems.push('not owned by root');
      } else if (p === '/etc/passwd' || p === '/etc/group' || p === '/etc/sudoers' || p.startsWith('/etc/sudoers.d/') || p === '/etc/ssh/sshd_config' || p === '/etc/ld.so.preload' || p === '/etc/crontab' || p.startsWith('/etc/cron.d/')) {
        if (mode & 0o002) {
          problems.push('writable by everyone');
          if (p === '/etc/passwd' || p === '/etc/sudoers' || p === '/etc/ld.so.preload' || p.startsWith('/etc/sudoers.d/')) sev = 'critical';
        } else if (mode & 0o020) problems.push('writable by its group');
        if (notRoot) problems.push('not owned by root');
      } else if (/^id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?$/.test(bn) && /\/\.ssh\//.test(p)) {
        if (mode & 0o077) {
          problems.push('private key readable or writable by group or others');
          sev = 'medium';
        }
      } else if (/\/\.ssh\/authorized_keys2?$/.test(p)) {
        if (mode & 0o022) problems.push('writable by group or others, so anyone with write access can add a login key');
      }
      if (problems.length > 0) add('fm.sensitive-perms', e, `${problems.join('; ')}: ${desc(e)}`, sev);
    }
    if (e.type === 'file' && abs && SYS_CORE.test(p) && isRoot(e) === false) add('fm.nonroot-system-binary', e, desc(e));

    // --- location ---------------------------------------------------------
    if (abs && TMP.test(p)) {
      if (e.type === 'file' && mode !== null && (mode & 0o111) !== 0) add('fm.exec-in-tmp', e, desc(e));
      const parts = p.split('/').slice(2);
      const hidden = parts.find((c) => c.startsWith('.') && c !== '.' && c !== '..' && !X_DIRS.has(c) && !/^\.s\.PGSQL/.test(c));
      if (hidden !== undefined) add('fm.hidden-in-tmp', e, `hidden name "${hidden}": ${desc(e)}`);
    }
    if ((e.type === 'char' || e.type === 'block') && abs && !p.startsWith('/dev/') && !p.startsWith('/proc/') && !p.startsWith('/sys/')) add('fm.device-outside-dev', e, `${e.type} device: ${desc(e)}`);

    // --- names ---------------------------------------------------------
    {
      const comps = p.split('/');
      let why: string | null = null;
      let sev: Severity = 'medium';
      for (const c of comps) {
        if (c === '') continue;
        // eslint-disable-next-line no-control-regex
        if (/[‪-‮⁦-⁩]/.test(c)) { why = 'contains a bidirectional override character'; sev = 'high'; break; }
        // eslint-disable-next-line no-control-regex
        if (/[\u0000-\u001f\u007f-\u009f]/.test(c)) { why = 'contains a control character'; break; }
        if (/^\s+$/.test(c)) { why = 'is only spaces'; break; }
        if (/^\.{3,}$/.test(c) || /^\.\.?\s+$/.test(c)) { why = 'is made of dots and spaces'; break; }
        if (c.length > 1 && /\s$/.test(c)) { why = 'ends with a space'; break; }
      }
      if (why) add('fm.deceptive-name', e, `a path component ${why}: ${p}`, sev);
    }

    // --- history ---------------------------------------------------------
    if (HISTORY.test(bn)) {
      if (e.type === 'symlink' && e.target === '/dev/null') add('fm.history-nulled', e, desc(e));
      else if (e.type === 'file' && e.size === 0) add('fm.history-empty', e, desc(e));
    }

    // --- timestamps ------------------------------------------------------
    const { a, m, c, b } = row.t;
    if (m && c && cmpInstant(c, m) < 0) add('fm.ctime-before-mtime', e, `mtime ${fmtInstant(m)} is after ctime ${fmtInstant(c)}: ${p}`);
    if (b && c && cmpInstant(b, c) > 0) add('fm.birth-after-change', e, `birth ${fmtInstant(b)} is after ctime ${fmtInstant(c)}: ${p}`);
    if (m && c && c.ns !== null && c.ns !== 0 && m.ns !== null) {
      zeroNanoPool++;
      if (m.ns === 0) zeroNano.push(row);
    }
    const rawM = e.times.m;
    if (rawM && rawM.y !== null && rawM.mo === 1 && rawM.d === 1 && (rawM.y === 1970 || rawM.y === 1980)) add('fm.epoch-time', e, `mtime ${rawM.text}: ${p}`);
    if (cfg.collectedMs !== null) {
      for (const k of ['m', 'c', 'b', 'a'] as FmKey[]) {
        const i = row.t[k];
        if (i && instantMs(i) > cfg.collectedMs + 60_000) {
          add('fm.future-time', e, `${k === 'm' ? 'mtime' : k === 'c' ? 'ctime' : k === 'b' ? 'birth' : 'atime'} ${fmtInstant(i)} is after the collection time: ${p}`);
          break;
        }
      }
    }
    void a;

    // --- analyst window --------------------------------------------------
    if (hasWindow && row.inWindow && abs) {
      const kind = sensitiveKind(p) ?? (e.type === 'file' && SYS_CORE.test(p) ? 'system binary' : null);
      if (kind) {
        const keys = (['m', 'c', 'b'] as FmKey[]).filter((k) => {
          const i = row.t[k];
          if (!i) return false;
          const ms = instantMs(i);
          return (cfg.fromMs === null || ms >= cfg.fromMs) && (cfg.toMs === null || ms <= cfg.toMs);
        });
        const label = (k: FmKey) => (k === 'm' ? 'modified' : k === 'c' ? 'status changed' : 'created');
        add('fm.sensitive-in-window', e, `${kind}: ${keys.map(label).join(' and ')} in the window: ${desc(e)}`, SENS_SEVERITY[kind]);
      }
    }
  }

  // Whole-second modification times: one summary when most of the listing is like this, else one finding per file.
  if (zeroNano.length > 0) {
    if (zeroNanoPool >= 10 && zeroNano.length / zeroNanoPool >= 0.5) {
      const first = zeroNano[0].e;
      matched['fm.zero-nanos'] = (matched['fm.zero-nanos'] ?? 0) + 1;
      const r = RULE['fm.zero-nanos'];
      findings.push({ rule: 'fm.zero-nanos', severity: 'info', category: r.category, title: 'Most files have whole-second modification times', why: `${zeroNano.length} of ${zeroNanoPool} files with usable timestamps have a modification time of exactly .000000000 although their change times carry nanoseconds. When the majority is like this it is the signature of archive extraction or package installation, not of individual tampering.`, benign: r.benign, entry: first.id, path: first.path, match: `${zeroNano.length} of ${zeroNanoPool}` });
    } else {
      for (const row of zeroNano) add('fm.zero-nanos', row.e, `mtime ${fmtInstant(row.t.m as Instant)} but ctime ${fmtInstant(row.t.c as Instant)}: ${row.e.path}`);
    }
  }

  // Identical modification times.
  {
    const groups = new Map<string, FmResolved[]>();
    for (const row of rows) {
      const m = row.t.m;
      if (!m || m.sec === 0) continue;
      const k = m.ns !== null ? `${m.sec}.${m.ns}` : `${m.sec}`;
      const g = groups.get(k);
      if (g) g.push(row);
      else groups.set(k, [row]);
    }
    const big = [...groups.values()].filter((g) => g.length >= cfg.clusterThreshold).sort((x, y) => y.length - x.length);
    for (const g of big) {
      const cs = g.map((r) => r.t.c).filter((x): x is Instant => !!x);
      const m = g[0].t.m as Instant;
      let spread: number | null = null;
      if (cs.length >= 2) spread = Math.max(...cs.map((x) => x.sec)) - Math.min(...cs.map((x) => x.sec));
      const wide = spread !== null && spread > 3600;
      const sample = g.slice(0, 3).map((r) => r.e.path).join(', ');
      add('fm.mtime-cluster', g[0].e, `${g.length} entries share mtime ${fmtInstant(m)}${spread !== null ? `; their change times span ${spread < 120 ? `${spread} s` : spread < 7200 ? `${Math.round(spread / 60)} min` : `${(spread / 3600).toFixed(1)} h`}${wide ? ' (the mtimes were set after the files were written)' : ' (consistent with one extraction or install)'}` : '; no change times in this input, so the spread cannot be checked'}. Examples: ${sample}`, wide ? 'medium' : 'info');
    }
  }

  findings.sort((x, y) => severityRank(y.severity) - severityRank(x.severity) || x.rule.localeCompare(y.rule) || x.entry - y.entry);
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) bySeverity[f.severity]++;
  const capped = Object.entries(matched).filter(([, n]) => n > MAX_PER_RULE).map(([r]) => r);
  return { rows, findings, bySeverity, matched, capped, stats };
}

// ---------------------------------------------------------------------------
// MACB timeline

export interface MacbRow {
  sec: number;
  ns: number | null;
  /** Four characters in M A C B order, a letter where the time matches and "." where it does not. */
  flags: string;
  entry: number;
  assumed: boolean;
}

/** One row per path and instant, with the letters of the times that coincide there. Sorted oldest first. */
export function buildMacb(rows: FmResolved[], cap = 400_000): { rows: MacbRow[]; capped: boolean } {
  const out: MacbRow[] = [];
  let capped = false;
  for (const r of rows) {
    const buckets = new Map<string, MacbRow>();
    for (const [k, letter, idx] of [['m', 'M', 0], ['a', 'A', 1], ['c', 'C', 2], ['b', 'B', 3]] as [FmKey, string, number][]) {
      const i = r.t[k];
      if (!i) continue;
      const key = `${i.sec}.${i.ns ?? 'x'}`;
      let row = buckets.get(key);
      if (!row) {
        row = { sec: i.sec, ns: i.ns, flags: '....', entry: r.e.id, assumed: r.assumed };
        buckets.set(key, row);
      }
      row.flags = row.flags.slice(0, idx) + letter + row.flags.slice(idx + 1);
    }
    for (const row of buckets.values()) {
      if (out.length >= cap) {
        capped = true;
        break;
      }
      out.push(row);
    }
    if (capped) break;
  }
  out.sort((x, y) => x.sec - y.sec || (x.ns ?? 0) - (y.ns ?? 0) || x.entry - y.entry);
  return { rows: out, capped };
}
