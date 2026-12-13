/**
 * Persistence indicators across the configuration files an analyst collected from a Linux host.
 *
 * Each file is classified (by name, then by content) and read by a parser for its format; cron tables and systemd
 * units reuse the existing analyzers. A file is only ever text you supplied: nothing is executed or read from disk.
 * Findings are leads with an innocent explanation, and the tool states which persistence mechanisms were not supplied
 * or are not covered at all, because "no findings" only speaks for the files that were given.
 *
 * Password hashes are never shown: files recognised as shadow-format are summarised by account name and category only.
 */
import { sha256, base64Decode, base64NoPad } from '../sha256';
import { analyzeCommand, leadingWord, severityRank, type CommandFinding, type Severity } from './commandRules';
import { analyzeCron, CRON_ENV_RULES, CRON_RULES, parseCron } from './cron';
import { execPaths, hiddenComponent, makeFinding, type ExtraRule } from './findings';
import { analyzeUnit, parseUnit, UNIT_RULES } from './systemd';

export type PersistKind =
  | 'cron-user' | 'cron-system' | 'systemd-system' | 'systemd-user' | 'shell-rc' | 'ld-preload' | 'ld-conf' | 'passwd' | 'shadow' | 'group'
  | 'authorized-keys' | 'sshd-config' | 'sudoers' | 'udev' | 'xdg-autostart' | 'pam' | 'rc-script' | 'ignore';

export const KIND_LABEL: Record<PersistKind, string> = {
  'cron-user': 'Cron table (user crontab)', 'cron-system': 'Cron table (system: /etc/crontab, cron.d)', 'systemd-system': 'systemd unit (system)', 'systemd-user': 'systemd unit (user)',
  'shell-rc': 'Shell start-up file', 'ld-preload': '/etc/ld.so.preload', 'ld-conf': 'ld.so.conf / ld.so.conf.d', passwd: '/etc/passwd', shadow: '/etc/shadow (contents never shown)', group: '/etc/group',
  'authorized-keys': 'authorized_keys', 'sshd-config': 'sshd_config', sudoers: 'sudoers', udev: 'udev rules', 'xdg-autostart': 'XDG autostart (.desktop)', pam: 'PAM service file (pam.d)', 'rc-script': 'Boot script (rc.local, init.d)', ignore: 'Not analysed',
};

export const KIND_ORDER = Object.keys(KIND_LABEL) as PersistKind[];

export const MECHANISMS: { id: string; label: string; kinds: PersistKind[] }[] = [
  { id: 'cron', label: 'Scheduled jobs (cron)', kinds: ['cron-user', 'cron-system'] },
  { id: 'systemd', label: 'Services, timers, sockets (systemd)', kinds: ['systemd-system', 'systemd-user'] },
  { id: 'shell', label: 'Shell start-up files', kinds: ['shell-rc'] },
  { id: 'ld', label: 'Library preloading (ld.so)', kinds: ['ld-preload', 'ld-conf'] },
  { id: 'accounts', label: 'Accounts (passwd, shadow, group)', kinds: ['passwd', 'shadow', 'group'] },
  { id: 'ssh', label: 'SSH access (authorized_keys, sshd_config)', kinds: ['authorized-keys', 'sshd-config'] },
  { id: 'sudo', label: 'Privilege rules (sudoers)', kinds: ['sudoers'] },
  { id: 'udev', label: 'Device rules (udev)', kinds: ['udev'] },
  { id: 'xdg', label: 'Desktop autostart (XDG)', kinds: ['xdg-autostart'] },
  { id: 'pam', label: 'Login modules (PAM)', kinds: ['pam'] },
  { id: 'boot', label: 'Boot scripts (rc.local, init.d)', kinds: ['rc-script'] },
];

/** Persistence places this tool does not read at all. Shown with every result. */
export const NOT_COVERED = [
  'at jobs and anacron (/var/spool/at, /etc/anacrontab)',
  'Kernel modules loaded at boot (/etc/modules, /etc/modules-load.d) and initramfs hooks',
  'Package-manager hooks (apt and dpkg hooks, yum/dnf plugins)',
  'MOTD and update-motd scripts, NetworkManager dispatcher scripts, logrotate and other service-specific hooks',
  'Boot loader configuration (GRUB) and systemd generators',
  'Language and application hooks (Python .pth and sitecustomize, git hooks, browser extensions, IDE and editor plugins)',
  'Replaced or trojaned binaries: use the File Metadata Analyzer and hash comparison against the package database',
  'Containers, container images and orchestrator configuration',
];

// ---------------------------------------------------------------------------
// Rules

export const PERS_RULES: ExtraRule[] = [
  { id: 'pers.key-malformed', category: 'persistence', severity: 'medium', title: 'authorized_keys entry whose key data does not match its declared type', why: 'The key type written on the line must equal the type stored inside the key data. A mismatch, or data that is not valid base64, means the line was edited by hand or built to look like a key.', benign: 'A truncated paste, or a file copied through a tool that wrapped long lines.' },
  { id: 'pers.key-weak', category: 'persistence', severity: 'low', title: 'Old or short SSH key type', why: 'DSA keys (ssh-dss) and RSA keys shorter than 2048 bits are rejected by current OpenSSH defaults; an old key left in place may be one nobody remembers granting.', benign: 'Long-lived accounts from before these limits, and appliances that still use old keys.' },
  { id: 'pers.key-forced-command', category: 'persistence', severity: 'medium', title: 'Key forces a suspicious command or runs one from a writable location', why: 'command="..." makes SSH run that command instead of a shell. Attackers use it to hide a backdoor behind a key, and a command from /tmp or a hidden directory is not what an administrator usually sets.', benign: 'Backup and deployment keys legitimately force a fixed command (rsync, git-shell, a restricted wrapper).' },
  { id: 'pers.key-env-option', category: 'persistence', severity: 'high', title: 'Key sets environment variables for the session', why: 'environment="..." can inject variables such as LD_PRELOAD into a login, and only works when sshd allows user environments (PermitUserEnvironment), which is itself unusual.', benign: 'Very rare; some legacy automation sets a harmless variable this way.' },
  { id: 'pers.key-shared', category: 'persistence', severity: 'medium', title: 'The same key is authorized in more than one place', why: 'One public key appearing in several accounts (or files) means one private key opens all of them, which is how an attacker keeps access across accounts after a single compromise.', benign: 'An administrator or a configuration-management key is often deliberately installed on many accounts.' },
  { id: 'pers.sshd-root-login', category: 'persistence', severity: 'medium', title: 'sshd allows direct root login with a password', why: 'PermitRootLogin yes lets anyone who guesses or steals the root password log in remotely as root.', benign: 'Lab machines, appliances and some older hosting images ship this way.' },
  { id: 'pers.sshd-empty-passwords', category: 'persistence', severity: 'high', title: 'sshd allows accounts with empty passwords', why: 'PermitEmptyPasswords yes lets a login succeed with no password for any account that has none.', benign: 'Almost never intended; a throw-away test image at most.' },
  { id: 'pers.sshd-user-env', category: 'persistence', severity: 'high', title: 'sshd lets users set their own environment', why: 'PermitUserEnvironment lets ~/.ssh/environment or authorized_keys options set variables like LD_PRELOAD for the session, a way to run code at every login.', benign: 'Rare legacy setups that depend on it.' },
  { id: 'pers.sshd-hostbased', category: 'persistence', severity: 'medium', title: 'sshd accepts host-based authentication', why: 'Host-based authentication trusts a remote host\'s identity instead of a user credential, so whoever controls that host can log in.', benign: 'Intentional trust inside a managed cluster.' },
  { id: 'pers.sshd-authkeys-path', category: 'persistence', severity: 'medium', title: 'sshd reads authorized keys from a non-default place', why: 'AuthorizedKeysFile decides where login keys are read from. Pointing it at a hidden directory or /tmp creates a second, easy-to-miss way in; any non-default value is worth knowing about.', benign: 'Central key stores such as /etc/ssh/authorized_keys/%u are a common, deliberate hardening choice.' },
  { id: 'pers.sshd-authkeys-command', category: 'persistence', severity: 'medium', title: 'sshd gets authorized keys from a program', why: 'AuthorizedKeysCommand runs a program to fetch keys at every login, so whoever controls that program controls who can log in.', benign: 'LDAP, SSSD, cloud-identity and key-management integrations use it.' },
  { id: 'pers.sshd-subsystem', category: 'persistence', severity: 'medium', title: 'sshd defines an unusual subsystem', why: 'A Subsystem line makes sshd run a program for a named service. Only sftp is normally defined, and its program is a standard one; anything else is an extra program reachable over SSH.', benign: 'Vendor and backup software add their own subsystems.' },
  { id: 'pers.sudo-nopasswd-all', category: 'privilege-escalation', severity: 'high', title: 'sudo rule gives passwordless access to every command', why: 'NOPASSWD with ALL commands means that account becomes root with no further proof of identity.', benign: 'Cloud images (the default user), automation accounts and single-user lab machines are set up like this.' },
  { id: 'pers.sudo-nopasswd-escape', category: 'privilege-escalation', severity: 'high', title: 'Passwordless sudo for a program that can start a shell', why: 'Editors, pagers, interpreters, archive tools and similar programs can run other commands. Passwordless sudo for one of them is effectively passwordless root.', benign: 'The program may be restricted by arguments or NOEXEC in practice; check the full rule.' },
  { id: 'pers.sudo-all-everyone', category: 'privilege-escalation', severity: 'high', title: 'sudo rule applies to every user', why: 'A rule whose user list is ALL grants the listed commands to every account on the machine, including service accounts.', benign: 'Almost never intended.' },
  { id: 'pers.sudo-no-auth', category: 'privilege-escalation', severity: 'high', title: 'sudo does not ask for a password', why: 'Defaults !authenticate turns off authentication for sudo, so any process running as an allowed user can become root.', benign: 'Throw-away test machines and some automation hosts.' },
  { id: 'pers.sudo-env', category: 'privilege-escalation', severity: 'high', title: 'sudo keeps risky environment variables', why: 'Keeping LD_PRELOAD or LD_LIBRARY_PATH (env_keep) or turning off env_reset lets a user inject a library into a root command.', benign: 'Rare; a documented workaround for a specific tool.' },
  { id: 'pers.sudo-unrestricted-user', category: 'privilege-escalation', severity: 'info', title: 'Account can run any command with sudo (password required)', why: 'An inventory item: this account is effectively an administrator, so changes to it matter.', benign: 'Normal for the people who administer the machine.' },
  { id: 'pers.ld-preload', category: 'defense-evasion', severity: 'high', title: 'Library listed in /etc/ld.so.preload', why: 'Every program on the system loads these libraries first. User-space rootkits use this file to hook system calls and hide processes, files and connections.', benign: 'A few security, performance and compatibility products install a preload library; the file is empty or absent on most systems.' },
  { id: 'pers.ld-conf-path', category: 'defense-evasion', severity: 'high', title: 'Library search path points to a writable or hidden directory', why: 'ld.so.conf decides where shared libraries are looked up for every program. A directory anyone can write to lets a planted library replace a real one.', benign: 'Developer machines sometimes add a directory under /home or /opt for locally built libraries.' },
  { id: 'pers.passwd-uid0', category: 'persistence', severity: 'critical', title: 'Second account with user ID 0', why: 'Any account with UID 0 is root, whatever it is called. A hidden extra root account is a classic backdoor.', benign: 'Very rare (some embedded systems use toor or a renamed admin account).' },
  { id: 'pers.passwd-no-password', category: 'persistence', severity: 'critical', title: 'Account with an empty password', why: 'An empty password field means the account needs no password to log in (where the service accepts it).', benign: 'Passwordless accounts for console-only or kiosk use are set up on purpose.' },
  { id: 'pers.passwd-hash-in-passwd', category: 'persistence', severity: 'medium', title: 'Password field holds a hash instead of "x"', why: 'Modern systems keep hashes in /etc/shadow and put "x" in passwd. A hash in passwd is old-style or was written there by hand to add an account quickly.', benign: 'Embedded and very old systems, and containers built without shadow.' },
  { id: 'pers.passwd-system-shell', category: 'persistence', severity: 'medium', title: 'System account with a login shell', why: 'Service accounts (UID below 1000) should have nologin or false as their shell. A real shell lets someone log in as the account, which is how backdoor access to a service account is made.', benign: 'Some applications need it (database admin accounts), and on older Red Hat systems normal users start at UID 500.' },
  { id: 'pers.passwd-home-writable', category: 'persistence', severity: 'medium', title: 'Account home directory in a temporary or hidden location', why: 'A home under /tmp, /dev/shm or a hidden directory is unusual, and files there (such as .ssh/authorized_keys or shell start-up files) are easy to overlook.', benign: 'Throw-away and service accounts, containers and live systems.' },
  { id: 'pers.passwd-dup-uid', category: 'persistence', severity: 'medium', title: 'Two accounts share one user ID', why: 'Accounts with the same UID have the same rights. A second name for an existing user (for example one that the first admin does not know about) is a way to hide access.', benign: 'Deliberate aliases, such as an administrative alias for a service account.' },
  { id: 'pers.passwd-orphan', category: 'persistence', severity: 'low', title: 'Account missing from passwd or shadow', why: 'Accounts should appear in both files. One that is in shadow only, or in passwd only, can come from a hand-edited file or a half-completed account creation.', benign: 'The two files were collected at different times, or one is a partial copy.' },
  { id: 'pers.shadow-weak-hash', category: 'credential-access', severity: 'low', title: 'Password stored with an old hash scheme', why: 'MD5-crypt ($1$) and traditional DES hashes can be cracked quickly, so a password with such a hash is likely to be recovered if the file leaks.', benign: 'Old accounts that have not changed their password since the system was installed.' },
  { id: 'pers.group-root-gid', category: 'persistence', severity: 'high', title: 'Group with ID 0 other than root, or members in the root group', why: 'Members of GID 0 have group-level root access to files owned by the root group; an extra group with ID 0 duplicates that quietly.', benign: 'Very rare; no standard distribution sets this up.' },
  { id: 'pers.group-privileged', category: 'privilege-escalation', severity: 'low', title: 'Members of an administrative group', why: 'sudo, wheel and admin give administrator rights; docker, lxd, disk, libvirt and shadow give access that is equivalent to root. Anyone added to these groups deserves a second look.', benign: 'Administrators and developers legitimately belong to them.' },
  { id: 'pers.rc-alias-wrap', category: 'credential-access', severity: 'medium', title: 'Alias replaces sudo, su, ssh or another login command', why: 'An alias that wraps sudo, su, ssh or passwd can log the password typed into it or run extra commands first, which is how credentials are harvested from a compromised account.', benign: 'Conveniences such as alias sudo="sudo " (to expand aliases) or alias ssh="ssh -A".' },
  { id: 'pers.rc-prompt-command', category: 'persistence', severity: 'medium', title: 'PROMPT_COMMAND runs commands before every prompt', why: 'Bash runs PROMPT_COMMAND each time the prompt is shown, so it is a quiet way to run code at every command.', benign: 'Terminals and history tools use it (history -a, window titles, direnv, starship). Only unfamiliar content is reported.' },
  { id: 'pers.rc-trap-debug', category: 'persistence', severity: 'medium', title: 'DEBUG trap runs code before every command', why: 'A trap on DEBUG runs for every command typed, which can log or alter them.', benign: 'bash-preexec, liquidprompt and similar prompt frameworks install a DEBUG trap.' },
  { id: 'pers.rc-source-writable', category: 'persistence', severity: 'high', title: 'Start-up file sources a script from a temporary directory', why: 'Anything in /tmp, /var/tmp or /dev/shm can be written by any user, so sourcing a file from there runs whatever someone put in it at every login.', benign: 'A setup script that generates and sources a temporary file in the same run.' },
  { id: 'pers.rc-ld-env', category: 'defense-evasion', severity: 'high', title: 'Start-up file sets LD_PRELOAD or a risky library path', why: 'LD_PRELOAD and LD_AUDIT load a library into every program started from the shell; a library path with a writable directory lets planted libraries win.', benign: 'Debugging and profiling setups (jemalloc, libfaketime, asan) set these on purpose.' },
  { id: 'pers.rc-path-writable', category: 'persistence', severity: 'medium', title: 'PATH includes the current directory or a temporary directory', why: 'An empty or "." element, or a directory under /tmp, lets a file placed there run in place of a normal command.', benign: 'A trailing colon in PATH is an old habit that still appears in many files.' },
  { id: 'pers.rc-writable-exec', category: 'persistence', severity: 'high', title: 'Start-up script runs a program from a temporary or hidden location', why: 'Anything started at login or boot from /tmp, /dev/shm or a hidden directory is where droppers and backdoors live, since they survive with a normal-looking start-up line.', benign: 'Per-user tools unpacked under a dot directory such as ~/.local (those common names are not reported).' },
  { id: 'pers.udev-run', category: 'persistence', severity: 'medium', title: 'udev rule runs a program', why: 'udev runs RUN and PROGRAM commands as root whenever a matching device event happens (for example a USB stick or network card appearing), so a rule can run code on demand without any cron job or service.', benign: 'Distributions and drivers ship many rules that call helpers in /usr/lib/udev; only commands from unusual places, or shell one-liners, are reported.' },
  { id: 'pers.xdg-exec', category: 'persistence', severity: 'high', title: 'Autostart entry runs a program from a temporary or hidden location', why: 'Entries in autostart directories run at every graphical login. One that points into /tmp or a hidden directory is not how an installed application starts.', benign: 'AppImages and per-user tools commonly live under a user\'s home directory (only temporary and hidden-directory paths are reported).' },
  { id: 'pers.xdg-nodisplay', category: 'persistence', severity: 'low', title: 'Autostart entry hidden from the session-settings UI', why: 'NoDisplay=true keeps an entry out of the list of start-up applications, so the user cannot see it there.', benign: 'Many desktop components use NoDisplay for entries they manage themselves.' },
  { id: 'pers.pam-permit', category: 'persistence', severity: 'high', title: 'pam_permit accepts logins in a "sufficient" line', why: 'pam_permit always succeeds. When it is "sufficient" in the auth or account stack, authentication ends with success for everyone, a well-known PAM backdoor.', benign: 'Only a final "required pam_permit.so" at the end of a stack is standard; "sufficient" is not.' },
  { id: 'pers.pam-exec', category: 'credential-access', severity: 'medium', title: 'PAM runs a program during login', why: 'pam_exec runs a command as part of authentication or session setup. With expose_authtok the command receives the typed password, which is how login passwords are harvested.', benign: 'Login notifications, home-directory preparation and audit scripts.' },
  { id: 'pers.pam-module-path', category: 'persistence', severity: 'high', title: 'PAM loads a module from an unusual path', why: 'PAM modules are normally referred to by name and loaded from the system security directory. An absolute path elsewhere loads arbitrary code into every login.', benign: 'Vendor modules installed under /opt.' },
  { id: 'pers.pam-unknown-module', category: 'persistence', severity: 'low', title: 'PAM module not in the built-in list of common modules', why: 'A module you do not recognise is worth checking against the package that owns it: a replaced or added module sees every password.', benign: 'Site-specific and third-party modules (SSSD, Duo, Okta, fingerprint readers) that the short built-in list does not contain.' },
  { id: 'pers.pam-nullok', category: 'persistence', severity: 'low', title: 'pam_unix accepts empty passwords (nullok)', why: 'nullok lets accounts with an empty password log in.', benign: 'Default in several distributions\' common-auth.' },
];

const RULE = Object.fromEntries(PERS_RULES.map((r) => [r.id, r])) as Record<string, ExtraRule>;

/** All rules this tool can report, including those reused from the cron and systemd analyzers. */
export const ALL_PERSIST_RULES: ExtraRule[] = [...PERS_RULES, ...CRON_RULES, ...CRON_ENV_RULES, ...UNIT_RULES];

// ---------------------------------------------------------------------------
// Types

export interface PersistFileIn {
  name: string;
  lines: string[];
  kind: PersistKind;
}

export interface PersistItem {
  id: number;
  file: number;
  fileName: string;
  kind: PersistKind;
  line: number;
  summary: string;
  raw: string;
  findings: CommandFinding[];
  /** Worst finding, or null when the entry is only listed. */
  severity: Severity | null;
}

export interface PersistFileOut {
  name: string;
  kind: PersistKind;
  lines: number;
  activeLines: number;
  items: number;
  flagged: number;
  notes: string[];
}

export interface PersistAnalysis {
  files: PersistFileOut[];
  items: PersistItem[];
  itemOverflow: number;
  bySeverity: Record<Severity, number>;
  coverage: { id: string; label: string; supplied: boolean; files: string[] }[];
  notCovered: string[];
}

export const MAX_ITEMS = 20_000;

// ---------------------------------------------------------------------------
// Classification

const KEY_TYPES = /^(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)$/;
const KEY_TOKEN = /(?:^|\s)(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+[A-Za-z0-9+/=]{20,}/;
const PAM_LINE = /^-?(?:auth|account|password|session)\s+(?:required|requisite|sufficient|optional|include|substack|\[)/;
const SSHD_WORDS = new Set(['port', 'permitrootlogin', 'passwordauthentication', 'pubkeyauthentication', 'authorizedkeysfile', 'usepam', 'subsystem', 'listenaddress', 'match', 'x11forwarding', 'hostkey', 'allowusers', 'loglevel', 'permitemptypasswords', 'challengeresponseauthentication', 'kbdinteractiveauthentication', 'printmotd', 'acceptenv', 'allowtcpforwarding', 'maxauthtries', 'logingracetime']);
const SUDO_LINE = /^(?:Defaults\b|#include|@include|(?:User_Alias|Cmnd_Alias|Host_Alias|Runas_Alias)\b)/;
const SHELL_NAMES = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'fish', 'ash', 'tcsh', 'csh', 'rbash', 'busybox', 'mksh', 'pdksh']);
const TMP = /^(?:\/tmp|\/var\/tmp|\/dev\/shm|\/run\/shm)(?:\/|$)/;

const activeOf = (lines: string[], max = 3000) => {
  const out: string[] = [];
  for (const l of lines) {
    const t = l.trim();
    if (t === '' || t.startsWith('#')) continue;
    out.push(t);
    if (out.length >= max) break;
  }
  return out;
};
const share = (xs: string[], f: (s: string) => boolean) => (xs.length === 0 ? 0 : xs.filter(f).length / xs.length);

function looksLikeCron(t: string): boolean {
  if (/^[A-Za-z_][A-Za-z0-9_]*\s*=/.test(t)) return true;
  const toks = t.split(/\s+/);
  const ok = (s: string) => /^[0-9*/,\-a-zA-Z?#]+$/.test(s);
  if (/^@(?:reboot|hourly|daily|weekly|monthly|yearly|annually|midnight)$/.test(toks[0])) return toks.length >= 2;
  return toks.length >= 6 && toks.slice(0, 5).every(ok);
}

export interface Detected {
  kind: PersistKind;
  reason: string;
}

export function detectKind(name: string, lines: string[], hints: { knownUsers?: Set<string> } = {}): Detected {
  const base = name.replace(/^.*[\\/]/, '').toLowerCase();
  const byName: Record<string, PersistKind> = {
    passwd: 'passwd', 'passwd-': 'passwd', shadow: 'shadow', 'shadow-': 'shadow', group: 'group', sudoers: 'sudoers', sshd_config: 'sshd-config', authorized_keys: 'authorized-keys', authorized_keys2: 'authorized-keys',
    'ld.so.preload': 'ld-preload', 'ld.so.conf': 'ld-conf', 'rc.local': 'rc-script', crontab: 'cron-system',
    '.bashrc': 'shell-rc', '.bash_profile': 'shell-rc', '.bash_login': 'shell-rc', '.bash_logout': 'shell-rc', '.profile': 'shell-rc', '.zshrc': 'shell-rc', '.zprofile': 'shell-rc', '.zshenv': 'shell-rc', '.zlogin': 'shell-rc', 'bash.bashrc': 'shell-rc', profile: 'shell-rc', bashrc: 'shell-rc',
  };
  const n = byName[base];
  if (n) return { kind: n, reason: `file name "${base}"` };
  if (base === 'gshadow' || base === 'gshadow-') return { kind: 'ignore', reason: 'group password file: contents are never shown and this format is not analysed' };
  if (/\.(?:service|timer|socket|path|mount|target)$/.test(base)) return { kind: 'systemd-system', reason: 'file extension' };
  if (base.endsWith('.rules')) return { kind: 'udev', reason: 'file extension .rules' };
  if (base.endsWith('.desktop')) return { kind: 'xdg-autostart', reason: 'file extension .desktop' };

  const act = activeOf(lines);
  if (act.length === 0) return { kind: 'ignore', reason: 'no active lines (empty or comments only)' };
  if (lines.some((l) => /^\s*\[(?:Unit|Service|Timer|Socket|Path|Install|Mount|Automount|Swap)\]\s*$/.test(l))) return { kind: 'systemd-system', reason: 'systemd section headers' };
  if (lines.some((l) => /^\s*\[Desktop Entry\]\s*$/.test(l))) return { kind: 'xdg-autostart', reason: '[Desktop Entry] header' };
  if (share(act, (s) => PAM_LINE.test(s)) >= 0.6) return { kind: 'pam', reason: 'lines look like PAM rules (type, control, module)' };
  if (share(act, (s) => KEY_TOKEN.test(s)) >= 0.6) return { kind: 'authorized-keys', reason: 'lines hold SSH public keys' };
  const colon = act.map((s) => s.split(':'));
  if (share(act, (s) => s.split(':').length === 9) >= 0.6 && colon.filter((c) => c.length === 9 && /^\d*$/.test(c[2])).length / act.length >= 0.6) return { kind: 'shadow', reason: 'nine colon-separated fields per line (shadow format); contents are never shown' };
  if (colon.filter((c) => c.length === 7 && /^\d+$/.test(c[2]) && /^\d+$/.test(c[3])).length / act.length >= 0.6) return { kind: 'passwd', reason: 'seven colon-separated fields with numeric UID and GID' };
  if (colon.filter((c) => c.length === 4 && /^\d+$/.test(c[2])).length / act.length >= 0.6) return { kind: 'group', reason: 'four colon-separated fields with a numeric GID' };
  if (act.some((s) => /^(?:export|alias|source)\s/.test(s) || /^\.\s+\S/.test(s)) && !act.some((s) => /^Defaults\b/.test(s))) return { kind: 'shell-rc', reason: 'shell exports, aliases or source lines' };
  if (share(act, (s) => SUDO_LINE.test(s) || (!/^(?:export|alias|set|local|declare|readonly)\s/.test(s) && /^[%+]?[\w.@:-]+\s+[\w.:*-]+(?:,[\w.:*-]+)*\s*=/.test(s))) >= 0.6) return { kind: 'sudoers', reason: 'lines look like sudoers rules' };
  if (new Set(act.map((s) => s.split(/[\s=]/)[0].toLowerCase()).filter((w) => SSHD_WORDS.has(w))).size >= 2) return { kind: 'sshd-config', reason: 'sshd keywords' };
  if (share(act, looksLikeCron) >= 0.6 && act.some((s) => !/^[A-Za-z_][A-Za-z0-9_]*\s*=/.test(s))) {
    const first = act.find((s) => !/^[A-Za-z_][A-Za-z0-9_]*\s*=/.test(s)) ?? '';
    const m = /^(?:@\S+|\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+(\S+)\s+(\S+)/.exec(first);
    if (m && ((hints.knownUsers && hints.knownUsers.has(m[1])) || m[1] === 'root')) return { kind: 'cron-system', reason: `cron lines; "${m[1]}" after the schedule is an account name (system format)` };
    return { kind: 'cron-user', reason: 'cron lines with no user column (user crontab); change this if the file is /etc/crontab or in cron.d' };
  }
  if (act.every((s) => /^include\s+\S+$/.test(s) || (/^\//.test(s) && !/\.so(?:\.|\s|$)/.test(s)))) return { kind: 'ld-conf', reason: 'absolute directories and include lines' };
  if (act.every((s) => /^\/\S*\.so(?:\.\S*)?(?:\s+\/\S*\.so(?:\.\S*)?)*$/.test(s))) return { kind: 'ld-preload', reason: 'lines are shared-library paths' };
  if (act.some((s) => /(?:ACTION|SUBSYSTEM|KERNEL)\s*==/.test(s)) && act.some((s) => /\b(?:RUN|PROGRAM)\b/.test(s))) return { kind: 'udev', reason: 'udev match keys with RUN or PROGRAM' };
  if (lines.some((l) => /^#!\s*\/\S*\/(?:ba|da|z)?sh\b/.test(l)) && /(?:^|\/)(?:rc\.local|rc\.sysinit|boot\.local|after\.local)$/.test(name)) return { kind: 'rc-script', reason: 'boot script name' };
  if (act.some((s) => /^(?:export|alias|source)\s/.test(s) || /^\.\s+\S/.test(s) || /^[A-Za-z_]\w*=/.test(s))) return { kind: 'shell-rc', reason: 'shell assignments, aliases or source lines' };
  return { kind: 'ignore', reason: 'format not recognised; choose a type if you know what the file is' };
}

// ---------------------------------------------------------------------------
// Helpers shared by the analyzers

class Collector {
  items: PersistItem[] = [];
  overflow = 0;
  constructor(public file: number, public fileName: string, public kind: PersistKind) {}
}

const worst = (fs: CommandFinding[]): Severity | null => (fs.length === 0 ? null : fs.reduce((w, f) => (severityRank(f.severity) > severityRank(w) ? f.severity : w), fs[0].severity));

function F(id: string, match: string, severity?: Severity): CommandFinding {
  const f = makeFinding(RULE[id], match);
  return severity ? { ...f, severity } : f;
}

const strip = (s: string) => s.replace(/^["']+|["']+$/g, '');
const isTmp = (p: string) => TMP.test(p);
const unusualLocation = (p: string) => (p.startsWith('/') ? isTmp(p) || hiddenComponent(p) !== null : false);
const clip = (s: string, n = 160) => (s.length > n ? `${s.slice(0, n)}...` : s);

/** Joins backslash-continued lines. Returns [firstLineNumber, text] pairs. */
function joinContinued(lines: string[], maxJoin = 50): [number, string][] {
  const out: [number, string][] = [];
  for (let i = 0; i < lines.length; i++) {
    let text = lines[i];
    const start = i + 1;
    let k = 0;
    while (/\\\s*$/.test(text) && i + 1 < lines.length && k < maxJoin) {
      text = `${text.replace(/\\\s*$/, ' ')}${lines[++i].trim()}`;
      k++;
    }
    out.push([start, text]);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Per-format analyzers. Each pushes items through add().

type Add = (line: number, summary: string, raw: string, findings: CommandFinding[]) => void;

function analyzeCronFile(lines: string[], mode: 'user' | 'system', add: Add, notes: string[]) {
  const parse = parseCron(lines, mode);
  const an = analyzeCron(parse);
  for (const e of parse.env) {
    const f = an.findings.get(e.line);
    if (f && f.length > 0) add(e.line, `Environment: ${e.name}=${clip(e.value, 100)}`, `${e.name}=${e.value}`, f);
  }
  for (const j of parse.jobs) {
    add(j.line, `${j.description}${j.user ? ` as ${j.user}` : ''}: ${clip(j.command, 120)}`, j.raw, an.findings.get(j.line) ?? []);
  }
  if (parse.invalid.length > 0) notes.push(`${parse.invalid.length} lines were not valid cron lines. If this is a ${mode === 'user' ? 'system crontab' : 'user crontab'}, change the type.`);
}

function analyzeSystemdFile(lines: string[], scope: 'system' | 'user', add: Add, notes: string[]) {
  const parse = parseUnit(lines);
  const an = analyzeUnit(parse, scope);
  const s = an.summary;
  const seen = new Set<string>();
  const findings: CommandFinding[] = [];
  let firstLine = Number.POSITIVE_INFINITY;
  for (const [line, fs] of an.findings) {
    for (const f of fs) {
      const k = `${f.rule}|${f.match}`;
      if (seen.has(k)) continue;
      seen.add(k);
      findings.push(f);
      firstLine = Math.min(firstLine, line);
    }
  }
  const trig = [...s.timer.calendar.map((c) => `OnCalendar=${c}`), ...s.timer.afterBoot, ...s.timer.interval, ...s.listen];
  const execs = parse.execs.filter((e) => e.key === 'ExecStart');
  const summary = `${parse.kind} unit; runs as ${s.runsAs}${s.wantedBy.length ? `; wanted by ${s.wantedBy.join(', ')}` : '; not enabled by anything in this file'}${trig.length ? `; ${trig.slice(0, 3).join(', ')}` : ''}${s.restart && s.restart !== 'no' ? `; Restart=${s.restart}` : ''}${execs[0] ? `; ExecStart ${clip(execs[0].command, 100)}` : ''}`;
  add(Number.isFinite(firstLine) ? firstLine : execs[0]?.line ?? 1, summary, execs.map((e) => `${e.key}=${e.prefix}${e.command}`).join('\n'), findings);
  if (parse.invalid.length > 0) notes.push(`${parse.invalid.length} lines were not understood as unit-file lines.`);
}

const RC_BENIGN_PROMPT = [/^history\s+-[acnrw]\b/, /^\$\{?PROMPT_COMMAND\}?$/, /^__\w+$/, /^(?:printf|echo)\b.*(?:\\033|\\e|\\007|\\a)/];

function pathElementsRisky(v: string): boolean {
  const parts = strip(v).split(':');
  return parts.some((p, i) => p === '.' || (p === '' && parts.length > 1 && i !== 0) || (p === '' && parts.length === 1) || isTmp(p));
}

function analyzeShellFile(lines: string[], add: Add, notes: string[], kind: 'shell-rc' | 'rc-script'): number {
  let active = 0;
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim();
    if (t === '' || t.startsWith('#')) continue;
    active++;
    const findings: CommandFinding[] = [...analyzeCommand(t, 'shell')];
    let m: RegExpExecArray | null;
    if ((m = /^alias\s+(sudo|su|ssh|scp|sftp|passwd|login|doas)\s*=/.exec(t))) findings.push(F('pers.rc-alias-wrap', `alias ${m[1]}`));
    if ((m = /^(?:export\s+)?PROMPT_COMMAND\+?=(.*)$/.exec(t))) {
      const segs = strip(m[1].trim()).split(';').map((x) => x.trim()).filter(Boolean);
      const odd = segs.filter((sg) => !RC_BENIGN_PROMPT.some((re) => re.test(sg)));
      if (odd.length > 0) findings.push(F('pers.rc-prompt-command', clip(t)));
    }
    if (/^trap\s/.test(t)) {
      const toks = t.split(/\s+/);
      if (toks[toks.length - 1] === 'DEBUG' && toks.length >= 3 && toks[1] !== '-' && toks[1] !== "''" && toks[1] !== '""') findings.push(F('pers.rc-trap-debug', clip(t)));
    }
    if ((m = /^(?:source|\.)\s+(\S+)/.exec(t)) && isTmp(strip(m[1]))) findings.push(F('pers.rc-source-writable', clip(t)));
    if (/^(?:export\s+)?(?:LD_PRELOAD|LD_AUDIT)\s*=\s*\S/.test(t)) findings.push(F('pers.rc-ld-env', clip(t)));
    else if ((m = /^(?:export\s+)?LD_LIBRARY_PATH\s*=(.*)$/.exec(t)) && m[1].trim() !== '' && pathElementsRisky(m[1])) findings.push(F('pers.rc-ld-env', clip(t)));
    if ((m = /^(?:export\s+)?PATH=(.*)$/.exec(t)) && pathElementsRisky(m[1])) findings.push(F('pers.rc-path-writable', clip(t)));
    const lead = leadingWord(t);
    for (const p of execPaths(t, lead)) {
      if (p.includes('/') && unusualLocation(p)) {
        findings.push(F('pers.rc-writable-exec', clip(p)));
        break;
      }
    }
    if (findings.length > 0) add(i + 1, clip(t, 140), t, findings);
  }
  if (active === 0) notes.push('No active lines (empty or comments only).');
  else notes.push(`${active} active lines were read; only lines with a finding are listed as entries. Each line is judged on its own, so multi-line functions and here-documents are not followed.`);
  void kind;
  return active;
}

function analyzeLdPreload(lines: string[], add: Add) {
  lines.forEach((l, i) => {
    const t = l.replace(/#.*$/, '').trim();
    if (!t) return;
    for (const lib of t.split(/[\s:]+/).filter(Boolean)) {
      const sev: Severity = lib.startsWith('/') ? (isTmp(lib) || hiddenComponent(lib) !== null ? 'critical' : 'high') : 'medium';
      add(i + 1, `Preloads ${lib} into every program`, t, [F('pers.ld-preload', lib, sev)]);
    }
  });
}

function analyzeLdConf(lines: string[], add: Add) {
  lines.forEach((l, i) => {
    const t = l.replace(/#.*$/, '').trim();
    if (!t || /^include\s/.test(t)) return;
    const risky = isTmp(t) || /^\/home\//.test(t) || hiddenComponent(`${t}/`) !== null;
    add(i + 1, `Library directory ${t}`, t, risky ? [F('pers.ld-conf-path', t)] : []);
  });
}

interface Account { name: string; pw: string; uid: number; gid: number; home: string; shell: string; line: number }

function analyzePasswd(lines: string[], add: Add, notes: string[], accounts: Account[]) {
  let bad = 0;
  const byUid = new Map<number, Account[]>();
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim();
    if (!t || t.startsWith('#')) continue;
    const f = t.split(':');
    if (f.length !== 7 || !/^\d+$/.test(f[2]) || !/^\d+$/.test(f[3])) {
      bad++;
      continue;
    }
    const a: Account = { name: f[0], pw: f[1], uid: Number(f[2]), gid: Number(f[3]), home: f[5], shell: f[6], line: i + 1 };
    accounts.push(a);
    const l = byUid.get(a.uid);
    if (l) l.push(a);
    else byUid.set(a.uid, [a]);
  }
  for (const a of accounts) {
    const fs: CommandFinding[] = [];
    const shellBase = a.shell.replace(/^.*\//, '');
    const login = SHELL_NAMES.has(shellBase);
    if (a.uid === 0 && a.name !== 'root') fs.push(F('pers.passwd-uid0', `${a.name} has UID 0`));
    if (a.pw === '') fs.push(F('pers.passwd-no-password', `${a.name}: empty password field`));
    else if (!['x', '*', '!', '!!'].includes(a.pw)) fs.push(F('pers.passwd-hash-in-passwd', `${a.name}: password field is not "x"`));
    if (a.uid > 0 && a.uid < 1000 && login) fs.push(F('pers.passwd-system-shell', `${a.name} (UID ${a.uid}) has shell ${a.shell}`));
    if (isTmp(a.home) || (a.home.startsWith('/') && hiddenComponent(a.home) !== null)) fs.push(F('pers.passwd-home-writable', `${a.name}: home ${a.home}`, login ? 'high' : 'medium'));
    const dup = byUid.get(a.uid) ?? [];
    if (a.uid !== 0 && dup.length > 1) fs.push(F('pers.passwd-dup-uid', `${a.name} shares UID ${a.uid} with ${dup.filter((x) => x !== a).map((x) => x.name).join(', ')}`));
    if (fs.length > 0 || login) add(a.line, `${a.name}: UID ${a.uid}, GID ${a.gid}, home ${a.home}, shell ${a.shell}`, `${a.name}:${a.pw === '' || a.pw === 'x' || a.pw === '*' || a.pw === '!' ? a.pw : '<hash not shown>'}:${a.uid}:${a.gid}::${a.home}:${a.shell}`, fs);
  }
  notes.push(`${accounts.length} accounts read; accounts with a login shell and accounts with a finding are listed as entries.`);
  if (bad > 0) notes.push(`${bad} lines were not in the seven-field passwd format.`);
}

interface ShadowEntry { name: string; kind: 'empty' | 'locked' | 'hash'; weak: boolean; line: number }

function analyzeShadow(lines: string[], add: Add, notes: string[], out: ShadowEntry[]) {
  let bad = 0;
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim();
    if (!t || t.startsWith('#')) continue;
    const f = t.split(':');
    if (f.length !== 9) {
      bad++;
      continue;
    }
    const h = f[1];
    const locked = h.startsWith('!') || h.startsWith('*');
    const kind = h === '' ? 'empty' : locked ? 'locked' : 'hash';
    const weak = !locked && h !== '' && (h.startsWith('$1$') || (!h.startsWith('$') && h.length === 13));
    out.push({ name: f[0], kind, weak, line: i + 1 });
    const fs: CommandFinding[] = [];
    if (kind === 'empty') fs.push(F('pers.passwd-no-password', `${f[0]}: empty password field in shadow`));
    if (weak) fs.push(F('pers.shadow-weak-hash', `${f[0]}: ${h.startsWith('$1$') ? 'MD5-crypt' : 'traditional DES'} hash`));
    if (fs.length > 0) add(i + 1, `${f[0]}: ${kind === 'empty' ? 'no password' : 'old hash scheme'}`, '[not shown]', fs);
  }
  const c = (k: ShadowEntry['kind']) => out.filter((x) => x.kind === k).length;
  notes.push(`${out.length} accounts: ${c('hash')} with a password hash, ${c('locked')} locked or disabled, ${c('empty')} with an empty password. Hashes are never displayed or exported.`);
  if (bad > 0) notes.push(`${bad} lines were not in the nine-field shadow format (not echoed).`);
}

const PRIV_GROUPS: Record<string, Severity> = { sudo: 'info', wheel: 'info', admin: 'info', adm: 'info', docker: 'low', lxd: 'low', lxc: 'low', disk: 'low', shadow: 'low', libvirt: 'low', root: 'low' };

function analyzeGroup(lines: string[], add: Add, notes: string[]) {
  let bad = 0;
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim();
    if (!t || t.startsWith('#')) continue;
    const f = t.split(':');
    if (f.length !== 4 || !/^\d+$/.test(f[2])) {
      bad++;
      continue;
    }
    const members = f[3].split(',').map((x) => x.trim()).filter(Boolean);
    const fs: CommandFinding[] = [];
    if (f[2] === '0' && f[0] !== 'root') fs.push(F('pers.group-root-gid', `group ${f[0]} has GID 0`, 'high'));
    if (f[0] === 'root' && members.length > 0) fs.push(F('pers.group-root-gid', `members of the root group: ${members.join(', ')}`, 'medium'));
    const sev = PRIV_GROUPS[f[0]];
    if (sev && members.length > 0 && f[0] !== 'root') fs.push(F('pers.group-privileged', `${f[0]}: ${members.join(', ')}`, sev));
    if (fs.length > 0) add(i + 1, `${f[0]} (GID ${f[2]}): ${members.join(', ') || 'no listed members'}`, t, fs);
  }
  if (bad > 0) notes.push(`${bad} lines were not in the four-field group format.`);
}

interface KeyRec { fp: string; itemIndex: number }

/** Splits a line into tokens, keeping quoted strings (with backslash escapes) together. */
function tokenizeQuoted(s: string): string[] {
  const out: string[] = [];
  let cur = '';
  let q = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '\\' && q && i + 1 < s.length) {
      cur += c + s[++i];
    } else if (c === '"') {
      q = !q;
      cur += c;
    } else if (!q && (c === ' ' || c === '\t')) {
      if (cur) out.push(cur);
      cur = '';
    } else cur += c;
  }
  if (cur) out.push(cur);
  return out;
}

function splitOptions(s: string): string[] {
  const out: string[] = [];
  let cur = '';
  let q = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '\\' && q && i + 1 < s.length) cur += c + s[++i];
    else if (c === '"') {
      q = !q;
      cur += c;
    } else if (c === ',' && !q) {
      out.push(cur);
      cur = '';
    } else cur += c;
  }
  if (cur) out.push(cur);
  return out;
}

function rsaBits(blob: Uint8Array): number | null {
  const dv = new DataView(blob.buffer, blob.byteOffset, blob.byteLength);
  let o = 0;
  const read = (): Uint8Array | null => {
    if (o + 4 > blob.length) return null;
    const n = dv.getUint32(o);
    o += 4;
    if (n > blob.length - o) return null;
    const v = blob.subarray(o, o + n);
    o += n;
    return v;
  };
  if (!read()) return null; // type
  if (!read()) return null; // e
  const n = read();
  if (!n) return null;
  let i = 0;
  while (i < n.length && n[i] === 0) i++;
  if (i >= n.length) return 0;
  return (n.length - i) * 8 - (Math.clz32(n[i]) - 24);
}

function analyzeAuthorizedKeys(lines: string[], add: Add, notes: string[], keys: KeyRec[], itemBase: () => number) {
  let bad = 0;
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim();
    if (!t || t.startsWith('#')) continue;
    const toks = tokenizeQuoted(t);
    const ti = toks.findIndex((x) => KEY_TYPES.test(x));
    if (ti < 0 || ti > 1 || toks.length < ti + 2) {
      bad++;
      continue;
    }
    const type = toks[ti];
    const options = ti === 1 ? toks[0] : '';
    const comment = toks.slice(ti + 2).join(' ');
    const blob = base64Decode(toks[ti + 1]);
    const fs: CommandFinding[] = [];
    let fp = '';
    let detail = '';
    if (!blob) fs.push(F('pers.key-malformed', `${type}: the key data is not valid base64`));
    else {
      const dv = new DataView(blob.buffer, blob.byteOffset, blob.byteLength);
      let embedded = '';
      if (blob.length >= 4) {
        const n = dv.getUint32(0);
        if (n <= blob.length - 4) embedded = String.fromCharCode(...blob.subarray(4, 4 + n));
      }
      if (embedded !== type) fs.push(F('pers.key-malformed', `declared ${type}, key data says ${embedded === '' ? 'nothing readable' : embedded}`));
      fp = `SHA256:${base64NoPad(sha256(blob))}`;
      if (type === 'ssh-dss') fs.push(F('pers.key-weak', 'ssh-dss (DSA)'));
      if (type === 'ssh-rsa') {
        const bits = rsaBits(blob);
        if (bits !== null) {
          detail = `${bits} bit `;
          if (bits < 2048) fs.push(F('pers.key-weak', `RSA ${bits} bit`));
        }
      }
    }
    if (options) {
      for (const opt of splitOptions(options)) {
        const eq = opt.indexOf('=');
        const key = (eq < 0 ? opt : opt.slice(0, eq)).toLowerCase();
        const val = eq < 0 ? '' : strip(opt.slice(eq + 1).replace(/\\"/g, '"'));
        if (key === 'command') {
          const cf = analyzeCommand(val, 'shell').filter((f) => f.severity !== 'info');
          const lead = leadingWord(val);
          const loc = execPaths(val, lead).find((p) => p.includes('/') && unusualLocation(p));
          if (cf.length > 0 || loc) {
            fs.push(F('pers.key-forced-command', clip(val)));
            fs.push(...cf);
          }
        }
        if (key === 'environment') fs.push(F('pers.key-env-option', clip(opt)));
      }
    }
    const summary = `${type} ${detail}${fp}${comment ? ` "${clip(comment, 60)}"` : ''}${options ? `; options: ${clip(options, 100)}` : ''}`;
    const idx = itemBase();
    add(i + 1, summary, clip(t.replace(toks[ti + 1] ?? '', `${(toks[ti + 1] ?? '').slice(0, 16)}…`), 400), fs);
    if (fp) keys.push({ fp, itemIndex: idx });
  }
  if (bad > 0) notes.push(`${bad} lines were not a recognisable key line.`);
}

const SSHD_FIRST_WINS = new Set(['permitrootlogin', 'passwordauthentication', 'permitemptypasswords', 'permituserenvironment', 'hostbasedauthentication', 'authorizedkeysfile', 'authorizedkeyscommand', 'authorizedkeyscommanduser', 'pubkeyauthentication', 'gatewayports', 'forcecommand']);
const SSHD_SFTP_OK = new Set(['internal-sftp', '/usr/lib/openssh/sftp-server', '/usr/lib/ssh/sftp-server', '/usr/libexec/openssh/sftp-server', '/usr/libexec/sftp-server', '/usr/lib/sftp-server', '/usr/lib64/ssh/sftp-server']);
const AUTHKEYS_DEFAULT = new Set(['.ssh/authorized_keys', '.ssh/authorized_keys2', '%h/.ssh/authorized_keys', '%h/.ssh/authorized_keys2', '~/.ssh/authorized_keys', '~/.ssh/authorized_keys2', 'none']);

function analyzeSshd(lines: string[], add: Add, notes: string[]) {
  let inMatch: string | null = null;
  const seen = new Set<string>();
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim();
    if (!t || t.startsWith('#')) continue;
    const m = /^(\S+?)(?:\s*=\s*|\s+)(.*)$/.exec(t);
    if (!m) continue;
    const kw = m[1].toLowerCase();
    const val = m[2].trim();
    if (kw === 'match') {
      inMatch = val;
      continue;
    }
    // Only single-valued keywords use "first value wins"; Subsystem is first-wins per subsystem name, and keywords like Port or AllowUsers accumulate.
    const singleKey = kw === 'subsystem' ? `subsystem:${val.split(/\s+/)[0]}` : SSHD_FIRST_WINS.has(kw) ? kw : null;
    const dup = inMatch === null && singleKey !== null && seen.has(singleKey);
    if (inMatch === null && singleKey !== null) seen.add(singleKey);
    const where = `${inMatch ? ` (inside Match ${clip(inMatch, 60)})` : ''}${dup ? ' (repeated: sshd uses the first value)' : ''}`;
    const fs: CommandFinding[] = [];
    const yes = /^(?:yes|true|on)$/i.test(strip(val));
    if (kw === 'permitrootlogin' && yes) fs.push(F('pers.sshd-root-login', t));
    else if (kw === 'permitemptypasswords' && yes) fs.push(F('pers.sshd-empty-passwords', t));
    else if (kw === 'permituserenvironment' && strip(val).toLowerCase() !== 'no') fs.push(F('pers.sshd-user-env', t));
    else if (kw === 'hostbasedauthentication' && yes) fs.push(F('pers.sshd-hostbased', t));
    else if (kw === 'authorizedkeysfile') {
      const odd = val.split(/\s+/).map(strip).filter((x) => !AUTHKEYS_DEFAULT.has(x));
      if (odd.length > 0) fs.push(F('pers.sshd-authkeys-path', t, odd.some((x) => isTmp(x) || (x.startsWith('/') && hiddenComponent(x) !== null)) ? 'high' : 'medium'));
    } else if (kw === 'authorizedkeyscommand' && strip(val).toLowerCase() !== 'none') fs.push(F('pers.sshd-authkeys-command', t, unusualLocation(strip(val).split(/\s+/)[0]) ? 'high' : 'medium'));
    else if (kw === 'subsystem') {
      const [name, ...rest] = val.split(/\s+/);
      const prog = strip(rest[0] ?? '');
      if (name !== 'sftp') fs.push(F('pers.sshd-subsystem', t));
      else if (!SSHD_SFTP_OK.has(prog)) fs.push(F('pers.sshd-subsystem', t, unusualLocation(prog) ? 'high' : 'medium'));
    }
    const interesting = ['permitrootlogin', 'passwordauthentication', 'permitemptypasswords', 'permituserenvironment', 'hostbasedauthentication', 'authorizedkeysfile', 'authorizedkeyscommand', 'authorizedkeyscommanduser', 'subsystem', 'forcecommand', 'allowusers', 'allowgroups', 'denyusers', 'port', 'listenaddress', 'gatewayports', 'pubkeyauthentication'].includes(kw);
    if (interesting || fs.length > 0) add(i + 1, `${m[1]} ${clip(val, 120)}${where}`, t, fs);
  }
  notes.push('Only security-relevant keywords are listed. For most keywords sshd uses the first value it reads (outside Match blocks), and an Include may add more; the tool does not follow Include lines.');
}

const SUDO_ESCAPE = new Set(['vi', 'vim', 'view', 'nano', 'less', 'more', 'man', 'ed', 'emacs', 'find', 'awk', 'gawk', 'nawk', 'sed', 'perl', 'python', 'python2', 'python3', 'ruby', 'php', 'node', 'lua', 'bash', 'sh', 'dash', 'zsh', 'ksh', 'csh', 'tcsh', 'env', 'tar', 'zip', 'unzip', 'rsync', 'scp', 'ssh', 'nmap', 'ftp', 'git', 'docker', 'cp', 'mv', 'tee', 'dd', 'systemctl', 'mount', 'script', 'strace', 'gdb', 'tclsh', 'wish', 'busybox', 'chmod', 'chown', 'ionice', 'nice', 'time', 'timeout', 'watch', 'xargs', 'screen', 'tmux', 'socat', 'nc', 'ncat', 'curl', 'wget', 'make', 'pip', 'pip3', 'apt', 'apt-get', 'dpkg', 'journalctl', 'taskset', 'setarch', 'flock', 'su', 'pkexec']);

function analyzeSudoers(rows: [number, string][], add: Add, notes: string[]) {
  let includes = 0;
  for (const [line, raw] of rows) {
    const t = raw.trim();
    if (!t) continue;
    if (/^[#@]includedir?\b|^[#@]include\b/.test(t)) {
      includes++;
      continue;
    }
    if (t.startsWith('#')) continue;
    const fs: CommandFinding[] = [];
    if (/^Defaults\b/.test(t)) {
      const rest = t.replace(/^Defaults[:!@>]?\S*\s*/, '');
      if (/(?:^|[\s,])!authenticate\b/.test(rest)) fs.push(F('pers.sudo-no-auth', clip(t)));
      if (/env_keep\s*\+?=.*\bLD_(?:PRELOAD|LIBRARY_PATH|AUDIT)\b/.test(rest) || /(?:^|[\s,])!env_reset\b/.test(rest) || /(?:^|[\s,])setenv\b/.test(rest)) fs.push(F('pers.sudo-env', clip(t), /LD_/.test(rest) ? 'high' : 'medium'));
      if (fs.length > 0) add(line, clip(t, 140), t, fs);
      continue;
    }
    if (/^(?:User_Alias|Cmnd_Alias|Host_Alias|Runas_Alias)\b/.test(t)) continue;
    const eq = t.indexOf('=');
    if (eq < 1) continue;
    const left = t.slice(0, eq).trim();
    const sp = left.search(/\s+\S+$/);
    if (sp < 0) continue;
    const users = left.slice(0, sp).trim();
    const hosts = left.slice(sp).trim();
    let right = t.slice(eq + 1).trim();
    right = right.replace(/^\([^)]*\)\s*/, '');
    let nopasswd = false;
    for (;;) {
      const tag = /^([A-Z_]+)\s*:\s*/.exec(right);
      if (!tag) break;
      if (tag[1] === 'NOPASSWD') nopasswd = true;
      right = right.slice(tag[0].length);
    }
    const cmds = right.split(',').map((c) => c.trim()).filter(Boolean);
    const all = cmds.some((c) => c === 'ALL');
    const userList = users.split(',').map((u) => u.trim());
    const everyone = userList.includes('ALL');
    if (nopasswd && all) fs.push(F('pers.sudo-nopasswd-all', clip(t)));
    else if (nopasswd) {
      const esc = cmds.map((c) => c.split(/\s+/)[0].replace(/^.*\//, '')).find((b) => SUDO_ESCAPE.has(b));
      if (esc) fs.push(F('pers.sudo-nopasswd-escape', `${esc}: ${clip(t)}`));
    }
    if (everyone) fs.push(F('pers.sudo-all-everyone', clip(t)));
    if (all && !nopasswd && !everyone) {
      const plain = userList.filter((u) => u !== 'root' && !/^%(?:sudo|wheel|admin)$/.test(u));
      if (plain.length > 0) fs.push(F('pers.sudo-unrestricted-user', plain.join(', ')));
    }
    add(line, `${users} on ${hosts}: ${nopasswd ? 'without a password, ' : ''}${clip(cmds.join(', '), 120)}`, t, fs);
  }
  if (includes > 0) notes.push(`${includes} include or includedir lines were not followed; supply the files they point to (for example /etc/sudoers.d/*) separately.`);
}

function analyzeUdev(rows: [number, string][], add: Add) {
  for (const [line, raw] of rows) {
    const t = raw.trim();
    if (!t || t.startsWith('#')) continue;
    const re = /(?:RUN(?:\{[a-z]+\})?\s*[+:]?=|PROGRAM\s*=)\s*"([^"]*)"/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(t))) {
      const cmd = m[1].trim();
      if (!cmd || /^RUN\{builtin\}/.test(m[0])) continue;
      const fs: CommandFinding[] = [...analyzeCommand(cmd, 'shell').filter((f) => f.severity !== 'info')];
      const lead = leadingWord(cmd);
      const word = strip(lead.word);
      const loc = execPaths(cmd, lead).find((p) => p.includes('/') && unusualLocation(p));
      const std = /^\/(?:usr\/)?(?:s?bin|lib\/udev|libexec)\/|^\/usr\/lib\/udev\/|^\/lib\/systemd\/|^\/usr\/lib\/systemd\//.test(word);
      if (loc) fs.push(F('pers.udev-run', clip(cmd), 'high'));
      else if (/^(?:ba|da|z)?sh$/.test(word.replace(/^.*\//, '')) && /\s-c\s/.test(cmd)) fs.push(F('pers.udev-run', clip(cmd), 'medium'));
      else if (!std && word.startsWith('/')) fs.push(F('pers.udev-run', clip(cmd), 'low'));
      add(line, `Runs ${clip(cmd, 120)}`, clip(t, 300), fs);
    }
  }
}

function analyzeXdg(lines: string[], add: Add) {
  const kv = new Map<string, string>();
  const execLines: [number, string][] = [];
  let inEntry = false;
  lines.forEach((l, i) => {
    const t = l.trim();
    if (/^\[.*\]$/.test(t)) {
      inEntry = t === '[Desktop Entry]';
      return;
    }
    if (!inEntry || t.startsWith('#')) return;
    const eq = t.indexOf('=');
    if (eq < 1) return;
    const k = t.slice(0, eq).trim();
    const v = t.slice(eq + 1).trim();
    if (k === 'Exec') execLines.push([i + 1, v]);
    else if (!kv.has(k)) kv.set(k, v);
  });
  const hidden = /^true$/i.test(kv.get('Hidden') ?? '') || /^false$/i.test(kv.get('X-GNOME-Autostart-enabled') ?? '');
  for (const [line, exec] of execLines) {
    const cmd = exec.replace(/%[a-zA-Z]/g, '').trim();
    const fs: CommandFinding[] = [...analyzeCommand(cmd, 'shell').filter((f) => f.severity !== 'info')];
    const lead = leadingWord(cmd);
    const loc = execPaths(cmd, lead).find((p) => p.includes('/') && unusualLocation(p));
    if (loc) fs.push(F('pers.xdg-exec', clip(loc)));
    if (/^true$/i.test(kv.get('NoDisplay') ?? '') && !hidden) fs.push(F('pers.xdg-nodisplay', 'NoDisplay=true'));
    add(line, `${kv.get('Name') ?? 'Unnamed entry'}${hidden ? ' (disabled by Hidden or X-GNOME-Autostart-enabled=false)' : ''}: ${clip(cmd, 120)}`, `Exec=${exec}`, hidden ? [] : fs);
  }
}

const PAM_KNOWN = new Set(['pam_unix', 'pam_deny', 'pam_permit', 'pam_env', 'pam_limits', 'pam_systemd', 'pam_securetty', 'pam_nologin', 'pam_motd', 'pam_mail', 'pam_loginuid', 'pam_keyinit', 'pam_selinux', 'pam_umask', 'pam_faildelay', 'pam_lastlog', 'pam_cap', 'pam_pwquality', 'pam_cracklib', 'pam_faillock', 'pam_tally2', 'pam_tally', 'pam_sss', 'pam_ldap', 'pam_krb5', 'pam_gnome_keyring', 'pam_kwallet5', 'pam_ecryptfs', 'pam_xauth', 'pam_access', 'pam_time', 'pam_wheel', 'pam_succeed_if', 'pam_rootok', 'pam_shells', 'pam_listfile', 'pam_echo', 'pam_exec', 'pam_google_authenticator', 'pam_oath', 'pam_u2f', 'pam_fprintd', 'pam_ssh', 'pam_namespace', 'pam_mkhomedir', 'pam_filter', 'pam_warn', 'pam_localuser', 'pam_userdb', 'pam_timestamp', 'pam_pwhistory', 'pam_usertype', 'pam_ck_connector', 'pam_console', 'pam_deny', 'pam_group', 'pam_issue', 'pam_rhosts', 'pam_sepermit', 'pam_stress', 'pam_substack', 'pam_unix_auth', 'pam_unix_acct', 'pam_unix_passwd', 'pam_unix_session', 'pam_winbind', 'pam_afs_session']);

function pamTokens(s: string): string[] {
  const out: string[] = [];
  let i = 0;
  while (i < s.length) {
    while (i < s.length && (s[i] === ' ' || s[i] === '\t')) i++;
    if (i >= s.length) break;
    let j = i;
    if (s[i] === '[') {
      j = s.indexOf(']', i);
      j = j < 0 ? s.length : j + 1;
    } else {
      while (j < s.length && s[j] !== ' ' && s[j] !== '\t') j++;
    }
    out.push(s.slice(i, j));
    i = j;
  }
  return out;
}

function analyzePam(lines: string[], add: Add, notes: string[]) {
  let active = 0;
  for (let i = 0; i < lines.length; i++) {
    let t = lines[i].trim();
    if (!t || t.startsWith('#') || t.startsWith('@')) continue;
    if (t.startsWith('-')) t = t.slice(1);
    const tk = pamTokens(t);
    if (tk.length < 3) continue;
    active++;
    const [type, control, mod, ...args] = tk;
    if (control === 'include' || control === 'substack') continue;
    const modBase = mod.replace(/^.*\//, '').replace(/\.so$/, '');
    const fs: CommandFinding[] = [];
    if (modBase === 'pam_permit' && (control === 'sufficient' || /success=(?:done|ok|\d+)/.test(control) && /\bsufficient\b/.test(control)) && (type === 'auth' || type === 'account')) fs.push(F('pers.pam-permit', clip(t)));
    if (mod.includes('/') && !/^\/(?:lib|lib64|usr\/lib|usr\/lib64|usr\/libexec)\/(?:[\w-]+\/)*security\//.test(mod)) fs.push(F('pers.pam-module-path', clip(mod)));
    if (modBase === 'pam_exec') {
      const expose = args.includes('expose_authtok');
      const cmd = args.filter((a) => !a.startsWith('quiet') && !/^(?:debug|seteuid|stdout|log=|type=|expose_authtok)/.test(a)).join(' ');
      fs.push(F('pers.pam-exec', clip(t), expose ? 'high' : 'medium'));
      if (cmd) fs.push(...analyzeCommand(cmd, 'shell').filter((f) => f.severity !== 'info'));
    }
    if (!mod.includes('/') && !PAM_KNOWN.has(modBase)) fs.push(F('pers.pam-unknown-module', mod));
    if (modBase === 'pam_unix' && args.some((a) => a === 'nullok' || a === 'nullok_secure')) fs.push(F('pers.pam-nullok', clip(t)));
    if (fs.length > 0) add(i + 1, `${type} ${control} ${mod}${args.length ? ` ${clip(args.join(' '), 80)}` : ''}`, t, fs);
  }
  notes.push(`${active} PAM rules were read; only rules with a finding are listed as entries.`);
}

// ---------------------------------------------------------------------------
// Entry point

export function analyzePersistence(inputs: PersistFileIn[]): PersistAnalysis {
  const items: PersistItem[] = [];
  let overflow = 0;
  const files: PersistFileOut[] = [];
  const accounts: Account[] = [];
  const shadow: ShadowEntry[] = [];
  const keys: (KeyRec & { file: number })[] = [];
  let passwdFile = -1;
  let shadowFile = -1;

  inputs.forEach((f, fi) => {
    const out: PersistFileOut = { name: f.name, kind: f.kind, lines: f.lines.length, activeLines: activeOf(f.lines, Number.MAX_SAFE_INTEGER).length, items: 0, flagged: 0, notes: [] };
    files.push(out);
    if (f.kind === 'ignore') return;
    const before = items.length;
    const add: Add = (line, summary, raw, findings) => {
      if (items.length >= MAX_ITEMS) {
        overflow++;
        return;
      }
      const sorted = [...findings].sort((a, b) => severityRank(b.severity) - severityRank(a.severity));
      items.push({ id: items.length, file: fi, fileName: f.name, kind: f.kind, line, summary, raw: clip(raw, 600), findings: sorted, severity: worst(sorted) });
    };
    const l = f.lines;
    switch (f.kind) {
      case 'cron-user': analyzeCronFile(l, 'user', add, out.notes); break;
      case 'cron-system': analyzeCronFile(l, 'system', add, out.notes); break;
      case 'systemd-system': analyzeSystemdFile(l, 'system', add, out.notes); break;
      case 'systemd-user': analyzeSystemdFile(l, 'user', add, out.notes); break;
      case 'shell-rc': analyzeShellFile(l, add, out.notes, 'shell-rc'); break;
      case 'rc-script': analyzeShellFile(l, add, out.notes, 'rc-script'); break;
      case 'ld-preload': analyzeLdPreload(l, add); break;
      case 'ld-conf': analyzeLdConf(l, add); break;
      case 'passwd': passwdFile = fi; analyzePasswd(l, add, out.notes, accounts); break;
      case 'shadow': shadowFile = fi; analyzeShadow(l, add, out.notes, shadow); break;
      case 'group': analyzeGroup(l, add, out.notes); break;
      case 'authorized-keys': {
        const local: KeyRec[] = [];
        analyzeAuthorizedKeys(l, add, out.notes, local, () => items.length);
        for (const k of local) keys.push({ ...k, file: fi });
        break;
      }
      case 'sshd-config': analyzeSshd(l, add, out.notes); break;
      case 'sudoers': analyzeSudoers(joinContinued(l), add, out.notes); break;
      case 'udev': analyzeUdev(joinContinued(l), add); break;
      case 'xdg-autostart': analyzeXdg(l, add); break;
      case 'pam': analyzePam(l, add, out.notes); break;
    }
    out.items = items.length - before;
  });

  // Same key in more than one place.
  const byFp = new Map<string, (KeyRec & { file: number })[]>();
  for (const k of keys) {
    const g = byFp.get(k.fp);
    if (g) g.push(k);
    else byFp.set(k.fp, [k]);
  }
  for (const g of byFp.values()) {
    if (g.length < 2 || new Set(g.map((k) => k.file)).size < 2) continue;
    for (const k of g) {
      const it = items[k.itemIndex];
      if (!it) continue;
      it.findings.push(F('pers.key-shared', `${k.fp} is also authorized in ${g.filter((x) => x !== k).map((x) => items[x.itemIndex]?.fileName).filter((x, i, a) => a.indexOf(x) === i).join(', ')}`));
      it.findings.sort((a, b) => severityRank(b.severity) - severityRank(a.severity));
      it.severity = worst(it.findings);
    }
  }

  // passwd and shadow cross-check, only when both were supplied.
  if (passwdFile >= 0 && shadowFile >= 0) {
    const sNames = new Set(shadow.map((s) => s.name));
    const pNames = new Set(accounts.map((a) => a.name));
    for (const a of accounts) {
      if (a.pw === 'x' && !sNames.has(a.name) && items.length < MAX_ITEMS) items.push({ id: items.length, file: passwdFile, fileName: inputs[passwdFile].name, kind: 'passwd', line: a.line, summary: `${a.name} is in passwd (password "x") but has no entry in the shadow file you supplied`, raw: '', findings: [F('pers.passwd-orphan', `${a.name}: not in shadow`)], severity: 'low' });
    }
    for (const s of shadow) {
      if (!pNames.has(s.name) && items.length < MAX_ITEMS) items.push({ id: items.length, file: shadowFile, fileName: inputs[shadowFile].name, kind: 'shadow', line: s.line, summary: `${s.name} is in shadow but not in the passwd file you supplied`, raw: '[not shown]', findings: [F('pers.passwd-orphan', `${s.name}: not in passwd`)], severity: 'low' });
    }
  }

  files.forEach((f, fi) => {
    const mine = items.filter((x) => x.file === fi);
    f.items = mine.length;
    f.flagged = mine.filter((x) => x.severity !== null && x.severity !== 'info').length;
  });
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const it of items) for (const f of it.findings) bySeverity[f.severity]++;
  const coverage = MECHANISMS.map((m) => {
    const fs = files.filter((f) => m.kinds.includes(f.kind));
    return { id: m.id, label: m.label, supplied: fs.length > 0, files: fs.map((f) => f.name) };
  });
  return { files, items, itemOverflow: overflow, bySeverity, coverage, notCovered: NOT_COVERED };
}
