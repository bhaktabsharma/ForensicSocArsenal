/**
 * Command-line heuristics shared by the shell-history, cron and systemd analyzers.
 *
 * Nothing here executes, resolves or fetches anything: a command is only text that is matched against a fixed,
 * documented list of patterns. Every rule states why it matters AND the common benign explanation, because most
 * of these patterns are also used by administrators. A match is a lead to check, never proof; no match never
 * means a command is safe (obfuscation, variables, aliases and scripts defeat text matching).
 *
 * Patterns are written to stay linear on hostile input: each has bounded repetition, input is cut at
 * MAX_COMMAND_CHARS, and tests run adversarial strings against every rule with a time limit.
 */

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type RuleContext = 'shell' | 'cron' | 'systemd';
export type Category = 'execution' | 'persistence' | 'defense-evasion' | 'credential-access' | 'privilege-escalation' | 'discovery' | 'collection' | 'exfiltration' | 'impact' | 'tooling' | 'obfuscation';

export interface RuleInfo {
  id: string;
  category: Category;
  severity: Severity;
  title: string;
  /** Why the pattern matters. */
  why: string;
  /** What commonly explains it innocently. */
  benign: string;
  contexts: RuleContext[];
}

export interface CommandFinding {
  rule: string;
  category: Category;
  severity: Severity;
  title: string;
  why: string;
  benign: string;
  /** The text that matched (cut to 160 characters). */
  match: string;
}

export const MAX_COMMAND_CHARS = 4000;

type Matcher = RegExp | ((cmd: string) => string | null);

interface Rule extends RuleInfo {
  test: Matcher[];
}

const ALL: RuleContext[] = ['shell', 'cron', 'systemd'];
/** A shell name, but not the tail of another word or file name ("payload.sh", "foo-sh"). */
const SH = String.raw`(?<![\w.-])(?:ba|z|da|k)?sh`;
/** Position where a command name can start: line start, after ; & | ( or after sudo/xargs/nohup/time/exec, with an optional path. */
/** sudo options that take a value (-u john): the value is the user, not the command. */
const SUDO_OPTS = String.raw`(?:-[ugCDhpRTU]\s+\S+|-(?![ugCDhpRTU](?:\s|$))\S+)\s+`;
const CP = String.raw`(?:^|[;&|(]\s*|\bsudo\s+(?:${SUDO_OPTS})*|\bxargs\s+(?:-\S+\s+)*|\bnohup\s+|\btime\s+|\bexec\s+|\b${SH}\s+-c\s+["']?)(?:[^\s;|&()]*\/)?`;
/** A chmod mode that sets at least one execute bit (755, 0750, +x, u+x; not 644, 600). */
const EXEC_MODE = String.raw`(?:[ugoa]*\+[rwst]*x[rwxst]*|[0-7]?(?:[1357][0-7]{2}|[0-7][1357][0-7]|[0-7]{2}[1357])(?![0-7]))(?=$|[\s;&|),])`;
/** The previous token was the last argument of its command (a destination, not a source). */
const LAST = String.raw`(?=\s*(?:$|[;&|)]))`;
const UNIT_DIR = String.raw`(?:\/(?:etc|lib|usr\/lib)\/systemd\/(?:system|user)\/|\S*\.config\/systemd\/user\/)`;
const END = String.raw`(?=$|[\s;|&)])`;
const re = (src: string, flags = '') => new RegExp(src, flags);
const atCommand = (names: string) => re(`${CP}(?:${names})${END}`);

const SERVICES = 'auditd|apparmor|firewalld|ufw|fail2ban|rsyslog|syslog-ng|syslog|ossec|wazuh-agent|wazuh|falco|osqueryd|clamav-daemon|crowdsec|snort|suricata|selinux|sysmon|aide|tripwire';
const PRIV_GROUPS = 'sudo|wheel|admin|root|docker|lxd|disk|shadow';
const TEMP = String.raw`\/(?:tmp|var\/tmp|dev\/shm|run\/shm|var\/run\/shm)`;

/** Normalises text for matching: backslash-newline joins lines, other newlines separate commands, runs of blanks collapse. */
export function normalize(command: string): string {
  return command.replace(/\\\r?\n/g, ' ').replace(/\r?\n/g, ' ; ').replace(/[ \t]+/g, ' ').trim();
}

function rule(id: string, category: Category, severity: Severity, title: string, why: string, benign: string, test: Matcher | Matcher[], contexts: RuleContext[] = ALL): Rule {
  return { id, category, severity, title, why, benign, test: Array.isArray(test) ? test : [test], contexts };
}

/** Finds a run of base64-looking characters that is long and mixed enough not to be a path or a word. */
function longEncodedRun(cmd: string): string | null {
  const runs = cmd.match(/[A-Za-z0-9+/]{120,}={0,2}/g);
  if (!runs) return null;
  for (const r of runs) {
    const upper = r.replace(/[^A-Z]/g, '').length;
    const lower = r.replace(/[^a-z]/g, '').length;
    const digit = r.replace(/\D/g, '').length;
    if (upper >= 5 && lower >= 5 && digit >= 3) return `${r.slice(0, 60)}… (${r.length} characters)`;
  }
  return null;
}

const DANGEROUS_TARGET = /^(?:\/|~|\$HOME|\$\{HOME\}|\/(?:etc|var|boot|usr|bin|sbin|lib|lib64|home|root|opt|srv))\/?\*?$/;

/** rm -r / -rf aimed at the filesystem root, a home directory or a core system directory. */
function destructiveRm(cmd: string): string | null {
  for (const seg of cmd.split(/[;&|]+/)) {
    const toks = seg.trim().split(' ').filter(Boolean);
    const i = toks.findIndex((t, k) => /^(?:.*\/)?rm$/.test(t) && (k === 0 || /^(?:sudo|nohup|time|exec|xargs)$/.test(toks[k - 1]) || toks[k - 1].startsWith('-')));
    if (i < 0) continue;
    const args = toks.slice(i + 1);
    const recursive = args.some((a) => /^-[a-zA-Z]*[rR][a-zA-Z]*$/.test(a) || a === '--recursive');
    if (!recursive) continue;
    if (args.includes('--no-preserve-root')) return seg.trim().slice(0, 160);
    const target = args.find((a) => !a.startsWith('-') && DANGEROUS_TARGET.test(a.replace(/^["']|["']$/g, '')));
    if (target) return seg.trim().slice(0, 160);
  }
  return null;
}

const RULES: Rule[] = [
  // ---------------------------------------------------------------- execution
  rule('reverse-shell', 'execution', 'critical', 'Reverse-shell pattern', 'Connects an interactive shell back to a remote host so the remote party can type commands on this machine.', 'Rare outside authorised penetration tests, CTF exercises and security training.', [
    re(String.raw`\b${SH}\s+-i\b[^\n]{0,60}\/dev\/(?:tcp|udp)\/`),
    re(String.raw`>&?\s*\/dev\/(?:tcp|udp)\/[^\s/]+\/\d+[^\n]{0,20}0>&1`),
    re(String.raw`\b(?:nc|ncat|netcat)\b[^|;&\n]{0,100}\s-[a-zA-Z]*[ec]\s+\S*sh\b`),
    re(String.raw`\bncat\b[^|;&\n]{0,100}--(?:sh-)?exec\b`),
    re(String.raw`\bsocat\b[^\n]{0,150}\bexec:[^\n]{0,60}${SH}\b`, 'i'),
    re(String.raw`\bmkfifo\b[^\n]{0,200}\b(?:nc|ncat|netcat)\b`),
    re(String.raw`\bpython[0-9.]*\s+-c\s+['"][^\n]{0,500}\bsocket\b[^\n]{0,500}(?:pty\.spawn|dup2|subprocess)`),
    re(String.raw`\bperl\s+-e\s+['"][^\n]{0,300}\bsocket\b[^\n]{0,300}(?:exec|system|\/bin\/sh)`),
    re(String.raw`\bphp\s+-r\s+['"][^\n]{0,200}fsockopen[^\n]{0,200}(?:exec|shell_exec|system|passthru|popen)`),
    re(String.raw`\bruby\s+-rsocket\b[^\n]{0,300}(?:exec|spawn|system)`),
  ]),
  rule('bash-tcp-redirect', 'execution', 'medium', 'Uses bash /dev/tcp or /dev/udp', 'Bash can open network connections through these pseudo-paths without any extra tool, which attackers use to move data or open shells on minimal systems.', 'Health-check and port-test scripts (echo > /dev/tcp/host/22) use it too.', [re(String.raw`\/dev\/(?:tcp|udp)\/[^\s/]+\/\d+`)]),
  rule('pipe-to-shell', 'execution', 'high', 'Downloads and runs code in one step', 'Output fetched from the network is piped straight into a shell or interpreter, so nothing is saved or reviewed first and the server decides what runs.', 'Many legitimate installers are documented this way (rustup, nvm, docker, homebrew).', [
    re(String.raw`\b(?:curl|wget|fetch)\b[^|;&\n]{0,400}\|\s*(?:sudo\s+(?:${SUDO_OPTS})*)?${SH}\b`),
    // an interpreter that reads the script from standard input (not "python3 -m json.tool" or "perl -pe ...", which only process the data)
    re(String.raw`\b(?:curl|wget|fetch)\b[^|;&\n]{0,400}\|\s*(?:sudo\s+(?:${SUDO_OPTS})*)?(?:python[0-9.]*|perl|ruby|php|node)(?=(?:\s+-)?\s*(?:$|[;&|)]))`),
    re(String.raw`\b${SH}\s+(?:-\w+\s+)*<\(\s*(?:curl|wget)\b`),
    re(String.raw`(?:\bsource|(?:^|[;&|]\s*)\.)\s+<\(\s*(?:curl|wget)\b`),
    re(String.raw`\b${SH}\s+-c\s+["']?\$\(\s*(?:curl|wget)\b`),
    re(String.raw`\beval\s+["']?\$\(\s*(?:curl|wget)\b`),
  ]),
  rule('download-chmod-run', 'execution', 'high', 'Downloads a file and makes it executable', 'A file is fetched and given the execute bit in the same command line, the usual pattern for dropping and starting a payload.', 'Installing a vendor binary by hand looks identical.', [re(String.raw`\b(?:curl|wget)\b[^\n]{0,400}?(?:&&|;)\s*chmod\s+(?:-\w+\s+)*${EXEC_MODE}`)]),
  rule('exec-from-temp', 'execution', 'medium', 'Runs a program from a temporary directory', '/tmp, /var/tmp and /dev/shm are writable by every user and are cleared on reboot (/dev/shm lives in memory), so they are common places to stage and run payloads.', 'Build scripts, installers and test runs also execute from /tmp.', [
    re(String.raw`(?:^|[;&|(]\s*|\bsudo\s+(?:${SUDO_OPTS})*|\bnohup\s+|\bsetsid\s+|\b${SH}\s+(?:-\S+\s+)*|\bpython[0-9.]*\s+|\bperl\s+|\bexec\s+)(?:\.\/)?${TEMP}\/[^\s;|&)]+`),
    re(String.raw`\bchmod\s+(?:-\w+\s+)*${EXEC_MODE}\s+(?:\S+\s+)*${TEMP}\/[^\s;|&)]+`),
    re(String.raw`\bcd\s+${TEMP}\b[^\n]{0,100}(?:&&|;)\s*(?:\.\/|sh\s|bash\s|python[0-9.]*\s|perl\s)`),
  ]),
  rule('download-from-ip', 'execution', 'medium', 'Downloads from a bare IP address', 'Legitimate software is normally fetched by name; a raw IP address is typical of throw-away attacker infrastructure.', 'Internal mirrors, appliances and lab servers are often addressed by IP.', [re(String.raw`\b(?:curl|wget|fetch)\b[^|;&\n]{0,200}\bhttps?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?=[\/\s'"]|$)`)]),
  rule('suspicious-host', 'execution', 'medium', 'Mentions a service often abused for payloads or exfiltration', 'Paste sites, anonymous file hosts, tunnelling and webhook services are cheap, disposable and frequently used to host payloads or receive stolen data. (The list is short and fixed; it is not a reputation check.)', 'All of them have legitimate uses.', [
    re(String.raw`\b(?:pastebin\.com|paste\.ee|hastebin\.com|ghostbin\.\w+|transfer\.sh|ix\.io|0x0\.st|file\.io|anonfiles\.\w+|termbin\.com|temp\.sh|bashupload\.com|gofile\.io|catbox\.moe|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|serveo\.net|localhost\.run|webhook\.site|requestbin\.\w+|pipedream\.net|interact\.sh|oast\.(?:pro|live|site|online|fun|me))\b`, 'i'),
    re(String.raw`discord(?:app)?\.com\/api\/webhooks\/`, 'i'),
    re(String.raw`api\.telegram\.org\/bot`, 'i'),
  ]),
  rule('kernel-module-load', 'execution', 'high', 'Loads a kernel module from a file', 'A kernel module runs with full kernel privileges and is how rootkits hide processes, files and connections.', 'Out-of-tree drivers (GPU, VPN, virtualisation) are loaded this way too.', [re(String.raw`\binsmod\s+\S+`), re(String.raw`\bmodprobe\b[^;|&\n]{0,80}\S+\.ko\b`)]),

  // ---------------------------------------------------------------- obfuscation
  rule('decode-and-execute', 'obfuscation', 'high', 'Decodes data and runs it', 'The command is hidden in an encoded or compressed form and decoded only at run time, which defeats review and simple keyword searches.', 'Some installers and deployment scripts embed payloads this way.', [
    re(String.raw`\bbase64\s+(?:-d|-D|--decode)\b[^|;&\n]{0,100}\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:${SH}|python[0-9.]*|perl|ruby|php|node)\b`),
    re(String.raw`\bxxd\s+-r\s+-p\b[^|;&\n]{0,100}\|\s*(?:${SH}|python[0-9.]*|perl)\b`),
    re(String.raw`\b(?:zcat|gunzip|gzip\s+-d|bzcat|xzcat|unxz)\b[^|;&\n]{0,100}\|\s*${SH}\b`),
    re(String.raw`\bopenssl\b[^|;&\n]{0,100}\s-d\b[^|;&\n]{0,100}\|\s*${SH}\b`),
    re(String.raw`\beval\s+["']?\$\((?:echo|printf|cat|base64|openssl|xxd|gzip|zcat)\b`),
    re(String.raw`\b(?:python[0-9.]*|perl|ruby|php)\s+-[ce]\s+['"][^\n]{0,300}(?:exec|eval)\s*\(?[^\n]{0,200}(?:base64|b64decode|decode\(|unhexlify|zlib|marshal|pack\s*\()`),
    re(String.raw`\$'(?:\\x[0-9a-fA-F]{2}){6,}'`),
    re(String.raw`\bprintf\s+["'](?:\\x[0-9a-fA-F]{2}){8,}["']\s*\|\s*${SH}`),
  ]),
  rule('encoded-blob', 'obfuscation', 'low', 'Contains a long encoded-looking string', 'Long Base64-like runs are how payloads, keys and commands are smuggled into a single line.', 'Certificates, tokens and API keys passed on the command line look the same.', longEncodedRun),

  // ---------------------------------------------------------------- persistence
  rule('authorized-keys-edit', 'persistence', 'high', 'Writes to authorized_keys', 'Adding an SSH public key gives lasting key-based access that survives password changes.', 'Administrators add keys for new users and automation constantly.', [
    re(String.raw`(?:>>?|\btee\s+(?:-a\s+)?)\s*\S*\.ssh\/authorized_keys2?\b`),
    re(String.raw`\bsed\s+-i[^;|&\n]{0,100}authorized_keys`),
  ]),
  rule('cron-persistence', 'persistence', 'medium', 'Installs or edits a scheduled job', 'A cron entry reruns a command on a schedule or at boot, a common way to keep access after a reboot.', 'Routine for backups, updates and maintenance.', [
    re(String.raw`\bcrontab\s+(?:-u\s+\S+\s+)?-e\b`),
    re(String.raw`\|\s*crontab\s+-(?:\s|$)`),
    re(String.raw`\bcrontab\s+(?!-)[^\s;|&]+`),
    re(String.raw`(?:>>?|\btee\s+(?:-a\s+)?)\s*\/etc\/cron(?:tab|\.(?:d|hourly|daily|weekly|monthly))\b`),
    re(String.raw`\b(?:cp|mv|install)\s+(?:-\S+\s+)*\S+\s+\/etc\/cron\.(?:d|hourly|daily|weekly|monthly)\/`),
    re(String.raw`(?:>>?|\btee\s+(?:-a\s+)?)\s*\/var\/spool\/cron\b`),
    re(String.raw`\b(?:cp|mv|install)\s+(?:-\S+\s+)*\S+\s+\/var\/spool\/cron\/`),
  ], ['shell']),
  rule('systemd-unit-write', 'persistence', 'medium', 'Creates a systemd unit file', 'A unit file in /etc/systemd (or ~/.config/systemd/user) can start any command at boot or login and restart it when it stops.', 'Packaging, deployment and configuration-management scripts create units routinely.', [
    re(String.raw`(?:>>?|\btee\s+(?:-a\s+)?)\s*${UNIT_DIR}`),
    re(String.raw`\b(?:cp|mv|install|ln)\b[^;|&\n]{0,150}\s${UNIT_DIR}\S*${LAST}`),
  ], ['shell', 'cron']),
  rule('startup-script-write', 'persistence', 'medium', 'Writes to a boot or login script', 'rc.local, init.d and profile.d scripts run automatically at boot or for every login.', 'Legacy systems still use them for ordinary startup tasks.', [re(String.raw`(?:>>?|\btee\s+(?:-a\s+)?)\s*\/etc\/(?:rc\.local|init\.d\/\S+|rc\d?\.d\/\S+|profile\.d\/\S+)`)], ['shell', 'cron']),
  rule('shell-profile-edit', 'persistence', 'medium', 'Appends to a shell startup file', 'Anything added to .bashrc, .profile or /etc/profile runs every time that user (or every user) opens a shell.', 'People customise their shell constantly (aliases, PATH).', [
    re(String.raw`(?:>>?|\btee\s+(?:-a\s+)?)\s*\S*(?:\.bashrc|\.bash_profile|\.bash_login|\.bash_logout|\.profile|\.zshrc|\.zprofile|\.zshenv)\b`),
    re(String.raw`(?:>>?|\btee\s+(?:-a\s+)?)\s*\/etc\/(?:profile|bash\.bashrc|bashrc|environment|zsh\/zshrc)\b`),
    re(String.raw`\bsed\s+-i[^;|&\n]{0,120}(?:\.bashrc|\.profile|\.bash_profile|\.zshrc)\b`),
  ], ['shell', 'cron']),
  rule('preload-hijack', 'persistence', 'high', 'Writes the dynamic-linker preload or library path', 'Libraries listed in /etc/ld.so.preload are loaded into every process, the basis of user-land rootkits.', 'Rarely edited by hand; some profilers and allocators document it.', [
    re(String.raw`(?:>>?|\btee\s+(?:-a\s+)?)\s*\/etc\/ld\.so\.preload\b`),
    re(String.raw`\b(?:cp|mv|ln|install|sed\s+-i)\b[^;|&\n]{0,100}\s\/etc\/ld\.so\.preload${LAST}`),
    re(String.raw`(?:>>?|\btee\s+(?:-a\s+)?)\s*\/etc\/ld\.so\.conf(?:\.d\/\S+)?`),
  ]),
  rule('ld-preload-env', 'persistence', 'medium', 'Sets LD_PRELOAD', 'LD_PRELOAD injects a library into a program and can hook any of its library calls.', 'Used by debuggers, allocators (jemalloc), and test tools such as libfaketime.', [re(String.raw`\bLD_PRELOAD\s*=\s*\S+`)]),
  rule('immutable-flag', 'persistence', 'medium', 'Sets the immutable or append-only attribute', 'chattr +i makes a file impossible to change or delete, even for root, which protects a planted file from clean-up.', 'Hardening guides recommend it for a few configuration files.', [re(String.raw`\bchattr\s+(?:-\S+\s+)*\+[a-zA-Z]*[ia]`)]),
  rule('service-enable', 'persistence', 'low', 'Enables a service at boot', 'Enabling a service makes it start automatically.', 'Routine administration.', [re(String.raw`\bsystemctl\s+(?:--user\s+)?enable\b`), re(String.raw`\bupdate-rc\.d\s+\S+\s+(?:defaults|enable)\b`), re(String.raw`\bchkconfig\s+\S+\s+on\b`)], ['shell']),

  // ---------------------------------------------------------------- defense evasion
  rule('history-tampering', 'defense-evasion', 'high', 'Clears, disables or edits shell history', 'Removes the record of what was typed, which is what an investigator would otherwise read.', 'Some people clear history after typing a password by mistake, or disable it on shared accounts.', [
    re(String.raw`\bhistory\s+-c\b`),
    re(String.raw`\bhistory\s+-d\s+\d+`),
    re(String.raw`\bunset\s+(?:HISTFILE|HISTSIZE|HISTFILESIZE)\b`),
    re(String.raw`\bHISTFILE\s*=\s*["']?\/dev\/null`),
    re(String.raw`\bHIST(?:FILE)?SIZE\s*=\s*0\b`),
    re(String.raw`\bset\s+\+o\s+history\b`),
    re(String.raw`\b(?:rm|shred|truncate|unlink)\b[^;|&\n]{0,100}\.(?:bash|zsh|sh|fish|mysql|psql|python|sqlite|node_repl)_history\b`),
    re(String.raw`\bln\s+-[a-zA-Z]*s[a-zA-Z]*\s+\/dev\/null\s+\S*_history\b`),
    re(String.raw`>>?\s*\S*\.(?:bash|zsh)_history\b`),
  ]),
  rule('log-tampering', 'defense-evasion', 'high', 'Deletes or truncates system logs', 'Logs are the main evidence of logins and activity; removing or emptying them hides what happened.', 'Log clean-up and rotation by administrators uses the same commands.', [
    re(String.raw`\b(?:rm|shred|truncate|unlink|srm)\b[^;|&\n]{0,150}\/var\/log\/`),
    re(String.raw`>\s*\/var\/log\/(?:auth\.log|secure|syslog|messages|kern\.log|daemon\.log|cron|faillog|audit\/\S+|wtmp|btmp|lastlog)\S*`),
    re(String.raw`\bjournalctl\b[^;|&\n]{0,80}--(?:vacuum-(?:time|size|files)|rotate)\b`),
    re(String.raw`\bsed\s+-i[^;|&\n]{0,150}\/var\/log\/`),
    re(String.raw`\butmpdump\b[^\n]{0,100}\/var\/log\/(?:wtmp|btmp)`),
  ]),
  rule('timestomp', 'defense-evasion', 'medium', 'Sets file times by hand', 'touch -r/-d/-t makes a file look as old as a legitimate one so it blends in during a timeline review.', 'Build systems, backups and reproducible-build tooling set times deliberately.', [re(String.raw`\btouch\s+(?:--?[a-z][a-z-]*\s+)*(?:-[a-z]*[rdt]\s|--reference[= ]|--date[= ])`)]),
  rule('security-control-disable', 'defense-evasion', 'high', 'Turns off a security control', 'Stopping the audit daemon, firewall, host-based security tools or SELinux/AppArmor removes visibility and protection.', 'Administrators do this temporarily when troubleshooting.', [
    re(String.raw`\bsetenforce\s+(?:0|[Pp]ermissive)\b`),
    re(String.raw`\bsystemctl\s+(?:stop|disable|mask)\s+(?:--now\s+)?(?:[\w.@-]+\s+)*?(?:${SERVICES})(?:\.service)?\b`),
    re(String.raw`\bservice\s+(?:${SERVICES})\s+stop\b`),
    re(String.raw`\/etc\/init\.d\/(?:${SERVICES})\s+stop\b`),
    re(String.raw`\bufw\s+disable\b`),
    re(String.raw`\bip6?tables\s+(?:-t\s+\w+\s+)?(?:-F|--flush|-X|-P\s+\w+\s+ACCEPT)(?=\s|$)`),
    re(String.raw`\bnft\s+flush\s+ruleset\b`),
    re(String.raw`\bauditctl\s+(?:-e\s*0|-D)\b`),
    re(String.raw`\baa-(?:teardown|disable)\b`),
    re(String.raw`kernel\.randomize_va_space\s*=\s*0|echo\s+0\s*>\s*\/proc\/sys\/kernel\/randomize_va_space`),
  ]),
  rule('process-masquerade', 'defense-evasion', 'medium', 'Disguises a process', 'exec -a gives a process a different name, and bind-mounting over /proc/<pid> hides it from ps and top.', 'exec -a is occasionally used by wrapper scripts.', [re(String.raw`\bexec\s+-a\s+\S+`), re(String.raw`\bmount\s+(?:-o\s+bind|--bind)\b[^;|&\n]{0,100}\/proc\/\d+`)]),
  rule('immutable-flag-removed', 'defense-evasion', 'info', 'Removes an immutable or append-only flag', 'chattr -i (or -a) is run before changing a file that was protected against changes.', 'Normal when maintaining a hardened system.', [re(String.raw`\bchattr\s+(?:-\S+\s+)*-[a-zA-Z]*[ia][a-zA-Z]*(?=\s|$)`)]),

  // ---------------------------------------------------------------- accounts / privilege
  rule('uid0-account', 'privilege-escalation', 'critical', 'Creates or changes an account to UID 0', 'An account with UID 0 is root under another name, a classic backdoor.', 'There is essentially no routine reason to do this.', [
    re(String.raw`\buseradd\b[^;|&\n]{0,150}\s-[a-zA-Z]*o[a-zA-Z]*\b[^;|&\n]{0,80}\s-u\s*0\b`),
    re(String.raw`\buseradd\b[^;|&\n]{0,150}\s-u\s*0\b[^;|&\n]{0,80}\s-[a-zA-Z]*o\b`),
    re(String.raw`\busermod\b[^;|&\n]{0,100}\s-u\s*0\b`),
    re(String.raw`\b(?:useradd|usermod|adduser)\b[^;|&\n]{0,150}--uid[= ]0\b`),
  ]),
  rule('passwd-file-write', 'privilege-escalation', 'critical', 'Writes directly to /etc/passwd or /etc/shadow', 'Editing the account database by hand bypasses the account tools and is a way to add a root-equivalent user or set a known password hash.', 'Very rare outside recovery work.', [
    re(String.raw`(?:>>?|\btee\s+(?:-a\s+)?)\s*\/etc\/(?:passwd|shadow|group|gshadow)\b`),
    re(String.raw`\bsed\s+-i[^;|&\n]{0,150}\/etc\/(?:passwd|shadow)\b`),
  ]),
  rule('sudoers-edit', 'privilege-escalation', 'high', 'Edits sudoers', 'Granting passwordless sudo gives an account permanent root.', 'Setting up automation accounts uses sudoers.d legitimately.', [re(String.raw`(?:>>?|\btee\s+(?:-a\s+)?)\s*\/etc\/sudoers(?:\.d\/\S*)?`), re(String.raw`NOPASSWD\s*:\s*ALL`)]),
  rule('privileged-group-add', 'privilege-escalation', 'high', 'Adds an account to a privileged group', 'sudo, wheel, admin, docker, lxd, disk and shadow membership is effectively root.', 'Normal when onboarding an administrator.', [
    re(String.raw`\busermod\s+[^;|&\n]{0,60}-[a-zA-Z]*G[a-zA-Z]*\s+\S*\b(?:${PRIV_GROUPS})\b`),
    re(String.raw`\bgpasswd\s+-a\s+\S+\s+(?:${PRIV_GROUPS})\b`),
    re(String.raw`\badduser\s+\S+\s+(?:${PRIV_GROUPS})\b`),
  ]),
  rule('password-set-noninteractive', 'privilege-escalation', 'medium', 'Sets a password without a prompt', 'chpasswd and passwd --stdin put the password in the command line or a pipe, so it also lands in history and process listings.', 'Provisioning scripts do this.', [re(String.raw`\bchpasswd\b`), re(String.raw`\bpasswd\s+--stdin\b`)]),
  rule('account-create', 'privilege-escalation', 'low', 'Creates a user or group', 'New accounts are a way to keep access.', 'Routine administration.', [re(String.raw`\b(?:useradd|adduser|groupadd|addgroup)\b`)]),
  rule('suid-set', 'privilege-escalation', 'high', 'Sets the setuid bit', 'A setuid-root program runs as root for anyone who starts it, so setting the bit on a shell or editor is a backdoor.', 'Packaging and a few admin tools set it deliberately.', [re(String.raw`\bchmod\s+(?:-\w+\s+)*(?:[ugoa]*u[ugoa]*\+[rwxt]*s|\+[rwxt]*s|a\+[rwxt]*s|[46][0-7]{3})(?=\s|$)`)]),
  rule('suid-hunt', 'privilege-escalation', 'medium', 'Searches for setuid or setgid files', 'Listing setuid binaries is a standard first step in looking for a privilege-escalation route.', 'Security audits and hardening checks do the same.', [re(String.raw`\bfind\b[^;|&\n]{0,100}-perm\s+(?:-|\/)?(?:u=s|[2467]000)\b`)]),
  rule('capabilities', 'privilege-escalation', 'high', 'Grants or lists Linux capabilities', 'cap_setuid, cap_sys_admin and similar capabilities on a binary let it escalate to root; getcap -r / finds them.', 'Some network tools legitimately carry cap_net_bind_service or cap_net_raw.', [
    re(String.raw`\bsetcap\b[^;|&\n]{0,80}\bcap_(?:setuid|setgid|sys_admin|dac_override|dac_read_search|sys_ptrace|sys_module)`),
    re(String.raw`\bgetcap\s+-r\b`),
  ]),
  rule('container-escape', 'privilege-escalation', 'high', 'Starts a container with host access', 'Mounting the host root, the Docker socket or using --privileged / host PID gives the container root on the host.', 'Common in development, CI and some admin tooling.', [
    re(String.raw`\bdocker\s+run\b[^;|&\n]{0,200}(?:--privileged|-v\s*\/:\/|--volume[= ]\/:\/|--pid[= ]host|\/var\/run\/docker\.sock)`),
    re(String.raw`\bnsenter\b[^;|&\n]{0,60}(?:-t\s*1\b|--target[= ]1\b)`),
    re(String.raw`\bdocker\b[^;|&\n]{0,60}-v\s*\/(?:etc|root)\b`),
    re(String.raw`\bcgroup\b[^\n]{0,100}release_agent`),
  ]),
  rule('exploit-reference', 'privilege-escalation', 'medium', 'Refers to a known exploit', 'Names of public local-privilege-escalation exploits, exploit search tools or CVE identifiers on the command line.', 'Patching and vulnerability-management work mentions CVEs all the time.', [re(String.raw`\b(?:dirty_?cow|dirty_?pipe|pwnkit|searchsploit|exploit-?db|CVE-\d{4}-\d{4,7})\b`, 'i')]),
  rule('privilege-use', 'privilege-escalation', 'low', 'Switches to root or lists sudo rights', 'sudo -l and sudo su/-i/-s show an attempt to learn or use privileges.', 'Everyday administration.', [re(String.raw`(?:^|[;&|]\s*)sudo\s+(?:${SUDO_OPTS})*(?:su(?:\s+-)?|-i|-s|${SH}|-l)(?=\s|$)`)]),

  // ---------------------------------------------------------------- credential access
  rule('shadow-read', 'credential-access', 'high', 'Reads or copies the password hashes', '/etc/shadow holds the password hashes; copying it is a step towards offline cracking.', 'Backup jobs and some auditing tools read it.', [re(String.raw`\b(?:cat|less|more|head|tail|cp|scp|strings|grep|awk|sed|base64|xxd|nl|tac|vi|vim|nano|dd|tar|zip|openssl)\b[^;|&\n]{0,100}\/etc\/(?:shadow|gshadow|master\.passwd|security\/opasswd)\b`), re(String.raw`\bunshadow\b`)]),
  rule('ssh-private-key-read', 'credential-access', 'medium', 'Reads or copies a private key', 'SSH private keys (user or host) allow impersonation and lateral movement.', 'Backups, migrations and key rotation.', [re(String.raw`\b(?:cat|cp|scp|tar|zip|base64|xxd|strings|less|more|head|tail|grep)\b[^;|&\n]{0,100}(?:\.ssh\/id_[a-z0-9]+\b(?!\.pub)|\/etc\/ssh\/ssh_host_\w+_key\b(?!\.pub))`)]),
  rule('credential-hunt', 'credential-access', 'medium', 'Searches the system for credentials', 'Looking for key files, password stores and secrets across directories is how an intruder finds the next account to use.', 'Developers grep for leaked secrets; auditors do too.', [
    re(String.raw`\b(?:find|locate)\b[^;|&\n]{0,150}(?:\bid_rsa\b|\bid_dsa\b|\bid_ecdsa\b|\bid_ed25519\b|\*\.pem|\*\.key|\*\.kdbx|\*\.ppk|\*\.p12|\*\.pfx|\.netrc\b|\.pgpass\b|\.my\.cnf\b|wp-config\.php|\.aws\/credentials)`),
    re(String.raw`\b(?:grep|egrep|rgrep)\s+-[a-zA-Z]*[rR][a-zA-Z]*[^;|&\n]{0,100}(?:password|passwd|secret|api[_-]?key|token)[^|;&\n]{0,60}\s\/(?:home|etc|var|root|opt)\b`, 'i'),
  ]),
  rule('memory-credential-dump', 'credential-access', 'high', 'Dumps process memory or environment for secrets', 'Process memory and environments can hold passwords, tokens and keys in clear text.', 'Debugging with gcore or reading /proc/<pid>/environ is sometimes legitimate.', [re(String.raw`\b(?:mimipenguin|lazagne|gcore)\b`), re(String.raw`\/proc\/(?:\d+|self)\/mem\b`), re(String.raw`\b(?:cat|strings)\b[^;|&\n]{0,60}\/proc\/\d+\/environ\b`)]),
  rule('cloud-metadata', 'credential-access', 'medium', 'Queries the cloud metadata service', '169.254.169.254 and metadata.google.internal hand out temporary cloud credentials to anything running on the instance.', 'Cloud tooling and bootstrap scripts query it constantly.', [re(String.raw`\b(?:curl|wget)\b[^;|&\n]{0,200}(?:169\.254\.169\.254|metadata\.google\.internal)`)]),

  // ---------------------------------------------------------------- tooling
  rule('offensive-tool', 'tooling', 'high', 'Runs a well-known offensive or post-exploitation tool', 'Password crackers, exploitation frameworks, tunnelling tools and privilege-escalation scripts are rarely installed on production hosts for any other reason.', 'Authorised penetration testers and security labs use them.', [
    atCommand('hydra|medusa|ncrack|patator|john|hashcat|sqlmap|msfconsole|msfvenom|meterpreter|cobaltstrike|sliver|havoc|chisel|ligolo(?:-ng)?|ngrok|frpc|frps|proxychains4?|responder|bettercap|ettercap|aircrack-ng|crackmapexec|netexec|impacket-\\S+|evil-winrm|sshuttle'),
    re(String.raw`\b(?:linpeas|linenum|lazagne|mimipenguin|linux-exploit-suggester|pspy(?:32|64)?(?:s)?)(?:\.sh|\.py)?\b`),
  ]),
  rule('scanner-tool', 'tooling', 'medium', 'Runs a network or web scanner', 'Port, directory and vulnerability scanners map what else can be attacked.', 'Administrators and testers scan their own networks.', [atCommand('nmap|masscan|zmap|nikto|gobuster|dirb|dirbuster|ffuf|wfuzz|whatweb|wpscan|nuclei|amass|subfinder|theharvester|dnsrecon|fierce|enum4linux')]),
  rule('tunneling', 'tooling', 'medium', 'Opens a tunnel or port forward', 'SSH forwarding, socat and autossh carry traffic through the host, bypassing firewalls or exposing internal services.', 'Common for administrators reaching databases or web UIs.', [
    re(String.raw`\bssh(?![\w-])[^;|&\n]{0,100}\s-[a-zA-Z]*[RDL]\s*\S+`),
    re(String.raw`\bautossh\b`),
    re(String.raw`\bsocat\b[^\n]{0,150}\bTCP`),
  ]),
  rule('packet-capture', 'collection', 'low', 'Captures network traffic', 'Packet captures can contain credentials and session data.', 'Troubleshooting.', [atCommand('tcpdump|tshark|dumpcap')]),

  // ---------------------------------------------------------------- exfiltration / staging
  rule('exfil-upload', 'exfiltration', 'high', 'Sends local files to a remote host', 'Pipes an archive or file into a network tool, or uploads a file by HTTP, which is how data leaves a host.', 'Backups and API calls that upload files use the same options.', [
    re(String.raw`\btar\b[^|;&\n]{0,150}\|\s*(?:nc|ncat|netcat|curl|openssl|ssh)\b`),
    re(String.raw`\b(?:curl|wget)\b[^;|&\n]{0,200}(?:\s-T\s|--upload-file|-F\s*["']?\w+=@|--data-binary\s+["']?@|-d\s+["']?@[\/~]|--post-file)`),
    re(String.raw`\b(?:nc|ncat|netcat)\b[^<;&\n]{0,100}<\s*\S+`),
    re(String.raw`\bbase64\b[^|;&\n]{0,80}\|\s*(?:curl|nc|ncat|wget)\b`),
    re(String.raw`\bcat\b[^|;&\n]{0,80}\|\s*(?:nc|ncat|netcat)\s+\S+\s+\d+`),
    re(String.raw`\bopenssl\s+s_client\b[^<;&\n]{0,100}<\s*\S+`),
  ]),
  rule('archive-password', 'exfiltration', 'medium', 'Packs or encrypts data with a password', 'Password-protected archives and encrypted files hide staged data from inspection.', 'Sending sensitive files securely.', [
    re(String.raw`\bzip\b[^;|&\n]{0,80}\s-[a-zA-Z]*P\s*\S`),
    re(String.raw`\b7z[arz]?\s+a\b[^;|&\n]{0,100}-p\S*`),
    re(String.raw`\bgpg\b[^;|&\n]{0,60}(?:\s-c\b|--symmetric\b)`),
    re(String.raw`\bopenssl\s+enc\b[^;|&\n]{0,60}-aes`),
  ]),
  rule('file-server', 'exfiltration', 'medium', 'Starts a quick file server or listener', 'A one-line web server or netcat listener lets another host pull files from this machine.', 'Developers share files this way on trusted networks.', [
    re(String.raw`\bpython[0-9.]*\s+-m\s+(?:http\.server|SimpleHTTPServer)\b`),
    re(String.raw`\bphp\s+-S\s+\S+`),
    re(String.raw`\bruby\s+-run\s+-e\s+httpd\b`),
    re(String.raw`\b(?:nc|ncat|netcat)\b[^;|&\n]{0,40}-l[a-z]*\s[^;|&\n]{0,40}>\s*\S+`),
  ]),
  rule('scp-out', 'exfiltration', 'low', 'Transfers files with a remote host', 'scp, sftp and rsync with user@host can move data off the machine (the command line alone does not show the direction).', 'Routine file transfer.', [re(String.raw`\b(?:scp|sftp|rsync)\b[^;|&\n]{0,200}\s\S+@[\w.-]+:`)]),

  // ---------------------------------------------------------------- impact
  rule('crypto-miner', 'impact', 'high', 'Cryptocurrency miner indicators', 'Miner names, mining-pool URLs and miner options are the signature of cryptojacking.', 'Legitimate mining on a machine its owner set up.', [
    re(String.raw`\b(?:xmrig|xmr-stak|minerd|cpuminer|cgminer|bfgminer|ethminer|nbminer|lolminer|nanominer|kdevtmpfsi|kinsing)\b`),
    re(String.raw`stratum\+(?:tcp|ssl|tls|ws)s?:\/\/`),
    re(String.raw`--donate-level\b|\bcryptonight\b`),
  ]),
  rule('destructive', 'impact', 'high', 'Destructive command', 'Recursive deletion of the root, home or system directories, overwriting or formatting disks and fork bombs destroy data or availability.', 'Writing an ISO to a USB stick (dd of=/dev/sdX) or wiping a disk you are retiring looks the same.', [
    destructiveRm,
    re(String.raw`\bdd\b[^;|&\n]{0,80}\bof=\/dev\/(?:sd[a-z]|nvme\d|vd[a-z]|xvd[a-z]|hd[a-z]|mmcblk\d)\w*`),
    re(String.raw`\bmkfs(?:\.\w+)?\b[^;|&\n]{0,40}\/dev\/`),
    re(String.raw`\bwipefs\b`),
    re(String.raw`\bshred\b[^;|&\n]{0,80}\/dev\/(?:sd|nvme|vd)`),
    re(String.raw`:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:`),
    re(String.raw`>\s*\/dev\/(?:sd[a-z]|nvme\d)`),
    re(String.raw`\bchmod\s+-R\s+0?777\s+\/(?:\s|$)`),
  ]),

  // ---------------------------------------------------------------- discovery
  rule('discovery-command', 'discovery', 'info', 'System or network discovery command', 'whoami, id, uname, ifconfig, netstat and similar are what an intruder types first to learn where they are.', 'Everyone runs these.', [
    atCommand('whoami|id|uname|hostname|hostnamectl|ifconfig|netstat|lastlog|last|w|who|printenv|arp|route'),
    re(String.raw`${CP}env\s*(?:$|[;&|)])`),
    re(String.raw`${CP}ip\s+(?:a|addr|address|r|route|link|neigh)\b`),
    re(String.raw`${CP}ss\s+-[a-zA-Z]*[tulnp]`),
    re(String.raw`${CP}ps\s+(?:-?[a-z]*[ae][a-z]*[fux]|aux|-ef)\b`),
    re(String.raw`\bcat\s+\/etc\/(?:passwd|group|issue|os-release|hosts|resolv\.conf)\b`),
    re(String.raw`\bcrontab\s+-l\b`),
    re(String.raw`\bgetent\s+passwd\b`),
    re(String.raw`\bfind\s+\/[^;|&\n]{0,60}-writable\b`),
  ]),
];

/** Public description of every rule (for documentation and for the UI's rule list). */
export const RULE_INFO: RuleInfo[] = RULES.map(({ test: _test, ...info }) => info);

const RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
export const severityRank = (s: Severity): number => RANK[s];

/**
 * Matches one command against the rule list. `context` limits rules that only make sense in an interactive shell
 * (for instance "edits crontab" is meaningless inside a cron job). Findings are sorted by severity.
 */
export function analyzeCommand(command: string, context: RuleContext = 'shell'): CommandFinding[] {
  const text = normalize(command.length > MAX_COMMAND_CHARS ? command.slice(0, MAX_COMMAND_CHARS) : command);
  if (!text) return [];
  const out: CommandFinding[] = [];
  for (const r of RULES) {
    if (!r.contexts.includes(context)) continue;
    let hit: string | null = null;
    for (const t of r.test) {
      if (typeof t === 'function') hit = t(text);
      else {
        const m = t.exec(text);
        hit = m ? m[0] : null;
      }
      if (hit !== null) break;
    }
    if (hit !== null) out.push({ rule: r.id, category: r.category, severity: r.severity, title: r.title, why: r.why, benign: r.benign, match: hit.trim().slice(0, 160) });
  }
  return out.sort((a, b) => RANK[b.severity] - RANK[a.severity]);
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * File arguments of every `chmod` in the command that sets an execute bit (chmod +x f, chmod 755 f), with the index
 * at which the chmod starts in the normalised command. Used to follow download → chmod → run sequences.
 */
export function chmodExecTargets(command: string): { target: string; index: number }[] {
  const text = normalize(command.length > MAX_COMMAND_CHARS ? command.slice(0, MAX_COMMAND_CHARS) : command);
  const rx = new RegExp(String.raw`\bchmod\s+(?:-\w+\s+)*${EXEC_MODE}\s+([^;|&\n]+)`, 'g');
  const out: { target: string; index: number }[] = [];
  for (let m = rx.exec(text); m !== null; m = rx.exec(text)) {
    for (const tok of m[1].trim().split(' ')) {
      if (/^\d*[<>]/.test(tok)) break;
      if (!tok || tok.startsWith('-')) continue;
      out.push({ target: tok.replace(/^["']|["']$/g, ''), index: m.index });
    }
  }
  return out;
}

/** Index (in the normalised command) at which the command starts a file with this base name (./name, /path/name, sh name, python name), or -1. */
export function runsFile(command: string, base: string): number {
  if (!base) return -1;
  const text = normalize(command.length > MAX_COMMAND_CHARS ? command.slice(0, MAX_COMMAND_CHARS) : command);
  const rx = new RegExp(String.raw`(?:^|[;&|(]\s*|\bsudo\s+(?:${SUDO_OPTS})*|\bnohup\s+|\bsetsid\s+|\bexec\s+|\b${SH}\s+(?:-\S+\s+)*|\bpython[0-9.]*\s+|\bperl\s+)(?:\.\/|[^\s;|&()]*\/)?${escapeRe(base)}(?=$|[\s;&|)])`);
  const m = rx.exec(text);
  return m ? m.index : -1;
}

/** True when the command contains the file name as a whole argument or path component (used to link a download to a later chmod). */
export function mentionsFile(command: string, base: string): boolean {
  if (!base) return false;
  const text = normalize(command.length > MAX_COMMAND_CHARS ? command.slice(0, MAX_COMMAND_CHARS) : command);
  return new RegExp(String.raw`(?:^|[\s/='"])${escapeRe(base)}(?=$|[\s'";&|?])`).test(text);
}

const WRAPPERS = /^(?:sudo|nohup|time|exec|command|builtin|nice|ionice|setsid|stdbuf|env|xargs|watch|timeout|strace|ltrace)$/;
const ASSIGN = /^[A-Za-z_][A-Za-z0-9_]*=/;
/** Options that take a value for the wrappers we look through (sudo -u root, nice -n 10, ...). */
const WRAPPER_VALUE_OPTS: Record<string, RegExp> = {
  sudo: /^-[ugCDhpRTU]$/,
  nice: /^-n$/,
  ionice: /^-[cn]$/,
  timeout: /^-[ks]$/,
  strace: /^-[eoEpsSuP]$/,
  env: /^-[uCS]$/,
};

/**
 * The first real word of a command line: VAR=value prefixes and wrappers such as sudo, nohup, nice or timeout are
 * skipped (with their options). `word` keeps its path; `wrapper` is the last wrapper seen ('' if none), which is
 * useful when nothing follows it (for example `sudo -l`).
 */
export function leadingWord(command: string): { word: string; wrapper: string } {
  const toks = command.trim().split(/\s+/);
  let i = 0;
  let wrapper = '';
  while (i < toks.length) {
    const t = toks[i];
    if (ASSIGN.test(t)) i++;
    else if (WRAPPERS.test(t)) {
      wrapper = t;
      i++;
    } else if (wrapper && t.startsWith('-')) {
      i += WRAPPER_VALUE_OPTS[wrapper]?.test(t) ? 2 : 1;
    } else if (wrapper === 'timeout' && /^\d+(?:\.\d+)?[smhd]?$/.test(t)) i++;
    else break;
  }
  return { word: toks[i] ?? '', wrapper };
}
