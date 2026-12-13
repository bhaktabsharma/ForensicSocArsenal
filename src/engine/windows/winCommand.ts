/**
 * Command-line and path heuristics shared by the Windows artefact analyzers (scheduled tasks, autoruns, PowerShell
 * logs, Defender events).
 *
 * Same contract as the Linux rules: text is only matched, never run, resolved or fetched. Every rule states why it
 * matters AND a common innocent explanation; a hit is a lead, and no hit never means safe (obfuscation, variables
 * and scripts defeat text matching). Patterns use bounded repetition, input is cut at `maxChars`, and the tests run
 * hostile strings against every rule with a time limit.
 *
 * Windows specifics handled before matching: matching is case-insensitive; caret escapes (`p^ow^ershell`) and
 * PowerShell backticks (`I`E`X`) are stripped in a second "folded" copy that is matched too; en/em dashes, which
 * PowerShell accepts as parameter prefixes, are folded to `-`.
 */
import { severityRank, type Category, type CommandFinding, type Severity } from '../linux/commandRules';

export type { Category, CommandFinding, Severity };

export interface WinRuleInfo {
  id: string;
  category: Category;
  severity: Severity;
  title: string;
  why: string;
  benign: string;
}

export const MAX_WIN_COMMAND_CHARS = 20_000;

export type WinMatcher = RegExp | ((text: string) => string | null);
type Matcher = WinMatcher;
/** A rule supplied by a specific analyzer (for example PowerShell script content) and run together with the shared ones. */
export interface WinRule extends WinRuleInfo {
  test: Matcher[];
}

/** Build an analyzer-specific rule. The id is used as given (give it your own prefix). */
export const winRule = (id: string, category: Category, severity: Severity, title: string, why: string, benign: string, test: Matcher[]): WinRule => ({ id, category, severity, title, why, benign, test });

const rule = (id: string, category: Category, severity: Severity, title: string, why: string, benign: string, test: Matcher[]): WinRule => ({ id: `win.${id}`, category, severity, title, why, benign, test });

/** Every prefix of `word` of at least `min` letters (PowerShell accepts unambiguous parameter prefixes): prefixes('abc',1) = a(?:b(?:c)?)? */
function prefixes(word: string, min: number): string {
  let tail = '';
  for (let i = word.length - 1; i >= min; i--) tail = `(?:${word[i]}${tail})?`;
  return word.slice(0, min) + tail;
}
const P = (word: string, min: number) => prefixes(word, min);

const B64 = String.raw`[A-Za-z0-9+/]{8,}={0,2}`;
const ENC_FLAG = String.raw`(?<![\w-])-(?:${P('encodedcommand', 1)}|ec)\s+`;
const PS = String.raw`\b(?:powershell|pwsh)(?:\.exe)?\b`;
const WIN_ENV_WRITABLE = String.raw`%(?:temp|tmp|appdata|localappdata|userprofile|public|programdata|homepath|allusersprofile)%`;
const WRITABLE_DIR = String.raw`(?:${WIN_ENV_WRITABLE}|[a-z]:\\users\\[^\\\s"']{1,64}\\(?:appdata|downloads|desktop|documents|music|pictures|videos)|[a-z]:\\users\\public|[a-z]:\\windows\\(?:temp|tasks|debug|help|fonts|tracing|registration\\crmlog|servicing\\logs)|[a-z]:\\programdata|[a-z]:\\perflogs|[a-z]:\\\$recycle\.bin|\\appdata\\(?:local|roaming)|\\temp)`;
const EXEC_EXT = String.raw`(?:exe|dll|bat|cmd|ps1|vbs|vbe|js|jse|wsf|scr|hta|sct|msi|cpl|com|pif|lnk)`;
const SERVICES_ABUSED = String.raw`(?:pastebin\.com|paste\.ee|hastebin\.com|ghostbin\.\w+|transfer\.sh|ix\.io|0x0\.st|file\.io|anonfiles\.\w+|temp\.sh|bashupload\.com|gofile\.io|catbox\.moe|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|serveo\.net|localhost\.run|webhook\.site|requestbin\.\w+|pipedream\.net|interact\.sh|oast\.(?:pro|live|site|online|fun|me)|discord(?:app)?\.com\/api\/webhooks|cdn\.discordapp\.com\/attachments|api\.telegram\.org\/bot[\w:-]{0,60}\/send)`;

const MASQUERADE_NAMES = ['svchost', 'lsass', 'csrss', 'smss', 'wininit', 'winlogon', 'services', 'spoolsv', 'taskhost', 'taskhostw', 'taskeng', 'dwm', 'conhost', 'explorer', 'rundll32', 'dllhost', 'searchindexer', 'lsm', 'audiodg', 'ctfmon', 'sihost', 'runtimebroker', 'wmiprvse', 'fontdrvhost', 'backgroundtaskhost'];

const RULES: WinRule[] = [
  // ------------------------------------------------------------ PowerShell launch style
  rule('ps-encoded', 'obfuscation', 'high', 'PowerShell runs an encoded command', 'The script is passed as base64 (UTF-16), so its content is hidden from a casual look at the command line and from simple keyword matching. The decoded text is shown and analysed below when it can be decoded.', 'Management tools (SCCM, Intune, some installers and monitoring agents) pass encoded commands to avoid quoting problems.', [new RegExp(String.raw`${PS}[^\n]{0,300}?${ENC_FLAG}${B64}`, 'i')]),
  rule('ps-hidden-window', 'defense-evasion', 'medium', 'Hides the window', 'A hidden window means nobody sitting at the machine sees the command run.', 'Background maintenance tasks and logon scripts are routinely hidden so users are not disturbed.', [new RegExp(String.raw`(?<![\w-])-${P('windowstyle', 1)}\s+(?:hidden|hid|h|1)\b`, 'i')]),
  rule('ps-policy-bypass', 'defense-evasion', 'low', 'Bypasses the PowerShell execution policy', 'Execution policy is a guard rail, not a security boundary, but passing -ExecutionPolicy Bypass shows the script was expected to be blocked by the machine\'s settings.', 'Administrators use it constantly to run their own unsigned scripts.', [new RegExp(String.raw`(?<![\w-])-(?:${P('executionpolicy', 2)}|ep)\s+(?:bypass|unrestricted|byp)\b`, 'i')]),
  rule('ps-version-downgrade', 'defense-evasion', 'high', 'Starts PowerShell version 2', 'Version 2 has no script-block logging, no AMSI and no constrained language mode, so downgrading to it avoids most PowerShell telemetry.', 'Old software that genuinely needs the v2 engine (rare today).', [new RegExp(String.raw`${PS}[^\n]{0,200}?(?<![\w-])-${P('version', 1)}\s+2(?:\.0)?\b`, 'i')]),
  rule('ps-download-exec', 'execution', 'high', 'Downloads code and runs it in memory', 'Content fetched from the network is passed to Invoke-Expression, so nothing is saved for review and the remote server decides what runs.', 'Some installers and bootstrap scripts are documented this way (package managers, cloud agent installers).', [
    new RegExp(String.raw`\b(?:iex|invoke-expression)\b[^\n]{0,300}?\b(?:downloadstring|net\.webclient|invoke-webrequest|iwr|irm|invoke-restmethod|start-bitstransfer)\b`, 'i'),
    new RegExp(String.raw`\b(?:downloadstring|invoke-webrequest|iwr|irm|invoke-restmethod)\b[^\n]{0,300}?\|\s*(?:iex|invoke-expression)\b`, 'i'),
    new RegExp(String.raw`\|\s*(?:iex|invoke-expression)\b[^\n]{0,20}$`, 'i'),
  ]),
  rule('ps-download-file', 'execution', 'medium', 'PowerShell downloads from a URL', 'Fetching a file or page from a URL is how a payload or next stage is usually brought in.', 'Update checks, package installs and inventory scripts do the same.', [new RegExp(String.raw`\b(?:downloadfile|downloaddata|downloadstring|start-bitstransfer|invoke-webrequest|iwr|irm|invoke-restmethod|net\.webclient)\b[^\n]{0,200}?https?:\/\/`, 'i')]),
  rule('ps-amsi-tamper', 'defense-evasion', 'high', 'Touches AMSI internals', 'AMSI is how PowerShell hands script text to the antivirus engine; code that references its internals is usually trying to switch it off.', 'Security researchers and red-team tooling; very rare in ordinary administration.', [/\b(?:amsiutils|amsiinitfailed|amsicontext|amsiscanbuffer|amsi\.dll)\b/i]),
  rule('ps-memory-load', 'execution', 'high', 'Loads or injects code in memory', 'Reflection loading and the Win32 memory/thread APIs are how a script runs a compiled payload without writing it to disk.', 'Developers, some admin modules and security tools use the same calls.', [/\breflection\.assembly\]::load(?:file|from)?\b/i, /\b(?:virtualalloc(?:ex)?|writeprocessmemory|createremotethread|ntcreatethreadex|queueuserapc|rtlmovememory|virtualprotect)\b/i]),
  rule('ps-decode-routine', 'obfuscation', 'medium', 'Decodes data inside the script', 'Base64 decoding, XOR and character-code arrays are the usual way a script rebuilds a hidden payload at run time.', 'Scripts that read stored credentials, certificates or config blobs also decode base64.', [/\bfrombase64string\b/i, /(?<![\w-])-bxor\b/i, /\[char\[\]\]/i]),
  rule('ps-compressed-payload', 'obfuscation', 'high', 'Decompresses an embedded payload', 'A base64 blob that is then inflated (Deflate/Gzip) is a standard way to pack a large script so it cannot be read or matched. This tool does not decompress it, so its contents were not analysed.', 'Some installers and modules ship compressed resources.', [new RegExp(String.raw`\b(?:deflatestream|gzipstream)\b[^\n]{0,400}?\bfrombase64string\b`, 'i'), new RegExp(String.raw`\bfrombase64string\b[^\n]{0,400}?\b(?:deflatestream|gzipstream)\b`, 'i')]),
  rule('cmd-obfuscation', 'obfuscation', 'medium', 'Command-line obfuscation', 'Caret escapes inside a word (c^m^d) and environment-variable substrings (%COMSPEC:~-7,3%) rebuild a command name so keyword matching misses it.', 'Rare in legitimate batch files.', [/\b\w(?:\^\w){2,}/, /%\w{1,20}:~-?\d{1,3}(?:,-?\d{1,3})?%/]),

  // ------------------------------------------------------------ living-off-the-land binaries
  rule('certutil-abuse', 'execution', 'high', 'certutil used to download or decode', 'certutil is a certificate tool that can also fetch a URL (-urlcache) or decode base64/hex files, which makes it a convenient downloader and unpacker.', 'Genuine certificate work does not use -urlcache or -decode; a few installers do.', [new RegExp(String.raw`\bcertutil(?:\.exe)?\b[^\n]{0,200}?(?<![\w-])-(?:urlcache|decode|decodehex|verifyctl)\b`, 'i')]),
  rule('bitsadmin-abuse', 'execution', 'medium', 'bitsadmin transfer or job', 'BITS jobs download in the background and can run a command when they finish (/SetNotifyCmdLine), which is both a downloader and a persistence trick.', 'Software updaters and deployment tools use BITS.', [new RegExp(String.raw`\bbitsadmin(?:\.exe)?\b[^\n]{0,200}?\/(?:transfer|addfile|setnotifycmdline|create)\b`, 'i')]),
  rule('mshta-remote', 'execution', 'high', 'mshta runs a remote or inline script', 'mshta executes HTML applications with full script access; pointing it at a URL or a javascript:/vbscript: string runs code that is not on disk.', 'Almost none today; a few legacy in-house .hta tools.', [new RegExp(String.raw`\bmshta(?:\.exe)?\b[^\n]{0,200}?(?:https?:|javascript:|vbscript:|\\\\)`, 'i')]),
  rule('script-host', 'execution', 'medium', 'Runs a script through a Windows script host', 'wscript, cscript and mshta run VBScript/JScript files that need no compiler and are a common first-stage format.', 'Legacy logon and admin scripts are still written in VBScript.', [new RegExp(String.raw`\b(?:wscript|cscript|mshta)(?:\.exe)?\b[^\n]{0,200}?\.(?:vbs|vbe|js|jse|wsf|wsh|hta|sct)\b`, 'i')]),
  rule('regsvr32-scriptlet', 'execution', 'high', 'regsvr32 loads a scriptlet', 'regsvr32 with /i: and scrobj.dll runs a remote or local .sct script without a DLL, a well-known way to run code through a signed Microsoft binary.', 'Registering ordinary COM DLLs uses regsvr32 but not scrobj.dll or a URL.', [new RegExp(String.raw`\bregsvr32(?:\.exe)?\b[^\n]{0,200}?(?:\/i:\s*["']?https?:|scrobj\.dll|\/i:\S{1,200}\.sct)`, 'i')]),
  rule('rundll32-proxy', 'execution', 'high', 'rundll32 used to run script or remote content', 'A few rundll32 entry points (mshtml, advpack, url.dll, javascript:) execute script or open remote content through a signed binary.', 'Rarely legitimate outside Windows itself; shell extensions use other entry points.', [
    new RegExp(String.raw`\brundll32(?:\.exe)?\s+(?:javascript|vbscript):`, 'i'),
    new RegExp(String.raw`\brundll32(?:\.exe)?\b[^\n]{0,80}?(?:mshtml(?:\.dll)?,\s*RunHTMLApplication|url\.dll,\s*(?:FileProtocolHandler|OpenURL)|advpack\.dll,\s*(?:LaunchINFSection|RegisterOCX)|ieadvpack\.dll,|pcwutl\.dll,\s*LaunchApplication|zipfldr\.dll,\s*RouteTheCall|shdocvw\.dll,\s*OpenURL|dfshim\.dll,\s*ShOpenVerbShortcut)`, 'i'),
  ]),
  rule('wmic-abuse', 'execution', 'high', 'wmic starts a process, targets another host or loads a remote stylesheet', 'wmic process call create runs a command (locally or on a remote node), and /format: with a URL runs a remote XSL stylesheet.', 'Older admin scripts use wmic for remote management; wmic is deprecated.', [new RegExp(String.raw`\bwmic(?:\.exe)?\b[^\n]{0,200}?(?:process\s+call\s+create|\/node:|\/format:\s*["']?https?:)`, 'i')]),
  rule('msiexec-remote', 'execution', 'medium', 'msiexec installs from a URL', 'An installer fetched from the network and run quietly is a way to execute a payload through a trusted binary.', 'Remote MSI installs are a normal deployment method.', [new RegExp(String.raw`\bmsiexec(?:\.exe)?\b[^\n]{0,100}?https?:\/\/`, 'i')]),
  rule('proxy-exec-lolbin', 'execution', 'low', 'Runs code through a developer or compatibility utility', 'InstallUtil, regasm, msbuild, cmstp, forfiles, pcalua and similar signed tools can launch arbitrary code and are sometimes chosen to avoid application allow-listing.', 'Developers and build servers use msbuild, installutil and regasm every day.', [new RegExp(String.raw`(?<![\w-])(?:installutil|regasm|regsvcs|msbuild|cmstp|pcalua|forfiles|ieexec|odbcconf|presentationhost|mavinject|infdefaultinstall|syncappvpublishingserver|rcsi|appvlp)(?:\.exe)?(?=\s|$|")`, 'i')]),
  rule('remote-exec-tool', 'execution', 'medium', 'Remote-execution tool', 'PsExec-style tools run commands on another machine and are favoured for lateral movement.', 'Core sysadmin tooling.', [/(?<![\w-])(?:psexec(?:64|svc)?|paexec|winrs|wmiexec|smbexec|atexec|dcomexec)(?:\.exe|\.py)?(?=\s|$|")/i]),
  rule('double-extension', 'obfuscation', 'high', 'Document-style name that is really a program', 'A name such as invoice.pdf.exe relies on hidden file extensions to look like a document.', 'Almost never legitimate.', [/\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|rtf|zip)\.(?:exe|scr|com|bat|cmd|js|jse|vbs|vbe|wsf|lnk|pif)\b/i]),

  // ------------------------------------------------------------ locations
  rule('exec-user-writable', 'execution', 'medium', 'Runs a file from a user-writable location', 'Temp, AppData, Downloads, Public, ProgramData and similar folders can be written by ordinary users, so malware can be placed there without admin rights.', 'Per-user updaters and installers (Teams, OneDrive, Chrome, Zoom) legitimately live under AppData and run from there.', [new RegExp(String.raw`${WRITABLE_DIR}[^\s"']{0,260}\.${EXEC_EXT}\b`, 'i')]),
  rule('remote-path-exec', 'execution', 'medium', 'Runs a file from a network share or URL', 'Code that lives on another machine can change without anything changing locally, and shares are a common staging point.', 'Logon scripts and software deployment routinely run from NETLOGON, SYSVOL or a software share.', [new RegExp(String.raw`\\\\[\w.-]{1,255}\\[\w$.-]{1,255}\\[^\s"']{0,260}\.${EXEC_EXT}\b`, 'i')]),
  rule('masquerade', 'obfuscation', 'high', 'System-process name outside the Windows folder', 'Attackers name their program svchost.exe, lsass.exe and the like so it blends into a process list; the real ones live under C:\\Windows.', 'Portable or test copies of system tools; software that ships its own helper with a similar name.', [
    (t) => {
      const m = new RegExp(String.raw`(?:^|["\s=])((?:[a-z]:\\|%\w+%\\|\\\\)(?:[^"\n]{0,260}?\\)?(?:${MASQUERADE_NAMES.join('|')})\.exe)\b`, 'i').exec(t);
      if (!m) return null;
      return /^(?:[a-z]:\\windows\\|%(?:systemroot|windir)%\\)/i.test(m[1]) ? null : m[1];
    },
  ]),

  // ------------------------------------------------------------ persistence
  rule('persist-schtasks', 'persistence', 'medium', 'Creates a scheduled task', 'Scheduled tasks survive reboots and can run as SYSTEM, which is why they are a favourite persistence and privilege mechanism.', 'Installers and admin scripts create tasks all the time.', [new RegExp(String.raw`\bschtasks(?:\.exe)?\b[^\n]{0,200}?\/create\b`, 'i'), /\b(?:register-scheduledtask|new-scheduledtask)\b/i]),
  rule('persist-service', 'persistence', 'medium', 'Creates or re-points a service', 'A service starts at boot, usually as SYSTEM; creating one or changing its binary path is a common way to persist or escalate.', 'Software installation and driver setup.', [new RegExp(String.raw`\bsc(?:\.exe)?\s+(?:\\\\\S{1,255}\s+)?create\b`, 'i'), /\bnew-service\b/i, new RegExp(String.raw`\bsc(?:\.exe)?\s+(?:\\\\\S{1,255}\s+)?config\b[^\n]{0,100}?\bbinpath\b`, 'i')]),
  rule('persist-registry', 'persistence', 'medium', 'Writes an auto-start registry value', 'Run/RunOnce keys, Winlogon Shell/Userinit, Image File Execution Options and AppInit_DLLs all make Windows start a program for you.', 'Installers write Run keys; IFEO is also used by debuggers and accessibility tools.', [new RegExp(String.raw`\b(?:reg(?:\.exe)?\s+(?:add|import)|new-itemproperty|set-itemproperty)\b[^\n]{0,250}?(?:\\run(?:once)?(?:ex)?\b|winlogon\\(?:shell|userinit)|image file execution options|appinit_dlls|userinitmprlogonscript)`, 'i')]),
  rule('persist-startup-folder', 'persistence', 'medium', 'Writes to a Startup folder', 'Anything placed in a Startup folder runs at every logon.', 'Some installers add shortcuts here.', [new RegExp(String.raw`\b(?:copy|move|xcopy|robocopy|mklink|out-file|set-content|add-content|new-item)\b[^\n]{0,250}?\\start menu\\programs\\startup\b`, 'i')]),
  rule('persist-wmi', 'persistence', 'high', 'Creates a WMI event subscription', 'A permanent WMI event filter bound to a command or script consumer runs code on a trigger and leaves almost nothing in the usual autostart places.', 'A few monitoring and management products; very rare otherwise.', [/\b(?:commandlineeventconsumer|activescripteventconsumer|__filtertoconsumerbinding|__eventfilter)\b/i]),

  // ------------------------------------------------------------ defence evasion / impact
  rule('defender-tamper', 'defense-evasion', 'high', 'Weakens or stops Microsoft Defender', 'Turning off real-time protection or adding exclusions is how malware (and ransomware before it encrypts) stops the antivirus from seeing it.', 'Administrators add exclusions for build servers and databases; security products replace Defender.', [
    new RegExp(String.raw`\bset-mppreference\b[^\n]{0,250}?(?<![\w-])-disable\w+\s+(?:\$true|1)\b`, 'i'),
    new RegExp(String.raw`\badd-mppreference\b[^\n]{0,150}?(?<![\w-])-exclusion(?:path|extension|process|ipaddress)\b`, 'i'),
    new RegExp(String.raw`\b(?:sc(?:\.exe)?|net1?)\s+(?:stop|config|delete)\s+(?:windefend|sense|wdfilter|wdnissvc|wdboot)\b`, 'i'),
    new RegExp(String.raw`\breg(?:\.exe)?\s+add\b[^\n]{0,250}?windows defender[^\n]{0,250}?disable(?:antispyware|antivirus|realtimemonitoring|behaviormonitoring|ioavprotection|onaccessprotection|scriptscanning)`, 'i'),
    /\bmpcmdrun(?:\.exe)?\b[^\n]{0,60}?-removedefinitions\b/i,
  ]),
  rule('firewall-off', 'defense-evasion', 'high', 'Turns the Windows firewall off', 'Disabling the host firewall opens every listening service to the network.', 'Lab machines, imaging and troubleshooting.', [new RegExp(String.raw`\bnetsh(?:\.exe)?\s+advfirewall\s+set\s+\w+\s+state\s+off\b`, 'i'), /\bnetsh(?:\.exe)?\s+firewall\s+set\s+opmode\s+(?:mode=)?disable\b/i, new RegExp(String.raw`\bset-netfirewallprofile\b[^\n]{0,100}?-enabled\s+false\b`, 'i')]),
  rule('log-clear', 'defense-evasion', 'high', 'Clears event logs or the USN journal', 'Wiping logs removes the record of what happened; event-log clearing is itself logged (Security 1102, System 104) when the log service is still running.', 'Lab resets, imaging and storage-pressure clean-ups.', [new RegExp(String.raw`\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b`, 'i'), /\b(?:clear-eventlog|remove-eventlog)\b/i, /\bfsutil(?:\.exe)?\s+usn\s+deletejournal\b/i, new RegExp(String.raw`\bauditpol(?:\.exe)?\b[^\n]{0,60}?\/(?:clear|remove)\b`, 'i')]),
  rule('backup-destroy', 'impact', 'critical', 'Deletes backups or shadow copies', 'Removing Volume Shadow Copies and backup catalogues, or disabling recovery, is the standard step ransomware takes before encrypting.', 'Backup administrators reclaiming space, and imaging scripts.', [
    new RegExp(String.raw`\bvssadmin(?:\.exe)?\s+(?:delete\s+shadows|resize\s+shadowstorage)\b`, 'i'),
    new RegExp(String.raw`\bwmic(?:\.exe)?\b[^\n]{0,60}?shadowcopy\s+delete\b`, 'i'),
    new RegExp(String.raw`\bbcdedit(?:\.exe)?\b[^\n]{0,100}?(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)\b`, 'i'),
    /\bwbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup|backup)\b/i,
    new RegExp(String.raw`\bdiskshadow(?:\.exe)?\b[^\n]{0,60}?delete\s+shadows\b`, 'i'),
    new RegExp(String.raw`\bwin32_shadowcopy\b[^\n]{0,80}?\bdelete\b`, 'i'),
  ]),
  rule('uac-weaken', 'privilege-escalation', 'medium', 'Weakens UAC remote restrictions', 'EnableLUA and LocalAccountTokenFilterPolicy control whether administrator tokens are filtered; loosening them makes remote administrative use of local accounts easier.', 'Some deployment and legacy remote-admin setups set LocalAccountTokenFilterPolicy.', [new RegExp(String.raw`(?:\/v\s+|-name\s+)(?:enablelua|localaccounttokenfilterpolicy)\b`, 'i')]),
  rule('rdp-enable', 'persistence', 'medium', 'Enables Remote Desktop', 'Turning RDP on (or opening its firewall rule) gives an interactive way back into the machine.', 'Administrators enable RDP routinely.', [new RegExp(String.raw`\bfdenytsconnections\b[^\n]{0,60}?(?:\/d\s+0|-value\s+0|0x0{1,8}\b)`, 'i'), new RegExp(String.raw`\bnetsh(?:\.exe)?\b[^\n]{0,60}?(?:remote desktop|remotedesktop)[^\n]{0,60}?enable\s*=\s*(?:yes|true)`, 'i')]),
  rule('tunnel-portproxy', 'exfiltration', 'high', 'Port forwarding or reverse tunnel', 'portproxy rules and reverse SSH/plink tunnels let an outside party reach internal hosts through this machine.', 'Admin port-forwarding for a service migration or remote support.', [/\bnetsh(?:\.exe)?\s+interface\s+portproxy\s+add\b/i, new RegExp(String.raw`\bplink(?:\.exe)?\b[^\n]{0,100}?\s-R\b`, 'i'), new RegExp(String.raw`\bssh(?:\.exe)?\b[^\n]{0,80}?\s-[A-Za-z]*R\s+\d{1,5}:`, 'i')]),
  rule('suspicious-host', 'exfiltration', 'medium', 'Mentions a service often abused for payloads or exfiltration', 'Paste sites, anonymous file hosts, tunnelling and webhook services are cheap and disposable. (The list is short and fixed; it is not a reputation check.)', 'All of them have legitimate uses.', [new RegExp(String.raw`\b${SERVICES_ABUSED}`, 'i')]),

  // ------------------------------------------------------------ credentials, accounts, discovery
  rule('cred-dump', 'credential-access', 'critical', 'Credential-dumping pattern', 'Dumping LSASS memory, saving the SAM/SECURITY/SYSTEM hives or reading ntds.dit extracts password hashes for offline cracking and reuse.', 'Authorised penetration tests and forensic acquisition use the same commands.', [
    /\b(?:mimikatz|sekurlsa|lsadump|invoke-mimikatz|out-minidump)\b/i,
    new RegExp(String.raw`\bprocdump(?:64)?(?:\.exe)?\b[^\n]{0,100}?\blsass\b`, 'i'),
    new RegExp(String.raw`\breg(?:\.exe)?\s+save\s+["']?(?:hklm|hkey_local_machine)\\(?:sam|security|system)\b`, 'i'),
    new RegExp(String.raw`\bntdsutil(?:\.exe)?\b[^\n]{0,100}?(?:\bifm\b|ntds)`, 'i'),
    /\bntds\.dit\b/i,
  ]),
  rule('lsass-minidump', 'credential-access', 'critical', 'comsvcs MiniDump (LSASS dump)', 'rundll32 comsvcs.dll, MiniDump writes a process\'s memory to a file; aimed at lsass.exe it captures credentials using only a signed Microsoft DLL.', 'Very rarely used on a non-LSASS process for debugging.', [new RegExp(String.raw`\bcomsvcs(?:\.dll)?\b[^\n]{0,20}?(?:minidump|#\s*\+?0*24\b)`, 'i')]),
  rule('attack-tooling', 'tooling', 'high', 'Names a well-known offensive tool', 'These names belong to public post-exploitation and credential tools, so seeing one in a command or path usually means that tool was run or staged.', 'Authorised red-team work, training labs, or an administrator testing detections.', [/(?<![\w-])(?:mimikatz|rubeus|sharphound|bloodhound|lazagne|seatbelt|sharpdump|crackmapexec|impacket|meterpreter|powersploit|powerview|invoke-kerberoast|nishang|cobalt\s?strike|cobaltstrike)(?![\w-])/i]),
  rule('account-add', 'persistence', 'high', 'Creates a user or adds to a privileged group', 'A new local account, or an existing one added to Administrators or Remote Desktop Users, is a quiet way to keep access.', 'Provisioning and help-desk scripts.', [new RegExp(String.raw`\bnet1?(?:\.exe)?\s+user\b[^\n]{0,100}?\/add\b`, 'i'), new RegExp(String.raw`\bnet1?(?:\.exe)?\s+localgroup\s+(?:administrators|"?remote desktop users"?|"?backup operators"?)\s+[^\n]{0,80}?\/add\b`, 'i'), /\bnew-localuser\b/i, new RegExp(String.raw`\badd-localgroupmember\b[^\n]{0,60}?administrators`, 'i')]),
  rule('recon-command', 'discovery', 'low', 'Host or domain discovery command', 'Attackers enumerate who they are, who the admins are and what the network looks like before moving on.', 'The same commands are what administrators run to troubleshoot.', [new RegExp(String.raw`\b(?:whoami\s+\/(?:all|priv|groups)|net1?\s+(?:group|localgroup|view|accounts|share)\b|nltest\s+\/|dsquery|adfind|quser|qwinsta|systeminfo|tasklist\s+\/(?:v|svc)|arp\s+-a|netstat\s+-ano|ipconfig\s+\/all|klist\b)`, 'i')]),
];

export const WIN_RULE_INFO: WinRuleInfo[] = RULES.map(({ test: _t, ...info }) => info);

// ---------------------------------------------------------------------------
// Normalisation

const DASHES = /[\u2013\u2014\u2015]/g;

/** Collapse whitespace, fold PowerShell's en/em-dash parameter prefixes to '-'. Newlines become spaces. */
export function normalizeWin(text: string): string {
  return text.replace(DASHES, '-').replace(/\s+/g, ' ').trim();
}

/** Same text with cmd carets and PowerShell backticks removed; equals the input when there are none. */
const fold = (t: string): string => (t.includes('^') || t.includes('`') ? t.replace(/[\^`]/g, '') : t);

function runRules(text: string, extra: WinRule[] = []): CommandFinding[] {
  const folded = fold(text);
  const out: CommandFinding[] = [];
  for (const r of extra.length ? [...RULES, ...extra] : RULES) {
    let hit: string | null = null;
    for (const view of folded === text ? [text] : [text, folded]) {
      for (const t of r.test) {
        if (typeof t === 'function') hit = t(view);
        else {
          const m = t.exec(view);
          hit = m ? m[0] : null;
        }
        if (hit !== null) break;
      }
      if (hit !== null) break;
    }
    if (hit !== null) out.push({ rule: r.id, category: r.category, severity: r.severity, title: r.title, why: r.why, benign: r.benign, match: hit.trim().slice(0, 160) });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Encoded content

export interface DecodedBlock {
  /** Where it came from: "-EncodedCommand" or "FromBase64String". */
  via: string;
  /** The base64 text, cut to 80 characters for display. */
  encoded: string;
  /** Decoded text (cut at maxChars). */
  text: string;
  findings: CommandFinding[];
  /** 1 for text found in the input, 2 for text found inside a decoded block. */
  depth: number;
}

/** ASCII text and Latin-1 letters only: random bytes read as UTF-16 land in CJK and symbol blocks, so those do not count as text. Scripts written mostly in other alphabets are therefore reported as undecoded rather than shown. */
const printableRatio = (s: string): number => {
  if (!s) return 0;
  let ok = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127) || (c >= 160 && c < 256)) ok++;
  }
  return ok / s.length;
};

/** Base64 → text. `prefer` utf-16le for -EncodedCommand. Returns null for binary or invalid data. */
export function decodeBase64Text(b64: string, prefer: 'utf-16le' | 'auto' = 'auto'): string | null {
  const clean = b64.replace(/\s+/g, '');
  if (clean.length < 8 || clean.length > 400_000) return null;
  let bin: string;
  try {
    bin = atob(clean + '='.repeat((4 - (clean.length % 4)) % 4));
  } catch {
    return null;
  }
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  const tryDecode = (enc: string): string | null => {
    try {
      const s = new TextDecoder(enc, { fatal: false }).decode(bytes).replace(/^\uFEFF/, '');
      return printableRatio(s) >= 0.9 ? s : null;
    } catch {
      return null;
    }
  };
  if (prefer === 'utf-16le') return tryDecode('utf-16le');
  let nul = 0;
  for (let i = 1; i < Math.min(bytes.length, 200); i += 2) if (bytes[i] === 0) nul++;
  const looks16 = bytes.length >= 4 && nul / Math.min(Math.floor(bytes.length / 2), 100) > 0.4;
  return (looks16 ? tryDecode('utf-16le') : null) ?? tryDecode('utf-8');
}

interface Encoded {
  via: string;
  b64: string;
  prefer: 'utf-16le' | 'auto';
}

function findEncoded(text: string): Encoded[] {
  const out: Encoded[] = [];
  const enc = new RegExp(String.raw`${PS}[^\n]{0,300}?${ENC_FLAG}(${B64})`, 'gi');
  for (let m = enc.exec(text); m !== null && out.length < 8; m = enc.exec(text)) out.push({ via: '-EncodedCommand', b64: m[1], prefer: 'utf-16le' });
  const fb = /\bfrombase64string\s*\(\s*(?:\[\w+\]\s*)?['"]([A-Za-z0-9+/=]{24,})['"]/gi;
  for (let m = fb.exec(text); m !== null && out.length < 8; m = fb.exec(text)) out.push({ via: 'FromBase64String', b64: m[1], prefer: 'auto' });
  return out;
}

// ---------------------------------------------------------------------------
// Public analysis

export interface WinAnalysis {
  /** Findings in the text itself plus those in decoded content, one per rule, highest severity first. */
  findings: CommandFinding[];
  decoded: DecodedBlock[];
  /** The input was longer than the cap and was cut. */
  truncated: boolean;
  /** Encoded blocks found but not shown because they did not decode to text (binary, compressed, or non-Latin text). */
  undecoded: number;
}

export interface WinAnalyzeOptions {
  maxChars?: number;
  /** Decoding levels to follow (default 2: a decoded block that itself contains an encoded block). */
  maxDepth?: number;
  /** Extra rules run on the text and on every decoded block. */
  extraRules?: WinRule[];
}

const MAX_DECODED_BLOCKS = 8;

export function analyzeWinCommand(command: string, opts: WinAnalyzeOptions = {}): WinAnalysis {
  const max = opts.maxChars ?? MAX_WIN_COMMAND_CHARS;
  const truncated = command.length > max;
  const extra = opts.extraRules ?? [];
  const own = runRules(normalizeWin(truncated ? command.slice(0, max) : command), extra);
  const decoded: DecodedBlock[] = [];
  let undecoded = 0;
  const merged = new Map<string, CommandFinding>(own.map((f) => [f.rule, f]));

  const follow = (text: string, depth: number) => {
    if (depth > (opts.maxDepth ?? 2)) return;
    for (const e of findEncoded(text)) {
      if (decoded.length >= MAX_DECODED_BLOCKS) return;
      const t = decodeBase64Text(e.b64, e.prefer);
      if (t === null) {
        undecoded++;
        continue;
      }
      const cut = t.length > max ? t.slice(0, max) : t;
      const findings = runRules(normalizeWin(cut), extra);
      decoded.push({ via: e.via, encoded: e.b64.slice(0, 80), text: cut, findings, depth });
      for (const f of findings) {
        const prev = merged.get(f.rule);
        if (!prev) merged.set(f.rule, f);
      }
      follow(normalizeWin(cut), depth + 1);
    }
  };
  follow(normalizeWin(truncated ? command.slice(0, max) : command), 1);

  const findings = [...merged.values()].sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || a.rule.localeCompare(b.rule));
  return { findings, decoded, truncated, undecoded };
}

// ---------------------------------------------------------------------------
// Command line splitting and image-path classification

export interface SplitCommand {
  exe: string;
  args: string;
}

const EXE_EXT_RX = /^(.+?\.(?:exe|com|bat|cmd|scr|dll|vbs|vbe|js|jse|wsf|ps1|msi|cpl|hta|sys|lnk))(?=\s|$)/i;

/** Splits a Windows command line into program and arguments, tolerating unquoted paths with spaces. */
export function splitCommand(line: string): SplitCommand {
  const s = line.trim();
  if (s.startsWith('"')) {
    const e = s.indexOf('"', 1);
    return e < 0 ? { exe: s.slice(1), args: '' } : { exe: s.slice(1, e), args: s.slice(e + 1).trim() };
  }
  const m = EXE_EXT_RX.exec(s);
  if (m) return { exe: m[1], args: s.slice(m[1].length).trim() };
  const sp = s.search(/\s/);
  return sp < 0 ? { exe: s, args: '' } : { exe: s.slice(0, sp), args: s.slice(sp).trim() };
}

const ENV_MAP: [RegExp, string][] = [
  [/%(?:systemroot|windir)%/gi, 'C:\\Windows'],
  [/%systemdrive%/gi, 'C:'],
  [/%comspec%/gi, 'C:\\Windows\\System32\\cmd.exe'],
  [/%programfiles%/gi, 'C:\\Program Files'],
  [/%programfiles\(x86\)%/gi, 'C:\\Program Files (x86)'],
  [/%programdata%/gi, 'C:\\ProgramData'],
];

/** Expands the system-wide variables whose value is the same on every default install. User-specific ones are left alone. */
export const expandSystemVars = (p: string): string => ENV_MAP.reduce((s, [rx, v]) => s.replace(rx, v), p);

export type PathClass = 'system' | 'program-files' | 'windows-writable' | 'temp' | 'user-profile' | 'public' | 'programdata' | 'staging' | 'unc' | 'url' | 'relative' | 'other';

export function classifyPath(raw: string): PathClass {
  const p = expandSystemVars(raw.trim().replace(/^"|"$/g, '').replace(/\//g, '\\'));
  if (/^[a-z][a-z0-9+.-]{1,10}:\/\//i.test(raw.trim())) return 'url';
  if (/^\\\\(?!\?\\)/.test(p)) return 'unc';
  if (/^(?:[a-z]:\\windows\\(?:temp|tasks|debug|help|fonts|tracing|registration\\crmlog|servicing\\logs)\\|%temp%|%tmp%)/i.test(p) || /\\temp\\/i.test(p)) return 'temp';
  if (/^[a-z]:\\users\\public\\/i.test(p) || /^%public%/i.test(p)) return 'public';
  if (/^[a-z]:\\(?:\$recycle\.bin|perflogs)\\/i.test(p)) return 'staging';
  if (/^[a-z]:\\programdata\\/i.test(p)) return 'programdata';
  if (/^(?:[a-z]:\\users\\[^\\]+\\|%(?:userprofile|appdata|localappdata|homepath)%)/i.test(p)) return 'user-profile';
  if (/^[a-z]:\\windows\\/i.test(p)) return 'system';
  if (/^[a-z]:\\program files(?: \(x86\))?\\/i.test(p)) return 'program-files';
  if (/^[a-z]:\\/i.test(p)) return 'other';
  return 'relative';
}

const byId = new Map(RULES.map((r) => [r.id, r]));
const asFinding = (id: string, match: string): CommandFinding => {
  const r = byId.get(id) as WinRule;
  return { rule: r.id, category: r.category, severity: r.severity, title: r.title, why: r.why, benign: r.benign, match: match.slice(0, 160) };
};

/**
 * Findings about the program path alone (where it lives and what it is called). `relative` paths (bare names such as
 * "powershell.exe") are resolved by Windows through PATH and are not judged by location.
 */
export function analyzeImagePath(path: string): CommandFinding[] {
  const out: CommandFinding[] = [];
  const p = path.trim().replace(/^"|"$/g, '');
  if (!p) return out;
  const cls = classifyPath(p);
  if (cls === 'temp' || cls === 'user-profile' || cls === 'public' || cls === 'programdata' || cls === 'staging') out.push(asFinding('win.exec-user-writable', p));
  else if (cls === 'unc' || cls === 'url') out.push(asFinding('win.remote-path-exec', p));
  const mq = byId.get('win.masquerade') as WinRule;
  const hit = (mq.test[0] as (t: string) => string | null)(p.includes('\\') ? `"${p}"` : '');
  if (hit) out.push(asFinding('win.masquerade', hit));
  const de = byId.get('win.double-extension') as WinRule;
  const m = (de.test[0] as RegExp).exec(p);
  if (m) out.push(asFinding('win.double-extension', m[0]));
  return out;
}

/** Merge finding lists, one per rule (the first occurrence wins), highest severity first. */
export function mergeFindings(...lists: CommandFinding[][]): CommandFinding[] {
  const m = new Map<string, CommandFinding>();
  for (const l of lists) for (const f of l) if (!m.has(f.rule)) m.set(f.rule, f);
  return [...m.values()].sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || a.rule.localeCompare(b.rule));
}
