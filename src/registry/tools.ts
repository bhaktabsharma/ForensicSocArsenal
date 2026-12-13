import { CATEGORIES } from './categories';
import type { CategoryId, ToolDef, ToolStatus } from './types';

const LOCAL = 'Runs entirely in your browser: files are read in chunks and never uploaded anywhere.';

const slug = (s: string) => s.replace(/ATT&CK/gi, 'attack').toLowerCase().replace(/&/g, 'and').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');

type ImplInput = Omit<ToolDef, 'kind' | 'keywords' | 'status'> & { keywords: string; status?: ToolStatus; kind?: ToolDef['kind'] };

function impl(d: ImplInput): ToolDef {
  return { kind: 'tool', status: 'implemented', ...d, keywords: d.keywords.split(/[\s,]+/).filter(Boolean) };
}

function page(id: string, name: string, category: CategoryId, route: string, description: string, keywords: string, icon: string, alsoIn?: CategoryId[], aliases?: string[]): ToolDef {
  return { id, name, category, alsoIn, aliases, kind: 'page', route, description, keywords: keywords.split(/\s+/), status: 'implemented', icon };
}

type Row = [name: string, description: string, extra?: Partial<ToolDef>];

/** Planned tools are registered so they are searchable and counted, but are labelled as not built yet. */
function plan(category: CategoryId, phase: number, rows: Row[]): ToolDef[] {
  const catName = CATEGORIES.find((c) => c.id === category)!.name;
  return rows.map(([name, description, extra]) => ({
    id: slug(name), name, category, description, kind: 'tool', status: 'planned', phase,
    keywords: [...slug(name).split('-'), ...slug(catName).split('-')], ...extra,
  }));
}

const EMAIL_LOCAL = 'Runs entirely in your browser: the message is parsed in memory and nothing is uploaded. No DNS, HTTP or reputation lookups are made, and no link, image or attachment is ever opened.';
const HEADER_CLAIMS = 'Headers are claims. Only Received headers added by servers you trust, and an Authentication-Results header added by your own receiving server, are reliable; anything below that point can be forged by the sender.';
const NO_FINDINGS = '"No findings" never means a message, URL or domain is safe.';

const LOG_LOCAL = 'Runs entirely in your browser: the log is streamed and parsed in memory and nothing is uploaded. Log text is attacker-influenced and is shown as plain text, never interpreted.';
const LOG_TIME = 'Classic syslog timestamps ("Dec  1 09:00:00") carry no year and no time zone, so they are never resolved silently: the text as written is always kept, and an absolute time exists only if the line carries its own year and zone (RFC 5424, ISO 8601, journal) or you supply both, in which case it is labelled "assumed".';
const LOG_LIMIT_TIME = 'Classic syslog lines stay unresolved until you enter a year and a fixed UTC offset. A fixed offset ignores daylight-saving changes inside the log, and a log longer than a year is only handled through December-to-January roll-over detection, which assumes the lines are in time order.';
const LOG_LIMIT_SIZE = 'Text logs are streamed up to 2,000,000 lines (and 65,536 characters per line; longer lines are cut and counted). Only the first 200,000 parsed events are kept for tables and exports; counters, patterns and the activity chart cover everything that was read, and the tool says when a cap was hit.';
const LOG_LIMIT_TESTED = 'The parsers were written from the documented message formats (OpenSSH, rsyslog, journald, sudo, PAM) and tested on synthetic logs, not on a corpus of real-world logs: expect some formats and local customisations to go unrecognised. Unparsed lines are counted and listed, never dropped silently.';
const AUTH_LIMITS = [
  'English-language messages from OpenSSH (sshd, sshd-session), sudo, su, login, PAM (pam_unix), shadow-utils (useradd, usermod, groupadd, passwd, ...) and systemd-logind only. Other daemons, auditd records, Kerberos/LDAP, VPN and web-application logins are not read, so an empty result never means there were no logins.',
  'One SSH attempt can write several lines, so attempts are counted per connection (same host and sshd process). If the log says "last message repeated N times", those lines were never written and every count is a lower bound.',
  'Source addresses are as logged. They can be shared (NAT, proxy, VPN, Tor) and no reputation or geolocation lookup is made; activity from an address is not attribution.',
  'Detection thresholds are configurable heuristics, not standards. "Login succeeded after failures" can be a user mistyping a password. Slow attempts below the thresholds are not detected.',
  'At most 500,000 authentication events are kept; the tool reports it when events were dropped.',
  LOG_LIMIT_TIME,
  LOG_LIMIT_SIZE,
  LOG_LIMIT_TESTED,
];

const CMD_LOCAL = 'Runs entirely in your browser: the text is read in memory and nothing is uploaded. Commands, paths and file contents are attacker-influenced; they are shown as plain text and are never executed, fetched or opened.';
const CMD_LIMITS = [
  'Findings come from a fixed, published list of text patterns (shown on the tool\'s Rules tab), written from public knowledge of common techniques. They are leads, not verdicts: each rule states why it matters and the common innocent explanation, and "no findings" never means safe.',
  'Matching is on the text only. Variables, aliases, shell functions, scripts that are called by name, encoded or obfuscated commands, and tools that are not on the list are not seen through. There are no MITRE ATT&CK technique IDs because the tool carries no versioned ATT&CK dataset.',
  'Commands longer than 4,000 characters are checked only in their first 4,000 characters; the tool reports each case. Lines longer than 16,384 characters are cut and counted.',
  'The parsers were written from the documented file formats and tested on synthetic data, not on a corpus of real-world files: expect local customisations to be misread. Unreadable lines are counted and listed, never dropped silently.',
];

function linuxLogTools(): ToolDef[] {
  const logs = { category: 'linux' as const };
  const soc = { category: 'soc' as const };
  return [
    impl({
      ...logs, id: 'syslog-analyzer', name: 'Syslog Analyzer', component: 'linux-syslog', params: { view: 'syslog' },
      description: 'Parse syslog text, summarise processes, hosts and message patterns, chart activity and filter the events.',
      keywords: 'syslog messages kern.log rsyslog rfc3164 rfc5424 log parser linux processes patterns', formats: 'Plain-text or .gz syslog files (/var/log/syslog, messages, kern.log, ...) with classic, RFC 3164 (PRI), RFC 5424 or ISO 8601 timestamps; pasted text',
      docs: `${LOG_LOCAL} ${LOG_TIME} Lists the processes, hosts, severities and most frequent message patterns, charts the event rate over time, and offers a filterable table in which each line shows the raw text next to the parser's output.`,
      limitations: [LOG_LIMIT_TIME, LOG_LIMIT_SIZE, 'Lines that do not start with a recognised timestamp (multi-line messages, stack traces) are counted and listed as unparsed; they are not attached to the previous event.', 'Message patterns replace numbers, hex strings and IPv4 addresses with placeholders: a simple grouping, not clustering. Filtering is plain substring matching (no regular expressions).', LOG_LIMIT_TESTED],
    }),
    impl({
      ...logs, id: 'journal-export-analyzer', name: 'Journal Export Analyzer', component: 'linux-syslog', params: { view: 'journal' },
      description: 'Read journalctl exports (-o export, -o json, short-iso text) with exact UTC timestamps, units and boots.',
      keywords: 'journalctl journal systemd export json short-iso boot unit linux log', formats: 'journalctl -o export, -o json (one object per line) and -o short-iso text; pasted text or a file (export files up to 256 MiB)',
      docs: `${LOG_LOCAL} journalctl exports carry __REALTIME_TIMESTAMP in microseconds since the Unix epoch, so entries have exact UTC times (as recorded by the source machine's clock). The binary export format is parsed as bytes, so multi-line and binary fields are handled. Shows processes, systemd units, boots, message patterns and a filterable event table.`,
      limitations: ['Binary *.journal files are not read: export them first with journalctl on the source system (journalctl --file=... -o export).', 'Gzip-compressed exports are not supported (decompress first); the export format is parsed in memory, so files above 256 MiB are refused (export a narrower range with --since/--until).', 'A wrong or stepped clock on the source machine cannot be detected. Boot IDs are counted but not used to adjust times.', 'Only text fields are kept; for -o json, fields that are not strings, numbers or byte arrays are ignored.', LOG_LIMIT_SIZE, LOG_LIMIT_TESTED],
    }),
    impl({
      ...logs, id: 'linux-auth-log-analyzer', name: 'Linux Auth Log Analyzer', component: 'linux-auth', params: { view: 'auth' },
      description: 'Analyse auth.log / secure: SSH logins and failures, sudo and su, PAM failures, account changes and rule-based findings.',
      keywords: 'auth.log secure ssh sudo su pam login failed password brute force linux authentication useradd', formats: 'Plain-text or .gz auth.log / secure files, journalctl text/JSON/export output; pasted text',
      docs: `${LOG_LOCAL} ${LOG_TIME} Recognises SSH accepted/failed logins, invalid users, pre-authentication closes and probes, sudo commands and refusals, su, PAM failures and account or group changes. Findings (brute force, password spraying, user enumeration, success after repeated failures, distributed attack, root SSH login, new UID 0 account, privileged group additions, refused sudo) link to the raw lines they are based on. Coverage of sshd lines is reported, and public source addresses can be saved to the IOC manager with low confidence.`,
      limitations: AUTH_LIMITS,
    }),
    impl({
      ...logs, id: 'ssh-authentication-analyzer', name: 'SSH Authentication Analyzer', component: 'linux-auth', params: { view: 'ssh' },
      description: 'Summarise SSH logins, failures, source addresses, accounts and public-key fingerprints from sshd logs.',
      keywords: 'ssh sshd login publickey password failed accepted invalid user key fingerprint linux authentication', formats: 'Plain-text or .gz auth.log / secure files, journalctl text/JSON/export output; pasted text',
      docs: `${LOG_LOCAL} Reads sshd (and the PAM lines it triggers) only: accepted logins with method and key fingerprint, failed attempts (de-duplicated per connection), invalid users, source addresses and accounts, with the same findings and evidence links as the Linux Auth Log Analyzer.`,
      limitations: ['sudo, su and account changes are ignored in this view (use the Linux Auth Log Analyzer for them).', 'The log shows which key fingerprint was accepted, not who holds the private key; compare it with the host\'s authorized_keys.', ...AUTH_LIMITS],
    }),
    impl({
      ...logs, id: 'linux-timeline-generator', name: 'Linux Timeline Generator', component: 'linux-syslog', params: { view: 'timeline' }, status: 'partial',
      description: 'Turn the events of one Linux log into case timeline entries that keep the original timestamp text and zone basis.',
      keywords: 'timeline linux log syslog journal events super timeline', formats: 'Same inputs as the Syslog Analyzer and Journal Export Analyzer; one file per run',
      docs: `${LOG_LOCAL} ${LOG_TIME} Filter the events, sort by time and add them to the case timeline; each entry stores the original timestamp text, the zone basis (exact, or "assumed" with your offset), the line number and the raw line. Events whose time cannot be resolved are never added.`,
      limitations: ['Partial by design: only log events are covered. Filesystem metadata (stat / ls -l output) is not included yet, and several logs cannot be merged in one run.', `At most 5,000 events are added per action (the first ones in time order); narrow the filter to add the rest.`, LOG_LIMIT_TIME, LOG_LIMIT_SIZE, LOG_LIMIT_TESTED],
    }),
    impl({
      ...soc, id: 'failed-login-analyzer', name: 'Failed Login Analyzer', component: 'linux-auth', params: { view: 'failed' },
      description: 'Summarise failed logins by source address and account, with every failed attempt and its raw line.',
      keywords: 'failed login password authentication failure ssh sudo su pam invalid user soc', formats: 'Plain-text or .gz auth.log / secure files, journalctl text/JSON/export output; pasted text',
      docs: `${LOG_LOCAL} Counts failed SSH attempts (de-duplicated per connection), lists them with their raw lines, summarises by address and by account, and shows every failure line from sudo, su, login and PAM separately. Includes the same rule-based findings as the Linux Auth Log Analyzer.`,
      limitations: ['Failed attempts are SSH only; sudo, su, login and PAM failures are listed in the "All failure lines" tab and are not de-duplicated.', ...AUTH_LIMITS],
    }),
    impl({
      ...soc, id: 'brute-force-detector', name: 'Brute-Force Detector', component: 'linux-auth', params: { view: 'brute' },
      description: 'Apply configurable rate-based rules for brute force, password spraying, distributed attacks and success after repeated failures.',
      keywords: 'brute force password spraying credential stuffing ssh failed login detection soc enumeration', formats: 'Plain-text or .gz auth.log / secure files, journalctl text/JSON/export output; pasted text',
      docs: `${LOG_LOCAL} Applies five transparent rules with thresholds you can change (window length, attempts, accounts, addresses, failures before success) to the failed SSH attempts and shows the raw lines behind every finding.`,
      limitations: ['SSH failures only; other services (web, FTP, RDP, VPN) are not read.', ...AUTH_LIMITS],
    }),
    impl({
      ...logs, id: 'bash-history-analyzer', name: 'Bash History Analyzer', component: 'linux-history',
      description: 'Read bash and zsh history files, flag suspicious commands with an explanation for each, and find download-chmod-run sequences and discovery bursts.',
      keywords: 'bash history zsh history .bash_history shell commands histtimeformat linux forensics reverse shell wget curl chmod persistence', formats: 'Plain-text or .gz ~/.bash_history and ~/.zsh_history (including extended history), or a plain list of commands; pasted text. fish history is detected but not parsed',
      docs: `${CMD_LOCAL} Reads bash (with "#epoch" time stamp lines), zsh extended history and plain command lists, keeps every entry exactly as written next to its line number, and applies the fixed rule list (execution, persistence, defence evasion, credential access, privilege escalation, discovery, collection, exfiltration, impact, tooling, obfuscation). Shows download-then-chmod-then-run sequences, bursts of discovery commands, program and repeat counts, and a filterable table. Entries that carry a time stamp can be added to the case timeline; public IPs, URLs and domains from medium-or-higher commands can be saved to the IOC manager with low confidence.`,
      limitations: [
        'A history file is what the shell chose to save, not everything that was typed or run. bash writes history when a session ends (killed sessions lose it), HISTFILE can be unset, and the file can be edited, truncated or cleared. Absence of a command proves nothing.',
        'Time stamps exist only if bash had HISTTIMEFORMAT set or zsh had EXTENDED_HISTORY; otherwise there is no timeline. They come from the source machine\'s clock, concurrent shells can write them out of order (reported, not corrected), and in bash a multi-line entry is ambiguous (one multi-line command or later commands without a stamp).',
        'fish history is detected and reported as unsupported. zsh stores non-ASCII characters in a special encoding, so such commands may look garbled.',
        'A command in the history shows what was typed, not that it succeeded; a time stamp is when the shell recorded it. The download-chmod-run sequence is a text match on the file name within a short window of entries.',
        'At most 250,000 lines or 256 MiB are read; the tool reports it when a limit stops the read. Analysis runs on the main thread in small steps and can be cancelled.',
        ...CMD_LIMITS,
      ],
    }),
    impl({
      ...logs, id: 'cron-job-analyzer', name: 'Cron Job Analyzer', component: 'linux-cron',
      description: 'Read user and system crontabs, explain each schedule, and flag persistence, hidden or writable-path jobs, environment hijacks and risky commands.',
      keywords: 'cron crontab cron.d persistence scheduled jobs @reboot linux forensics ld_preload', formats: 'Plain-text or .gz output of crontab -l, /var/spool/cron/crontabs/<user>, /etc/crontab or a file from /etc/cron.d; pasted text',
      docs: `${CMD_LOCAL} Parses the five schedule fields and the @keywords, translates each schedule into words with the number of runs per matching day, handles the user column of system tables, environment assignments (SHELL, PATH, MAILTO, CRON_TZ, LD_PRELOAD, BASH_ENV) and the text after an unescaped %, which cron passes to the command as input and which is analysed as well. Each job's raw line is shown unchanged with the rules that matched; lines that are not valid jobs are listed.`,
      limitations: [
        'A crontab shows what is scheduled, not what ran: use the cron log (syslog or journal) for executions. Scripts in /etc/cron.hourly, .daily, .weekly and .monthly, anacrontab and at jobs are not read; systemd timers are covered by the Systemd Service Analyzer.',
        'You choose the table type (user or system). A wrong choice shifts the user column and is reported through unreadable lines and field warnings; changing it re-reads the loaded text.',
        'Cron uses the host\'s local time zone unless the table sets CRON_TZ (supported by some implementations only); the table does not say which, so no absolute run times are computed and nothing is added to the timeline.',
        'A leading "-" is reported as "no logging" only as a lead: it is documented for some cron implementations (for example cronie) and not for others.',
        'Day-of-month plus day-of-week schedules are reported with the usual "either matches" warning; other implementation differences (step syntax, @-keywords, names) are not modelled.',
        ...CMD_LIMITS,
      ],
    }),
    impl({
      ...logs, id: 'systemd-service-analyzer', name: 'Systemd Service Analyzer', component: 'linux-systemd',
      description: 'Read a systemd .service, .timer, .socket or .path unit (or a drop-in) and flag persistence, writable-path execution, privilege and environment hijack settings.',
      keywords: 'systemd unit service timer socket path execstart persistence linux forensics ld_preload capabilities override.conf', formats: 'Plain-text or .gz unit files and drop-ins (for example override.conf), from /etc/systemd/system, /usr/lib/systemd/system or ~/.config/systemd/user; pasted text. One file per run',
      docs: `${CMD_LOCAL} Parses sections and settings (with continuation lines), lists every Exec line with its prefix characters (- @ + ! :), summarises who the service runs as, restart behaviour, WantedBy targets, timer schedules and listening sockets, and applies the fixed rule list to the commands plus unit-specific rules (writable-path execution as root, hidden paths, argv[0] override, + prefix with User=, risky capabilities, LD_PRELOAD or LD_LIBRARY_PATH, EnvironmentFile in writable places, fast restart, frequent timers, listening sockets).`,
      limitations: [
        'Only the text of one file is read. Drop-ins (*.d/), masks, templates (foo@.service), unit instances and the unit that a timer or socket starts are not merged or resolved, so the effective configuration of a real system can differ; use systemctl cat on the live system for that. An empty ExecStart= (reset) is reported, and what it replaced is not in the file.',
        'You choose system or user scope. "Runs as root" is only stated for system units without User= or DynamicUser=, and only for what this file says (a drop-in may set User=).',
        'systemd does not interpret shell syntax in Exec lines unless the program is a shell started with -c, so rules that look for pipes or redirects are leads, not proof that the command would work as written.',
        'OnCalendar expressions are shown as written and not expanded; only every-minute forms are recognised as frequent. Specifier expansion (%h, %n, ...) is not done.',
        'A unit file has no event times, so nothing is added to the timeline.',
        ...CMD_LIMITS,
      ],
    }),
  ];
}

function emailTools(): ToolDef[] {
  const base = { category: 'email' as const };
  return [
    impl({
      ...base, id: 'email-header-analyzer', name: 'Email Header Analyzer', component: 'email-headers', params: { view: 'headers' },
      description: 'Parse headers, the Received chain and the authentication results the headers claim.',
      keywords: 'email header received spf dkim dmarc phishing eml message-id reply-to return-path', formats: 'Pasted headers, or an .eml / message source file (only the header block is read)',
      docs: `${EMAIL_LOCAL} Parses RFC 5322 headers (folding, RFC 2047 encoded words, groups, display names), rebuilds the Received chain oldest-first with the delay between hops, lists candidate sender addresses, and compares From, Reply-To, Return-Path, Sender and Message-ID for inconsistencies. Authentication-Results, Received-SPF and DKIM-Signature are shown as written.`,
      limitations: [HEADER_CLAIMS, 'SPF, DKIM and DMARC are not re-checked (no DNS), and sender addresses are not geolocated or reputation-checked.', 'Only the first 4 MiB of input is read for headers.', 'Time zone names other than those defined by RFC 5322 (UT, GMT, Z, EST, EDT, CST, CDT, MST, MDT, PST, PDT) are rejected rather than guessed; "-0000" is flagged as an unknown zone.'],
    }),
    impl({
      ...base, id: 'spf-record-inspector', name: 'SPF Record Inspector', component: 'email-policy', params: { view: 'spf' }, status: 'partial',
      description: 'Parse an SPF record, count its DNS lookups and test an address against the parts that need no DNS.',
      keywords: 'spf record txt include mx ip4 ip6 softfail policy sender', formats: 'Pasted TXT record (bare, quoted, split strings or a zone-file line)',
      docs: `${EMAIL_LOCAL} Validates the syntax of an SPF record, explains each term, flags common mistakes (missing or permissive "all", deprecated ptr, more than 10 lookups, duplicate records) and can test one IPv4/IPv6 address against the ip4, ip6 and all terms.`,
      limitations: ['Partial by design: include, a, mx, exists, ptr and redirect need DNS, so evaluation stops there and reports "undetermined" instead of guessing.', 'The lookup count covers the pasted record only; included records are not fetched, so the true total can be higher.', 'The record must be pasted: it is never fetched from DNS.'],
    }),
    impl({
      ...base, id: 'dkim-signature-inspector', name: 'DKIM Signature Inspector', component: 'email-policy', params: { view: 'dkim' },
      description: 'Parse DKIM-Signature headers and check their tags against RFC 6376. Does not verify the signature.',
      keywords: 'dkim signature selector domainkey canonicalization body hash bh rsa-sha256', formats: 'One DKIM-Signature header, or a complete header block',
      docs: `${EMAIL_LOCAL} Decodes every tag, shows where the public key would be published, and flags problems: missing required tags, From not signed, rsa-sha1, body-length limits, identity outside the signing domain, expiry, malformed Base64, key too short, and (given a From domain) alignment.`,
      limitations: ['The cryptographic signature is NOT verified: that needs the selector key from DNS and the exact original message bytes. A clean result here says nothing about authenticity.', 'The public key itself is never fetched; only the DNS name where it would be published is shown.'],
    }),
    impl({
      ...base, id: 'dmarc-policy-inspector', name: 'DMARC Policy Inspector', component: 'email-policy', params: { view: 'dmarc' },
      description: 'Parse a DMARC record and explain, in plain language, what the policy does.',
      keywords: 'dmarc policy rua ruf pct adkim aspf reject quarantine none alignment', formats: 'Pasted TXT record published at _dmarc.<domain>',
      docs: `${EMAIL_LOCAL} Validates tags and values, explains the policy, subdomain policy, percentage and alignment modes, and flags weak or invalid configurations (p=none, pct below 100, invalid report URIs, duplicate tags or records).`,
      limitations: ['The record must be pasted; it is not fetched.', 'External report destinations cannot be confirmed because the authorisation record in their DNS is not checked.', 'The policy that applies to a given message also depends on SPF/DKIM results, which are not evaluated here.'],
    }),
    impl({
      ...base, id: 'sender-ip-extractor', name: 'Sender IP Extractor', component: 'email-headers', params: { view: 'sender-ip' },
      description: 'Extract candidate originating IP addresses from Received and related headers.',
      keywords: 'sender ip originating received x-originating-ip x-sender-ip public private', formats: 'Pasted headers, or an .eml / message source file',
      docs: `${EMAIL_LOCAL} Collects addresses from Received, X-Originating-IP, X-Sender-IP and Received-SPF, classifies each as public, private, loopback or reserved, marks the oldest public address in the chain, and can save public addresses to the IOC manager.`,
      limitations: [HEADER_CLAIMS, 'Addresses are not geolocated, resolved or reputation-checked (that would send them to a third party).', 'The oldest public address is where the visible chain starts, not necessarily where the message really originated.'],
    }),
    impl({
      ...base, id: 'email-authentication-analyzer', name: 'Email Authentication Analyzer', component: 'email-headers', params: { view: 'auth' },
      description: 'Summarise the SPF, DKIM and DMARC results that the headers report.',
      keywords: 'authentication-results received-spf dkim spf dmarc arc authserv-id pass fail', formats: 'Pasted headers, or an .eml / message source file',
      docs: `${EMAIL_LOCAL} Parses every Authentication-Results, Received-SPF, DKIM-Signature and ARC header, shows the reported results per method with their properties, and flags contradictions (dkim=pass with no signature, spf=pass for an unaligned domain, several authserv-ids, dmarc=fail).`,
      limitations: ['These are results the headers CLAIM. Nothing is re-checked: no DNS lookups, no signature verification, no ARC chain validation.', 'Only an Authentication-Results header added by your own receiving server is meaningful.'],
    }),
    impl({
      ...base, id: 'phishing-url-analyzer', name: 'Phishing URL Analyzer', component: 'email-urls', params: { view: 'phishing-url' },
      description: 'Static analysis of URLs for phishing indicators, without requesting them.',
      keywords: 'phishing url link analyzer shortener punycode ip host userinfo typosquat brand', formats: 'Pasted URLs, one per line (up to 500); defanged input is accepted',
      docs: `${EMAIL_LOCAL} Normalises each URL as a browser would, then flags look-alike and brand-containing hosts, IP and obfuscated-IP hosts, credentials in the URL, shorteners, risky file extensions, abused TLDs, script/data schemes and unwrappable redirect wrappers. Results are shown defanged and never as links. ${NO_FINDINGS}`,
      limitations: ['Heuristics only: no reputation feed, no page fetch, no live DNS.', 'The brand list is short and the registrable domain is approximated, not taken from the full Public Suffix List.', NO_FINDINGS],
    }),
    impl({
      ...base, id: 'url-redirect-inspector', name: 'URL Redirect Inspector', component: 'email-urls', params: { view: 'redirect' }, status: 'partial',
      description: 'Unwrap destinations that are written inside a URL (security gateways, redirectors, Base64).',
      keywords: 'url redirect unwrap safelinks proofpoint urldefense google redirector chain', formats: 'One pasted URL',
      docs: `${EMAIL_LOCAL} Extracts the destination embedded in Microsoft Safe Links, Proofpoint URL Defense (v2/v3), Google and Facebook redirectors, Barracuda, common redirect parameters (url=, redirect=, next=, …) and Base64-encoded URLs, repeating up to five levels, and analyses each level.`,
      limitations: ['Partial by design: only destinations visible inside the URL are extracted. HTTP 30x, meta-refresh and JavaScript redirects are NOT followed (that would contact the site and browsers block cross-origin reads), so the real landing page may differ.', 'The target of a link shortener cannot be learned offline.'],
    }),
    impl({
      ...base, id: 'homograph-detector', name: 'Homograph Detector', component: 'email-domains', params: { view: 'homograph' },
      description: 'Detect look-alike and mixed-script domains, with a per-character breakdown.',
      keywords: 'homograph idn punycode confusable unicode lookalike mixed script cyrillic xn--', formats: 'Pasted domains, hostnames, URLs or addresses, one per line (up to 300)',
      docs: `${EMAIL_LOCAL} Converts between Unicode and punycode (the encoder is tested against vectors from RFC 3492), lists the script, code point and likely ASCII look-alike of every character, and flags mixed scripts, confusables and close matches to well-known brands.`,
      limitations: ['The look-alike table is deliberately conservative and does not cover every confusable in Unicode TR39; a blank cell does not rule one out.', 'Brand matching uses a short built-in list, so brands not on it cannot be flagged.', NO_FINDINGS],
    }),
    impl({
      ...base, id: 'suspicious-domain-detector', name: 'Suspicious Domain Detector', component: 'email-domains', params: { view: 'suspicious' },
      description: 'Heuristics for suspicious domains: structure, entropy, brands, TLDs and shared hosting.',
      keywords: 'suspicious domain typosquat entropy tld brand subdomain hosting dga heuristics', formats: 'Pasted domains, hostnames, URLs or addresses, one per line (up to 300)',
      docs: `${EMAIL_LOCAL} Applies documented heuristics: brand names in the registrable domain or in a subdomain, typosquats within one edit of a brand, lure words, abused TLDs, shared-hosting providers, very deep or long names, many hyphens, digit-heavy or random-looking labels. Valid domains can be saved to the IOC manager.`,
      limitations: ['No reputation, age (WHOIS) or DNS data is used, so a newly registered malicious domain with a plain name raises no finding.', 'The registrable domain is approximated with a short suffix list, not the full Public Suffix List.', NO_FINDINGS],
    }),
    impl({
      ...base, id: 'email-attachment-inspector', name: 'Email Attachment Inspector', component: 'email-attachments', status: 'partial',
      description: 'List and inspect the attachments in an .eml message without opening them.',
      keywords: 'email attachment eml mime inspect hash sha256 md5 extension mismatch encrypted zip', formats: 'Pasted message source or an .eml file (up to 32 MiB). Outlook .msg files are not supported.',
      docs: `${EMAIL_LOCAL} Parses the MIME tree (multipart nesting, Base64 and quoted-printable, RFC 2231 file names), decodes each attachment byte-exactly, hashes it (SHA-256 and MD5), checks the file name, declared type and file signature against each other, flags double extensions and risky types, and detects when a ZIP's first entry is encrypted (general-purpose flag bit 0). Hashes can be saved to the IOC manager; a copy can be saved with ".bin" appended.`,
      limitations: ['Partial: .eml / RFC 5322 sources only. Outlook .msg (OLE compound files) are not parsed.', 'Attachments are not scanned for malware or unpacked; nested archives and documents are not opened.', 'MIME parsing is capped at 2,000 parts and 12 levels of nesting.'],
    }),
    impl({
      ...base, id: 'html-email-inspector', name: 'HTML Email Inspector', component: 'email-html', params: {},
      description: 'Inspect the HTML of an email without rendering it.',
      keywords: 'html email inspect links hidden text form script tracking pixel meta refresh smuggling', formats: 'Pasted HTML, an .html file, or a full .eml (its text/html part is extracted)',
      docs: `${EMAIL_LOCAL} A tolerant tokenizer reads the markup as data. Reports every link with its visible text versus its real target, hidden text, forms (and password fields), scripts and HTML-smuggling patterns, frames, meta refresh, base URL, event handlers and remote or tracking images. ${NO_FINDINGS}`,
      limitations: ['Static reading only: CSS is not evaluated, so text hidden by an external stylesheet is not found.', 'Scripts are read but never run; obfuscated scripts are flagged, not deobfuscated.', 'Tokenizing stops after 400,000 tokens.', 'Hidden preheader text and click-tracking links are normal in bulk mail; findings say so where it applies.'],
    }),
    impl({
      ...base, id: 'base64-attachment-decoder', name: 'Base64 Attachment Decoder', component: 'email-attachments', params: { mode: 'base64' },
      description: 'Decode Base64 from an email part or data: URI, then hash and identify the content.',
      keywords: 'base64 decode attachment mime data uri content-transfer-encoding', formats: 'Pasted Base64, a data: URI, or a MIME part with headers',
      docs: `${EMAIL_LOCAL} Decodes the way mail clients do (line breaks and stray characters ignored, and the count of skipped characters is reported), warns when data follows the "=" padding, then hashes the bytes and checks their signature against the optional file name. A copy can be saved with ".bin" appended.`,
      limitations: ['Decoded bytes are never executed or rendered.', 'Only Base64 is handled; quoted-printable and other encodings are not.', 'Pasted input above 5 MB is refused by the text box.'],
    }),
    impl({
      ...base, id: 'phishing-ioc-extractor', name: 'Phishing IOC Extractor', component: 'email-iocs', params: {},
      description: 'Extract indicators from a phishing email, with where each was found and how far to trust it.',
      keywords: 'phishing ioc extract indicators email ip domain url hash sender attachment', formats: 'Pasted message source or an .eml file (up to 32 MiB)',
      docs: `${EMAIL_LOCAL} Collects sender and header addresses, From / Reply-To / Return-Path domains and addresses, URLs and hosts from the text and HTML bodies (unwrapping security-gateway wrappers), form actions and meta-refresh targets, and attachment hashes and file names. Each has its source and a confidence; all can be copied defanged, exported as CSV or saved to the IOC manager.`,
      limitations: ['Indicators are candidates: sender and From domains are often spoofed victim brands, and links may be legitimate tracking. Review before blocking.', 'Only .eml sources are parsed; indicators inside attachments (for example a PDF link) are not extracted.', HEADER_CLAIMS],
    }),
    impl({
      ...base, id: 'email-timeline-analyzer', name: 'Email Timeline Analyzer', component: 'email-headers', params: { view: 'timeline' },
      description: 'Build a delivery timeline from Received headers and add it to the case timeline.',
      keywords: 'email timeline received hops delay latency delivery time chronology', formats: 'Pasted headers, or an .eml / message source file',
      docs: `${EMAIL_LOCAL} Orders the hops by their own timestamps, shows each time exactly as written and in UTC, charts the delay between hops, flags hops that go backwards in time or take unusually long, and can add the hops (plus the sender-claimed Date) to the case timeline with the original timestamp text and zone preserved.`,
      limitations: [HEADER_CLAIMS, 'Each time is that server\'s own clock; skew between servers can look like negative or long delays.', 'The Date header is set by the sender and is recorded as claimed, not as a server time.'],
    }),
  ];
}

const HASHES = ['md5', 'sha1', 'sha256', 'sha384', 'sha512'] as const;
const hashGen = (algo: (typeof HASHES)[number], label: string): ToolDef =>
  impl({
    id: `${algo}-generator`, name: `${label} Generator`, category: 'file-hash', component: 'hash-generator', params: { algos: [algo] },
    description: `Compute the ${label} digest of files or text, streaming files in chunks.`,
    keywords: `${algo} ${label} hash digest checksum`, formats: 'Any file (any size within the configured limit) or pasted text',
    docs: `Hashes are computed with a streaming WebAssembly implementation, so a multi-gigabyte file uses constant memory. ${algo === 'md5' || algo === 'sha1' ? `${label} is cryptographically broken for collision resistance; it is fine for matching known samples and legacy checksums but not for proving integrity against an attacker.` : 'Digests are lower-case hexadecimal.'}`,
    limitations: [LOCAL, 'Text is hashed as UTF-8 bytes.'],
  });

const ASCII_NOTE = 'Detects 7-bit printable ASCII and UTF-16LE text in the same character range. UTF-16BE and non-Latin UTF-16 are not detected.';

export const TOOLS: ToolDef[] = [
  // ---------------------------------------------------------------- pages
  page('dashboard', 'Dashboard', 'overview', '/', 'SOC-style overview of your local cases, evidence, IOCs and recent activity.', 'overview home summary stats', 'LayoutDashboard'),
  page('docs', 'Help & Documentation', 'overview', '/docs', 'How the platform works, privacy model, shortcuts and tool status.', 'help documentation guide shortcuts privacy', 'BookOpen'),
  page('cases', 'Cases', 'workspace', '/cases', 'Create and manage investigation cases with findings, notes and activity history.', 'case investigation incident manage', 'FolderKanban', ['soc'], ['Incident Investigation Workspace']),
  page('evidence', 'Evidence', 'workspace', '/evidence', 'Register evidence by SHA-256, track chain of custody, verify integrity and export manifests.', 'evidence custody integrity manifest', 'Archive', ['reports']),
  page('iocs', 'IOC Manager', 'workspace', '/iocs', 'Store, tag, de-duplicate, import and export indicators of compromise.', 'ioc indicators import export csv json', 'Crosshair', ['soc']),
  page('timeline', 'Timeline', 'workspace', '/timeline', 'Chronological view of timestamped artifacts with original timestamp, timezone and source kept.', 'timeline events chronology csv', 'GitCommitHorizontal', ['soc']),
  {
    ...page('reports', 'Reports', 'reports', '/reports', 'Generate investigation reports (HTML, JSON, CSV, print-to-PDF) that separate evidence, parser output, heuristics and conclusions.', 'report export html pdf json csv', 'FileText', ['soc']),
    status: 'partial',
    limitations: ['PDF output uses the browser\'s Print → Save as PDF on the generated report; there is no built-in PDF generator yet.', 'Only the sections backed by data stored in this browser are included.'],
  },
  page('settings', 'Settings', 'settings', '/settings', 'Theme, file-size limits, analyst name and local data controls.', 'settings preferences theme limits reset', 'Settings'),

  // ---------------------------------------------------------------- A. File & Hash (implemented)
  hashGen('md5', 'MD5'), hashGen('sha1', 'SHA-1'), hashGen('sha256', 'SHA-256'), hashGen('sha384', 'SHA-384'), hashGen('sha512', 'SHA-512'),
  impl({
    id: 'multi-hash-generator', name: 'Multi-Hash Generator', category: 'file-hash', component: 'hash-generator', params: { algos: [...HASHES], multi: true },
    description: 'Compute MD5, SHA-1, SHA-256, SHA-384 and SHA-512 in a single pass over each file.',
    keywords: 'multi hash md5 sha1 sha256 sha384 sha512 digest checksum batch', formats: 'Any file(s) or pasted text',
    docs: 'All selected algorithms are fed from one read of the file, so hashing five ways costs one pass of I/O. Several files can be hashed in one run and exported as CSV/JSON.',
    limitations: [LOCAL],
  }),
  impl({
    id: 'hash-comparison', name: 'Hash Comparison', category: 'file-hash', component: 'hash-compare',
    description: 'Compare two hash values (or two files) and identify the likely algorithm from the length.',
    keywords: 'hash compare match verify equal identify algorithm', formats: 'Pasted hex digests; optional files',
    docs: 'Whitespace, "0x" and "algo:" prefixes are ignored and comparison is case-insensitive. The algorithm is inferred from the digest length only, which cannot distinguish same-length algorithms (for example MD5 vs NTLM).',
    limitations: ['Length-based identification is a hint, not proof.'],
  }),
  impl({
    id: 'file-signature-detector', name: 'File Signature Detector', category: 'file-hash', component: 'signature-detector',
    description: 'Identify file formats from magic numbers in the first bytes and list every matching signature.',
    keywords: 'file signature magic number header identify format', formats: 'Any file; only the header is read',
    docs: 'Compares the file header against a built-in signature database drawn from the format specifications. Ambiguous or short magic numbers are reported with lower confidence and a note.',
    limitations: ['Only the header region is examined; a valid header does not prove the rest of the file is well formed.', 'Container formats (ZIP-based Office files, APK, JAR) share one signature and are reported as the container.'],
  }),
  impl({
    id: 'mime-type-detector', name: 'MIME Type Detector', category: 'file-hash', component: 'mime-detector',
    description: 'Determine the content-based MIME type of a file and compare it with its extension and the browser-declared type.',
    keywords: 'mime type content-type detect extension declared', formats: 'Any file; only the header is read',
    docs: 'The content type comes from magic bytes; text files are recognised heuristically. The extension-implied and browser-declared types are shown beside it so disagreements stand out.',
    limitations: ['Text sub-formats (CSV vs JSON vs script) cannot be proven from magic bytes.'],
  }),
  impl({
    id: 'file-metadata-extractor', name: 'File Metadata Extractor', category: 'file-hash', component: 'file-metadata', status: 'partial',
    description: 'Collect file-system level metadata, hashes, detected type and basic text/binary characteristics.',
    keywords: 'file metadata name size modified timestamp properties', formats: 'Any file',
    docs: 'Reports what the browser exposes (name, size, last-modified time, declared type) plus content-derived facts: SHA-256, detected format and text encoding.',
    limitations: ['Format-specific embedded metadata (EXIF, PDF info, Office core properties, PE headers) is handled by the dedicated tools in later phases.', 'Browsers expose only the last-modified time; creation and access times are not available.'],
  }),
  impl({
    id: 'hex-viewer', name: 'Hex Viewer', category: 'file-hash', component: 'hex-viewer',
    description: 'Page through any file as hexadecimal and ASCII, jump to offsets and search for hex or text patterns.',
    keywords: 'hex viewer hexdump bytes offset search binary', formats: 'Any file',
    docs: 'Only the visible window is read from disk, so very large files open instantly. Search supports hex bytes, ASCII and UTF-16LE and scans the file in chunks.',
    limitations: ['Read-only. Editing is planned as a separate tool that works on a copy.'],
  }),
  impl({
    id: 'strings-extractor', name: 'Strings Extractor', category: 'file-hash', component: 'strings', params: { ascii: true, utf16le: true },
    description: 'Extract printable ASCII and UTF-16LE strings from any file with offsets, similar to strings(1).',
    keywords: 'strings extract ascii unicode utf16 printable text binary', formats: 'Any file',
    docs: 'Streams the file, handles strings that straddle chunk boundaries, and reports the byte offset of each string. Results can be filtered, copied and exported.',
    limitations: [ASCII_NOTE, 'Very long strings are clipped for display (their true length is kept).', 'A configurable scan limit prevents runaway memory use on huge files.'],
  }),
  impl({
    id: 'ascii-extractor', name: 'ASCII Extractor', category: 'file-hash', component: 'strings', params: { ascii: true, utf16le: false },
    description: 'Extract printable 7-bit ASCII strings from any file with their offsets.',
    keywords: 'ascii strings extract printable', formats: 'Any file', docs: 'Same engine as the Strings Extractor, restricted to ASCII.', limitations: [ASCII_NOTE],
  }),
  impl({
    id: 'unicode-string-extractor', name: 'Unicode String Extractor', category: 'file-hash', component: 'strings', params: { ascii: false, utf16le: true },
    description: 'Extract UTF-16LE (Windows wide) strings from any file with their offsets.',
    keywords: 'unicode utf16 wide strings extract windows', formats: 'Any file', docs: 'Same engine as the Strings Extractor, restricted to UTF-16LE, the encoding used by most Windows binaries.', limitations: [ASCII_NOTE],
  }),
  impl({
    id: 'entropy-analyzer', name: 'Entropy Analyzer', category: 'file-hash', alsoIn: ['malware'], component: 'entropy',
    description: 'Shannon entropy of a file overall and per block, to spot compressed, encrypted or packed regions.',
    keywords: 'entropy shannon packed encrypted compressed randomness block', formats: 'Any file',
    docs: 'Entropy is measured in bits per byte (0–8). The block chart shows where randomness changes, which is useful for locating packed sections or embedded payloads.',
    limitations: ['Entropy is statistical evidence only: it cannot prove that data is encrypted, compressed or packed, and legitimate compressed media is also high-entropy.'],
  }),
  impl({
    id: 'file-integrity-checker', name: 'File Integrity Checker', category: 'file-hash', component: 'integrity', params: { mode: 'checksum-file' },
    description: 'Verify files against a pasted checksum list (sha256sum / md5sum format) or an expected hash.',
    keywords: 'integrity check verify checksum sums sha256sum md5sum', formats: 'Files + checksum text',
    docs: 'Paste the contents of a SHA256SUMS or MD5SUMS file (or a single hash), add the files, and each file is matched by name or hash and recomputed.',
    limitations: ['Matching by file name uses the base name only.'],
  }),
  impl({
    id: 'file-comparison', name: 'File Comparison', category: 'file-hash', component: 'file-compare',
    description: 'Byte-for-byte comparison of two files with the differing offset ranges listed.',
    keywords: 'file compare diff binary difference identical', formats: 'Any two files',
    docs: 'Compares the files in bounded-memory chunks and reports identical/different, the first differing offset and contiguous differing ranges.',
    limitations: ['Binary comparison only; no semantic or text diff.', 'The range list is capped; the total count of differing bytes is always exact.'],
  }),
  impl({
    id: 'file-type-validator', name: 'File Type Validator', category: 'file-hash', component: 'type-validator',
    description: 'Check whether a file\'s extension agrees with its real content and flag disguised executables.',
    keywords: 'validate file type extension mismatch disguised spoof', formats: 'Any file(s)',
    docs: 'Compares the claimed extension with the detected signature and rates mismatches by risk (for example an executable named .pdf).',
    limitations: ['Unverifiable cases (no signature for that type) are reported as such, never as "valid".'],
  }),
  impl({
    id: 'suspicious-extension-detector', name: 'Suspicious Extension Detector', category: 'file-hash', component: 'suspicious-extension',
    description: 'Inspect file NAMES for double extensions, right-to-left override, macro documents, script and executable types.',
    keywords: 'suspicious extension double rtlo bidi macro executable script filename', formats: 'File names (pasted list) or files',
    docs: 'Analyses names only, never content: double extensions, bidirectional control characters, trailing spaces/dots, reserved device names and risky types.',
    limitations: ['Findings are heuristics about the name; combine with the File Type Validator to look at content.'],
  }),
  impl({
    id: 'magic-byte-analyzer', name: 'Magic Byte Analyzer', category: 'file-hash', component: 'magic-bytes',
    description: 'Show the leading bytes of a file with the signature pattern, offset and confidence of each match.',
    keywords: 'magic bytes header hex signature pattern offset', formats: 'Any file',
    docs: 'Displays the raw header bytes alongside every matching signature, including the matched bytes and any wildcard positions, so the identification can be checked by eye.',
    limitations: ['Header only.'],
  }),
  impl({
    id: 'base64-file-decoder', name: 'Base64 File Decoder', category: 'file-hash', component: 'base64-file',
    description: 'Decode Base64 / Base64URL text (including data: URIs and PEM blocks) to bytes, identify the file type and save it.',
    keywords: 'base64 decode file attachment data uri pem binary', formats: 'Pasted Base64 or a text file containing it',
    docs: 'Handles whitespace, line wrapping, URL-safe alphabet and missing padding. The decoded bytes are identified and hashed and are only saved when you click Download. They are never executed or rendered.',
    limitations: ['Decoded content is treated as opaque bytes; nothing is opened or previewed except as hex.'],
  }),
  impl({
    id: 'ioc-extractor', name: 'IOC Extractor', category: 'file-hash', alsoIn: ['soc'], component: 'ioc-extractor',
    description: 'Extract IPs, domains, URLs, hashes, emails, file paths, registry keys and mutexes from text or files.',
    keywords: 'ioc extract indicators ip domain url hash email registry mutex defang', formats: 'Pasted text, or any file (strings are extracted first)',
    docs: 'Pattern-based extraction with validation and confidence scoring (for example it rejects "kernel32.dll" as a domain and flags version strings that look like IPs). Defanged input ([.], hxxp) can be refanged automatically. Results can be saved to your IOC manager.',
    limitations: ['Extraction is heuristic: confirm indicators before acting on them.', 'The built-in TLD list is not exhaustive; domains under unlisted TLDs are not reported.', 'Binary files are searched via extracted ASCII/UTF-16LE strings.'],
  }),
  impl({
    id: 'evidence-hash-manifest', name: 'Evidence Hash Manifest Generator', category: 'file-hash', alsoIn: ['reports', 'workspace'], component: 'manifest',
    description: 'Hash a set of files and export a manifest (CSV, JSON or sha256sum format) for evidence documentation.',
    keywords: 'evidence manifest hash list sha256sum csv json inventory', formats: 'Any files',
    docs: 'Produces an inventory with file name, size, last-modified time and SHA-256 (plus optional MD5/SHA-1), with the generation time and analyst. Files can also be registered as evidence in the current case.',
    limitations: ['Records what the browser exposes about each file; full paths are not available to web pages.'],
  }),
  ...plan('file-hash', 2, [
    ['Hex Editor', 'Edit a working copy of a file as hex and export it as a new file, leaving the original untouched.', { note: 'Needs a copy-on-write editing model so the original evidence handle is never modified.' }],
    ['File Structure Inspector', 'Parse and display the internal structure (headers, chunks, atoms) of common formats.', { note: 'Needs per-format parsers; scope will be documented format by format.' }],
    ['Archive Inspector', 'List ZIP/TAR/GZ contents without extracting, with zip-bomb safeguards.', { note: 'Will list entries only and never auto-extract.' }],
    ['YARA Rule Scanner', 'Scan files against YARA rules.', { alsoIn: ['malware'], aliases: ['YARA Scanner'], phase: 4, note: 'A maintained WebAssembly YARA engine must be evaluated first; if none is suitable only a documented rule subset will be offered, labelled as such.' }],
    ['File Carving', 'Recover files from raw data by header/footer signatures.', { alsoIn: ['disk'], phase: 5 }],
  ]),

  // ---------------------------------------------------------------- M. Investigation utilities (implemented, live in the workspace category)
  impl({ id: 'base64-codec', name: 'Base64 Encoder/Decoder', category: 'workspace', component: 'u-base64', description: 'Encode and decode Base64 and Base64URL text with UTF-8 handling.', keywords: 'base64 encode decode url-safe', formats: 'Text', docs: 'Standard and URL-safe alphabets; decoding tolerates whitespace and missing padding.', limitations: ['Decoded bytes are shown as UTF-8 text when valid, otherwise as hex.'] }),
  impl({ id: 'hex-to-text', name: 'Hex-to-Text Converter', category: 'workspace', component: 'u-hex', description: 'Convert between hexadecimal and text (UTF-8, ASCII, UTF-16LE).', keywords: 'hex text convert ascii utf8 utf16', formats: 'Text', docs: 'Accepts spaces, 0x prefixes, "\\x" escapes and colon separators.', limitations: ['Invalid UTF-8 sequences are shown as the replacement character.'] }),
  impl({ id: 'url-codec', name: 'URL Encoder/Decoder', category: 'workspace', component: 'u-url', description: 'Percent-encode and decode URLs and query strings, and split a URL into its components.', keywords: 'url encode decode percent query parse', formats: 'Text', docs: 'Offers component and full-URI encoding and a parsed view of scheme, host, port, path, query parameters and fragment.', limitations: ['Parsing follows the WHATWG URL standard, which normalises some malformed URLs.'] }),
  impl({ id: 'jwt-analyzer', name: 'JWT Analyzer', category: 'workspace', component: 'u-jwt', description: 'Decode JSON Web Tokens, show claims with readable times and flag risky headers.', keywords: 'jwt json web token decode claims alg none', formats: 'Text', docs: 'Decodes header and payload locally. It does NOT verify signatures, so a decoded token must never be treated as authentic.', limitations: ['Signature verification is deliberately not performed.', 'Encrypted tokens (JWE) cannot be decoded.'] }),
  impl({ id: 'json-formatter', name: 'JSON Formatter', category: 'workspace', component: 'u-json', description: 'Validate, pretty-print and minify JSON with error positions.', keywords: 'json format pretty minify validate', formats: 'Text', docs: 'Validates with the browser JSON parser and reports error line/column from a strict RFC 8259 scanner. Formatting re-emits the original tokens, so number digits, key order and duplicate keys are preserved exactly. Warns about duplicate keys and numbers a JavaScript consumer would round.', limitations: ['Strict JSON only: comments, trailing commas and single quotes are rejected.', 'Input is capped at 5 million characters.', 'Warnings flag numbers beyond double precision; this tool keeps them intact, but other JavaScript tools may not.'] }),
  impl({ id: 'xml-formatter', name: 'XML Formatter', category: 'workspace', component: 'u-xml', description: 'Validate and pretty-print XML.', keywords: 'xml format pretty validate', formats: 'Text', docs: 'Parsed with the browser XML parser; comments, CDATA and processing instructions are kept. Documents that declare <!ENTITY are refused before parsing, to rule out entity-expansion and XXE attacks.', limitations: ['A DOCTYPE internal subset is not reproduced in the output (the tool warns when it drops one).', 'Documents declaring entities are not formatted at all.', 'Input is capped at 5 million characters.'] }),
  impl({ id: 'timestamp-converter', name: 'Timestamp Converter', category: 'workspace', component: 'u-timestamp', params: { tab: 'auto' }, description: 'Decode forensic timestamp formats: Unix, Windows FILETIME, WebKit, Mac/Cocoa, HFS+, .NET ticks, OLE date, DOS/FAT.', keywords: 'timestamp convert filetime webkit chrome cocoa hfs dos fat epoch time', formats: 'Numbers or date strings', docs: 'Shows every plausible interpretation of a numeric value side by side, so the right epoch can be chosen from context. Results are UTC, except DOS/FAT values, which hold the local time of the source machine and are shown without a zone.', limitations: ['A bare number is ambiguous; the tool lists candidates and never guesses a single "correct" one.', 'Plausibility (1980 to 2100) is only a hint for ordering the candidates.', 'DOS/FAT has 2-second resolution and no time zone; it cannot be converted to UTC without knowing the source machine zone.'] }),
  impl({ id: 'unix-epoch-converter', name: 'Unix Epoch Converter', category: 'workspace', component: 'u-timestamp', params: { tab: 'unix' }, description: 'Convert Unix epoch seconds, milliseconds, microseconds and nanoseconds to and from UTC dates.', keywords: 'unix epoch seconds milliseconds convert date', formats: 'Numbers or ISO dates', docs: 'Detects the unit from magnitude and shows all units; also converts a date back to epoch values.', limitations: ['Unit detection is by magnitude; verify against the source system.'] }),
  impl({ id: 'datetime-normalizer', name: 'Date and Time Normalizer', category: 'workspace', component: 'u-timestamp', params: { tab: 'normalize' }, description: 'Normalise date/time strings with explicit time zones to UTC while preserving the original text.', keywords: 'date time normalize timezone utc iso 8601 convert', formats: 'Date/time strings', docs: 'Parses ISO 8601, RFC 2822/HTTP dates and common log formats. For strings with no zone you choose how to interpret them; the choice is recorded in the output.', limitations: ['Ambiguous day/month order (01/02/2026) is rejected unless you choose a format.'] }),
  impl({ id: 'entropy-calculator', name: 'Entropy Calculator', category: 'workspace', component: 'u-entropy', description: 'Shannon entropy of pasted text or hex, with a per-byte frequency breakdown.', keywords: 'entropy shannon text calculator randomness', formats: 'Text or hex', docs: 'Useful for judging random-looking strings such as keys, tokens and DGA domains. Use the Entropy Analyzer for files.', limitations: ['Very short inputs give unreliable entropy values.'] }),
  impl({ id: 'ioc-defanger', name: 'IOC Defanger/Refanger', category: 'workspace', alsoIn: ['soc'], component: 'u-defang', description: 'Defang or refang URLs, domains, IPs and emails in free text for safe sharing.', keywords: 'defang refang ioc hxxp url domain safe share', formats: 'Text', docs: 'Only URLs, emails, IPs and domains found by the IOC engine are altered; the rest of the text is left untouched.', limitations: ['Defanging conventions vary; the tool uses [.] , hxxp and [@].'] }),
  impl({ id: 'uuid-generator', name: 'UUID Generator', category: 'workspace', component: 'u-uuid', description: 'Generate random (v4) and time-ordered (v7) UUIDs and inspect existing ones.', keywords: 'uuid guid generate v4 v7 identifier', formats: 'Text', docs: 'v4 uses the browser CSPRNG. v7 embeds a millisecond timestamp. The inspector decodes version, variant and v1/v7 timestamps.', limitations: ['v1 node/MAC addresses in pasted UUIDs are displayed but not looked up.', 'At most 10,000 UUIDs are generated per request.', 'A timestamp inside a UUID is whatever clock the generator had; it is not proof of creation time.'] }),
  impl({ id: 'sha256-integrity-verifier', name: 'SHA-256 Integrity Verifier', category: 'workspace', alsoIn: ['reports'], component: 'integrity', params: { mode: 'sha256' }, description: 'Verify a file against an expected SHA-256 value.', keywords: 'sha256 verify integrity expected hash match', formats: 'Any file + hash', docs: 'Streams the file, computes SHA-256 and compares it with the value you provide.', limitations: [LOCAL] }),
  impl({ id: 'ip-address-validator', name: 'IP Address Validator', category: 'workspace', component: 'u-ip', description: 'Validate IPv4/IPv6 addresses and classify them (private, loopback, link-local, documentation, CGNAT...).', keywords: 'ip address validate ipv4 ipv6 private classify reverse dns', formats: 'Text (one per line)', docs: 'Parses all textual forms, shows canonical representations, numeric values and the reverse-DNS name, and explains non-public ranges.', limitations: ['Classification is by address range only; no reputation or geolocation.'] }),
  impl({ id: 'cidr-calculator', name: 'CIDR Calculator', category: 'workspace', component: 'u-cidr', description: 'Compute network, broadcast, mask, host range and size for IPv4/IPv6 CIDR blocks and test membership.', keywords: 'cidr subnet calculator network mask netmask range ip', formats: 'Text', docs: 'IPv4 and IPv6 are supported, including /31, /32 and /128 edge cases. IPv6 sizes use exact big-integer arithmetic.', limitations: [] }),
  impl({
    id: 'regex-tester', name: 'Regex Tester', category: 'workspace', alsoIn: ['soc'], component: 'u-regex',
    description: 'Test regular expressions against pasted text with match highlighting, capture groups, a replacement preview, a warning for patterns that backtrack badly, and a hard time limit.',
    keywords: 'regex regular expression test match group replace backtracking redos timeout pattern grep log parsing',
    formats: 'Text (pasted); a JavaScript (ECMAScript) pattern with the flags i, m, s, u or v',
    docs: `Runs your pattern with the browser's own regular-expression engine in a background worker. If the worker is still running at the time limit (0.5 to 10 seconds) it is terminated, so a pattern that backtracks without end cannot freeze the page. A separate static check warns about the usual causes (a repeated group that already repeats, overlapping alternatives inside a repeat, back-to-back unbounded repeats, back-references) before anything runs. Results show every match with its position, capture groups and named groups, highlighted text, an optional replacement preview ($1, $<name> and $& work as in JavaScript) and a CSV export. Examples are included for common investigation patterns.`,
    limitations: [
      'This is the JavaScript (ECMAScript) flavour. Patterns written for PCRE, Python, .NET, grep -P or SIEM query languages can behave differently or fail to compile; named groups use (?<name>…), possessive quantifiers and atomic groups are not supported.',
      'The backtracking warnings are a static heuristic and can be wrong either way. The time limit is the real protection; a pattern that finishes quickly on your sample can still be slow on other input.',
      'The tool needs a background worker and will not run patterns without one (it refuses rather than risk freezing the page). A stopped run returns no partial matches.',
      'At most 2,000,000 characters of text are tested, 10,000 matches are collected, patterns are limited to 10,000 characters, highlighting covers the first 100,000 characters, and the replacement preview is cut at 200,000 characters; each cut is reported. The sticky (y) and indices (d) flags are not offered.',
    ],
  }),
  ...plan('workspace', 2, [
    ['CyberChef-Style Decoder', 'Chain decoding operations (Base64, hex, URL, XOR, gzip, ROT13...) into a recipe.', {}],
  ]),
  ...plan('reports', 2, [
    ['Chain of Custody Generator', 'Printable chain-of-custody form for selected evidence.', { alsoIn: ['workspace'], note: 'The custody log itself is already recorded in the Evidence page.' }],
    ['Forensic Report Generator', 'Full forensic report builder with templates (the basic report export is on the Reports page).', { alsoIn: ['workspace'], phase: 3 }],
  ]),

  // ---------------------------------------------------------------- planned categories
  ...plan('disk', 5, [
    ['Disk Image Inspector', 'Identify raw/E01/VHD/VMDK images and show their layout.', { note: 'Supported formats will be documented; compressed/encrypted formats are out of scope until proven.' }],
    ['MBR Analyzer', 'Parse the master boot record, partition entries and boot code indicators.'],
    ['GPT Analyzer', 'Parse GPT header, entries, GUIDs and CRC32 validity.'],
    ['Partition Table Viewer', 'Unified MBR/GPT partition table viewer.'],
    ['FAT32 Analyzer', 'Parse the FAT32 boot sector, FATs and directory entries.'],
    ['NTFS Structure Analyzer', 'Parse NTFS boot sector and metadata file layout.'],
    ['MFT Parser', 'Parse $MFT records with attributes and timestamps.'],
    ['NTFS Timestamp Analyzer', 'Compare $STANDARD_INFORMATION and $FILE_NAME timestamps to spot timestomping indicators.'],
    ['File Allocation Inspector', 'Show cluster/extent allocation of files.'],
    ['Deleted File Record Analyzer', 'Find deleted-file records in MFT/FAT directory entries.'],
    ['USB Artifact Analyzer', 'Extract USB device history from exported artifacts.'],
    ['Filesystem Timeline Analyzer', 'Build a timeline from file-system metadata.'],
    ['Directory Structure Inspector', 'Browse directory trees from supported file systems.'],
    ['Journal Artifact Parser', 'Parse NTFS $UsnJrnl change journal records.'],
  ]),
  ...plan('memory', 6, [
    ['Memory Dump Inspector', 'Identify dump formats and basic structure.', { note: 'Header identification and string-level inspection only; no live RAM acquisition and no Volatility-grade analysis is claimed.' }],
    ['Memory Strings Extractor', 'Extract strings from memory dumps (the file Strings Extractor already works on raw dumps).'],
    ['Process List Parser', 'Parse exported process listings (for example Volatility pslist/psscan text or CSV).'],
    ['DLL Module Analyzer', 'Parse exported DLL/module listings.'],
    ['Network Connection Parser', 'Parse exported netscan/netstat artifacts.'],
    ['Command History Extractor', 'Extract command lines from exported artifacts and dump strings.'],
    ['Suspicious Process Detector', 'Rule-based checks over parsed process lists (parent/child anomalies, masquerading names).'],
    ['Memory IOC Scanner', 'Scan dump strings for indicators.'],
    ['Memory Timeline Analyzer', 'Timeline from exported memory artifacts.'],
    ['Memory Artifact Viewer', 'Browse exported memory artifact tables.'],
  ]),
  ...plan('network', 3, [
    ['PCAP Analyzer', 'Parse classic PCAP captures and summarise traffic.'],
    ['PCAPNG Analyzer', 'Parse PCAPNG captures including multiple interfaces.'],
    ['Packet Viewer', 'Browse packets with decoded layers.'],
    ['Protocol Analyzer', 'Protocol hierarchy and statistics.'],
    ['IP Address Extractor', 'List unique IP addresses from captures and text.'],
    ['DNS Query Analyzer', 'Extract and analyse DNS queries and responses.'],
    ['HTTP Traffic Analyzer', 'Reassemble and list HTTP requests and responses.'],
    ['TLS Metadata Inspector', 'Extract SNI, versions, cipher suites and JA3/JA4-style fingerprints from handshakes.'],
    ['TCP Stream Reconstructor', 'Reassemble TCP streams.'],
    ['UDP Traffic Analyzer', 'Summarise UDP conversations.'],
    ['Network Conversation Analyzer', 'Conversation tables by endpoint pair.'],
    ['Network Timeline', 'Chronological network event view.'],
    ['Beaconing Detector', 'Detect periodic connections using interval statistics.'],
    ['DNS Tunneling Detector', 'Heuristics for DNS tunnelling (length, entropy, volume).'],
    ['Port Scan Detector', 'Detect horizontal/vertical scan patterns.'],
    ['Suspicious Traffic Detector', 'Rule-based traffic anomaly checks.'],
    ['Network IOC Scanner', 'Match capture contents against your IOC list.'],
    ['Network Statistics Dashboard', 'Charts of volume, protocols and top talkers.'],
    ['Packet Filter Builder', 'Build and test display-style packet filters.'],
    ['Network Endpoint Relationship Graph', 'Graph of endpoints and their connections.'],
  ]),
  ...plan('malware', 4, [
    ['PE Analyzer', 'Parse Windows PE headers, sections, imports, exports, resources and signatures (static only).'],
    ['ELF Analyzer', 'Parse ELF headers, sections, segments and symbols.'],
    ['APK Static Analyzer', 'Static analysis of Android packages.', { category: 'mobile', alsoIn: ['malware'], aliases: ['Android APK Analyzer'] }],
    ['Mach-O Inspector', 'Parse Mach-O and fat binaries.'],
    ['Import Table Analyzer', 'List PE imports with suspicious API tagging.'],
    ['Export Table Analyzer', 'List PE exports.'],
    ['Section Analyzer', 'Section sizes, permissions and entropy.'],
    ['Strings Analyzer', 'Classify extracted strings (URLs, paths, API names, commands).'],
    ['Suspicious API Detector', 'Flag API names associated with injection, persistence and evasion.'],
    ['Embedded Resource Inspector', 'List and identify embedded resources.'],
    ['Malware IOC Extractor', 'Extract indicators from a binary (builds on the IOC Extractor).'],
    ['File Similarity Analyzer', 'Fuzzy-hash / import-hash similarity between samples.'],
    ['Rule-Based Malware Classifier', 'Transparent rule-based triage; produces indicators, not verdicts.'],
    ['Signature Analyzer', 'Match a binary against built-in static signatures.'],
    ['Certificate Inspector', 'Parse Authenticode/embedded certificates.'],
    ['Packer Indicator Detector', 'Detect packer indicators from sections, entropy and imports.'],
    ['Suspicious File Structure Detector', 'Detect structural anomalies in executables and documents.'],
    ['Malware Analysis Report Generator', 'Compile static-analysis results into a report.'],
  ]),
  ...plan('windows', 5, [
    ['EVTX Event Log Analyzer', 'Parse .evtx event logs with filtering by event ID and time.'],
    ['Windows Registry Analyzer', 'Parse registry hive files and show forensically relevant keys.'],
    ['Prefetch Analyzer', 'Parse Prefetch files (including compressed Win10+).'],
    ['Amcache Analyzer', 'Parse Amcache.hve program execution entries.'],
    ['Shimcache Analyzer', 'Parse AppCompatCache entries from SYSTEM hives.'],
    ['SRUM Analyzer', 'Parse SRUM resource-usage data.', { note: 'SRUDB.dat is an ESE database; no maintained browser-compatible ESE parser has been identified yet. May remain unsupported or accept exports from other tools.' }],
    ['LNK File Analyzer', 'Parse Windows shortcut files.'],
    ['Jump List Analyzer', 'Parse automatic and custom destinations.'],
    ['USB History Analyzer', 'Reconstruct USB device history from registry and logs.'],
    ['Windows Timeline Analyzer', 'Parse ActivitiesCache.db (SQLite).', { phase: 4 }],
    ['Browser History Analyzer', 'Parse Chrome/Edge/Firefox history databases.', { phase: 4 }],
    ['Recycle Bin Artifact Analyzer', 'Parse $I/$R recycle bin metadata.'],
    ['Windows Event Correlation', 'Correlate logon, process and service events.'],
    ['Login Activity Analyzer', 'Summarise logon events by user, type and source.'],
    ['Windows Forensic Report Generator', 'Compile Windows artifact findings into a report.'],
  ]),
  impl({
    id: 'windows-defender-log-analyzer', name: 'Windows Defender Log Analyzer', category: 'windows', component: 'windows-defender',
    description: 'Analyse Microsoft Defender Antivirus event XML: detections and what was done about them, failed or allowed actions, protection switched off, risky exclusions, deleted history, tamper attempts, attack surface reduction and controlled folder access blocks.',
    keywords: 'windows defender antivirus 1116 1117 1118 1119 5001 5007 5010 5012 exclusion tamper protection quarantine asr controlled folder access malware detection event log triage',
    formats: 'Event XML exports (wevtutil qe "Microsoft-Windows-Windows Defender/Operational" /f:xml, Get-WinEvent … ToXml()) from the Defender or Microsoft Antimalware provider; UTF-8 or UTF-16, several files at once',
    docs: `Reads Defender Operational events and lists every detection with its threat name, severity, path, process and user, then checks what followed: failed actions, no action seen within 24 hours, an Allow action, the same threat returning after removal, and items restored from quarantine. It also reads protection and settings events: real-time or scanning switched off (and whether it came back), "Disable…" settings turned on, new exclusions (risky ones such as whole drives, user-writable folders, script interpreters and executable file types are rated higher), deleted history, tamper-protection blocks, engine failures, attack surface reduction blocks (rule names from Microsoft's published GUID list) and controlled-folder-access blocks. Findings link to the events behind them, can be added to the timeline, and paths of severe detections can be saved as indicators. Nothing is looked up.`,
    limitations: [
      'Defender writes these events itself, so someone with administrator rights can turn logging off or clear the log; a quiet log proves little. A detection is a match by Microsoft\'s engine, not proof of compromise, and false positives happen.',
      'Event XML only (not .evtx binaries). Only the listed Defender event IDs are analysed; other events are counted on "What was read". The MPLog and MpCmdRun text logs, the quarantine store and other antivirus products are not read.',
      'Field names are matched ignoring case and spacing, but Defender versions differ; a field that is missing in your export is shown as blank, not guessed.',
      'Before/after checks (action after detection, protection re-enabled, threat reappearing) use event times, a 24-hour window for actions, and need timestamps; they match on Detection ID when present, otherwise on threat name and path on the same computer.',
      'Settings parsing handles the registry-style old/new values of event 5007; exclusions pushed by Group Policy or Intune can look like changes or be absent. The exclusion "risky" rating is a text heuristic.',
      'Limits: 64 MB and 1,000,000 lines per file, 200,000 events per file. Written from the documented event formats and tested on synthetic logs, not on a corpus of real ones.',
    ],
  }),
  impl({
    id: 'rdp-log-analyzer', name: 'RDP Log Analyzer', category: 'windows', component: 'windows-rdp',
    description: 'Analyse Remote Desktop activity from Security and Terminal Services event XML: logons and failures, source addresses, accounts, password-guessing bursts, spraying, success after failures, public and loopback sources.',
    keywords: 'rdp remote desktop 4624 4625 4778 4779 1149 terminal services brute force password spray logon type 10 nla source ip windows event log triage',
    formats: 'Event XML exports (wevtutil qe … /f:xml, Get-WinEvent … ToXml()) of Security (4624, 4625, 4634, 4647, 4778, 4779), TerminalServices-RemoteConnectionManager (1149), TerminalServices-LocalSessionManager (21–25, 39, 40) and RdpCoreTS (131); UTF-8 or UTF-16, several files at once',
    docs: `Reads RDP-related events from one or more exported logs and shows every source address and account with failure and success counts, first and last seen, and whether the address range is private, loopback or public (from the number alone; nothing is looked up). Rules look for bursts of failed logons from one address inside a window you set, a logon from the same address right after such a burst, one address trying many account names, successful sessions from public or loopback addresses, use of the built-in Administrator, and client names that look like attacker VMs or default Windows names. Every finding links to the events behind it, can be added to the timeline, and public addresses with medium or high findings can be saved as indicators.`,
    limitations: [
      'Only what was logged: failed-logon auditing (4625) must have been on, and the Terminal Services logs keep little history by default. Cleared or rolled-over logs leave nothing to find.',
      'Event XML only (not .evtx binaries). Security 4624/4625/4634 are used only for the logon types that RDP produces (10, 12, 7 with an address; 3 for failures, which network-level authentication also produces, so type 3 failures are not proof of RDP).',
      'Event 1149 means network-level authentication succeeded, not that a desktop session started; it is not counted as a success for the success-after-failures rule.',
      'A gateway, VPN or NAT shows its own address instead of the client\'s, and many users behind one address look like one source. The client name is chosen by the client and can be anything.',
      'Thresholds are common starting points (10 failures in 10 minutes, 5 account names), adjustable, and are not a standard. Events without a timestamp are left out of the window rules and counted.',
      'Session activity after logon (programs run, files copied, redirection) is not in these logs. Limits: 64 MB and 1,000,000 lines per file, 200,000 events per file.',
      'Written from the documented event formats and tested on synthetic logs, not on a corpus of real ones.',
    ],
  }),
  impl({
    id: 'powershell-log-analyzer', name: 'PowerShell Log Analyzer', category: 'windows', component: 'windows-powershell',
    description: 'Analyse PowerShell activity from script-block (4104), module (4103) and engine (400) event XML, Start-Transcript files, PSReadLine history and scripts: decodes encoded commands and flags download-and-run, obfuscation, AMSI tampering and offensive toolkits.',
    keywords: 'powershell script block 4104 4103 400 transcript psreadline history encoded command decode base64 amsi obfuscation downloadstring iex windows event log triage',
    formats: 'Event XML exports (wevtutil qe … /f:xml, Get-WinEvent … ToXml()) of Microsoft-Windows-PowerShell/Operational and Windows PowerShell; Start-Transcript text files; ConsoleHost_history.txt; .ps1 script text; UTF-8 or UTF-16, several files at once',
    docs: `Each file is read as event XML, a transcript, PSReadLine history or a single script (auto-detected, and you can override it). Script blocks that PowerShell split over several 4104 events are reassembled by ScriptBlockId and reported as incomplete when parts are missing. Every item is checked with the shared Windows command-line rules plus PowerShell content rules (download-and-run, in-memory loading, AMSI tampering, decode routines, compressed payloads, string and character-code obfuscation, offensive-toolkit function names, input capture, uploads). -EncodedCommand values and FromBase64String strings are decoded as text and analysed too. 4104 events that PowerShell itself logged at Warning level are called out. Flagged items with a time can be added to the timeline, and indicators from flagged items can be saved.`,
    limitations: [
      'Logs show only what PowerShell recorded: script-block logging, module logging or transcription must have been on beforehand, history files can be cleared, and the version 2 engine, other hosts and non-PowerShell tooling are not covered.',
      'Event XML only (not .evtx binaries, not Event Viewer CSV or text). Events other than 4104, 4103 and 400 are counted but not analysed.',
      'Transcript times are written without a zone and are shown as written, or placed only after you choose a fixed offset (which ignores daylight-saving changes). PSReadLine history has no timestamps, user or host. SIDs are not translated to names.',
      'Rules are fixed text patterns with an innocent explanation each; variables, run-time string building and scripts loaded from elsewhere defeat them, and no match is not a clean bill of health. A script run from disk appears only if script-block logging captured it.',
      'Compressed (Deflate/Gzip) payloads are flagged but not unpacked. Encoded blocks that decode to binary or non-Latin text are counted but not shown.',
      'Only the first 100,000 characters of each item are analysed and 20,000 are shown; each cut is reported. Limits: 64 MB and 1,000,000 lines per file, 200,000 items, 200,000 events per file.',
      'Written from the documented event formats and tested on synthetic logs, not on a corpus of real ones.',
    ],
  }),
  impl({
    id: 'autoruns-artifact-analyzer', name: 'Autoruns Artifact Analyzer', category: 'windows', component: 'windows-autoruns',
    description: 'Analyse exported Sysinternals Autoruns data (CSV or tab-separated): unsigned or Microsoft-lookalike autostarts, unusual locations, missing files, suspicious launch strings, and changes against a baseline.',
    keywords: 'autoruns autorunsc sysinternals autostart persistence startup run key service driver signature unsigned baseline diff hash windows triage',
    formats: 'autorunsc -c (CSV) and -ct (tab-separated) output, and the Autoruns "Save" CSV, with English column names; -s (signatures) and -h (hashes) recommended; UTF-8 or UTF-16, several files at once',
    docs: `Reads an Autoruns export, never collects one. Each entry is checked for signature results Autoruns recorded (unverified files, Microsoft-sounding names without a Microsoft signature), for categories that rarely need third-party code (image hijacks, AppInit, Winlogon, LSA, print monitors, network providers, Winsock, boot execute, KnownDLLs, WMI), for files that were missing at collection, and with the shared Windows command-line rules on the launch string and image path (encoded PowerShell is decoded). A second export can be supplied as a baseline to list added, removed and changed entries (including changed hashes). Hashes of flagged entries can be saved as indicators; nothing is looked up or sent anywhere.`,
    limitations: [
      'Only what the export contains: Autoruns must have been run elevated, against the right profiles and with the categories you care about (-a *). A category missing from the export is not evidence that nothing autostarts there.',
      'Signature rules use Autoruns\' own verification result. If the export has no signature data (no -s), those rules are switched off and the tool says so; it never treats missing data as "unsigned". Certificates are not checked here.',
      'No hash lookups: an unknown hash means only that. Hashes are shown so you can check them in a tool you trust.',
      'The Time column is shown as written; its meaning and zone are not documented in the export and it is not placed on a timeline.',
      'Rules are fixed text patterns with an innocent explanation each; obfuscation, variables and scripts defeat them, and no match is not a clean bill of health. The uncommon-location list is fixed and short, and security or VPN products legitimately use those locations.',
      'Baseline comparison matches on location, name and image path; a renamed or moved file appears as one removed and one added entry.',
      'Limits: 64 MB and 1,000,000 lines per file and 200,000 entries; each cap is reported when hit. Parsed from the documented Autoruns CSV columns and tested on synthetic exports, not on a corpus of real ones.',
    ],
  }),
  impl({
    id: 'scheduled-task-analyzer', name: 'Scheduled Task Analyzer', category: 'windows', component: 'windows-scheduled-task',
    description: 'Analyse scheduled task XML or schtasks CSV for persistence: who each task runs as, what starts it, what it runs, and what looks wrong. Optional comparison with a known-good baseline.',
    keywords: 'scheduled task schtasks task scheduler xml persistence system privilege autorun windows triage baseline diff encoded powershell',
    formats: 'Task Scheduler XML (files from C:\\Windows\\System32\\Tasks, schtasks /query /xml, Export…; UTF-8 or UTF-16, several at once) and schtasks /query /fo csv /v output with English column names',
    docs: `Each task definition is parsed for its registration details, principal (account, run level), settings, triggers and actions. Program paths and arguments are checked with the shared Windows command-line rules (encoded PowerShell is decoded and the decoded text is checked too), and task-specific rules look at elevated tasks that run user-writable files, tasks placed in the Microsoft folder that run something from elsewhere, hidden tasks, very frequent repeats, autostart and event triggers. A second set of files can be supplied as a baseline to list added, removed and changed tasks. Registration dates are placed in time only when they carry a zone or you choose one.`,
    limitations: [
      'Only text exports are read. The registry copy of tasks (TaskCache) is a binary format and is not parsed, so a task that exists only there, or whose file was deleted, will not appear.',
      'A definition shows what a task is set to do, not whether it ran. Use the Task Scheduler operational log for execution.',
      'The registration date, author and name are written by whatever created the task and can be forged. Dates without a zone stay unplaced until you choose a fixed offset, which ignores daylight-saving changes.',
      'CSV output carries no hidden flag, run level, trigger detail or registration date and only English column names are read, so fewer rules can fire for those tasks.',
      'COM handler class ids are shown, not resolved to DLLs. SIDs are not translated to names.',
      '"User-writable" is judged from the path text (Temp, AppData, Public, ProgramData, shares), not from real folder permissions.',
      'Rules are fixed text patterns with an innocent explanation each; obfuscation, variables and scripts defeat them, and no match is not a clean bill of health. Encoded blocks that decode to binary, compressed or non-Latin content are counted but not shown.',
      'Limits: 64 MB and 1,000,000 lines per file, 50,000 tasks, 20,000 characters of each command line; each cap is reported when hit. The parsers were written from Microsoft\'s documented task schema and tested on synthetic definitions, not on a corpus of real tasks.',
    ],
  }),
  impl({
    id: 'linux-network-log-analyzer', name: 'Linux Network Log Analyzer', category: 'linux', component: 'linux-netlog',
    description: 'Analyse firewall logs (UFW, iptables, nftables, firewalld): sources, ports, scans, sweeps, blocked egress and regular beacons-like spacing.',
    keywords: 'firewall ufw iptables nftables firewalld netfilter kern.log port scan sweep egress blocked network log linux',
    formats: 'Plain-text or .gz ufw.log / kern.log / syslog / messages, or `journalctl -k` text, containing netfilter LOG lines (IN= OUT= SRC= DST= ...); pasted text',
    docs: `${LOG_LOCAL} ${LOG_TIME} Reads the netfilter LOG fields the kernel writes for UFW, iptables, nftables and firewalld (action word from the prefix, interfaces, MAC, addresses, ports, TCP flags, ICMP type), keeps counters for every line, and applies a fixed list of detections with thresholds you can change: port scans, sweeps, SYN volume, probes of sensitive services, unusual TCP flags, impossible sources, blocked outbound connections, regularly spaced attempts and scanners that were also allowed. Every finding links to the log lines behind it; public source addresses can be saved to the IOC manager with low confidence, and packets can be added to the case timeline.`,
    limitations: [
      'A firewall logs only what the administrator configured (UFW log level, rules with a LOG target). A quiet or empty log never means there was no traffic, and allowed traffic is usually not logged at all.',
      'Source addresses of blocked inbound packets are unauthenticated: UDP and SYN packets are easily spoofed, and NAT, proxies, VPNs and Tor share addresses. A finding is a lead, never attribution, and no reputation or geolocation lookup is made.',
      'Kernel rate limits (the LOG target\'s limit and burst) and rsyslog/journald rate limiting drop lines, and "last message repeated N times" lines hide more, so counts are lower bounds; the tool shows when it saw such lines.',
      'Thresholds and the regular-spacing test are heuristics: ordinary monitoring, NTP and retry timers are also regular, and slow scans below the window are not seen. The sensitive-service list is fixed (see the Rules tab).',
      'journalctl text output (-o short-iso or similar) is read; journal JSON and binary export formats are not. Lines where the netfilter fields are cut off are counted and sampled as unusable, not guessed.',
      'Per source, at most 20,000 packets and 20,000 sources are kept for the detections, and 100,000 packets for the events table; every cap is reported when hit. Conntrack events and nftables "log" lines without the standard fields are not covered.',
      LOG_LIMIT_TIME,
      LOG_LIMIT_TESTED,
    ],
  }),
  impl({
    id: 'linux-process-artifact-parser', name: 'Linux Process Artifact Parser', category: 'linux', component: 'linux-process',
    description: 'Parse ps, /proc and socket listings into a process tree and socket table, and flag processes worth a closer look.',
    keywords: 'ps aux proc status cmdline environ exe cwd fd ss netstat process tree sockets memfd deleted capabilities linux triage',
    formats: 'Plain text from ps aux / ps -ef / ps -eo / ps axjf, /proc/<pid>/status, cmdline, environ, ls -l of exe, cwd and fd, /proc/net/tcp|udp, ss -tulpn, netstat -tulpn; several artefacts in one file or pasted text',
    docs: `Nothing is executed and nothing is looked up. The tool recognises each artefact by its header or marker line, builds one record per PID (merging ps, /proc and socket owner data), draws the PPID tree, decodes capability masks and /proc/net addresses, hides values of secret-looking environment variables, and applies a fixed list of rules plus the shared command-line rules. Every finding shows the matching text, why it matters and when it is innocent. Public remote addresses of established connections can be saved to the IOC manager with low confidence.`,
    limitations: [
      'A listing is a snapshot taken by programs on the host being investigated. Rootkits can hide processes and sockets, binaries may have been replaced, and short-lived processes are missed. Absence of a finding means nothing about a clean host.',
      'ps truncates commands to the terminal width unless run with -ww, and /proc/<pid>/cmdline can be rewritten by the process itself. The tool says when widths suggest truncation; rules on cut-off commands may miss or misjudge.',
      'PIDs are reused and different artefacts are collected at different moments, so merged records can mix processes. Disagreements the tool can see are reported, not resolved.',
      'Containers and namespaces: PIDs, users and paths are as seen from where the command ran. hidepid mounts and permissions hide other users\' /proc entries.',
      'Parent/child and executable rules only run when PPID, exe links or socket owners were collected; missing columns are stated in the UI. Argument boundaries are unknown for joined cmdline text.',
      'No memory analysis: no injected-code detection, no module or handle listing. Rules are heuristics and several flag legitimate software (see "Often innocent when" on each finding).',
      'Limits: at most 100,000 processes and 200,000 sockets are kept (the UI reports overflow); long lines are cut at 65,536 characters and command rules read only the first part of very long command lines.',
      LOG_LIMIT_TESTED,
    ],
  }),
  impl({
    id: 'linux-file-metadata-analyzer', name: 'Linux File Metadata Analyzer', category: 'linux', component: 'linux-filemeta',
    description: 'Parse stat, ls -l and find -ls output into a MACB timeline and flag risky permissions, hiding places and timestamp oddities.',
    keywords: 'stat ls find macb timeline mtime ctime atime birth timestomp suid sgid world-writable permissions file metadata linux triage',
    formats: 'Plain text from GNU stat, ls -l / -lR / -li / --full-time / --time-style=iso|long-iso|full-iso, and find -ls (English month names); several in one file; pasted text',
    docs: `Nothing is read from disk or executed. The tool reads each stat block and each ls or find line into one record (mode, owner, size, and the times exactly as printed), places times on a UTC axis only when the line carries a zone or you supply a year and zone, and applies a fixed list of rules: setuid and setgid files, world-writable files and directories, loose permissions on account, sudo and ssh files, executables and hidden names in temporary directories, deceptive names, device nodes outside /dev, nulled history files, non-root system binaries, ctime earlier than mtime, birth later than change, whole-second mtimes, epoch dates, times after the collection time, clusters of identical mtimes, and security-relevant files changed inside a window you set. A MACB view merges coinciding times and rows can be added to the case timeline.`,
    limitations: [
      'File times are trivially set (touch, cp -p, tar, rsync, utimes) and a listing is produced by tools on the host being examined. A clean result says nothing about whether times were forged; a flag is a lead.',
      'ls and find -ls print one time only, with minute precision, no year for recent files, no zone and no nanoseconds, so ctime, birth and nanosecond rules need stat output. Without a year and a zone from you, default-style times stay unplaced and are left out of the timeline.',
      'A year you enter is applied to year-less ls lines; with a collection time the ls six-month rule is used to step back a year. A fixed offset ignores daylight-saving changes. Birth time exists only on newer kernels and file systems.',
      'Only English month names, GNU stat output and the listed ls time styles are read. stat -c / --printf formats, BSD and macOS stat, ls without -l and quoted terminal output are not understood or keep their quotes; such lines are counted and sampled, not guessed.',
      'Location rules need absolute paths. An ls of one directory has names only unless you give the directory or use ls -R; those entries are not judged by location.',
      'Built-in lists are fixed and short: setuid programs commonly shipped by distributions, standard X11 entries in /tmp, and security-relevant paths. They are not read from your system, so verify against the package database (dpkg -V, rpm -V).',
      'Limits: 100,000 entries and 400,000 MACB rows are kept, at most 200 findings per rule are shown (counts stay exact), and lines over 8,192 characters are skipped; every cap is reported when hit.',
      LOG_LIMIT_TESTED,
    ],
  }),
  impl({
    id: 'linux-persistence-indicator-detector', name: 'Linux Persistence Indicator Detector', category: 'linux', component: 'linux-persistence',
    description: 'Check collected Linux configuration files (cron, systemd, shell profiles, ld.so.preload, accounts, SSH, sudoers, udev, PAM, boot scripts) for persistence indicators and see what was not covered.',
    keywords: 'persistence cron systemd bashrc profile ld.so.preload passwd shadow group authorized_keys sshd_config sudoers udev pam rc.local autostart backdoor linux triage',
    formats: 'Plain-text configuration files, several at once (each type is recognised by name and content and can be overridden): crontabs, systemd units and timers, shell start-up files, ld.so.preload and ld.so.conf, passwd, shadow, group, authorized_keys, sshd_config, sudoers, udev .rules, XDG .desktop, PAM service files, rc.local and init scripts',
    docs: `Nothing is executed, read from disk or looked up. Each file is classified, read by a parser for its format, and every persistence entry in it is listed (cron jobs, units, keys with their SHA-256 fingerprints, sudo rules, preload libraries, accounts with login shells and so on) with rule findings attached to the ones that deserve a look. Cron tables and systemd units reuse the cron and systemd analyzers, and command lines are checked with the shared command rules. A coverage panel shows which persistence mechanisms your files covered and lists places this tool never reads. Password hashes are never displayed, exported or put in findings.`,
    limitations: [
      'Only the files you supply are examined. A mechanism you did not provide is reported as not supplied, and a list of places the tool never reads (at jobs, kernel modules, package hooks, boot loader, application hooks, replaced binaries, containers) is shown with every result.',
      'A clean result means no rule matched the supplied text. Attackers use legitimate mechanisms, and every rule has an innocent explanation shown with the finding. Nothing is a verdict.',
      'Shell files and boot scripts are judged line by line: multi-line functions, here-documents, sourced files and variables set elsewhere are not followed. sshd_config Include lines and sudoers #include lines are not followed; supply those files too.',
      'Built-in lists are fixed and short: shell programs that can escape from sudo, common PAM modules, standard sftp programs, well-known setuid programs and privileged group names. They are not read from your system, so unfamiliar but legitimate entries can be flagged.',
      'Classification of a file by content is a heuristic. The tool shows why it chose a type and lets you override it, and a user crontab cannot be told from a system crontab without an account column or a passwd file.',
      'File times, ownership and permissions are not part of the text, so changes cannot be dated here: pair this tool with the File Metadata Analyzer for that.',
      'Limits: 200 files, the first 8 MB or 200,000 lines of each, 16,384 characters per line and 20,000 entries; every cap is reported when hit.',
      LOG_LIMIT_TESTED,
    ],
  }),
  ...plan('linux', 2, [
  ]),
  ...linuxLogTools(),
  ...emailTools(),
  ...plan('mobile', 4, [
    ['Android Manifest Analyzer', 'Decode and analyse AndroidManifest.xml.'],
    ['Android Permission Inspector', 'List permissions with risk context.'],
    ['APK Certificate Inspector', 'Parse APK signing certificates.'],
    ['APK Signature Inspector', 'Inspect v1/v2/v3 signature blocks.', { note: 'Inspection, not cryptographic verification, unless verification is implemented and tested.' }],
    ['Android SQLite Database Explorer', 'Browse SQLite databases from exports (sql.js).'],
    ['Android Backup Inspector', 'Inspect .ab backups.'],
    ['Android Artifact Analyzer', 'Analyse common exported Android artifacts.'],
    ['iOS Plist Viewer', 'View binary and XML plists.'],
    ['iOS Backup Metadata Inspector', 'Inspect iTunes/Finder backup metadata.'],
    ['Mobile EXIF Analyzer', 'EXIF analysis for photos from mobile devices.'],
    ['Mobile IOC Scanner', 'Scan mobile artifacts for indicators.'],
    ['Mobile Timeline Analyzer', 'Timeline from mobile artifacts.'],
  ]),
  ...plan('media', 6, [
    ['EXIF Metadata Viewer', 'View EXIF/IPTC/XMP metadata.'],
    ['GPS Metadata Extractor', 'Extract GPS coordinates.'],
    ['Image Hash Generator', 'Cryptographic hashes of image files and decoded pixel data.'],
    ['Perceptual Hash Generator', 'aHash/dHash/pHash.'],
    ['Image Comparison', 'Visual and pixel comparison.'],
    ['Image Similarity Analyzer', 'Perceptual similarity scoring.'],
    ['JPEG Error Level Analysis', 'ELA visualisation. Results are one heuristic and are never presented as proof of manipulation.'],
    ['Image Metadata Inspector', 'Structure-level metadata inspection.'],
    ['Thumbnail Extractor', 'Extract embedded thumbnails.'],
    ['Video Metadata Analyzer', 'Container/stream metadata.'],
    ['Video Frame Extractor', 'Extract frames with timestamps.'],
    ['Audio Metadata Analyzer', 'Tag and stream metadata.'],
    ['Audio Spectrogram Generator', 'Spectrogram rendering.'],
    ['Media File Inspector', 'Container-level inspection.'],
    ['Timestamp Inspector', 'Collect and compare timestamps embedded in media files.'],
    ['Image Integrity Inspector', 'Structural checks (not authenticity verdicts).'],
  ]),
  ...plan('soc', 2, [
    ['Security Log Analyzer', 'Parse and summarise generic security logs.'],
    ['Multi-Log Correlator', 'Correlate events across several logs by time and entity.'],
    ['IOC Scanner', 'Match logs and files against your IOC list.'],
    ['IOC Correlation Engine', 'Link IOCs seen across cases and artifacts.'],
    ['IP Reputation Checker', 'IP reputation via optional integrations.', { phase: 6, note: 'Requires an external service; nothing is sent unless you trigger it.' }],
    ['Domain Reputation Checker', 'Domain reputation via optional integrations.', { phase: 6 }],
    ['URL Reputation Checker', 'URL reputation via optional integrations.', { phase: 6 }],
    ['Hash Reputation Checker', 'Hash reputation via optional integrations.', { phase: 6 }],
    ['GeoIP Lookup', 'IP geolocation.', { phase: 6, note: 'No GeoIP database is bundled; will read a user-supplied database file offline.' }],
    ['Attack Timeline Builder', 'Assemble an attack timeline from case timeline events.'],
    ['Alert Prioritization Engine', 'Transparent scoring of alerts.'],
    ['Impossible Travel Detector', 'Detect impossible travel from logins with coordinates.', { note: 'Needs coordinates in the log or a user-supplied GeoIP database.' }],
    ['Suspicious Login Detector', 'Rule-based suspicious-login indicators.'],
    ['Privilege Escalation Indicator Detector', 'Indicators of privilege escalation in logs.'],
    ['Persistence Indicator Detector', 'Indicators of persistence across artifacts.'],
    ['Incident Response Checklist', 'Interactive IR checklist tied to a case.'],
    ['MITRE ATT&CK Mapper', 'Map observed techniques to ATT&CK.', { note: 'Will bundle a versioned ATT&CK dataset and record its version.' }],
    ['Security Event Dashboard', 'Charts over imported security events.'],
    ['Incident Report Generator', 'Incident report from case data.', { alsoIn: ['reports'], note: 'The base report export is available from the Reports page.' }],
  ]),
  ...plan('threat-intel', 6, [
    ['VirusTotal', 'Optional hash/URL/domain/IP lookups.', { note: 'Needs the user\'s own API key, stored only in this browser. CORS support must be verified.' }],
    ['AbuseIPDB', 'Optional IP reputation lookups.', { note: 'Needs the user\'s own API key; CORS support must be verified.' }],
    ['URLhaus', 'Optional URL/host lookups.'],
    ['MalwareBazaar', 'Optional hash lookups.'],
    ['ThreatFox', 'Optional IOC lookups.'],
    ['AlienVault OTX', 'Optional indicator lookups.'],
    ['Shodan', 'Optional host lookups.', { note: 'Needs the user\'s own API key; CORS support must be verified. A secret-bearing proxy is outside the GitHub-Pages-only design.' }],
    ['Censys', 'Optional host lookups.', { note: 'Needs credentials; CORS support must be verified. A secret-bearing proxy is outside the GitHub-Pages-only design.' }],
    ['WHOIS Lookup', 'Registration data lookup.', { note: 'Classic port-43 WHOIS is impossible from a browser; this would use RDAP over HTTPS.' }],
    ['DNS Lookup', 'DNS queries over DNS-over-HTTPS.', { note: 'Sends the queried name to the chosen DoH resolver.' }],
    ['Reverse DNS', 'PTR lookups over DNS-over-HTTPS.'],
    ['ASN Lookup', 'ASN/prefix lookups.'],
    ['Certificate Transparency Search', 'CT log search.', { note: 'Sends the queried name to a public CT search service; CORS must be verified.' }],
    ['MITRE ATT&CK Explorer', 'Browse ATT&CK tactics and techniques offline.', { phase: 2 }],
    ['IOC Relationship Mapper', 'Graph relationships between IOCs.', { phase: 3 }],
  ]),
];

// The spec lists some tools in two places; the registry keeps one entry and lists it under both categories.
export const TOOL_BY_ID: Record<string, ToolDef> = Object.fromEntries(TOOLS.map((t) => [t.id, t]));

export function toolRoute(t: ToolDef): string {
  return t.route ?? `/tool/${t.id}`;
}

export function toolsInCategory(cat: CategoryId): ToolDef[] {
  return TOOLS.filter((t) => t.category === cat || t.alsoIn?.includes(cat));
}

export const isWorking = (t: ToolDef) => t.status === 'implemented' || t.status === 'partial';
