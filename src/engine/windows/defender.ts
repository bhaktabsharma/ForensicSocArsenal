/**
 * Microsoft Defender Antivirus activity from event XML exports of
 * Microsoft-Windows-Windows Defender/Operational (and the older Microsoft Antimalware provider, same IDs).
 *
 * Event IDs read (from Microsoft's published Defender event list):
 *  detections: 1006/1116  actions: 1007/1117, failed 1008/1118/1119  behaviour: 1015
 *  quarantine: 1009 restored, 1011 deleted  history: 1013 deleted
 *  protection: 5000 real-time on, 5001 off, 5010 spyware scanning off, 5012 virus scanning off, 5013 tamper protection blocked a change
 *  configuration: 5004, 5007 (old and new registry values)  failures: 3002 real-time feature failed, 5008 engine failed
 *  attack surface reduction 1121 blocked / 1122 audit, controlled folder access 1123 blocked / 1124 audit
 *  scans and updates 1000, 1001, 1002, 1005, 2000, 2001, 2003 are counted and listed, with no rules.
 *
 * Limits: Defender writes these events itself, so an attacker with enough rights can switch the log off or clear it.
 * Detection names are Microsoft's classification, not proof of what a file does, and false positives happen.
 * Nothing is looked up. Field names differ a little between versions, so they are matched ignoring case and spaces.
 */
import { severityRank, type Category, type CommandFinding, type Severity } from '../linux/commandRules';
import { EventReader, type WinEvent } from './events';

export type DefGroup = 'detection' | 'action' | 'failed-action' | 'behavior' | 'quarantine' | 'history' | 'protection' | 'config' | 'failure' | 'asr' | 'cfa' | 'scan' | 'update';

export const DEF_EVENTS: Record<number, { label: string; group: DefGroup }> = {
  1006: { label: 'Malware detected (1006)', group: 'detection' },
  1116: { label: 'Malware detected (1116)', group: 'detection' },
  1007: { label: 'Action taken (1007)', group: 'action' },
  1117: { label: 'Action taken (1117)', group: 'action' },
  1008: { label: 'Action failed (1008)', group: 'failed-action' },
  1118: { label: 'Action failed (1118)', group: 'failed-action' },
  1119: { label: 'Action failed critically (1119)', group: 'failed-action' },
  1015: { label: 'Suspicious behaviour detected (1015)', group: 'behavior' },
  1009: { label: 'Quarantined item restored (1009)', group: 'quarantine' },
  1011: { label: 'Quarantined item deleted (1011)', group: 'quarantine' },
  1013: { label: 'Protection history deleted (1013)', group: 'history' },
  5000: { label: 'Real-time protection enabled (5000)', group: 'protection' },
  5001: { label: 'Real-time protection disabled (5001)', group: 'protection' },
  5010: { label: 'Spyware scanning disabled (5010)', group: 'protection' },
  5012: { label: 'Virus scanning disabled (5012)', group: 'protection' },
  5013: { label: 'Tamper protection blocked a change (5013)', group: 'protection' },
  5004: { label: 'Real-time protection configuration changed (5004)', group: 'config' },
  5007: { label: 'Configuration changed (5007)', group: 'config' },
  3002: { label: 'Real-time protection feature failed (3002)', group: 'failure' },
  5008: { label: 'Engine failed (5008)', group: 'failure' },
  1121: { label: 'Attack surface reduction rule blocked (1121)', group: 'asr' },
  1122: { label: 'Attack surface reduction rule audited (1122)', group: 'asr' },
  1123: { label: 'Controlled folder access blocked (1123)', group: 'cfa' },
  1124: { label: 'Controlled folder access audited (1124)', group: 'cfa' },
  1000: { label: 'Scan started (1000)', group: 'scan' },
  1001: { label: 'Scan finished (1001)', group: 'scan' },
  1002: { label: 'Scan stopped (1002)', group: 'scan' },
  1005: { label: 'Scan failed (1005)', group: 'scan' },
  2000: { label: 'Signatures updated (2000)', group: 'update' },
  2001: { label: 'Signature update failed (2001)', group: 'update' },
  2003: { label: 'Engine update failed (2003)', group: 'update' },
};

/** Rule GUIDs from Microsoft's published attack surface reduction list. */
export const ASR_RULES: Record<string, string> = {
  '56a863a9-875e-4185-98a7-b882c64b5ce5': 'Block abuse of exploited vulnerable signed drivers',
  '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c': 'Block Adobe Reader from creating child processes',
  'd4f940ab-401b-4efc-aadc-ad5f3c50688a': 'Block all Office applications from creating child processes',
  '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2': 'Block credential stealing from the Windows local security authority subsystem (lsass.exe)',
  'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550': 'Block executable content from email client and webmail',
  '01443614-cd74-433a-b99e-2ecdc07bfc25': 'Block executable files from running unless they meet a prevalence, age or trusted-list criterion',
  '5beb7efe-fd9a-4556-801d-275e5ffc04cc': 'Block execution of potentially obfuscated scripts',
  'd3e037e1-3eb8-44c8-a917-57927947596d': 'Block JavaScript or VBScript from launching downloaded executable content',
  '3b576869-a4ec-4529-8536-b80a7769e899': 'Block Office applications from creating executable content',
  '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84': 'Block Office applications from injecting code into other processes',
  '26190899-1602-49e8-8b27-eb1d0a1ce869': 'Block Office communication application from creating child processes',
  'e6db77e5-3df2-4cf1-b95a-636979351e5b': 'Block persistence through WMI event subscription',
  'd1e49aac-8f56-4280-b9ba-993a6d77406c': 'Block process creations originating from PSExec and WMI commands',
  'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4': 'Block untrusted and unsigned processes that run from USB',
  '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b': 'Block Win32 API calls from Office macros',
  'c1db55ab-c21a-4637-bb3f-a12568109d35': 'Use advanced protection against ransomware',
};
const LSASS_RULE = '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2';

export interface DefEvent {
  id: number;
  file: string;
  eventId: number;
  label: string;
  group: DefGroup;
  ms?: number;
  computer: string;
  threat: string;
  severityName: string;
  category: string;
  path: string;
  process: string;
  user: string;
  action: string;
  status: string;
  detectionId: string;
  /** 5007: old and new value. ASR: rule guid. */
  oldValue: string;
  newValue: string;
  ruleId: string;
  /** Engine and signature versions, when logged. */
  sigVersion: string;
}

export interface DefParse {
  events: DefEvent[];
  ignored: { why: string; n: number }[];
  notes: string[];
  computers: Set<string>;
}

const norm = (k: string) => k.toLowerCase().replace(/[^a-z0-9]/g, '');
const stripPrefix = (p: string) => p.replace(/^(?:file|containerfile|webfile|regkey|process|amsi|behavior|folder|cmdline):_/i, '').trim();

function fieldsOf(e: WinEvent): Map<string, string> {
  const m = new Map<string, string>();
  for (const [k, v] of Object.entries(e.data)) if (!m.has(norm(k))) m.set(norm(k), v);
  for (const [k, v] of Object.entries(e.userData)) if (!m.has(norm(k))) m.set(norm(k), v);
  return m;
}
const pick = (m: Map<string, string>, ...keys: string[]): string => {
  for (const k of keys) {
    const v = m.get(k);
    if (v !== undefined && v.trim() !== '' && v.trim() !== '-' && v.trim() !== 'Unknown') return v.trim();
  }
  return '';
};

export function parseDefenderEvents(text: string, file: string): DefParse {
  const reader = new EventReader();
  reader.push(text);
  const res = reader.finish();
  const events: DefEvent[] = [];
  const ign = new Map<string, number>();
  const computers = new Set<string>();
  const skip = (why: string) => ign.set(why, (ign.get(why) ?? 0) + 1);
  for (const e of res.events) {
    const isDef = /defender|antimalware/i.test(e.provider) || /defender|antimalware/i.test(e.channel);
    if (!isDef) {
      skip(`${e.provider || e.channel || 'other provider'} ${e.eventId} (not Defender)`);
      continue;
    }
    const info = DEF_EVENTS[e.eventId];
    if (!info) {
      skip(`Defender ${e.eventId}`);
      continue;
    }
    const m = fieldsOf(e);
    if (e.computer) computers.add(e.computer);
    events.push({
      id: 0,
      file,
      eventId: e.eventId,
      label: info.label,
      group: info.group,
      ms: e.ms,
      computer: e.computer,
      threat: pick(m, 'threatname', 'name'),
      severityName: pick(m, 'severityname'),
      category: pick(m, 'categoryname'),
      path: stripPrefix(pick(m, 'path')),
      process: pick(m, 'processname'),
      user: pick(m, 'detectionuser', 'remediationuser', 'user'),
      action: pick(m, 'actionname', 'action'),
      status: pick(m, 'statusdescription', 'errorcode'),
      detectionId: pick(m, 'detectionid'),
      oldValue: pick(m, 'oldvalue'),
      newValue: pick(m, 'newvalue'),
      ruleId: pick(m, 'id', 'ruleid').toLowerCase(),
      sigVersion: pick(m, 'signatureversion'),
    });
  }
  const notes = [...res.notes];
  if (res.skipped > 0) notes.push(`${res.skipped} event chunk(s) had no usable System/EventID and were skipped.`);
  return { events, ignored: [...ign.entries()].map(([why, n]) => ({ why, n })), notes, computers };
}

// ---------------------------------------------------------------------------

export interface DefFinding extends CommandFinding {
  computer?: string;
  threat?: string;
  path?: string;
  startMs?: number;
  count?: number;
  evidence: number[];
}

interface Rule {
  id: string;
  category: Category;
  severity: Severity;
  title: string;
  why: string;
  benign: string;
}

export const DEFENDER_RULES: Rule[] = [
  { id: 'def.detection-severe', category: 'execution', severity: 'high', title: 'Severe or high-severity detection', why: 'Defender classed the file or behaviour as severe or high risk (ransomware, credential theft, backdoors and the like). The first question is whether it ran and whether it was removed.', benign: 'Test files such as EICAR, security tools you run on purpose, or a false positive on a legitimate program.' },
  { id: 'def.detection', category: 'execution', severity: 'low', title: 'Detection of lower severity', why: 'Defender found something it rates moderate, low or potentially unwanted. It marks where unwanted software or a risky download arrived.', benign: 'Adware, bundled installers, cracked-software keygens users knowingly downloaded, and false positives.' },
  { id: 'def.not-remediated', category: 'defense-evasion', severity: 'high', title: 'Defender could not act on a detection', why: 'The log records a failed attempt to quarantine or remove the threat, so it may still be on the machine.', benign: 'A file in use that was removed at the next restart, or a path Defender cannot reach that was cleaned by other means.' },
  { id: 'def.no-action-seen', category: 'execution', severity: 'medium', title: 'Detection with no action event after it', why: 'No "action taken" event follows the detection in the loaded logs, so it is unclear whether the threat was removed.', benign: 'The log was exported before the action event was written, or rolled over, or the detection was audit-only.' },
  { id: 'def.allowed', category: 'defense-evasion', severity: 'high', title: 'A detected threat was allowed', why: 'The action recorded for the detection was "Allow" (or a user-defined action), which lets the file run despite the detection. Attackers with admin rights use this to keep their tools.', benign: 'An administrator deliberately allowing a known false positive or an internal tool.' },
  { id: 'def.reappeared', category: 'persistence', severity: 'medium', title: 'The same threat came back after it was removed', why: 'A detection of the same threat at the same path after a successful action means something put it back: a dropper, a scheduled task, a restored backup or a user.', benign: 'A user repeatedly opening the same download, or a backup or sync tool restoring a test file.' },
  { id: 'def.quarantine-restored', category: 'defense-evasion', severity: 'medium', title: 'Item restored from quarantine', why: 'Restoring puts a detected file back where it can run.', benign: 'An administrator releasing a confirmed false positive.' },
  { id: 'def.protection-disabled', category: 'defense-evasion', severity: 'high', title: 'Defender protection was switched off', why: 'Real-time protection or scanning being disabled removes the main control just before attackers usually run tools.', benign: 'Installing a third-party antivirus (Defender steps aside), or an administrator troubleshooting performance.' },
  { id: 'def.config-disable', category: 'defense-evasion', severity: 'high', title: 'A Defender "Disable…" setting was set to on', why: 'The recorded registry change turns a protection off (real-time monitoring, behaviour monitoring, script scanning and similar).', benign: 'Group Policy or management software applying a different antivirus configuration.' },
  { id: 'def.exclusion-risky', category: 'defense-evasion', severity: 'high', title: 'Exclusion added for a risky location, process or file type', why: 'Excluding a whole drive, a user-writable folder, a script interpreter or an executable file type lets malware placed there go unscanned. Attackers add exclusions before dropping tools.', benign: 'Developer or build machines, game folders and some backup software ask for such exclusions.' },
  { id: 'def.exclusion-added', category: 'defense-evasion', severity: 'medium', title: 'Exclusion added', why: 'A new exclusion hides a path, extension or process from scanning. Every exclusion is a place malware can sit unnoticed.', benign: 'Vendors of databases, mail servers and backup software document exclusions.' },
  { id: 'def.history-deleted', category: 'defense-evasion', severity: 'medium', title: 'Protection history was deleted', why: 'Deleting the detection history removes the evidence of what Defender found.', benign: 'The automatic retention clean-up, or an administrator clearing it.' },
  { id: 'def.tamper-blocked', category: 'defense-evasion', severity: 'medium', title: 'Tamper protection blocked a change', why: 'Something tried to change Defender settings and was stopped. It shows an attempt even if it failed.', benign: 'An administrator or script that does not know tamper protection is on.' },
  { id: 'def.behavior', category: 'execution', severity: 'medium', title: 'Suspicious behaviour detected', why: 'Defender saw a program doing something that looks like malware (not a known file), so there may be no signature name to search for.', benign: 'Administration tools, installers and scripts that behave like malware but are legitimate.' },
  { id: 'def.asr-lsass', category: 'credential-access', severity: 'high', title: 'Attack surface reduction blocked access to the LSASS process', why: 'The rule that protects Windows credential memory was triggered, which is what credential-dumping tools do.', benign: 'Security products and backup or crash-dump tools that read LSASS memory.' },
  { id: 'def.asr-block', category: 'execution', severity: 'low', title: 'Attack surface reduction rule blocked an action', why: 'The block shows a program tried something the rule exists to stop (Office starting a process, an obfuscated script, and so on). The block worked, but the attempt is the lead.', benign: 'Old macros, line-of-business scripts and installers that behave in the blocked way.' },
  { id: 'def.cfa-block', category: 'impact', severity: 'medium', title: 'Controlled folder access blocked a write', why: 'A program tried to change files in a protected folder, which is what ransomware does.', benign: 'A legitimate program that is not on the allow list yet.' },
  { id: 'def.engine-failure', category: 'defense-evasion', severity: 'medium', title: 'Defender feature or engine failed', why: 'A protection feature or the scan engine stopped working, which leaves the machine less protected until it is fixed.', benign: 'Corrupt updates, low resources or a conflict with another security product.' },
];
const RM = new Map(DEFENDER_RULES.map((r) => [r.id, r]));
const mk = (id: string, match: string, extra: Partial<DefFinding> & { evidence: number[] }): DefFinding => {
  const r = RM.get(id) as Rule;
  return { rule: r.id, category: r.category, severity: r.severity, title: r.title, why: r.why, benign: r.benign, match, ...extra };
};

export interface ThreatSummary {
  threat: string;
  severityName: string;
  category: string;
  paths: string[];
  count: number;
  firstMs?: number;
  lastMs?: number;
  actions: string[];
  failed: number;
  computers: string[];
}

export interface ConfigChange {
  event: DefEvent;
  kind: 'exclusion-added' | 'exclusion-removed' | 'disable-set' | 'other';
  /** Exclusion type (Paths, Extensions, Processes …) or the setting name. */
  what: string;
  value: string;
  risky: boolean;
}

export interface DefenderAnalysis {
  events: DefEvent[];
  threats: ThreatSummary[];
  changes: ConfigChange[];
  findings: DefFinding[];
  counts: Map<number, number>;
  untimed: number;
}

const EXCL = /\\Exclusions\\(Paths|Extensions|Processes|IpAddresses|TemporaryPaths|TemporaryProcesses)\\(.+?)\s*=\s*(0x[0-9a-f]+)\s*$/i;
const DISABLE = /\\(Disable[A-Za-z]+)\s*=\s*(0x[0-9a-f]+)\s*$/i;
const USER_WRITABLE = /(?:\\users\\[^\\]+\\(?:appdata|downloads|desktop|documents)|\\appdata\\|\\temp(?:\\|$)|\\programdata\\?(?:$|\\)|\\users\\public|\\windows\\temp)/i;
const RISKY_EXT = /^\.?(?:exe|dll|ps1|bat|cmd|vbs|js|jse|hta|scr|msi|com|lnk)$/i;
const RISKY_PROC = /^(?:.*\\)?(?:powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|wmic|certutil|bitsadmin|msiexec|python|node)(?:\.exe)?$/i;

export function parseConfigChange(e: DefEvent): ConfigChange | null {
  const nv = e.newValue;
  const ov = e.oldValue;
  const add = EXCL.exec(nv);
  const was = EXCL.exec(ov);
  if (add && !(was && was[1] === add[1] && was[2] === add[2])) {
    const type = add[1];
    const value = add[2].trim();
    const v = value.replace(/\\$/, '');
    const risky = /^paths|^temporarypaths/i.test(type) ? /^(?:[a-z]:)?\\?\*?$/i.test(v) || USER_WRITABLE.test(value + '\\') : /^extensions$/i.test(type) ? RISKY_EXT.test(value) : /processes$/i.test(type) ? RISKY_PROC.test(value) : false;
    return { event: e, kind: 'exclusion-added', what: type, value, risky };
  }
  if (was && !add) return { event: e, kind: 'exclusion-removed', what: was[1], value: was[2].trim(), risky: false };
  const dis = DISABLE.exec(nv);
  if (dis && /^0x0*1$/i.test(dis[2])) return { event: e, kind: 'disable-set', what: dis[1], value: dis[2], risky: true };
  if (nv || ov) return { event: e, kind: 'other', what: '', value: nv || ov, risky: false };
  return null;
}

const fmt = (ms: number) => new Date(ms).toISOString().replace('T', ' ').replace(/\.\d+Z$/, 'Z');
const sameThreat = (a: DefEvent, b: DefEvent) => a.computer === b.computer && (a.detectionId && b.detectionId ? a.detectionId === b.detectionId : a.threat.toLowerCase() === b.threat.toLowerCase() && a.path.toLowerCase() === b.path.toLowerCase());
const HOURS_24 = 24 * 3600_000;

export function analyzeDefender(input: DefEvent[]): DefenderAnalysis {
  const events = [...input].sort((a, b) => (a.ms ?? Infinity) - (b.ms ?? Infinity) || a.id - b.id);
  events.forEach((e, i) => (e.id = i + 1));
  const counts = new Map<number, number>();
  for (const e of events) counts.set(e.eventId, (counts.get(e.eventId) ?? 0) + 1);
  const findings: DefFinding[] = [];
  const untimed = events.filter((e) => e.ms === undefined).length;

  const detections = events.filter((e) => e.group === 'detection');
  const actions = events.filter((e) => e.group === 'action');
  const failedActions = events.filter((e) => e.group === 'failed-action');

  // One finding per distinct threat+path on each computer.
  const seen = new Map<string, { first: DefEvent; all: DefEvent[] }>();
  for (const d of detections) {
    const k = `${d.computer}|${d.threat.toLowerCase()}|${d.path.toLowerCase()}`;
    const s = seen.get(k);
    if (s) s.all.push(d);
    else seen.set(k, { first: d, all: [d] });
  }
  for (const { first, all } of seen.values()) {
    const severe = /^(?:severe|high)$/i.test(first.severityName);
    const label = `${first.threat || '(no name)'}${first.path ? ` at ${first.path}` : ''}${first.process ? `, process ${first.process}` : ''}${first.user ? `, user ${first.user}` : ''}`;
    findings.push(mk(severe ? 'def.detection-severe' : 'def.detection', `${label}${first.severityName ? ` [${first.severityName}]` : ''}${all.length > 1 ? ` (${all.length} detections)` : ''}`, { computer: first.computer, threat: first.threat, path: first.path, startMs: first.ms, count: all.length, evidence: all.slice(0, 50).map((x) => x.id) }));

    // what happened after the first detection
    const acts = actions.filter((a) => sameThreat(first, a) && (a.ms === undefined || first.ms === undefined || (a.ms >= first.ms && a.ms - first.ms <= HOURS_24)));
    const fails = failedActions.filter((a) => sameThreat(first, a) && (a.ms === undefined || first.ms === undefined || (a.ms >= first.ms && a.ms - first.ms <= HOURS_24)));
    if (fails.length > 0) findings.push(mk('def.not-remediated', `${first.threat || '(no name)'}${first.path ? ` at ${first.path}` : ''}: ${fails[0].label}${fails[0].status ? `, ${fails[0].status}` : ''}`, { computer: first.computer, threat: first.threat, path: first.path, startMs: fails[0].ms, evidence: [first.id, ...fails.slice(0, 10).map((x) => x.id)] }));
    else if (acts.length === 0 && !/^audit/i.test(first.action)) findings.push(mk('def.no-action-seen', `${first.threat || '(no name)'}${first.path ? ` at ${first.path}` : ''} detected${first.ms !== undefined ? ` at ${fmt(first.ms)}` : ''}`, { computer: first.computer, threat: first.threat, path: first.path, startMs: first.ms, evidence: [first.id] }));
    const allowed = acts.find((a) => /^(?:allow|user defined|no action)/i.test(a.action)) ?? (/^allow/i.test(first.action) ? first : undefined);
    if (allowed) findings.push(mk('def.allowed', `${first.threat || '(no name)'}${first.path ? ` at ${first.path}` : ''}: action "${allowed.action}"`, { computer: first.computer, threat: first.threat, path: first.path, startMs: allowed.ms, evidence: [first.id, allowed.id] }));

    // came back after a successful action
    const okAct = acts.find((a) => !/^(?:allow|user defined|no action)/i.test(a.action));
    if (okAct && okAct.ms !== undefined) {
      const again = all.find((d) => d.ms !== undefined && d.ms > (okAct.ms as number) + 1000);
      if (again) findings.push(mk('def.reappeared', `${first.threat || '(no name)'}${first.path ? ` at ${first.path}` : ''}: removed at ${fmt(okAct.ms)}, detected again at ${fmt(again.ms as number)}`, { computer: first.computer, threat: first.threat, path: first.path, startMs: again.ms, evidence: [first.id, okAct.id, again.id] }));
    }
  }

  // Failed actions that had no detection event in the data are still worth a lead.
  for (const f of failedActions) {
    if (detections.some((d) => sameThreat(d, f))) continue;
    findings.push(mk('def.not-remediated', `${f.threat || '(no name)'}${f.path ? ` at ${f.path}` : ''}: ${f.label} (no detection event in the loaded logs)`, { computer: f.computer, threat: f.threat, path: f.path, startMs: f.ms, evidence: [f.id] }));
  }

  const changes: ConfigChange[] = [];
  for (const e of events) {
    switch (e.group) {
      case 'quarantine':
        if (e.eventId === 1009) findings.push(mk('def.quarantine-restored', `${e.threat || '(no name)'}${e.path ? ` to ${e.path}` : ''}${e.user ? ` by ${e.user}` : ''}`, { computer: e.computer, threat: e.threat, path: e.path, startMs: e.ms, evidence: [e.id] }));
        break;
      case 'history':
        findings.push(mk('def.history-deleted', `Detection history deleted${e.ms !== undefined ? ` at ${fmt(e.ms)}` : ''}${e.user ? ` by ${e.user}` : ''}`, { computer: e.computer, startMs: e.ms, evidence: [e.id] }));
        break;
      case 'protection':
        if (e.eventId === 5001 || e.eventId === 5010 || e.eventId === 5012) {
          const back = events.find((x) => x.eventId === 5000 && x.computer === e.computer && e.ms !== undefined && x.ms !== undefined && x.ms >= e.ms);
          findings.push(mk('def.protection-disabled', `${e.label}${e.ms !== undefined ? ` at ${fmt(e.ms)}` : ''}; ${back ? `real-time protection was enabled again at ${fmt(back.ms as number)}` : 're-enable event not seen in the loaded logs'}`, { computer: e.computer, startMs: e.ms, evidence: back ? [e.id, back.id] : [e.id] }));
        } else if (e.eventId === 5013) {
          findings.push(mk('def.tamper-blocked', `${e.label}${e.newValue ? `: ${e.newValue}` : ''}`, { computer: e.computer, startMs: e.ms, evidence: [e.id] }));
        }
        break;
      case 'config': {
        const c = e.eventId === 5007 ? parseConfigChange(e) : null;
        if (c) {
          changes.push(c);
          if (c.kind === 'disable-set') findings.push(mk('def.config-disable', `${c.what} = ${c.value}`, { computer: e.computer, startMs: e.ms, evidence: [e.id] }));
          else if (c.kind === 'exclusion-added') findings.push(mk(c.risky ? 'def.exclusion-risky' : 'def.exclusion-added', `${c.what} exclusion: ${c.value}`, { computer: e.computer, path: c.value, startMs: e.ms, evidence: [e.id] }));
        }
        break;
      }
      case 'behavior':
        findings.push(mk('def.behavior', `${e.threat || '(no name)'}${e.path ? ` at ${e.path}` : ''}${e.process ? `, process ${e.process}` : ''}`, { computer: e.computer, threat: e.threat, path: e.path, startMs: e.ms, evidence: [e.id] }));
        break;
      case 'failure':
        findings.push(mk('def.engine-failure', `${e.label}${e.status ? `, ${e.status}` : ''}`, { computer: e.computer, startMs: e.ms, evidence: [e.id] }));
        break;
      case 'cfa':
        if (e.eventId === 1123) findings.push(mk('def.cfa-block', `${e.process || '(unknown process)'} → ${e.path || '(unknown path)'}`, { computer: e.computer, path: e.path, startMs: e.ms, evidence: [e.id] }));
        break;
      default:
        break;
    }
  }
  // ASR blocks: one finding per rule+process per computer.
  const asr = new Map<string, DefEvent[]>();
  for (const e of events) if (e.eventId === 1121) {
    const k = `${e.computer}|${e.ruleId}|${e.process.toLowerCase()}`;
    const l = asr.get(k);
    if (l) l.push(e);
    else asr.set(k, [e]);
  }
  for (const l of asr.values()) {
    const e = l[0];
    const name = ASR_RULES[e.ruleId] ?? `rule ${e.ruleId || '(unknown)'}`;
    findings.push(mk(e.ruleId === LSASS_RULE ? 'def.asr-lsass' : 'def.asr-block', `${name}: ${e.process || '(unknown process)'}${e.path ? ` → ${e.path}` : ''}${l.length > 1 ? ` (${l.length} times)` : ''}`, { computer: e.computer, path: e.path, startMs: e.ms, count: l.length, evidence: l.slice(0, 50).map((x) => x.id) }));
  }

  // per-threat summary
  const tmap = new Map<string, ThreatSummary>();
  for (const d of detections) {
    const k = d.threat.toLowerCase();
    let t = tmap.get(k);
    if (!t) {
      t = { threat: d.threat, severityName: d.severityName, category: d.category, paths: [], count: 0, actions: [], failed: 0, computers: [] };
      tmap.set(k, t);
    }
    t.count++;
    if (d.path && !t.paths.includes(d.path) && t.paths.length < 20) t.paths.push(d.path);
    if (d.computer && !t.computers.includes(d.computer)) t.computers.push(d.computer);
    if (d.ms !== undefined) {
      t.firstMs = Math.min(t.firstMs ?? Infinity, d.ms);
      t.lastMs = Math.max(t.lastMs ?? -Infinity, d.ms);
    }
  }
  for (const a of actions) {
    const t = tmap.get(a.threat.toLowerCase());
    if (t && a.action && !t.actions.includes(a.action)) t.actions.push(a.action);
  }
  for (const f of failedActions) {
    const t = tmap.get(f.threat.toLowerCase());
    if (t) t.failed++;
  }

  findings.sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || (a.startMs ?? Infinity) - (b.startMs ?? Infinity));
  return { events, threats: [...tmap.values()].sort((a, b) => b.count - a.count), changes, findings, counts, untimed };
}
