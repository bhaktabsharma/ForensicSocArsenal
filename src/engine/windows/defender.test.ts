import { describe, expect, it } from 'vitest';
import { analyzeDefender, parseConfigChange, parseDefenderEvents, type DefEvent } from './defender';

const T0 = Date.UTC(2024, 2, 5, 10, 0, 0);
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d+Z$/, '.0000000Z');
const ev = (id: number, ms: number, d: Record<string, string> = {}, computer = 'WS01', provider = 'Microsoft-Windows-Windows Defender') =>
  `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="${provider}"/><EventID>${id}</EventID><TimeCreated SystemTime="${iso(ms)}"/><Channel>${provider.includes('Security') ? 'Security' : 'Microsoft-Windows-Windows Defender/Operational'}</Channel><Computer>${computer}</Computer></System><EventData>${Object.entries(d).map(([k, v]) => `<Data Name="${k}">${v}</Data>`).join('')}</EventData></Event>`;
const det = (ms: number, threat = 'Trojan:Win32/Test', path = 'file:_C:\\Users\\bob\\Downloads\\a.exe', extra: Record<string, string> = {}) => ev(1116, ms, { 'Threat Name': threat, 'Severity Name': 'Severe', 'Category Name': 'Trojan', Path: path, 'Process Name': 'C:\\Windows\\explorer.exe', 'Detection User': 'CORP\\bob', 'Detection ID': '{AAA}', ...extra });
const act = (ms: number, action = 'Quarantine', threat = 'Trojan:Win32/Test', path = 'file:_C:\\Users\\bob\\Downloads\\a.exe') => ev(1117, ms, { 'Threat Name': threat, Path: path, 'Action Name': action, 'Detection ID': '{AAA}' });
const run = (xml: string) => analyzeDefender(parseDefenderEvents(xml, 'd.xml').events);
const rules = (a: ReturnType<typeof run>) => a.findings.map((f) => f.rule);
const cfg = (ms: number, nv: string, ov = '') => ev(5007, ms, { 'Old value': ov, 'New value': nv });
const EX = 'HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\';

describe('parseDefenderEvents', () => {
  it('reads detection fields, strips the file:_ prefix and ignores other providers and unknown IDs', () => {
    const p = parseDefenderEvents(det(T0) + ev(4624, T0, {}, 'WS01', 'Microsoft-Windows-Security-Auditing') + ev(9999, T0), 'f');
    expect(p.events).toHaveLength(1);
    expect(p.events[0]).toMatchObject({ eventId: 1116, group: 'detection', threat: 'Trojan:Win32/Test', severityName: 'Severe', path: 'C:\\Users\\bob\\Downloads\\a.exe', user: 'CORP\\bob', detectionId: '{AAA}' });
    expect(p.ignored.map((i) => i.why).sort()).toEqual(['Defender 9999', 'Microsoft-Windows-Security-Auditing 4624 (not Defender)']);
  });
  it('matches field names ignoring case, spaces and punctuation', () => {
    const p = parseDefenderEvents(ev(1116, T0, { 'threat_name': 'X', 'SEVERITY NAME': 'Low' }), 'f');
    expect(p.events[0]).toMatchObject({ threat: 'X', severityName: 'Low' });
  });
  it('accepts the older Microsoft Antimalware provider and ids 1006 to 1008', () => {
    const p = parseDefenderEvents(ev(1006, T0, { 'Threat Name': 'A' }, 'S', 'Microsoft Antimalware') + ev(1007, T0 + 1, { 'Threat Name': 'A', 'Action Name': 'Remove' }, 'S', 'Microsoft Antimalware'), 'f');
    expect(p.events.map((e) => e.group)).toEqual(['detection', 'action']);
  });
});

describe('parseConfigChange', () => {
  const c = (nv: string, ov = '') => parseConfigChange({ newValue: nv, oldValue: ov } as DefEvent);
  it('recognises added exclusions and judges them', () => {
    expect(c(`${EX}Paths\\C:\\Users\\bob\\AppData\\Local\\Temp = 0x0`)).toMatchObject({ kind: 'exclusion-added', what: 'Paths', risky: true });
    expect(c(`${EX}Paths\\C:\\Temperature = 0x0`)).toMatchObject({ risky: false });
    expect(c(`${EX}Paths\\C:\\ = 0x0`)).toMatchObject({ risky: true });
    expect(c(`${EX}Paths\\D:\\SQLData = 0x0`)).toMatchObject({ risky: false });
    expect(c(`${EX}Extensions\\.ps1 = 0x0`)).toMatchObject({ what: 'Extensions', risky: true });
    expect(c(`${EX}Extensions\\.log = 0x0`)).toMatchObject({ risky: false });
    expect(c(`${EX}Processes\\C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe = 0x0`)).toMatchObject({ what: 'Processes', risky: true });
    expect(c(`${EX}Processes\\sqlservr.exe = 0x0`)).toMatchObject({ risky: false });
  });
  it('does not call an unchanged exclusion new, and sees removals', () => {
    const v = `${EX}Paths\\C:\\x = 0x0`;
    expect(c(v, v)).toMatchObject({ kind: 'other' });
    expect(c('', v)).toMatchObject({ kind: 'exclusion-removed', value: 'C:\\x' });
  });
  it('flags Disable settings set to 1 only', () => {
    expect(c('HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection\\DisableRealtimeMonitoring = 0x1')).toMatchObject({ kind: 'disable-set', what: 'DisableRealtimeMonitoring' });
    expect(c('HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection\\DisableRealtimeMonitoring = 0x0')).toMatchObject({ kind: 'other' });
  });
});

describe('detections and actions', () => {
  it('a severe detection followed by quarantine is a severe finding without a follow-up concern', () => {
    const r = rules(run(det(T0) + act(T0 + 2000)));
    expect(r).toEqual(['def.detection-severe']);
  });
  it('lower severity uses the lower rule', () => {
    expect(rules(run(det(T0, 'PUA:Win32/X', 'file:_C:\\a.exe', { 'Severity Name': 'Low' }) + act(T0 + 1000, 'Quarantine', 'PUA:Win32/X', 'file:_C:\\a.exe')))).toEqual(['def.detection']);
  });
  it('no action event gives a medium lead, not a failure', () => {
    const r = rules(run(det(T0)));
    expect(r).toContain('def.no-action-seen');
    expect(r).not.toContain('def.not-remediated');
  });
  it('an action more than 24 hours later does not count', () => {
    expect(rules(run(det(T0) + act(T0 + 25 * 3600_000)))).toContain('def.no-action-seen');
  });
  it('a failed action is high and replaces the no-action lead', () => {
    const r = rules(run(det(T0) + ev(1119, T0 + 1000, { 'Threat Name': 'Trojan:Win32/Test', Path: 'file:_C:\\Users\\bob\\Downloads\\a.exe', 'Detection ID': '{AAA}', 'Error Code': '0x80508023' })));
    expect(r).toContain('def.not-remediated');
    expect(r).not.toContain('def.no-action-seen');
  });
  it('a failed action without a detection event is still reported', () => {
    expect(rules(run(ev(1118, T0, { 'Threat Name': 'Z', Path: 'file:_C:\\z.exe' })))).toEqual(['def.not-remediated']);
  });
  it('flags Allow actions', () => {
    expect(rules(run(det(T0) + act(T0 + 1000, 'Allow')))).toContain('def.allowed');
  });
  it('flags the same threat returning after a successful action', () => {
    const a = run(det(T0) + act(T0 + 2000) + det(T0 + 3600_000) + act(T0 + 3602_000));
    expect(rules(a)).toContain('def.reappeared');
    expect(a.findings.filter((f) => f.rule === 'def.detection-severe')).toHaveLength(1);
    expect(a.findings.find((f) => f.rule === 'def.detection-severe')?.count).toBe(2);
  });
  it('keeps computers apart', () => {
    const a = run(det(T0) + act(T0 + 1000).replace('<Computer>WS01', '<Computer>WS02'));
    expect(rules(a)).toContain('def.no-action-seen');
  });
  it('summarises threats', () => {
    const a = run(det(T0) + act(T0 + 1000) + det(T0 + 5000, 'Trojan:Win32/Test', 'file:_C:\\b.exe'));
    expect(a.threats).toHaveLength(1);
    expect(a.threats[0]).toMatchObject({ count: 2, actions: ['Quarantine'] });
    expect(a.threats[0].paths).toEqual(['C:\\Users\\bob\\Downloads\\a.exe', 'C:\\b.exe']);
  });
});

describe('protection and configuration', () => {
  it('flags disabled protection and reports a later re-enable', () => {
    const a = run(ev(5001, T0) + ev(5000, T0 + 600_000));
    const f = a.findings.find((x) => x.rule === 'def.protection-disabled')!;
    expect(f.match).toContain('enabled again at 2024-03-05 10:10:00Z');
    const b = run(ev(5012, T0));
    expect(b.findings[0].match).toContain('re-enable event not seen');
  });
  it('flags exclusions, risky and ordinary, and Disable settings', () => {
    const a = run(cfg(T0, `${EX}Paths\\C:\\Windows\\Temp = 0x0`) + cfg(T0 + 1, `${EX}Paths\\D:\\SQLData = 0x0`) + cfg(T0 + 2, 'HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection\\DisableBehaviorMonitoring = 0x1'));
    expect(rules(a).sort()).toEqual(['def.config-disable', 'def.exclusion-added', 'def.exclusion-risky']);
    expect(a.changes).toHaveLength(3);
  });
  it('flags history deletion, tamper blocks, behaviour, restore and failures', () => {
    const a = run(ev(1013, T0) + ev(5013, T0 + 1, { 'New value': 'DisableAntiSpyware' }) + ev(1015, T0 + 2, { 'Threat Name': 'Behavior:Win32/X' }) + ev(1009, T0 + 3, { 'Threat Name': 'T' }) + ev(5008, T0 + 4) + ev(3002, T0 + 5));
    expect([...new Set(rules(a))].sort()).toEqual(['def.behavior', 'def.engine-failure', 'def.history-deleted', 'def.quarantine-restored', 'def.tamper-blocked']);
    expect(a.findings.filter((f) => f.rule === 'def.engine-failure')).toHaveLength(2);
  });
});

describe('ASR and controlled folder access', () => {
  it('names known rules, groups repeats and flags the LSASS rule high', () => {
    const asr = (ms: number, id: string, proc: string) => ev(1121, ms, { ID: id, 'Process Name': proc, Path: 'C:\\x' });
    const a = run(asr(T0, '9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2', 'C:\\t\\a.exe') + asr(T0 + 1, 'd4f940ab-401b-4efc-aadc-ad5f3c50688a', 'C:\\o\\winword.exe') + asr(T0 + 2, 'd4f940ab-401b-4efc-aadc-ad5f3c50688a', 'C:\\o\\winword.exe') + asr(T0 + 3, 'ffffffff-0000-0000-0000-000000000000', 'x.exe'));
    expect(a.findings.find((f) => f.rule === 'def.asr-lsass')?.severity).toBe('high');
    const office = a.findings.find((f) => f.match.includes('all Office applications'))!;
    expect(office.count).toBe(2);
    expect(a.findings.some((f) => f.match.includes('rule ffffffff'))).toBe(true);
    expect(a.findings).toHaveLength(3);
  });
  it('flags controlled folder access blocks but not audits', () => {
    expect(rules(run(ev(1123, T0, { 'Process Name': 'x.exe', Path: 'C:\\Docs' })))).toEqual(['def.cfa-block']);
    expect(rules(run(ev(1124, T0, { 'Process Name': 'x.exe' })))).toEqual([]);
  });
});

describe('general', () => {
  it('counts events by ID and sorts findings by severity', () => {
    const a = run(ev(2000, T0) + ev(1000, T0) + ev(1000, T0 + 1) + det(T0 + 2, 'L', 'file:_C:\\l', { 'Severity Name': 'Low' }) + ev(5001, T0 + 3) + act(T0 + 4, 'Quarantine', 'L', 'file:_C:\\l'));
    expect(a.counts.get(1000)).toBe(2);
    expect(a.findings[0].severity).toBe('high');
    expect(a.findings[a.findings.length - 1].severity).toBe('low');
  });
  it('all rules carry a reason and an innocent explanation and no ATT&CK ids', async () => {
    const { DEFENDER_RULES } = await import('./defender');
    for (const r of DEFENDER_RULES) {
      expect(r.why.length).toBeGreaterThan(20);
      expect(r.benign.length).toBeGreaterThan(15);
      expect(JSON.stringify(r)).not.toMatch(/\bT1\d{3}\b/);
    }
  });
  it('handles 20,000 events and hostile text in reasonable time', () => {
    const big = Array.from({ length: 20000 }, (_, i) => det(T0 + i * 1000, 'T' + (i % 50), 'file:_C:\\p' + (i % 400))).join('');
    const t = Date.now();
    const a = run(big);
    parseDefenderEvents('<Event>'.repeat(5000) + '<Data Name="'.repeat(5000), 'x');
    expect(Date.now() - t).toBeLessThan(6000);
    expect(a.events).toHaveLength(20000);
  });
});
