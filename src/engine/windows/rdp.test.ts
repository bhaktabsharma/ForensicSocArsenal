import { describe, expect, it } from 'vitest';
import { analyzeRdp, DEFAULT_RDP_OPTIONS, parseRdpEvents, type RdpEvent } from './rdp';

const T0 = Date.UTC(2024, 2, 5, 10, 0, 0); // 2024-03-05T10:00:00Z (1709632800000)
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d+Z$/, '.0000000Z');

const sec = (id: number, ms: number, data: Record<string, string>, computer = 'SRV1') =>
  `<Event><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>${id}</EventID><TimeCreated SystemTime="${iso(ms)}"/><EventRecordID>1</EventRecordID><Channel>Security</Channel><Computer>${computer}</Computer></System><EventData>${Object.entries(data).map(([k, v]) => `<Data Name="${k}">${v}</Data>`).join('')}</EventData></Event>`;
const ud = (prov: string, chan: string, id: number, ms: number, p: Record<string, string>) =>
  `<Event><System><Provider Name="${prov}"/><EventID>${id}</EventID><TimeCreated SystemTime="${iso(ms)}"/><Channel>${chan}</Channel><Computer>SRV1</Computer></System><UserData><EventXML>${Object.entries(p).map(([k, v]) => `<${k}>${v}</${k}>`).join('')}</EventXML></UserData></Event>`;
const fail = (ms: number, user: string, ip: string, extra: Record<string, string> = {}) => sec(4625, ms, { TargetUserName: user, TargetDomainName: 'CORP', LogonType: '3', IpAddress: ip, Status: '0xC000006D', SubStatus: '0xC000006A', ...extra });
const ok = (ms: number, user: string, ip: string, extra: Record<string, string> = {}) => sec(4624, ms, { TargetUserName: user, TargetDomainName: 'CORP', LogonType: '10', IpAddress: ip, TargetLogonId: '0x1234', ...extra });
const run = (xml: string, o = DEFAULT_RDP_OPTIONS) => analyzeRdp(parseRdpEvents(xml, 'x.xml').events, o);
const rules = (a: ReturnType<typeof run>) => a.findings.map((f) => f.rule);

describe('parseRdpEvents', () => {
  it('reads 4624 type 10 and ignores other logon types', () => {
    const p = parseRdpEvents(ok(T0, 'alice', '8.8.8.8') + sec(4624, T0, { LogonType: '2', TargetUserName: 'bob' }) + sec(4624, T0, { LogonType: '3', TargetUserName: 'svc', IpAddress: '10.0.0.5' }), 'a');
    expect(p.events).toHaveLength(1);
    expect(p.events[0]).toMatchObject({ kind: 'logon-success', user: 'alice', domain: 'CORP', ip: '8.8.8.8', logonType: 10, logonId: '0x1234' });
    expect(p.ignored.map((i) => i.why).join('|')).toContain('logon type 2');
  });
  it('keeps type 3 failures, lowercases status codes and drops "-" addresses', () => {
    const p = parseRdpEvents(fail(T0, 'x', '-'), 'a');
    expect(p.events[0]).toMatchObject({ kind: 'logon-failed', ip: '', status: '0xc000006d', subStatus: '0xc000006a', logonType: 3 });
  });
  it('normalises IPv4-mapped addresses, ports and brackets', () => {
    const p = parseRdpEvents(fail(T0, 'a', '::ffff:203.0.113.9') + fail(T0, 'b', '203.0.113.9:3389') + fail(T0, 'c', '[2001:db8::1]:5000'), 'a');
    expect(p.events.map((e) => e.ip)).toEqual(['203.0.113.9', '203.0.113.9', '2001:db8::1']);
  });
  it('reads 1149, LocalSessionManager and RdpCoreTS', () => {
    const xml =
      ud('Microsoft-Windows-TerminalServices-RemoteConnectionManager', 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational', 1149, T0, { Param1: 'bob', Param2: 'CORP', Param3: '198.51.100.7' }) +
      ud('Microsoft-Windows-TerminalServices-LocalSessionManager', 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational', 21, T0 + 1000, { User: 'CORP\\bob', SessionID: '3', Address: '198.51.100.7' }) +
      ud('Microsoft-Windows-TerminalServices-LocalSessionManager', 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational', 21, T0 + 2000, { User: 'CORP\\carl', SessionID: '1', Address: 'LOCAL' }) +
      `<Event><System><Provider Name="Microsoft-Windows-RemoteDesktopServices-RdpCoreTS"/><EventID>131</EventID><TimeCreated SystemTime="${iso(T0)}"/><Channel>Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational</Channel><Computer>SRV1</Computer></System><EventData><Data Name="ConnType">TCP</Data><Data Name="ClientIP">192.0.2.10:51000</Data></EventData></Event>`;
    const ev = parseRdpEvents(xml, 'a').events;
    expect(ev.map((e) => e.kind)).toEqual(['rcm-auth', 'lsm-logon', 'lsm-logon', 'conn-attempt']);
    expect(ev[0]).toMatchObject({ user: 'bob', domain: 'CORP', ip: '198.51.100.7' });
    expect(ev[1]).toMatchObject({ user: 'bob', domain: 'CORP', sessionId: '3', ip: '198.51.100.7' });
    expect(ev[2].ip).toBe('');
    expect(ev[3].ip).toBe('192.0.2.10');
  });
  it('reports unrelated events as ignored', () => {
    const p = parseRdpEvents(sec(4672, T0, {}), 'a');
    expect(p.events).toHaveLength(0);
    expect(p.ignored[0]).toMatchObject({ why: 'Security 4672', n: 1 });
  });
});

describe('analyzeRdp rules', () => {
  const burst = (n: number, step: number, ip = '203.0.113.50', user = 'admin') => Array.from({ length: n }, (_, i) => fail(T0 + i * step, user, ip)).join('');
  it('flags a burst at the threshold but not one below it', () => {
    expect(rules(run(burst(10, 10_000)))).toContain('rdp.failure-burst');
    expect(rules(run(burst(9, 10_000)))).not.toContain('rdp.failure-burst');
  });
  it('does not flag failures spread wider than the window', () => {
    expect(rules(run(burst(10, 120_000)))).not.toContain('rdp.failure-burst'); // 10 in 18 minutes with a 10 minute window = 6 per window
  });
  it('reports one finding per cluster with the right count and span', () => {
    const a = run(burst(12, 10_000) + burst(12, 10_000).replace(/T10:/g, 'T14:'));
    const bursts = a.findings.filter((f) => f.rule === 'rdp.failure-burst');
    expect(bursts).toHaveLength(2);
    expect(bursts[0].count).toBe(12);
    expect(bursts[0].endMs! - bursts[0].startMs!).toBe(110_000);
  });
  it('flags success after a burst from the same address, not from another one', () => {
    const a = run(burst(10, 5_000) + ok(T0 + 120_000, 'admin', '203.0.113.50'));
    expect(rules(a)).toContain('rdp.success-after-failures');
    const b = run(burst(10, 5_000) + ok(T0 + 120_000, 'admin', '203.0.113.99'));
    expect(rules(b)).not.toContain('rdp.success-after-failures');
  });
  it('does not treat 1149 alone as a success after failures', () => {
    const x = ud('Microsoft-Windows-TerminalServices-RemoteConnectionManager', 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational', 1149, T0 + 60_000, { Param1: 'a', Param2: 'D', Param3: '203.0.113.50' });
    expect(rules(run(burst(10, 5_000) + x))).not.toContain('rdp.success-after-failures');
  });
  it('flags spraying by distinct account names, case-insensitively', () => {
    const names = ['a', 'b', 'c', 'd', 'E'].map((u, i) => fail(T0 + i * 1000, u, '203.0.113.60')).join('');
    expect(rules(run(names))).toContain('rdp.spray');
    const same = ['a', 'A', 'a', 'a', 'a'].map((u, i) => fail(T0 + i * 1000, u, '203.0.113.60')).join('');
    expect(rules(run(same))).not.toContain('rdp.spray');
  });
  it('honours custom thresholds', () => {
    expect(rules(run(burst(3, 1000), { failThreshold: 3, windowMinutes: 1, sprayUsers: 5 }))).toContain('rdp.failure-burst');
  });
  it('flags a public source, once per host/address/user, and not a private one', () => {
    const a = run(ok(T0, 'alice', '8.8.8.8') + ok(T0 + 1000, 'alice', '8.8.8.8') + ok(T0, 'alice', '10.1.1.1'));
    expect(a.findings.filter((f) => f.rule === 'rdp.public-source')).toHaveLength(1);
  });
  it('flags public IPv4-mapped sources too', () => {
    expect(rules(run(ok(T0, 'alice', '::ffff:8.8.8.8')))).toContain('rdp.public-source');
  });
  it('flags loopback sources (v4 and v6)', () => {
    expect(rules(run(ok(T0, 'alice', '127.0.0.1')))).toContain('rdp.loopback-source');
    expect(rules(run(ok(T0, 'alice', '::1')))).toContain('rdp.loopback-source');
    expect(rules(run(ok(T0, 'alice', '10.0.0.1')))).not.toContain('rdp.loopback-source');
  });
  it('flags the built-in Administrator and suspicious client names', () => {
    const a = run(ok(T0, 'Administrator', '10.0.0.4', { WorkstationName: 'kali' }) + ok(T0, 'bob', '10.0.0.5', { WorkstationName: 'WIN-ABCDEF12345' }) + ok(T0, 'eve', '10.0.0.6', { WorkstationName: 'LAPTOP-HR' }));
    expect(a.findings.filter((f) => f.rule === 'rdp.client-hostname').map((f) => f.match)).toEqual(['kali from 10.0.0.4', 'WIN-ABCDEF12345 from 10.0.0.5']);
    expect(rules(a)).toContain('rdp.admin-logon');
  });
  it('does not flag failed administrator logons as admin logons', () => {
    expect(rules(run(fail(T0, 'Administrator', '10.0.0.4')))).not.toContain('rdp.admin-logon');
  });
  it('keeps events without a time out of window rules and counts them', () => {
    const noTime = fail(T0, 'a', '203.0.113.1').replace(/<TimeCreated[^>]*\/>/, '');
    const a = run(noTime.repeat(12));
    expect(a.untimed).toBe(12);
    expect(rules(a)).not.toContain('rdp.failure-burst');
  });
  it('keeps different computers apart', () => {
    const xml = Array.from({ length: 10 }, (_, i) => fail(T0 + i * 1000, 'a', '203.0.113.70', {}).replace('<Computer>SRV1', `<Computer>SRV${i % 2}`)).join('');
    expect(rules(run(xml))).not.toContain('rdp.failure-burst');
  });
  it('every rule has a why and a benign explanation, and no ATT&CK ids', async () => {
    const { RDP_RULES } = await import('./rdp');
    for (const r of RDP_RULES) {
      expect(r.why.length).toBeGreaterThan(20);
      expect(r.benign.length).toBeGreaterThan(20);
      expect(JSON.stringify(r)).not.toMatch(/\bT1\d{3}\b/);
    }
  });
});

describe('summaries', () => {
  it('counts per source and per user', () => {
    const a = run(fail(T0, 'a', '45.33.32.156') + fail(T0 + 1, 'b', '45.33.32.156') + ok(T0 + 2, 'a', '45.33.32.156') + ok(T0 + 3, 'a', '10.0.0.1'));
    const s = a.sources.find((x) => x.ip === '45.33.32.156')!;
    expect(s).toMatchObject({ failures: 2, successes: 1, isPublic: true });
    expect(s.failedUsers).toEqual(['a', 'b']);
    const u = a.users.find((x) => x.user === 'a')!;
    expect(u).toMatchObject({ successes: 2, failures: 1 });
    expect(u.ips).toEqual(['10.0.0.1', '45.33.32.156']);
  });
  it('sorts events by time and numbers them from 1', () => {
    const a = run(ok(T0 + 5000, 'b', '10.0.0.1') + ok(T0, 'a', '10.0.0.1'));
    expect(a.events.map((e) => [e.id, e.user])).toEqual([[1, 'a'], [2, 'b']]);
  });
});

describe('performance', () => {
  it('handles 20,000 failures in linear-ish time', () => {
    const evs: RdpEvent[] = Array.from({ length: 20000 }, (_, i) => ({ id: i, file: 'f', kind: 'logon-failed', eventId: 4625, ms: T0 + i * 100, computer: 'S', user: 'u' + (i % 7), domain: 'D', ip: '203.0.113.' + (i % 5), clientName: '' }));
    const t = Date.now();
    const a = analyzeRdp(evs);
    expect(Date.now() - t).toBeLessThan(3000);
    expect(a.findings.length).toBeGreaterThan(0);
  });
  it('survives hostile text without hanging', () => {
    const t = Date.now();
    parseRdpEvents('<Event>'.repeat(5000) + '<Data Name="'.repeat(5000), 'x');
    parseRdpEvents('<Event><System><EventID>4625</EventID></System><EventData>' + '<Data Name="IpAddress">' + '['.repeat(100000) + '</Data></EventData></Event>', 'x');
    expect(Date.now() - t).toBeLessThan(3000);
  });
});
