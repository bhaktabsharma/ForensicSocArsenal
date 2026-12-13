import { describe, expect, it } from 'vitest';
import { DEFAULT_NET_CONFIG, detect, loadNetlog, maxCountInWindow, maxDistinctInWindow, NET_RULES, regularity, SENSITIVE_PORTS } from './netlog';
import { classifyLabel, directionOf, flagKey, oddFlags, parseNetfilterMessage, protoName, type NetPacket } from './netlogParse';

const PUB = '45.33.32.156'; // a public address (not in any reserved range)

function pkt(msg: string): NetPacket {
  const r = parseNetfilterMessage(msg);
  if (r.kind !== 'packet') throw new Error(`not a packet: ${JSON.stringify(r)}`);
  return r.pkt;
}

describe('parseNetfilterMessage', () => {
  const tcp = '[UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55:66:77:88:99:aa:bb:08:00 SRC=45.33.32.156 DST=198.51.100.10 LEN=44 TOS=0x00 PREC=0x00 TTL=50 ID=54321 PROTO=TCP SPT=40000 DPT=22 WINDOW=1024 RES=0x00 SYN URGP=0';

  it('reads a UFW TCP SYN block field by field', () => {
    const p = pkt(tcp);
    expect(p.label).toBe('[UFW BLOCK]');
    expect(p.action).toBe('block');
    expect(p.direction).toBe('in');
    expect(p.family).toBe(4);
    expect([p.src, p.dst, p.proto, p.spt, p.dpt, p.len, p.ttl, p.window]).toEqual([PUB, '198.51.100.10', 'TCP', 40000, 22, 44, 50, 1024]);
    expect(p.flags).toEqual(['SYN']);
    expect(p.srcPublic).toBe(true);
    expect(p.dstPublic).toBe(false); // documentation range
  });

  it('splits a 14-byte MAC into destination, source and ethertype', () => {
    expect(pkt(tcp).mac).toEqual({ dst: '00:11:22:33:44:55', src: '66:77:88:99:aa:bb', ethertype: '0800', ethertypeName: 'IPv4' });
  });

  it('does not split a MAC of another length and says so', () => {
    const p = pkt(tcp.replace('08:00', '81:00:00:64:08:00'));
    expect(p.mac).toBeNull();
    expect(p.issues.join(' ')).toContain('has 18 bytes');
  });

  it('rejects a MAC that is not bytes', () => {
    expect(pkt(tcp.replace(/MAC=\S+/, 'MAC=zz:11')).issues.join(' ')).toContain('not a colon-separated');
  });

  it('keeps the second LEN of a UDP packet separate', () => {
    const p = pkt('[UFW BLOCK] IN=eth0 OUT= SRC=45.33.32.156 DST=198.51.100.10 LEN=60 TOS=0x00 PREC=0x00 TTL=60 ID=1 PROTO=UDP SPT=5353 DPT=53 LEN=40');
    expect(p.len).toBe(60);
    expect(p.fields['LEN#2']).toBe('40');
    expect(p.issues).toEqual([]);
  });

  it('puts the packet quoted in an ICMP error into inner, not into the outer packet', () => {
    const p = pkt('[UFW BLOCK] IN=eth0 OUT= SRC=45.33.32.156 DST=198.51.100.10 LEN=56 TTL=60 ID=1 PROTO=ICMP TYPE=3 CODE=1 [SRC=198.51.100.10 DST=8.8.4.4 LEN=28 PROTO=UDP SPT=1234 DPT=53 LEN=8 ]');
    expect(p.src).toBe(PUB);
    expect(p.icmpType).toBe(3);
    expect(p.icmpCode).toBe(1);
    expect(p.inner).toMatchObject({ SRC: '198.51.100.10', DST: '8.8.4.4', DPT: '53' });
    expect(p.dpt).toBeNull();
  });

  it('parses IPv6 and compresses the addresses', () => {
    const p = pkt('[UFW BLOCK] IN=eth0 OUT= SRC=2001:0db8:0000:0000:0000:0000:0000:0001 DST=2606:4700:4700:0000:0000:0000:0000:1111 LEN=80 TC=0 HOPLIMIT=55 FLOWLBL=0 PROTO=TCP SPT=1 DPT=443 WINDOW=0 SYN');
    expect(p.family).toBe(6);
    expect(p.src).toBe('2001:db8::1');
    expect(p.dst).toBe('2606:4700:4700::1111');
    expect(p.ttl).toBe(55);
    expect(p.dstPublic).toBe(true);
  });

  it('reads the kernel uptime prefix and the firewalld label', () => {
    const p = pkt('[ 1234.567890] filter_IN_public_REJECT: IN=ens3 OUT= SRC=45.33.32.156 DST=198.51.100.10 PROTO=TCP SPT=1 DPT=2 ACK PSH');
    expect(p.uptime).toBeCloseTo(1234.56789, 5);
    expect(p.label).toBe('filter_IN_public_REJECT:');
    expect(p.action).toBe('block');
    expect(p.flags).toEqual(['ACK', 'PSH']);
  });

  it('names numeric protocols and keeps unknown numbers visible', () => {
    expect(protoName('47')).toBe('GRE');
    expect(protoName('058')).toBe('ICMPv6');
    expect(protoName('200')).toBe('PROTO-200');
    expect(protoName('TCP')).toBe('TCP');
  });

  it('reports ports out of range instead of using them', () => {
    const p = pkt('[UFW BLOCK] IN=eth0 OUT= SRC=45.33.32.156 DST=198.51.100.10 PROTO=TCP SPT=70000 DPT=22');
    expect(p.spt).toBeNull();
    expect(p.dpt).toBe(22);
    expect(p.issues.join(' ')).toContain('SPT=70000 is not a valid port');
  });

  it('ignores ports for protocols that have none', () => {
    expect(pkt('X: IN=eth0 OUT= SRC=45.33.32.156 DST=198.51.100.10 PROTO=ESP SPT=1 DPT=2').dpt).toBeNull();
  });

  it('classifies text that is not netfilter and unusable lines', () => {
    expect(parseNetfilterMessage('Accepted publickey for root')).toEqual({ kind: 'not-netfilter' });
    expect(parseNetfilterMessage('SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP').kind).toBe('invalid');
    expect(parseNetfilterMessage('[UFW BLOCK] IN=eth0 OUT= DST=198.51.100.10 PROTO=TCP')).toMatchObject({ kind: 'invalid', reason: expect.stringContaining('without SRC=') });
    expect(parseNetfilterMessage('[UFW BLOCK] IN=eth0 OUT= SRC=999.1.1.1 DST=198.51.100.10 PROTO=TCP')).toMatchObject({ kind: 'invalid', reason: expect.stringContaining('not a valid IP') });
  });

  it('first value of a repeated field wins and the repeat is reported', () => {
    const p = pkt('[UFW BLOCK] IN=eth0 OUT= SRC=45.33.32.156 SRC=1.1.1.1 DST=198.51.100.10 PROTO=TCP SPT=1 DPT=2');
    expect(p.src).toBe(PUB);
    expect(p.issues.join(' ')).toContain('SRC= appears more than once');
  });

  it('is linear on hostile input', () => {
    const t0 = performance.now();
    parseNetfilterMessage('IN=' .repeat(100_000));
    parseNetfilterMessage('A=B '.repeat(100_000));
    parseNetfilterMessage(`IN=${'x'.repeat(200_000)}`);
    parseNetfilterMessage(`[${'IN= OUT= '.repeat(20_000)}`);
    expect(performance.now() - t0).toBeLessThan(1500);
  });
});

describe('labels, directions and flags', () => {
  it.each([
    ['[UFW BLOCK]', 'block'], ['[UFW LIMIT BLOCK]', 'block'], ['[UFW ALLOW]', 'allow'], ['[UFW AUDIT]', 'audit'],
    ['filter_IN_public_REJECT:', 'block'], ['FINAL_REJECT:', 'block'], ['DROP_INPUT', 'block'], ['ACCEPT-ssh', 'allow'],
    ['[UFW BLOCK ALLOW]', 'unknown'], ['mylog:', 'unknown'], ['', 'unknown'],
  ])('%s -> %s', (label, want) => expect(classifyLabel(label)).toBe(want));

  it('works out direction from the interface fields', () => {
    expect(directionOf('eth0', '')).toBe('in');
    expect(directionOf('', 'eth0')).toBe('out');
    expect(directionOf('eth0', 'eth1')).toBe('forward');
    expect(directionOf('lo', '')).toBe('loopback');
    expect(directionOf('', '')).toBe('unknown');
  });

  it('orders and names flag sets', () => {
    expect(flagKey(['ACK', 'SYN'])).toBe('SYN+ACK');
    expect(flagKey([])).toBe('none');
    expect(oddFlags([])).toContain('NULL');
    expect(oddFlags(['SYN', 'FIN'])).toBe('SYN+FIN');
    expect(oddFlags(['FIN', 'PSH', 'URG'])).toContain('Xmas');
    expect(oddFlags(['FIN'])).toBe('FIN only');
    expect(oddFlags(['SYN'])).toBeNull();
    expect(oddFlags(['ACK', 'FIN'])).toBeNull();
  });
});

describe('window helpers', () => {
  const items = [0, 10, 20, 30, 400, 410].map((t, i) => ({ t: t * 1000, k: i < 4 ? `p${i}` : 'p0' }));
  it('counts distinct keys inside a window', () => {
    const w = maxDistinctInWindow(items, (x) => x.t, (x) => x.k, 60_000);
    expect(w.max).toBe(4);
    expect([w.from, w.to]).toEqual([0, 3]);
  });
  it('counts items inside a window and respects the window edge', () => {
    expect(maxCountInWindow(items, (x) => x.t, 30_000).max).toBe(4); // 0..30 s inclusive
    expect(maxCountInWindow(items, (x) => x.t, 29_999).max).toBe(3);
  });
  it('measures regularity only for 10 s - 1 h gaps and enough points', () => {
    const reg = Array.from({ length: 8 }, (_, i) => i * 60_000);
    expect(regularity(reg, 8)?.mean).toBe(60_000);
    expect(regularity(reg, 9)).toBeNull();
    expect(regularity(Array.from({ length: 8 }, (_, i) => i * 2_000), 8)).toBeNull(); // 2 s gaps: too fast to call a beacon
    expect(regularity([0, 60_000, 70_000, 400_000, 410_000, 900_000, 905_000, 2_000_000], 8)).toBeNull();
  });
});

// ---------------------------------------------------------------------------

const clock = (sec: number) => {
  const s = 9 * 3600 + sec;
  const p = (n: number) => String(n).padStart(2, '0');
  return `Dec  1 ${p(Math.floor(s / 3600))}:${p(Math.floor(s / 60) % 60)}:${p(s % 60)}`;
};

interface Opt { label?: string; iface?: string; out?: string; proto?: string; flags?: string; dst?: string; spt?: number; src?: string }
function fw(sec: number, src: string, dpt: number | null, o: Opt = {}): string {
  const proto = o.proto ?? 'TCP';
  const ports = dpt === null ? '' : ` SPT=${o.spt ?? 40000} DPT=${dpt}`;
  const flags = proto === 'TCP' ? ` WINDOW=1024 RES=0x00 ${o.flags ?? 'SYN'} URGP=0` : '';
  return `${clock(sec)} host kernel: [ 10.000000] ${o.label ?? '[UFW BLOCK]'} IN=${o.iface ?? 'eth0'} OUT=${o.out ?? ''} SRC=${src} DST=${o.dst ?? '10.0.0.5'} LEN=44 TTL=50 ID=1 PROTO=${proto}${ports}${flags}`;
}
const load = (lines: string[], o = {}) => loadNetlog(lines.join('\n'), o);
const rulesOf = async (lines: string[], cfg = DEFAULT_NET_CONFIG) => detect((await load(lines)).collector, cfg).map((f) => f.rule);

describe('loadNetlog', () => {
  it('counts firewall lines, other lines and unusable lines separately', async () => {
    const r = await load([
      fw(0, PUB, 22),
      `${clock(1)} host sshd[1]: Failed password for root from ${PUB}`,
      `${clock(2)} host kernel: [UFW BLOCK] IN=eth0 OUT= DST=10.0.0.5 PROTO=TCP`,
      'this line has no timestamp',
      fw(3, PUB, 23, { label: '[UFW ALLOW]' }),
      '',
    ]);
    expect(r.collector.packets).toBe(2);
    expect(r.otherLines).toBe(1);
    expect(r.unparsedCount).toBe(2);
    expect(r.unparsed.map((u) => u.line)).toEqual([3, 4]);
    expect(r.collector.byAction.top(5)).toEqual([['allow', 1], ['block', 1]]);
    expect(r.collector.byDport.top(5).map((x) => x[0])).toEqual(['TCP/22', 'TCP/23']);
  });

  it('keeps counting after the table cap and says so', async () => {
    const r = await load(Array.from({ length: 10 }, (_, i) => fw(i, PUB, 1000 + i)), { maxRetained: 4 });
    expect(r.recs).toHaveLength(4);
    expect(r.capped).toBe(true);
    expect(r.collector.packets).toBe(10);
  });

  it('keeps year-less lines unresolved but still orders them', async () => {
    const r = await load([fw(5, PUB, 22), fw(0, PUB, 22)]);
    expect(r.recs.every((x) => x.ev.exactMs === null)).toBe(true);
    expect(r.first?.line).toBe(2);
    expect(r.last?.line).toBe(1);
  });

  it('reads ISO timestamps with a zone as exact times (journalctl -k short-iso)', async () => {
    const r = await load([`2026-12-01T09:00:00+0000 host kernel: [UFW BLOCK] IN=eth0 OUT= SRC=${PUB} DST=10.0.0.5 PROTO=UDP SPT=1 DPT=53`]);
    expect(r.recs[0].ev.exactMs).toBe(Date.UTC(2026, 11, 1, 9, 0, 0));
  });

  it('notes "last message repeated" lines because counts are then lower bounds', async () => {
    const r = await load([fw(0, PUB, 22), `${clock(1)} host kernel: last message repeated 12 times`]);
    expect(r.repeatedLines).toBe(1);
  });

  it('rejects an already-cancelled run', async () => {
    const c = new AbortController();
    c.abort();
    await expect(load([fw(0, PUB, 22)], { signal: c.signal })).rejects.toThrow();
  });
});

describe('detections', () => {
  const scanLines = (n: number, gap = 1, dst = '10.0.0.5') => Array.from({ length: n }, (_, i) => fw(i * gap, PUB, 1000 + i, { dst }));

  it('flags a vertical scan at the threshold and not below it', async () => {
    expect(await rulesOf(scanLines(15))).toContain('net.vertical-scan');
    expect(await rulesOf(scanLines(14))).not.toContain('net.vertical-scan');
  });

  it('does not call a slow trickle a scan (window is 5 minutes)', async () => {
    expect(await rulesOf(scanLines(15, 40))).not.toContain('net.vertical-scan');
    expect(await rulesOf(scanLines(15, 40), { ...DEFAULT_NET_CONFIG, windowMin: 15 })).toContain('net.vertical-scan');
  });

  it('describes the scan and links it to the log lines', async () => {
    const f = detect((await load(scanLines(20))).collector).find((x) => x.rule === 'net.vertical-scan')!;
    expect(f.subject).toBe(`${PUB} → 10.0.0.5`);
    expect(f.detail).toContain('20 different ports');
    expect(f.lines.slice(0, 3)).toEqual([1, 2, 3]);
    expect(f.lines.length).toBeLessThanOrEqual(20);
    expect(f.sources).toEqual([PUB]);
    expect(f.why.length).toBeGreaterThan(20);
    expect(f.benign.length).toBeGreaterThan(20);
  });

  it('uses the time order, not the file order', async () => {
    const lines = scanLines(15).reverse();
    expect(await rulesOf(lines)).toContain('net.vertical-scan');
  });

  it('flags a horizontal sweep of one port over many hosts', async () => {
    const sweep = (n: number) => Array.from({ length: n }, (_, i) => fw(i, PUB, 3389, { dst: `10.0.1.${i + 1}` }));
    expect(await rulesOf(sweep(10))).toContain('net.horizontal-sweep');
    expect(await rulesOf(sweep(9))).not.toContain('net.horizontal-sweep');
  });

  it('flags SYN-only volume but not SYN+ACK', async () => {
    const lines = (flags: string) => Array.from({ length: 100 }, (_, i) => fw(i % 60, PUB, 80, { flags }));
    expect(await rulesOf(lines('SYN'))).toContain('net.syn-volume');
    expect(await rulesOf(lines('ACK SYN'))).not.toContain('net.syn-volume');
  });

  it('flags blocked attempts on sensitive services, not allowed ones', async () => {
    const blocked = Array.from({ length: 5 }, (_, i) => fw(i, PUB, 22));
    expect(await rulesOf(blocked)).toContain('net.sensitive-probe');
    expect(await rulesOf(blocked.slice(0, 4))).not.toContain('net.sensitive-probe');
    expect(await rulesOf(blocked.map((_, i) => fw(i, PUB, 22, { label: '[UFW ALLOW]' })))).not.toContain('net.sensitive-probe');
    expect(SENSITIVE_PORTS[3389]).toBe('RDP');
  });

  it('flags NULL and Xmas scans from one packet each', async () => {
    const f = detect((await load([fw(0, PUB, 80, { flags: '' }), fw(1, PUB, 81, { flags: 'URG PSH FIN' })])).collector).find((x) => x.rule === 'net.odd-flags')!;
    expect(f.count).toBe(2);
    expect(f.detail).toContain('NULL');
    expect(f.detail).toContain('Xmas');
  });

  it('flags port 0 only for TCP and UDP', async () => {
    expect(await rulesOf([fw(0, PUB, 0)])).toContain('net.port-zero');
    expect(await rulesOf([fw(0, PUB, 80, { spt: 0 })])).toContain('net.port-zero');
    expect(await rulesOf([fw(0, PUB, null, { proto: 'ICMP' })])).not.toContain('net.port-zero');
  });

  it('flags ICMP volume', async () => {
    const icmp = (n: number) => Array.from({ length: n }, (_, i) => fw(i, PUB, null, { proto: 'ICMP' }));
    expect(await rulesOf(icmp(50))).toContain('net.icmp-volume');
    expect(await rulesOf(icmp(49))).not.toContain('net.icmp-volume');
  });

  it('flags blocked outbound traffic to public addresses only, three or more', async () => {
    const out = (n: number, dst: string) => Array.from({ length: n }, (_, i) => fw(i, '10.0.0.5', 4444, { iface: '', out: 'eth0', dst }));
    expect(await rulesOf(out(3, PUB))).toContain('net.egress-blocked');
    expect(await rulesOf(out(2, PUB))).not.toContain('net.egress-blocked');
    expect(await rulesOf(out(5, '10.9.9.9'))).not.toContain('net.egress-blocked');
    const f = detect((await load(out(3, PUB))).collector).find((x) => x.rule === 'net.egress-blocked')!;
    expect(f.subject).toBe(PUB);
    expect(f.detail).toContain('TCP/4444 ×3');
  });

  it('flags impossible sources on inbound traffic but not on lo or documentation ranges', async () => {
    expect(await rulesOf([fw(0, '127.0.0.1', 80)])).toContain('net.bogon-source');
    expect(await rulesOf([fw(0, '224.0.0.1', 80)])).toContain('net.bogon-source');
    expect(await rulesOf([fw(0, '127.0.0.1', 80, { iface: 'lo' })])).not.toContain('net.bogon-source');
    expect(await rulesOf([fw(0, '203.0.113.7', 80)])).not.toContain('net.bogon-source');
    expect(await rulesOf([fw(0, '10.1.1.1', 80)])).not.toContain('net.bogon-source'); // private sources are normal on a LAN interface
  });

  it('flags regularly spaced attempts but not irregular ones', async () => {
    const regular = Array.from({ length: 8 }, (_, i) => fw(i * 60, PUB, 8443));
    expect(await rulesOf(regular)).toContain('net.periodic');
    const gaps = [0, 30, 100, 400, 460, 1000, 1010, 2500];
    expect(await rulesOf(gaps.map((g) => fw(g, PUB, 8443)))).not.toContain('net.periodic');
  });

  it('flags a prober that was also allowed', async () => {
    const lines = [...scanLines(15), fw(30, PUB, 443, { label: '[UFW ALLOW]' })];
    const f = detect((await load(lines)).collector).find((x) => x.rule === 'net.allowed-after-probe')!;
    expect(f.count).toBe(1);
    expect(await rulesOf([fw(0, PUB, 443, { label: '[UFW ALLOW]' })])).not.toContain('net.allowed-after-probe');
  });

  it('orders findings by severity and every rule has a why and an innocent explanation', async () => {
    const found = detect((await load([...scanLines(15), fw(0, '127.0.0.1', 80)])).collector);
    expect(found[0].severity).toBe('medium');
    for (const r of NET_RULES) {
      expect(r.why.length).toBeGreaterThan(20);
      expect(r.benign.length).toBeGreaterThan(20);
      expect(r.id.startsWith('net.')).toBe(true);
    }
    expect(new Set(NET_RULES.map((r) => r.id)).size).toBe(NET_RULES.length);
  });

  it('stays fast on 60,000 packets from one source', async () => {
    const lines = Array.from({ length: 60_000 }, (_, i) => fw(i % 3600, PUB, 1 + (i % 2000), { dst: `10.0.${i % 5}.1` }));
    const t0 = performance.now();
    const r = await load(lines);
    detect(r.collector);
    expect(performance.now() - t0).toBeLessThan(6000);
    expect(r.collector.sources.get(PUB)!.entriesDropped).toBe(40_000);
  });
});
