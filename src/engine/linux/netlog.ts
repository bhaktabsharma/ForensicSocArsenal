/**
 * Firewall log analysis: streams a syslog/journal text log, keeps counters for every netfilter LOG line, and applies a
 * fixed, published list of detections. Parsing of the packet itself is in netlogParse.ts.
 *
 * Nothing here contacts anything. Source addresses in blocked inbound packets are unauthenticated (UDP and SYN packets
 * are easily spoofed) and can be shared (NAT, proxy, Tor), so every finding is a lead and never attribution.
 *
 * Windows use the order key `t` of the syslog parser: for classic lines (no year) only differences are meaningful, which
 * is all a window needs, so a missing year cannot skew a detection.
 */
import { abortError } from '../bytes';
import { readLines, type ReadLinesResult } from '../logs/lines';
import { LogParser, type LogEvent, type LogFormat } from '../logs/syslog';
import { flagKey, oddFlags, parseNetfilterMessage, type NetPacket } from './netlogParse';
import type { Category, Severity } from './commandRules';
import type { ExtraRule } from './findings';

export interface NetConfig {
  /** Sliding window, in minutes, for scan / sweep / SYN / ICMP detections. */
  windowMin: number;
  /** Distinct destination ports from one source to one destination inside the window. */
  scanPorts: number;
  /** Distinct destination hosts for one port from one source inside the window. */
  sweepHosts: number;
  /** SYN-only packets from one source inside the window. */
  synVolume: number;
  /** Blocked inbound packets from one source to sensitive ports. */
  sensitiveHits: number;
  /** ICMP packets from one source inside the window. */
  icmpVolume: number;
  /** Packets from one source to one destination:port before regularity is examined. */
  periodicMin: number;
  /** Blocked outbound packets to one public destination before it is reported. */
  egressMin: number;
}

export const DEFAULT_NET_CONFIG: NetConfig = { windowMin: 5, scanPorts: 15, sweepHosts: 10, synVolume: 100, sensitiveHits: 5, icmpVolume: 50, periodicMin: 8, egressMin: 3 };

/** Services whose exposure to the internet is a common cause of compromise. The list is fixed and shown in the UI. */
export const SENSITIVE_PORTS: Record<number, string> = {
  21: 'FTP', 22: 'SSH', 23: 'Telnet', 139: 'NetBIOS', 445: 'SMB', 1433: 'Microsoft SQL Server', 2375: 'Docker API (unencrypted)',
  3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC', 5985: 'WinRM', 6379: 'Redis', 9200: 'Elasticsearch', 27017: 'MongoDB',
};

export const NET_RULES: ExtraRule[] = [
  { id: 'net.vertical-scan', category: 'discovery', severity: 'medium', title: 'Many ports tried on one host', why: 'One source touching many different ports of one destination in a short window is how port scanners enumerate services.', benign: 'Monitoring and vulnerability scanners you own, a client with many parallel connections that the firewall blocks (for example peer-to-peer), or a service that picks random ports.' },
  { id: 'net.horizontal-sweep', category: 'discovery', severity: 'medium', title: 'One port tried on many hosts', why: 'One source probing the same port across many destinations looks for hosts running one service (SSH, RDP, SMB) to attack.', benign: 'A scanner you operate, a discovery protocol that walks a subnet, or a gateway logging forwarded traffic of many users.' },
  { id: 'net.syn-volume', category: 'discovery', severity: 'low', title: 'High volume of SYN-only packets', why: 'Many connection openings with no follow-up packets come from scans and from SYN floods.', benign: 'A busy client whose replies are filtered elsewhere, or a load test. Only blocked or logged packets are visible, so the true volume is unknown.' },
  { id: 'net.sensitive-probe', category: 'discovery', severity: 'low', title: 'Blocked attempts on sensitive services', why: 'Repeated blocked inbound attempts on ports such as SSH, RDP, SMB or databases show that the source (or a botnet it belongs to) is looking for exposed management services.', benign: 'Background internet scanning reaches every public address constantly; blocked attempts are expected and mean the firewall worked.' },
  { id: 'net.odd-flags', category: 'discovery', severity: 'low', title: 'Unusual TCP flag combination', why: 'NULL, FIN-only, Xmas and SYN+FIN packets are not sent by ordinary TCP stacks to an unconnected port; some scanners use them to probe filtering rules.', benign: 'Broken middleboxes, stray packets after a connection reset, and some operating-system fingerprinting by research scanners.' },
  { id: 'net.port-zero', category: 'discovery', severity: 'low', title: 'Port 0 used', why: 'TCP and UDP port 0 is reserved and not used by normal software; it appears in scans, fingerprinting and crafted traffic.', benign: 'Fragmented packets whose later fragments carry no port, or broken tooling.' },
  { id: 'net.icmp-volume', category: 'discovery', severity: 'low', title: 'High volume of ICMP', why: 'Large numbers of ICMP packets from one source can be ping sweeps, floods or tunnelling.', benign: 'Monitoring systems, path-MTU discovery and network troubleshooting.' },
  { id: 'net.bogon-source', category: 'defense-evasion', severity: 'medium', title: 'Impossible source address on an inbound packet', why: 'Loopback, "this network", multicast, broadcast and reserved addresses cannot be a real source on an external interface; spoofed traffic and misconfigured routing produce them.', benign: 'A mis-set interface name in the rule, a test, or a virtual network that really uses those ranges internally.' },
  { id: 'net.egress-blocked', category: 'exfiltration', severity: 'medium', title: 'Blocked outbound connections from this host', why: 'This host tried to reach a public address that an outbound rule refused. Malware beaconing, tunnels and exfiltration attempts show up this way, because egress rules rarely block ordinary software.', benign: 'Software updaters, telemetry, NTP and DNS to servers you did not allow, or an application with a hard-coded server.' },
  { id: 'net.periodic', category: 'discovery', severity: 'low', title: 'Regularly spaced attempts', why: 'Attempts from one source to one destination and port at near-constant intervals look automated, which is how beaconing and polling behave.', benign: 'Monitoring checks, NTP, retry timers and keep-alive traffic are all regular. Regular spacing alone proves nothing.' },
  { id: 'net.allowed-after-probe', category: 'discovery', severity: 'medium', title: 'Source was allowed through after probing', why: 'The same address shows scanning behaviour and also has packets that the firewall allowed, so the probing may have found something reachable.', benign: 'A scanner you operate against your own allowed services, or a shared address (NAT, proxy) used by a scanner and by a legitimate user.' },
];

const RULE = Object.fromEntries(NET_RULES.map((r) => [r.id, r])) as Record<string, ExtraRule>;

export interface NetFinding {
  rule: string;
  severity: Severity;
  category: Category;
  title: string;
  why: string;
  benign: string;
  /** Who/what: "203.0.113.9 → 198.51.100.10" or an address. */
  subject: string;
  detail: string;
  /** Packets behind the finding. */
  count: number;
  /** Source addresses involved (for the IOC list). */
  sources: string[];
  /** First log lines behind it (at most MAX_EVIDENCE). */
  lines: number[];
}

export const MAX_EVIDENCE = 20;
const MAX_SOURCES = 20_000;
const MAX_ENTRIES_PER_SOURCE = 20_000;
const MAX_COUNTER_KEYS = 20_000;
const MAX_PORTS_PER_SOURCE = 2_000;
const MAX_UNPARSED = 25;

export class Counter {
  readonly map = new Map<string, number>();
  overflow = 0;
  add(k: string, n = 1): void {
    const v = this.map.get(k);
    if (v !== undefined) this.map.set(k, v + n);
    else if (this.map.size < MAX_COUNTER_KEYS) this.map.set(k, n);
    else this.overflow += n;
  }
  top(n: number): [string, number][] {
    return [...this.map.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, n);
  }
}

interface Entry {
  t: number;
  line: number;
  dst: string;
  dpt: number | null;
  proto: string;
  action: NetPacket['action'];
  /** Flags are exactly SYN. */
  syn: boolean;
}

export interface SourceStat {
  ip: string;
  family: 4 | 6;
  scope: string;
  isPublic: boolean;
  packets: number;
  blocked: number;
  allowed: number;
  other: number;
  inbound: number;
  outbound: number;
  firstT: number;
  lastT: number;
  firstLine: number;
  dports: Map<number, number>;
  dhosts: Set<string>;
  odd: Map<string, number>;
  sensitiveBlocked: number;
  portZero: number;
  entries: Entry[];
  entriesDropped: number;
  lines: number[];
}

export interface EgressStat {
  dst: string;
  dpt: number | null;
  proto: string;
  count: number;
  firstLine: number;
  lines: number[];
}

/** One retained packet, for the events table. */
export interface NetRec {
  ev: LogEvent;
  pkt: NetPacket;
}

export class NetCollector {
  packets = 0;
  readonly byAction = new Counter();
  readonly byDirection = new Counter();
  readonly byProto = new Counter();
  readonly byLabel = new Counter();
  readonly byDport = new Counter();
  readonly byFlags = new Counter();
  readonly byInIf = new Counter();
  readonly byIcmp = new Counter();
  readonly sources = new Map<string, SourceStat>();
  sourcesOverflow = 0;
  readonly egress = new Map<string, EgressStat>();
  readonly bogon = new Map<string, { ip: string; scope: string; iface: string; count: number; lines: number[] }>();
  rateLimited = 0;

  add(ev: LogEvent, p: NetPacket): void {
    this.packets++;
    this.byAction.add(p.action);
    this.byDirection.add(p.direction);
    this.byProto.add(p.proto || '?');
    this.byLabel.add(p.label || '(no prefix)');
    if (p.dpt !== null) this.byDport.add(`${p.proto}/${p.dpt}`);
    if (p.proto === 'TCP') this.byFlags.add(flagKey(p.flags));
    if (p.inIf) this.byInIf.add(p.inIf);
    if (p.icmpType !== null) this.byIcmp.add(`${p.proto} type ${p.icmpType}${p.icmpCode ? ` code ${p.icmpCode}` : ''}`);

    let s = this.sources.get(p.src);
    if (!s) {
      if (this.sources.size >= MAX_SOURCES) {
        this.sourcesOverflow++;
        return;
      }
      s = { ip: p.src, family: p.family, scope: p.srcScope, isPublic: p.srcPublic, packets: 0, blocked: 0, allowed: 0, other: 0, inbound: 0, outbound: 0, firstT: ev.t, lastT: ev.t, firstLine: ev.line, dports: new Map(), dhosts: new Set(), odd: new Map(), sensitiveBlocked: 0, portZero: 0, entries: [], entriesDropped: 0, lines: [] };
      this.sources.set(p.src, s);
    }
    s.packets++;
    if (p.action === 'block') s.blocked++;
    else if (p.action === 'allow') s.allowed++;
    else s.other++;
    if (p.direction === 'in' || p.direction === 'forward') s.inbound++;
    if (p.direction === 'out') s.outbound++;
    if (ev.t < s.firstT) s.firstT = ev.t;
    if (ev.t > s.lastT) s.lastT = ev.t;
    if (s.lines.length < MAX_EVIDENCE) s.lines.push(ev.line);
    if (p.dpt !== null) {
      const c = s.dports.get(p.dpt);
      if (c !== undefined) s.dports.set(p.dpt, c + 1);
      else if (s.dports.size < MAX_PORTS_PER_SOURCE) s.dports.set(p.dpt, 1);
    }
    if (s.dhosts.size < 500) s.dhosts.add(p.dst);
    if (p.proto === 'TCP') {
      const odd = oddFlags(p.flags);
      if (odd) s.odd.set(odd, (s.odd.get(odd) ?? 0) + 1);
    }
    if ((p.spt === 0 || p.dpt === 0) && (p.proto === 'TCP' || p.proto === 'UDP')) s.portZero++;
    if (p.action === 'block' && (p.direction === 'in' || p.direction === 'forward') && p.dpt !== null && SENSITIVE_PORTS[p.dpt] && (p.proto === 'TCP' || p.proto === 'UDP')) s.sensitiveBlocked++;
    if (s.entries.length < MAX_ENTRIES_PER_SOURCE) {
      s.entries.push({ t: ev.t, line: ev.line, dst: p.dst, dpt: p.dpt, proto: p.proto, action: p.action, syn: p.proto === 'TCP' && p.flags.length === 1 && p.flags[0] === 'SYN' });
    } else s.entriesDropped++;

    if (p.action === 'block' && p.direction === 'out' && p.dstPublic) {
      const k = `${p.dst}|${p.proto}|${p.dpt ?? ''}`;
      let e = this.egress.get(k);
      if (!e && this.egress.size < MAX_COUNTER_KEYS) {
        e = { dst: p.dst, dpt: p.dpt, proto: p.proto, count: 0, firstLine: ev.line, lines: [] };
        this.egress.set(k, e);
      }
      if (e) {
        e.count++;
        if (e.lines.length < MAX_EVIDENCE) e.lines.push(ev.line);
      }
    }
    if ((p.direction === 'in' || p.direction === 'forward') && p.inIf !== 'lo' && BOGON_SCOPES.has(baseScope(p.srcScope))) {
      const k = `${p.src}|${p.inIf}`;
      let b = this.bogon.get(k);
      if (!b && this.bogon.size < 1000) {
        b = { ip: p.src, scope: p.srcScope, iface: p.inIf, count: 0, lines: [] };
        this.bogon.set(k, b);
      }
      if (b) {
        b.count++;
        if (b.lines.length < MAX_EVIDENCE) b.lines.push(ev.line);
      }
    }
  }
}

/** Scopes that cannot be the real source of a packet arriving from outside. "documentation" is left out on purpose: examples and lab data use it. */
const BOGON_SCOPES = new Set(['loopback', 'this-network', 'multicast', 'reserved', 'broadcast', 'unspecified']);
const baseScope = (s: string) => (s.startsWith('ipv4-mapped/') ? s.slice(12) : s);

// ---------------------------------------------------------------------------
// Detections

interface Win {
  max: number;
  /** Indexes into the sorted entry list that span the maximum. */
  from: number;
  to: number;
}

/** Largest number of distinct keys inside any window of `windowMs` over time-sorted items. Linear (two pointers). */
export function maxDistinctInWindow<T>(items: T[], time: (x: T) => number, key: (x: T) => string, windowMs: number): Win {
  const counts = new Map<string, number>();
  let best: Win = { max: 0, from: 0, to: 0 };
  let lo = 0;
  for (let hi = 0; hi < items.length; hi++) {
    const k = key(items[hi]);
    counts.set(k, (counts.get(k) ?? 0) + 1);
    while (time(items[hi]) - time(items[lo]) > windowMs) {
      const kl = key(items[lo]);
      const c = counts.get(kl)! - 1;
      if (c === 0) counts.delete(kl);
      else counts.set(kl, c);
      lo++;
    }
    if (counts.size > best.max) best = { max: counts.size, from: lo, to: hi };
  }
  return best;
}

/** Largest number of items inside any window of `windowMs` over time-sorted items. */
export function maxCountInWindow<T>(items: T[], time: (x: T) => number, windowMs: number): Win {
  let best: Win = { max: 0, from: 0, to: 0 };
  let lo = 0;
  for (let hi = 0; hi < items.length; hi++) {
    while (time(items[hi]) - time(items[lo]) > windowMs) lo++;
    if (hi - lo + 1 > best.max) best = { max: hi - lo + 1, from: lo, to: hi };
  }
  return best;
}

const byTime = (a: Entry, b: Entry) => a.t - b.t || a.line - b.line;
const lineSample = (es: Entry[]): number[] => es.slice(0, MAX_EVIDENCE).map((e) => e.line);

function finding(id: string, subject: string, detail: string, count: number, sources: string[], lines: number[], severity?: Severity): NetFinding {
  const r = RULE[id];
  return { rule: id, severity: severity ?? r.severity, category: r.category, title: r.title, why: r.why, benign: r.benign, subject, detail, count, sources, lines };
}

const minutes = (ms: number) => (ms < 60_000 ? `${Math.max(1, Math.round(ms / 1000))} s` : `${Math.round(ms / 60_000)} min`);

/** Interval regularity: coefficient of variation of the gaps. Needs at least `min` points and a mean gap of 10 s to 1 h. */
export function regularity(times: number[], min: number): { mean: number; cv: number } | null {
  if (times.length < min) return null;
  const t = [...times].sort((a, b) => a - b);
  const gaps: number[] = [];
  for (let i = 1; i < t.length; i++) gaps.push(t[i] - t[i - 1]);
  const mean = gaps.reduce((a, b) => a + b, 0) / gaps.length;
  if (mean < 10_000 || mean > 3_600_000) return null;
  const sd = Math.sqrt(gaps.reduce((a, g) => a + (g - mean) ** 2, 0) / gaps.length);
  const cv = sd / mean;
  return cv <= 0.15 ? { mean, cv } : null;
}

export function detect(c: NetCollector, cfg: NetConfig = DEFAULT_NET_CONFIG): NetFinding[] {
  const out: NetFinding[] = [];
  const win = cfg.windowMin * 60_000;
  const probers = new Set<string>();

  for (const s of c.sources.values()) {
    const entries = [...s.entries].sort(byTime);
    const inb = entries.filter((e) => e.dpt !== null && (e.proto === 'TCP' || e.proto === 'UDP'));

    // Vertical scan: per destination host.
    const perDst = new Map<string, Entry[]>();
    for (const e of inb) {
      const l = perDst.get(e.dst);
      if (l) l.push(e);
      else perDst.set(e.dst, [e]);
    }
    for (const [dst, list] of perDst) {
      if (list.length < cfg.scanPorts) continue;
      const w = maxDistinctInWindow(list, (e) => e.t, (e) => `${e.proto}/${e.dpt}`, win);
      if (w.max >= cfg.scanPorts) {
        probers.add(s.ip);
        const span = list[w.to].t - list[w.from].t;
        out.push(finding('net.vertical-scan', `${s.ip} → ${dst}`, `${w.max} different ports within ${minutes(span)} (threshold ${cfg.scanPorts} within ${cfg.windowMin} min).`, w.to - w.from + 1, [s.ip], lineSample(list.slice(w.from, w.to + 1))));
      }
    }

    // Horizontal sweep: per destination port.
    const perPort = new Map<string, Entry[]>();
    for (const e of inb) {
      const k = `${e.proto}/${e.dpt}`;
      const l = perPort.get(k);
      if (l) l.push(e);
      else perPort.set(k, [e]);
    }
    for (const [port, list] of perPort) {
      if (list.length < cfg.sweepHosts) continue;
      const w = maxDistinctInWindow(list, (e) => e.t, (e) => e.dst, win);
      if (w.max >= cfg.sweepHosts) {
        probers.add(s.ip);
        const span = list[w.to].t - list[w.from].t;
        out.push(finding('net.horizontal-sweep', `${s.ip} → ${port}`, `${w.max} different destination hosts within ${minutes(span)} (threshold ${cfg.sweepHosts} within ${cfg.windowMin} min).`, w.to - w.from + 1, [s.ip], lineSample(list.slice(w.from, w.to + 1))));
      }
    }

    const syns = entries.filter((e) => e.syn);
    if (syns.length >= cfg.synVolume) {
      const w = maxCountInWindow(syns, (e) => e.t, win);
      if (w.max >= cfg.synVolume) out.push(finding('net.syn-volume', s.ip, `${w.max} SYN-only packets within ${minutes(syns[w.to].t - syns[w.from].t)} (threshold ${cfg.synVolume} within ${cfg.windowMin} min).`, w.max, [s.ip], lineSample(syns.slice(w.from, w.to + 1))));
    }

    const icmp = entries.filter((e) => e.proto === 'ICMP' || e.proto === 'ICMPv6');
    if (icmp.length >= cfg.icmpVolume) {
      const w = maxCountInWindow(icmp, (e) => e.t, win);
      if (w.max >= cfg.icmpVolume) out.push(finding('net.icmp-volume', s.ip, `${w.max} ICMP packets within ${minutes(icmp[w.to].t - icmp[w.from].t)} (threshold ${cfg.icmpVolume} within ${cfg.windowMin} min).`, w.max, [s.ip], lineSample(icmp.slice(w.from, w.to + 1))));
    }

    if (s.sensitiveBlocked >= cfg.sensitiveHits) {
      const services = [...s.dports.keys()].filter((p) => SENSITIVE_PORTS[p]).map((p) => `${SENSITIVE_PORTS[p]} (${p})`);
      const list = entries.filter((e) => e.action === 'block' && e.dpt !== null && SENSITIVE_PORTS[e.dpt]);
      out.push(finding('net.sensitive-probe', s.ip, `${s.sensitiveBlocked} blocked inbound packets to ${services.slice(0, 6).join(', ')}.`, s.sensitiveBlocked, [s.ip], lineSample(list)));
    }

    if (s.odd.size > 0) {
      const n = [...s.odd.values()].reduce((a, b) => a + b, 0);
      out.push(finding('net.odd-flags', s.ip, `${[...s.odd.entries()].map(([k, v]) => `${k} ×${v}`).join(', ')}.`, n, [s.ip], s.lines));
      probers.add(s.ip);
    }
    if (s.portZero > 0) out.push(finding('net.port-zero', s.ip, `${s.portZero} TCP/UDP packets with source or destination port 0.`, s.portZero, [s.ip], s.lines));

    // Regular spacing per destination:port.
    const perFlow = new Map<string, Entry[]>();
    for (const e of entries) {
      const k = `${e.dst}|${e.proto}|${e.dpt ?? ''}`;
      const l = perFlow.get(k);
      if (l) l.push(e);
      else perFlow.set(k, [e]);
    }
    for (const [k, list] of perFlow) {
      const r = regularity(list.map((e) => e.t), cfg.periodicMin);
      if (r) {
        const [dst, proto, dpt] = k.split('|');
        out.push(finding('net.periodic', `${s.ip} → ${dst}${dpt ? `:${dpt}` : ''} (${proto})`, `${list.length} packets about every ${minutes(r.mean)} (spread ${(r.cv * 100).toFixed(0)}% of the mean gap).`, list.length, [s.ip], lineSample(list)));
      }
    }

    if (probers.has(s.ip) && s.allowed > 0) {
      const list = entries.filter((e) => e.action === 'allow');
      out.push(finding('net.allowed-after-probe', s.ip, `${s.allowed} packets from this address were allowed; it also matched a probing rule.`, s.allowed, [s.ip], lineSample(list)));
    }
  }

  for (const b of c.bogon.values()) out.push(finding('net.bogon-source', `${b.ip} on ${b.iface || '(no interface)'}`, `Source in the ${b.scope} range arrived from outside, ${b.count} time${b.count === 1 ? '' : 's'}.`, b.count, [], b.lines));

  const egressByDst = new Map<string, EgressStat[]>();
  for (const e of c.egress.values()) {
    const l = egressByDst.get(e.dst);
    if (l) l.push(e);
    else egressByDst.set(e.dst, [e]);
  }
  for (const [dst, list] of egressByDst) {
    const total = list.reduce((n, e) => n + e.count, 0);
    if (total < cfg.egressMin) continue;
    const ports = list.map((e) => `${e.proto}/${e.dpt ?? '-'} ×${e.count}`).slice(0, 6).join(', ');
    out.push(finding('net.egress-blocked', dst, `${total} blocked outbound packets: ${ports}.`, total, [], list.flatMap((e) => e.lines).slice(0, MAX_EVIDENCE)));
  }

  const rank: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  return out.sort((a, b) => rank[b.severity] - rank[a.severity] || b.count - a.count || a.rule.localeCompare(b.rule));
}

// ---------------------------------------------------------------------------
// Loading

export interface NetLoad {
  /** Packets kept for the events table (a prefix; see `capped`). */
  recs: NetRec[];
  capped: boolean;
  maxRetained: number;
  collector: NetCollector;
  read: ReadLinesResult;
  formats: Record<LogFormat, number>;
  rollovers: number;
  /** Lines with a valid log envelope that are not firewall lines. */
  otherLines: number;
  /** Firewall-looking lines that could not be used, and lines without a recognised timestamp. */
  unparsedCount: number;
  unparsed: { line: number; text: string; reason: string }[];
  /** Lines that said "last message repeated N times": the repeated lines were never written, so counts are lower bounds. */
  repeatedLines: number;
  first: LogEvent | null;
  last: LogEvent | null;
}

export interface NetLoadOptions {
  signal?: AbortSignal;
  maxLines?: number;
  maxRetained?: number;
  onProgress?: (done: number, total: number) => void;
}

export const NET_MAX_RETAINED = 100_000;

export async function loadNetlog(src: Blob | string, o: NetLoadOptions = {}): Promise<NetLoad> {
  if (o.signal?.aborted) throw abortError();
  const parser = new LogParser();
  const collector = new NetCollector();
  const maxRetained = o.maxRetained ?? NET_MAX_RETAINED;
  const recs: NetRec[] = [];
  const out = { capped: false, otherLines: 0, unparsedCount: 0, unparsed: [] as NetLoad['unparsed'], repeatedLines: 0, first: null as LogEvent | null, last: null as LogEvent | null };
  const unparsed = (line: number, text: string, reason: string) => {
    out.unparsedCount++;
    if (out.unparsed.length < MAX_UNPARSED) out.unparsed.push({ line, text: text.slice(0, 300), reason });
  };

  const read = await readLines(src, (line, no) => {
    if (line.trim().length === 0 || line.startsWith('-- ')) return;
    const ev = parser.parse(line, no);
    if (!ev) {
      unparsed(no, line, parser.lastReason || 'no recognised timestamp');
      return;
    }
    if (/^last message repeated \d+ times?$/.test(ev.message.trim())) out.repeatedLines++;
    const r = parseNetfilterMessage(ev.message);
    if (r.kind === 'not-netfilter') {
      out.otherLines++;
      return;
    }
    if (r.kind === 'invalid') {
      unparsed(no, line, r.reason);
      return;
    }
    if (!out.first || ev.t < out.first.t) out.first = ev;
    if (!out.last || ev.t > out.last.t) out.last = ev;
    collector.add(ev, r.pkt);
    if (recs.length < maxRetained) recs.push({ ev, pkt: r.pkt });
    else out.capped = true;
  }, { signal: o.signal, maxLines: o.maxLines, onProgress: o.onProgress });

  return { recs, capped: out.capped, maxRetained, collector, read, formats: parser.formats, rollovers: parser.rollovers, otherLines: out.otherLines, unparsedCount: out.unparsedCount, unparsed: out.unparsed, repeatedLines: out.repeatedLines, first: out.first, last: out.last };
}
