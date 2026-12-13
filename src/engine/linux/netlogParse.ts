/**
 * Netfilter LOG lines: the key=value payload written by the Linux kernel for iptables/ip6tables `-j LOG`,
 * nftables `log`, UFW, and firewalld.
 *
 *   [UFW BLOCK] IN=eth0 OUT= MAC=... SRC=203.0.113.9 DST=198.51.100.10 LEN=44 ... PROTO=TCP SPT=40000 DPT=22 WINDOW=1024 RES=0x00 SYN URGP=0
 *
 * This module parses only the part after the syslog envelope (time, host, tag): the envelope is the job of
 * LogParser. Nothing is guessed: a line that looks like netfilter output but cannot be used (no SRC/DST, an
 * invalid address) is reported with a reason rather than dropped, and every field is kept as written in `fields`.
 *
 * Format notes (from the kernel's nf_log_ipv4/ipv6/common):
 *  - `LEN=` appears twice for UDP (IP total length, then UDP length) and `ID=` twice for ICMP echo (IP id, then echo id):
 *    the second occurrence is stored as `LEN#2` / `ID#2`.
 *  - ICMP error messages embed the original packet in square brackets: `[SRC=... DST=... PROTO=UDP SPT=.. DPT=.. ]`.
 *    Those fields go to `inner`, never to the outer packet, so a packet is not attributed to the wrong endpoints.
 *  - IPv6 uses TC/HOPLIMIT/FLOWLBL instead of TOS/PREC/TTL/ID.
 *  - Bare words are TCP flags (SYN ACK FIN RST PSH URG ECE CWR) or IP flags (CE DF MF); anything else is kept in `extra`.
 */
import { ipInfo } from '../logs/ip';

export type NetAction = 'block' | 'allow' | 'audit' | 'unknown';
export type NetDirection = 'in' | 'out' | 'forward' | 'loopback' | 'unknown';

export interface NetMac {
  /** Destination MAC (first 6 bytes of the Ethernet header). */
  dst: string;
  src: string;
  /** Ethertype as 4 hex digits, e.g. "0800". */
  ethertype: string;
  ethertypeName: string;
}

export interface NetPacket {
  /** Log prefix exactly as written (text before IN=), e.g. "[UFW BLOCK]" or "filter_IN_public_REJECT:". */
  label: string;
  action: NetAction;
  /** Kernel uptime in seconds from a leading "[ 123.456]", or null. */
  uptime: number | null;
  family: 4 | 6;
  /** Canonical address text (IPv6 is compressed per RFC 5952). The text as written is in `fields.SRC`. */
  src: string;
  dst: string;
  srcScope: string;
  dstScope: string;
  srcPublic: boolean;
  dstPublic: boolean;
  inIf: string;
  outIf: string;
  physIn: string;
  physOut: string;
  direction: NetDirection;
  /** Protocol name: TCP, UDP, ICMP, ICMPv6, ESP, AH, ..., or "PROTO-<n>" for numbers without a known name. */
  proto: string;
  spt: number | null;
  dpt: number | null;
  len: number | null;
  /** TTL (IPv4) or HOPLIMIT (IPv6). */
  ttl: number | null;
  window: number | null;
  /** TCP flag words in the order written. */
  flags: string[];
  /** CE / DF / MF. */
  ipFlags: string[];
  icmpType: number | null;
  icmpCode: number | null;
  mac: NetMac | null;
  macRaw: string;
  /** Every KEY=value pair of the outer header (first occurrence), plus `LEN#2` and `ID#2`. */
  fields: Record<string, string>;
  /** Fields of the packet quoted inside an ICMP error, or null. */
  inner: Record<string, string> | null;
  /** Bare words that are neither TCP nor IP flags. */
  extra: string[];
  /** Oddities that did not stop parsing (repeated field, out-of-range port, ...). */
  issues: string[];
}

export type NetParse = { kind: 'not-netfilter' } | { kind: 'invalid'; reason: string } | { kind: 'packet'; pkt: NetPacket };

const UPTIME = /^\[\s{0,8}(\d{1,9}\.\d{1,6})\]\s?/;
/** `IN=<iface> OUT=` (or PHYSIN= for bridged packets): the start of the netfilter payload. Interface names are at most 15 characters. */
const START = /IN=\S{0,32}[ \t]{1,4}(?:OUT=|PHYSIN=)/y;
const KEY = /^[A-Z][A-Z0-9_]*$/;
const MAX_TOKENS = 200;
const MAX_FIELDS = 60;
const MAX_VALUE = 200;
const TCP_FLAGS = new Set(['SYN', 'ACK', 'FIN', 'RST', 'PSH', 'URG', 'ECE', 'CWR']);
const IP_FLAGS = new Set(['CE', 'DF', 'MF']);
/** Canonical order for displaying and grouping TCP flag sets. */
export const TCP_FLAG_ORDER = ['SYN', 'ACK', 'FIN', 'RST', 'PSH', 'URG', 'ECE', 'CWR'];
const PORT_PROTOS = new Set(['TCP', 'UDP', 'UDPLITE', 'SCTP', 'DCCP']);

const PROTO_NAMES: Record<string, string> = {
  '1': 'ICMP', '2': 'IGMP', '6': 'TCP', '17': 'UDP', '41': 'IPv6', '47': 'GRE', '50': 'ESP', '51': 'AH',
  '58': 'ICMPv6', '89': 'OSPF', '112': 'VRRP', '132': 'SCTP', '136': 'UDPLITE',
};

const ETHERTYPES: Record<string, string> = { '0800': 'IPv4', '86dd': 'IPv6', '0806': 'ARP', '8100': 'VLAN (802.1Q)', '88a8': 'VLAN (802.1ad)' };

const BLOCK_WORDS = new Set(['BLOCK', 'BLOCKED', 'DROP', 'DROPPED', 'DENY', 'DENIED', 'REJECT', 'REJECTED']);
const ALLOW_WORDS = new Set(['ALLOW', 'ALLOWED', 'ACCEPT', 'ACCEPTED', 'PERMIT', 'PERMITTED']);

/**
 * What the prefix says the firewall did. The prefix is chosen by whoever wrote the rule, so this only reads
 * well-known words: "[UFW BLOCK]" and "filter_IN_public_REJECT:" are blocks, "[UFW ALLOW]" an allow. "[UFW AUDIT]"
 * does not say whether the packet was then accepted or dropped, and a prefix with both kinds of word or with none is "unknown".
 */
export function classifyLabel(label: string): NetAction {
  const words = label.toUpperCase().split(/[^A-Z0-9]+/);
  let block = false;
  let allow = false;
  let audit = false;
  for (const w of words) {
    if (BLOCK_WORDS.has(w)) block = true;
    else if (ALLOW_WORDS.has(w)) allow = true;
    else if (w === 'AUDIT') audit = true;
  }
  if (block && allow) return 'unknown';
  if (block) return 'block';
  if (allow) return 'allow';
  return audit ? 'audit' : 'unknown';
}

export function protoName(raw: string): string {
  if (/^\d{1,3}$/.test(raw)) return PROTO_NAMES[String(Number(raw))] ?? `PROTO-${Number(raw)}`;
  return raw.toUpperCase() === 'ICMPV6' ? 'ICMPv6' : raw;
}

export const hasPorts = (proto: string): boolean => PORT_PROTOS.has(proto);

export function directionOf(inIf: string, outIf: string): NetDirection {
  if (inIf === 'lo' || outIf === 'lo') return 'loopback';
  if (inIf && !outIf) return 'in';
  if (outIf && !inIf) return 'out';
  if (inIf && outIf) return 'forward';
  return 'unknown';
}

const ICMP4: Record<number, string> = { 0: 'echo-reply', 3: 'destination-unreachable', 4: 'source-quench', 5: 'redirect', 8: 'echo-request', 9: 'router-advertisement', 10: 'router-solicitation', 11: 'time-exceeded', 12: 'parameter-problem', 13: 'timestamp-request', 14: 'timestamp-reply', 17: 'address-mask-request', 18: 'address-mask-reply', 30: 'traceroute' };
const ICMP6: Record<number, string> = { 1: 'destination-unreachable', 2: 'packet-too-big', 3: 'time-exceeded', 4: 'parameter-problem', 128: 'echo-request', 129: 'echo-reply', 130: 'mld-query', 131: 'mld-report', 133: 'router-solicitation', 134: 'router-advertisement', 135: 'neighbor-solicitation', 136: 'neighbor-advertisement', 137: 'redirect', 143: 'mldv2-report' };

export function icmpName(proto: string, type: number | null): string {
  if (type === null) return '';
  return (proto === 'ICMPv6' ? ICMP6[type] : ICMP4[type]) ?? '';
}

/** TCP flag set as "SYN", "SYN+ACK", "ACK+PSH"; "none" for no flags. */
export function flagKey(flags: string[]): string {
  const have = TCP_FLAG_ORDER.filter((f) => flags.includes(f));
  return have.length === 0 ? 'none' : have.join('+');
}

/**
 * Flag combinations that ordinary TCP stacks do not send to an unconnected port: no flags at all (NULL), FIN+PSH+URG
 * (Xmas), SYN+FIN, SYN+RST, or a bare FIN. They are what some scanners use to probe filtering rules.
 */
export function oddFlags(flags: string[]): string | null {
  const s = new Set(flags);
  if (s.size === 0) return 'NULL (no flags)';
  if (s.has('SYN') && s.has('FIN')) return 'SYN+FIN';
  if (s.has('SYN') && s.has('RST')) return 'SYN+RST';
  if (s.has('FIN') && s.has('PSH') && s.has('URG')) return 'Xmas (FIN+PSH+URG)';
  if (s.size === 1 && s.has('FIN')) return 'FIN only';
  return null;
}

/** Position of the netfilter payload (IN=...) in a message, or -1. */
function findStart(rest: string): number {
  let i = rest.indexOf('IN=');
  for (let tries = 0; i !== -1 && tries < 50; tries++) {
    if (i === 0 || rest.charCodeAt(i - 1) === 32 || rest.charCodeAt(i - 1) === 9) {
      START.lastIndex = i;
      if (START.test(rest)) return i;
    }
    i = rest.indexOf('IN=', i + 3);
  }
  return -1;
}

const intOrNull = (v: string | undefined, max: number): number | null => {
  if (v === undefined || !/^\d{1,10}$/.test(v)) return null;
  const n = Number(v);
  return n <= max ? n : null;
};

/** Parses the text after the syslog envelope. Pure and linear in the message length. */
export function parseNetfilterMessage(message: string): NetParse {
  let rest = message;
  let uptime: number | null = null;
  const up = UPTIME.exec(rest);
  if (up) {
    uptime = Number(up[1]);
    rest = rest.slice(up[0].length);
  }
  const at = findStart(rest);
  if (at < 0) {
    if (rest.includes('SRC=') && rest.includes('DST=') && rest.includes('PROTO=')) {
      return { kind: 'invalid', reason: 'has SRC=, DST= and PROTO= but no IN=/OUT= (cut off at the start, or not a netfilter LOG line)' };
    }
    return { kind: 'not-netfilter' };
  }
  const label = rest.slice(0, at).replace(/\s+/g, ' ').trim().slice(0, 120);

  const fields: Record<string, string> = Object.create(null) as Record<string, string>;
  let inner: Record<string, string> | null = null;
  let inInner = false;
  let nFields = 0;
  const flags: string[] = [];
  const ipFlags: string[] = [];
  const extra: string[] = [];
  const issues: string[] = [];
  const dupSeen = new Set<string>();
  let tokens = 0;

  const re = /\S+/g;
  re.lastIndex = at;
  for (let m = re.exec(rest); m; m = re.exec(rest)) {
    if (++tokens > MAX_TOKENS) {
      issues.push(`more than ${MAX_TOKENS} words: the rest of the line was ignored`);
      break;
    }
    let tok = m[0];
    if (!inInner && tok.charCodeAt(0) === 91 && tok.includes('=')) {
      inInner = true;
      inner = inner ?? (Object.create(null) as Record<string, string>);
      tok = tok.slice(1);
    }
    let closes = false;
    if (inInner && tok.endsWith(']')) {
      closes = true;
      tok = tok.slice(0, -1);
    }
    if (tok !== '') {
      const eq = tok.indexOf('=');
      if (eq > 0 && eq <= 24 && KEY.test(tok.slice(0, eq))) {
        const key = tok.slice(0, eq);
        const val = tok.slice(eq + 1, eq + 1 + MAX_VALUE);
        const target = inInner ? inner! : fields;
        if (key in target) {
          if (!inInner && (key === 'LEN' || key === 'ID') && !(`${key}#2` in target)) target[`${key}#2`] = val;
          else if (!inInner && !dupSeen.has(key)) {
            dupSeen.add(key);
            issues.push(`field ${key}= appears more than once; the first value is used`);
          }
        } else if (inInner || nFields < MAX_FIELDS) {
          target[key] = val;
          if (!inInner) nFields++;
        }
      } else if (TCP_FLAGS.has(tok)) {
        if (!inInner && !flags.includes(tok)) flags.push(tok);
      } else if (IP_FLAGS.has(tok)) {
        if (!inInner && !ipFlags.includes(tok)) ipFlags.push(tok);
      } else if (/^FRAG:\d{1,6}$/.test(tok)) {
        if (!inInner && !('FRAG' in fields)) fields.FRAG = tok.slice(5);
      } else if (tok.charCodeAt(0) === 40) {
        if (!inInner && !('OPT' in fields)) fields.OPT = tok.slice(0, MAX_VALUE);
      } else if (tok !== 'OPT' && !inInner && extra.length < 8) {
        extra.push(tok.slice(0, 32));
      }
    }
    if (closes) inInner = false;
  }

  const srcRaw = fields.SRC;
  const dstRaw = fields.DST;
  if (srcRaw === undefined) return { kind: 'invalid', reason: 'netfilter line without SRC= (cut off, or not an IP packet)' };
  if (dstRaw === undefined) return { kind: 'invalid', reason: 'netfilter line without DST= (cut off, or not an IP packet)' };
  const s = ipInfo(srcRaw);
  if (!s) return { kind: 'invalid', reason: srcRaw === '' ? 'SRC= is empty' : `SRC=${srcRaw.slice(0, 60)} is not a valid IP address` };
  const d = ipInfo(dstRaw);
  if (!d) return { kind: 'invalid', reason: dstRaw === '' ? 'DST= is empty' : `DST=${dstRaw.slice(0, 60)} is not a valid IP address` };
  if (s.version !== d.version) issues.push('SRC and DST are of different IP versions');

  const inIf = fields.IN ?? '';
  const outIf = fields.OUT ?? '';
  const proto = fields.PROTO === undefined || fields.PROTO === '' ? '' : protoName(fields.PROTO);
  if (proto === '') issues.push('no PROTO= field');

  const port = (name: 'SPT' | 'DPT'): number | null => {
    const v = fields[name];
    if (v === undefined) return null;
    const n = intOrNull(v, 65535);
    if (n === null) issues.push(`${name}=${v.slice(0, 20)} is not a valid port`);
    return n;
  };
  const withPorts = hasPorts(proto);
  const spt = withPorts ? port('SPT') : null;
  const dpt = withPorts ? port('DPT') : null;
  const isIcmp = proto === 'ICMP' || proto === 'ICMPv6';

  // MAC=: destination (6 bytes) + source (6 bytes) + ethertype (2 bytes) when exactly 14 bytes were logged.
  const macRaw = fields.MAC ?? '';
  let mac: NetMac | null = null;
  if (macRaw !== '') {
    const parts = macRaw.split(':');
    const valid = parts.length <= 64 && parts.every((p) => /^[0-9a-fA-F]{2}$/.test(p));
    if (!valid) issues.push('MAC= is not a colon-separated list of bytes');
    else if (parts.length === 14) {
      const lower = parts.map((p) => p.toLowerCase());
      const et = lower[12] + lower[13];
      mac = { dst: lower.slice(0, 6).join(':'), src: lower.slice(6, 12).join(':'), ethertype: et, ethertypeName: ETHERTYPES[et] ?? 'other' };
    } else issues.push(`MAC= has ${parts.length} bytes, not 14 (VLAN tag or a non-Ethernet link layer): not split`);
  }

  return {
    kind: 'packet',
    pkt: {
      label,
      action: classifyLabel(label),
      uptime,
      family: s.version,
      src: s.ip,
      dst: d.ip,
      srcScope: s.scope.scope,
      dstScope: d.scope.scope,
      srcPublic: s.scope.isPublic,
      dstPublic: d.scope.isPublic,
      inIf,
      outIf,
      physIn: fields.PHYSIN ?? '',
      physOut: fields.PHYSOUT ?? '',
      direction: directionOf(inIf, outIf),
      proto,
      spt,
      dpt,
      len: intOrNull(fields.LEN, 65535),
      ttl: intOrNull(fields.TTL ?? fields.HOPLIMIT, 255),
      window: intOrNull(fields.WINDOW, 4_294_967_295),
      flags,
      ipFlags,
      icmpType: isIcmp ? intOrNull(fields.TYPE, 255) : null,
      icmpCode: isIcmp ? intOrNull(fields.CODE, 255) : null,
      mac,
      macRaw,
      fields,
      inner,
      extra,
      issues,
    },
  };
}

/** "TCP 203.0.113.9:40000 → 198.51.100.10:22" with IPv6 addresses in brackets when a port follows. */
export function describeFlow(p: Pick<NetPacket, 'proto' | 'src' | 'dst' | 'spt' | 'dpt' | 'family'>): string {
  const host = (ip: string, port: number | null) => (port === null ? ip : p.family === 6 ? `[${ip}]:${port}` : `${ip}:${port}`);
  return `${p.proto || '?'} ${host(p.src, p.spt)} → ${host(p.dst, p.dpt)}`;
}
