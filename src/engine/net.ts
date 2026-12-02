/** IP address parsing, classification and CIDR math. IPv6 uses BigInt. Pure functions. */

export function parseIPv4(s: string): number | null {
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n;
}

export function formatIPv4(n: number): string {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

/**
 * Legacy inet_aton parsing (1–4 parts; decimal, 0-octal, 0x-hex). Some network
 * stacks accept these forms, which makes them a classic filter-bypass trick.
 */
export function parseInetAton(s: string): number | null {
  if (!/^[0-9a-fA-Fx.]+$/.test(s) || s.startsWith('.') || s.endsWith('.')) return null;
  const parts = s.split('.');
  if (parts.length > 4) return null;
  const nums: number[] = [];
  for (const p of parts) {
    let v: number;
    if (/^0[xX][0-9a-fA-F]+$/.test(p)) v = parseInt(p, 16);
    else if (/^0[0-7]+$/.test(p)) v = parseInt(p, 8);
    else if (/^(0|[1-9]\d*)$/.test(p)) v = parseInt(p, 10);
    else return null;
    if (!Number.isSafeInteger(v)) return null;
    nums.push(v);
  }
  const last = nums[nums.length - 1];
  const maxLast = 256 ** (5 - nums.length) - 1;
  if (last > maxLast) return null;
  for (let i = 0; i < nums.length - 1; i++) if (nums[i] > 255) return null;
  let result = 0;
  for (let i = 0; i < nums.length - 1; i++) result += nums[i] * 256 ** (3 - i);
  result += last;
  return result > 0xffffffff ? null : result;
}

export interface ParsedIPv6 {
  value: bigint;
  zone?: string;
}

export function parseIPv6(input: string): ParsedIPv6 | null {
  let s = input.trim();
  let zone: string | undefined;
  const pct = s.indexOf('%');
  if (pct >= 0) {
    zone = s.slice(pct + 1);
    s = s.slice(0, pct);
    if (!zone) return null;
  }
  if (s.length < 2 || !/^[0-9a-fA-F:.]+$/.test(s) || !s.includes(':')) return null;
  const halves = s.split('::');
  if (halves.length > 2) return null;

  const groups = (part: string, allowV4: boolean): number[] | null => {
    if (part === '') return [];
    const items = part.split(':');
    const out: number[] = [];
    for (let i = 0; i < items.length; i++) {
      const x = items[i];
      if (x.includes('.')) {
        if (!allowV4 || i !== items.length - 1) return null;
        const v4 = parseIPv4(x);
        if (v4 === null) return null;
        out.push(v4 >>> 16, v4 & 0xffff);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(x)) return null;
        out.push(parseInt(x, 16));
      }
    }
    return out;
  };

  let all: number[];
  if (halves.length === 1) {
    const g = groups(halves[0], true);
    if (!g || g.length !== 8) return null;
    all = g;
  } else {
    const head = groups(halves[0], false);
    const tail = groups(halves[1], true);
    if (!head || !tail) return null;
    const missing = 8 - head.length - tail.length;
    if (missing < 1) return null;
    all = [...head, ...new Array<number>(missing).fill(0), ...tail];
  }
  let value = 0n;
  for (const g of all) value = (value << 16n) | BigInt(g);
  return { value, zone };
}

function groupsOf(v: bigint): number[] {
  const g: number[] = [];
  for (let i = 7; i >= 0; i--) g.push(Number((v >> BigInt(i * 16)) & 0xffffn));
  return g;
}

/** Canonical RFC 5952 text form (compressed, lower-case). */
export function formatIPv6(v: bigint): string {
  const g = groupsOf(v);
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (g[i] === 0) {
      let j = i;
      while (j < 8 && g[j] === 0) j++;
      if (j - i > bestLen) {
        bestLen = j - i;
        bestStart = i;
      }
      i = j;
    } else i++;
  }
  if (bestLen < 2) return g.map((x) => x.toString(16)).join(':');
  const left = g.slice(0, bestStart).map((x) => x.toString(16)).join(':');
  const right = g.slice(bestStart + bestLen).map((x) => x.toString(16)).join(':');
  return `${left}::${right}`;
}

export function expandIPv6(v: bigint): string {
  return groupsOf(v).map((x) => x.toString(16).padStart(4, '0')).join(':');
}

export interface IpClass {
  scope: string;
  description: string;
  isPublic: boolean;
  reference?: string;
}

const V4_RANGES: Array<[string, number, string, string, boolean, string?]> = [
  ['0.0.0.0', 8, 'this-network', '"This network" / unspecified address', false, 'RFC 1122'],
  ['10.0.0.0', 8, 'private', 'Private network', false, 'RFC 1918'],
  ['100.64.0.0', 10, 'cgnat', 'Carrier-grade NAT shared address space', false, 'RFC 6598'],
  ['127.0.0.0', 8, 'loopback', 'Loopback', false, 'RFC 1122'],
  ['169.254.0.0', 16, 'link-local', 'Link-local (APIPA)', false, 'RFC 3927'],
  ['172.16.0.0', 12, 'private', 'Private network', false, 'RFC 1918'],
  ['192.0.0.0', 24, 'ietf-protocol', 'IETF protocol assignments', false, 'RFC 6890'],
  ['192.0.2.0', 24, 'documentation', 'Documentation (TEST-NET-1)', false, 'RFC 5737'],
  ['192.88.99.0', 24, '6to4-relay', 'Deprecated 6to4 relay anycast', false, 'RFC 7526'],
  ['192.168.0.0', 16, 'private', 'Private network', false, 'RFC 1918'],
  ['198.18.0.0', 15, 'benchmarking', 'Network benchmarking', false, 'RFC 2544'],
  ['198.51.100.0', 24, 'documentation', 'Documentation (TEST-NET-2)', false, 'RFC 5737'],
  ['203.0.113.0', 24, 'documentation', 'Documentation (TEST-NET-3)', false, 'RFC 5737'],
  ['224.0.0.0', 4, 'multicast', 'Multicast', false, 'RFC 5771'],
  ['240.0.0.0', 4, 'reserved', 'Reserved for future use', false, 'RFC 1112'],
];

export function classifyIPv4(n: number): IpClass {
  if (n === 0xffffffff) return { scope: 'broadcast', description: 'Limited broadcast', isPublic: false, reference: 'RFC 919' };
  for (const [base, prefix, scope, description, isPublic, reference] of V4_RANGES) {
    const b = parseIPv4(base)!;
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    if (((n & mask) >>> 0) === ((b & mask) >>> 0)) return { scope, description, isPublic, reference };
  }
  return { scope: 'public', description: 'Globally routable unicast (as far as the address ranges show)', isPublic: true };
}

export function classifyIPv6(v: bigint): IpClass {
  if (v === 0n) return { scope: 'unspecified', description: 'Unspecified address (::)', isPublic: false, reference: 'RFC 4291' };
  if (v === 1n) return { scope: 'loopback', description: 'Loopback (::1)', isPublic: false, reference: 'RFC 4291' };
  const top = (bits: number) => v >> BigInt(128 - bits);
  if (top(96) === 0xffffn) {
    const inner = classifyIPv4(Number(v & 0xffffffffn));
    return { ...inner, scope: `ipv4-mapped/${inner.scope}`, description: `IPv4-mapped address; embedded IPv4 is ${inner.description.toLowerCase()}` };
  }
  if (top(96) === ((0x64n << 112n) | (0xff9bn << 96n)) >> 32n) {
    return { scope: 'nat64', description: 'NAT64 well-known prefix (64:ff9b::/96); embeds an IPv4 address', isPublic: true, reference: 'RFC 6052' };
  }
  if (top(10) === 0x3fan) return { scope: 'link-local', description: 'Link-local unicast (fe80::/10)', isPublic: false, reference: 'RFC 4291' };
  if (top(7) === 0x7en) return { scope: 'unique-local', description: 'Unique local address (fc00::/7), the IPv6 private range', isPublic: false, reference: 'RFC 4193' };
  if (top(8) === 0xffn) return { scope: 'multicast', description: 'Multicast (ff00::/8)', isPublic: false, reference: 'RFC 4291' };
  if (top(32) === 0x20010db8n) return { scope: 'documentation', description: 'Documentation (2001:db8::/32)', isPublic: false, reference: 'RFC 3849' };
  if (top(16) === 0x2002n) return { scope: '6to4', description: '6to4 transition address (2002::/16)', isPublic: true, reference: 'RFC 3056' };
  if (top(32) === 0x20010000n) return { scope: 'teredo', description: 'Teredo tunnelling (2001::/32)', isPublic: true, reference: 'RFC 4380' };
  if (top(3) === 0b001n) return { scope: 'global-unicast', description: 'Global unicast (2000::/3)', isPublic: true, reference: 'RFC 4291' };
  return { scope: 'reserved', description: 'Not in an allocated global unicast range', isPublic: false };
}

export function reverseDnsName(version: 4 | 6, value: number | bigint): string {
  if (version === 4) return formatIPv4(Number(value)).split('.').reverse().join('.') + '.in-addr.arpa';
  const nibbles = (value as bigint).toString(16).padStart(32, '0').split('').reverse().join('.');
  return nibbles + '.ip6.arpa';
}

export interface IpInspection {
  input: string;
  valid: boolean;
  version?: 4 | 6;
  canonical?: string;
  expanded?: string;
  decimal?: string;
  hex?: string;
  binary?: string;
  scope?: IpClass;
  reverseDns?: string;
  zone?: string;
  notes: string[];
  error?: string;
}

export function inspectIp(raw: string): IpInspection {
  const input = raw.trim();
  const notes: string[] = [];
  if (!input) return { input, valid: false, notes, error: 'Enter an IP address.' };

  const v4 = parseIPv4(input);
  if (v4 !== null) {
    return {
      input, valid: true, version: 4, canonical: formatIPv4(v4), expanded: formatIPv4(v4), decimal: String(v4),
      hex: '0x' + v4.toString(16).padStart(8, '0'), binary: v4.toString(2).padStart(32, '0').replace(/(.{8})(?=.)/g, '$1.'),
      scope: classifyIPv4(v4), reverseDns: reverseDnsName(4, v4), notes,
    };
  }
  const v6 = parseIPv6(input);
  if (v6) {
    const v = v6.value;
    if (v6.zone) notes.push(`Scope/zone identifier "%${v6.zone}" is link-local interface context and is not part of the address.`);
    if (v >> 32n === 0xffffn) notes.push(`IPv4-mapped IPv6 address; embedded IPv4 is ${formatIPv4(Number(v & 0xffffffffn))}.`);
    return {
      input, valid: true, version: 6, canonical: formatIPv6(v), expanded: expandIPv6(v), decimal: v.toString(),
      hex: '0x' + v.toString(16).padStart(32, '0'), scope: classifyIPv6(v), reverseDns: reverseDnsName(6, v), zone: v6.zone, notes,
    };
  }
  const legacy = parseInetAton(input);
  if (legacy !== null) {
    notes.push(`Not a standard dotted-quad, but legacy inet_aton parsers accept it as ${formatIPv4(legacy)}. Non-canonical forms (integer, hex, octal, short) are commonly used to evade URL and IP filters.`);
    return {
      input, valid: false, version: 4, canonical: formatIPv4(legacy), expanded: formatIPv4(legacy), decimal: String(legacy),
      hex: '0x' + legacy.toString(16).padStart(8, '0'), scope: classifyIPv4(legacy), reverseDns: reverseDnsName(4, legacy), notes,
      error: 'Invalid as a canonical IPv4 address (non-canonical legacy notation).',
    };
  }
  let error = 'Not a valid IPv4 or IPv6 address.';
  if (/^\d+\.\d+\.\d+\.\d+$/.test(input)) {
    error = /\b0\d/.test(input) ? 'Octet has a leading zero (ambiguous: some parsers read it as octal).' : 'An octet is greater than 255.';
  }
  return { input, valid: false, notes, error };
}

// ---------------------------------------------------------------------------
// CIDR

export interface Ipv4CidrResult {
  version: 4;
  input: string;
  address: string;
  prefix: number;
  cidr: string;
  netmask: string;
  wildcard: string;
  network: string;
  broadcast: string | null;
  firstHost: string | null;
  lastHost: string | null;
  totalAddresses: number;
  usableHosts: number;
  scope: IpClass;
  notes: string[];
}

export interface Ipv6CidrResult {
  version: 6;
  input: string;
  address: string;
  prefix: number;
  cidr: string;
  network: string;
  firstAddress: string;
  lastAddress: string;
  totalAddresses: string;
  scope: IpClass;
  notes: string[];
}

export type CidrResult = Ipv4CidrResult | Ipv6CidrResult;

function maskToPrefix(mask: string): number | null {
  const m = parseIPv4(mask);
  if (m === null) return null;
  const bin = m.toString(2).padStart(32, '0');
  if (!/^1*0*$/.test(bin)) return null;
  return bin.indexOf('0') === -1 ? 32 : bin.indexOf('0');
}

/** Parses "a.b.c.d/len", "a.b.c.d/255.255.255.0", "a.b.c.d" or an IPv6 equivalent. Throws Error with a readable message. */
export function calcCidr(input: string): CidrResult {
  const text = input.trim();
  if (!text) throw new Error('Enter an address or CIDR block.');
  const [addrPart, lenPart, ...rest] = text.split('/');
  if (rest.length) throw new Error('Too many "/" characters.');
  const notes: string[] = [];

  const v4 = parseIPv4(addrPart);
  if (v4 !== null) {
    let prefix = 32;
    if (lenPart !== undefined) {
      if (/^\d+$/.test(lenPart)) prefix = Number(lenPart);
      else {
        const p = maskToPrefix(lenPart);
        if (p === null) throw new Error(`"${lenPart}" is not a valid prefix length or contiguous netmask.`);
        prefix = p;
      }
    }
    if (prefix < 0 || prefix > 32) throw new Error('IPv4 prefix length must be between 0 and 32.');
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    const network = (v4 & mask) >>> 0;
    const bcast = (network | (~mask >>> 0)) >>> 0;
    const total = 2 ** (32 - prefix);
    if (network !== v4) notes.push(`Host bits are set: ${formatIPv4(v4)} is inside the block ${formatIPv4(network)}/${prefix}.`);
    let usable: number;
    let first: string | null;
    let last: string | null;
    let broadcast: string | null = formatIPv4(bcast);
    if (prefix === 32) {
      usable = 1; first = last = formatIPv4(network); broadcast = null;
      notes.push('/32 identifies a single host.');
    } else if (prefix === 31) {
      usable = 2; first = formatIPv4(network); last = formatIPv4(bcast); broadcast = null;
      notes.push('/31 point-to-point link: both addresses are usable (RFC 3021).');
    } else {
      usable = total - 2; first = formatIPv4(network + 1); last = formatIPv4(bcast - 1);
    }
    return {
      version: 4, input: text, address: formatIPv4(v4), prefix, cidr: `${formatIPv4(network)}/${prefix}`,
      netmask: formatIPv4(mask), wildcard: formatIPv4(~mask >>> 0), network: formatIPv4(network), broadcast,
      firstHost: first, lastHost: last, totalAddresses: total, usableHosts: usable, scope: classifyIPv4(network), notes,
    };
  }

  const v6 = parseIPv6(addrPart);
  if (v6) {
    let prefix = 128;
    if (lenPart !== undefined) {
      if (!/^\d+$/.test(lenPart)) throw new Error('IPv6 prefix length must be a number.');
      prefix = Number(lenPart);
    }
    if (prefix < 0 || prefix > 128) throw new Error('IPv6 prefix length must be between 0 and 128.');
    const hostBits = BigInt(128 - prefix);
    const hostMask = (1n << hostBits) - 1n;
    const network = v6.value & ~hostMask;
    const last = network | hostMask;
    if (network !== v6.value) notes.push(`Host bits are set: the address is inside ${formatIPv6(network)}/${prefix}.`);
    return {
      version: 6, input: text, address: formatIPv6(v6.value), prefix, cidr: `${formatIPv6(network)}/${prefix}`,
      network: formatIPv6(network), firstAddress: formatIPv6(network), lastAddress: formatIPv6(last),
      totalAddresses: (1n << hostBits).toString(), scope: classifyIPv6(network), notes,
    };
  }
  throw new Error(`"${addrPart}" is not a valid IPv4 or IPv6 address.`);
}

export function ipInCidr(ip: string, cidr: string): boolean {
  const c = calcCidr(cidr);
  if (c.version === 4) {
    const v = parseIPv4(ip.trim());
    if (v === null) return false;
    const mask = c.prefix === 0 ? 0 : (0xffffffff << (32 - c.prefix)) >>> 0;
    return ((v & mask) >>> 0) === parseIPv4(c.network)!;
  }
  const v = parseIPv6(ip.trim());
  if (!v) return false;
  const hostMask = (1n << BigInt(128 - c.prefix)) - 1n;
  return (v.value & ~hostMask) === parseIPv6(c.network)!.value;
}
