import { classifyIPv4, classifyIPv6, formatIPv4, formatIPv6, parseIPv4, parseIPv6, type IpClass } from '../net';

export interface IpInfo {
  /** Canonical text form. */
  ip: string;
  version: 4 | 6;
  scope: IpClass;
}

const cache = new Map<string, IpInfo | null>();

/** Classifies an address as written in a log. Null if it is not a valid IPv4/IPv6 address. Results are cached (logs repeat the same addresses). */
export function ipInfo(raw: string): IpInfo | null {
  const hit = cache.get(raw);
  if (hit !== undefined) return hit;
  let out: IpInfo | null = null;
  const v4 = parseIPv4(raw);
  if (v4 !== null) out = { ip: formatIPv4(v4), version: 4, scope: classifyIPv4(v4) };
  else {
    const v6 = parseIPv6(raw);
    if (v6) out = { ip: formatIPv6(v6.value), version: 6, scope: classifyIPv6(v6.value) };
  }
  if (cache.size > 100_000) cache.clear();
  cache.set(raw, out);
  return out;
}
