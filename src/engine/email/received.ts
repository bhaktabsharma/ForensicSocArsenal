/**
 * Received-header parsing and hop timing.
 *
 * Received headers are free text with many MTA dialects, so every field is best-effort and optional. The raw header
 * is always kept. IMPORTANT forensic caveat (surfaced in the UI): a sender can pre-insert fake Received headers;
 * only the hops added by servers YOU trust (the top of the chain) are reliable.
 */
import { classifyIPv4, classifyIPv6, formatIPv4, formatIPv6, parseIPv4, parseIPv6 } from '../net';
import { parseRfc2822Date, type HeaderField, type ParsedDate } from './text';

export interface ReceivedIp {
  ip: string;
  version: 4 | 6;
  scope: string;
  isPublic: boolean;
  /** Where in the header the address was found. */
  where: 'from' | 'by' | 'other';
}

export interface ReceivedHop {
  /** 0 = top-most header (added last, closest to the recipient). */
  index: number;
  raw: string;
  fromHost?: string;
  helo?: string;
  by?: string;
  protocol?: string;
  /** True when the header shows TLS (protocol ending in S/SA, or a TLS/cipher comment). null means it does not say, which is not evidence of no TLS. */
  tls: boolean | null;
  id?: string;
  forAddress?: string;
  ips: ReceivedIp[];
  dateText?: string;
  date?: ParsedDate;
  issues: string[];
}

function splitAtLastTopLevelSemicolon(s: string): [string, string | undefined] {
  let depth = 0;
  let last = -1;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '(') depth++;
    else if (c === ')' && depth > 0) depth--;
    else if (c === ';' && depth === 0) last = i;
  }
  return last < 0 ? [s, undefined] : [s.slice(0, last), s.slice(last + 1).trim()];
}

function ipFrom(token: string, where: ReceivedIp['where']): ReceivedIp | null {
  const t = token.replace(/^IPv6:/i, '').replace(/%.*$/, '');
  const v4 = parseIPv4(t);
  if (v4 !== null) {
    const c = classifyIPv4(v4);
    return { ip: formatIPv4(v4), version: 4, scope: c.scope, isPublic: c.isPublic, where };
  }
  const v6 = parseIPv6(t);
  if (v6) {
    const c = classifyIPv6(v6.value);
    return { ip: formatIPv6(v6.value), version: 6, scope: c.scope, isPublic: c.isPublic, where };
  }
  return null;
}

function addIp(list: ReceivedIp[], ip: ReceivedIp | null) {
  if (ip && !list.some((x) => x.ip === ip.ip && x.where === ip.where)) list.push(ip);
}

/** Candidate IP tokens in a chunk of text: bracketed, "IPv6:"-prefixed, or bare dotted quads / colon forms in parentheses. */
function ipTokens(chunk: string): string[] {
  const out: string[] = [];
  for (const m of chunk.matchAll(/\[(?:IPv6:)?([0-9a-fA-F:.%]+)\]/g)) out.push(m[1]);
  for (const m of chunk.matchAll(/\((?:[^()\s]*\s+)?((?:\d{1,3}\.){3}\d{1,3})\)/g)) out.push(m[1]);
  for (const m of chunk.matchAll(/(?<![\w.:-])((?:\d{1,3}\.){3}\d{1,3})(?![\w.])/g)) out.push(m[1]);
  return out;
}

export function parseReceived(value: string, index: number): ReceivedHop {
  const issues: string[] = [];
  const [body, dateText] = splitAtLastTopLevelSemicolon(value);
  const hop: ReceivedHop = { index, raw: value, tls: null, ips: [], issues };

  // from-clause: "from <host> [(<comment>)]" runs until "by"
  const fromM = /\bfrom\s+(\S+)\s*((?:\([^)]*\)\s*)*)/i.exec(body);
  const byIdx = body.search(/\bby\s+\S/i);
  if (fromM) {
    hop.fromHost = fromM[1].replace(/[;,]$/, '');
    const comments = fromM[2] ?? '';
    const helo = /\b(?:HELO|EHLO)\s+([^\s)]+)/i.exec(comments)?.[1];
    if (helo) hop.helo = helo;
    const fromChunk = body.slice(fromM.index, byIdx > fromM.index ? byIdx : undefined);
    for (const t of ipTokens(fromChunk)) addIp(hop.ips, ipFrom(t, 'from'));
    if (!hop.ips.some((i) => i.where === 'from')) {
      const bare = parseIPv4(hop.fromHost) !== null || parseIPv6(hop.fromHost.replace(/^\[|\]$/g, '').replace(/^IPv6:/i, '')) ? ipFrom(hop.fromHost.replace(/^\[|\]$/g, ''), 'from') : null;
      addIp(hop.ips, bare);
    }
  }
  const byM = /\bby\s+(\S+)/i.exec(body);
  if (byM) {
    hop.by = byM[1].replace(/[;,]$/, '');
    for (const t of ipTokens(body.slice(byM.index))) addIp(hop.ips, ipFrom(t, 'by'));
  }
  const withM = /\bwith\s+([A-Za-z0-9_.-]+)/i.exec(body);
  if (withM) {
    hop.protocol = withM[1];
    if (/^(?:E?SMTP|LMTP)(?:S|SA)$/i.test(withM[1])) hop.tls = true;
  }
  if (/\b(?:TLSv?1|TLS1_|TLS_|cipher=|version=TLS)/i.test(body)) hop.tls = true;
  const idM = /\bid\s+([^\s;]+)/i.exec(body);
  if (idM) hop.id = idM[1];
  const forM = /\bfor\s+<?([^\s<>;]+@[^\s<>;]+)>?/i.exec(body);
  if (forM) hop.forAddress = forM[1];

  if (dateText) {
    hop.dateText = dateText;
    hop.date = parseRfc2822Date(dateText);
    if (!hop.date.ok) issues.push(hop.date.reason);
  } else issues.push('No timestamp after the final ";".');
  if (!fromM && !byM) issues.push('Neither a "from" nor a "by" clause was recognised.');
  return hop;
}

export interface HopTiming {
  /** Index (in `chronological`) of the earlier hop. */
  from: number;
  to: number;
  deltaSeconds: number;
  flag: 'negative' | 'long' | null;
}

export interface ReceivedAnalysis {
  /** In header order: index 0 is the newest hop. */
  hops: ReceivedHop[];
  /** Oldest first. */
  chronological: ReceivedHop[];
  timings: HopTiming[];
  /** Seconds between the oldest and newest dated hop, or null when fewer than two hops carry a usable date. */
  totalSeconds: number | null;
}

export function analyzeReceived(fields: HeaderField[], longDelaySeconds = 3600): ReceivedAnalysis {
  const hops = fields.filter((f) => f.key === 'received').map((f, i) => parseReceived(f.value, i));
  const chronological = [...hops].reverse();
  const timings: HopTiming[] = [];
  let prev = -1;
  for (let i = 0; i < chronological.length; i++) {
    const d = chronological[i].date;
    if (!d?.ok) continue;
    const pd = prev >= 0 ? chronological[prev].date : undefined;
    if (prev >= 0 && pd?.ok) {
      const deltaSeconds = (d.ms - pd.ms) / 1000;
      timings.push({ from: prev, to: i, deltaSeconds, flag: deltaSeconds < 0 ? 'negative' : deltaSeconds > longDelaySeconds ? 'long' : null });
    }
    prev = i;
  }
  const dated = chronological.filter((h) => h.date?.ok).map((h) => (h.date as Extract<ParsedDate, { ok: true }>).ms);
  const totalSeconds = dated.length >= 2 ? (Math.max(...dated) - Math.min(...dated)) / 1000 : null;
  return { hops, chronological, timings, totalSeconds };
}

export function formatDuration(totalSeconds: number): string {
  const sign = totalSeconds < 0 ? '-' : '';
  let s = Math.round(Math.abs(totalSeconds));
  if (s < 60) return `${sign}${s} s`;
  const d = Math.floor(s / 86400);
  s -= d * 86400;
  const h = Math.floor(s / 3600);
  s -= h * 3600;
  const m = Math.floor(s / 60);
  s -= m * 60;
  return sign + [d ? `${d} d` : '', h ? `${h} h` : '', m ? `${m} min` : '', s ? `${s} s` : ''].filter(Boolean).join(' ');
}
