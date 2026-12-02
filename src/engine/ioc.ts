import { classifyIPv4, formatIPv6, parseIPv4, parseIPv6 } from './net';
import { KNOWN_EMPTY_HASHES } from './hashing';

export const IOC_TYPES = ['ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256', 'email', 'filepath', 'registry', 'mutex'] as const;
export type IocType = (typeof IOC_TYPES)[number];

export const IOC_LABEL: Record<IocType, string> = {
  ipv4: 'IPv4 address',
  ipv6: 'IPv6 address',
  domain: 'Domain',
  url: 'URL',
  md5: 'MD5',
  sha1: 'SHA-1',
  sha256: 'SHA-256',
  email: 'Email address',
  filepath: 'File path',
  registry: 'Registry path',
  mutex: 'Mutex name',
};

export type IocConfidence = 'high' | 'medium' | 'low';

export interface IocMatch {
  type: IocType;
  /** Value as first seen (display). */
  value: string;
  /** Normalised dedup key. */
  key: string;
  count: number;
  confidence: IocConfidence;
  notes: string[];
  firstOffset: number;
}

// Assigned country-code TLDs and widely used generic TLDs. Used only to reject
// look-alikes such as "kernel32.dll"; domains with other TLDs are not reported.
const TLDS = new Set(
  (
    'ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk fm fo fr ga gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw ' +
    'com net org edu gov mil int info biz name pro mobi asia tel travel jobs cat coop aero museum xxx post arpa onion ' +
    'xyz top club online site shop store tech app dev page cloud live life world today space website icu vip work link click fun host press blog art news email network digital center company solutions services group agency media zone support download stream win review bid trade date loan men party racing science webcam cricket faith accountant kim gdn rest bar monster cyou buzz cfd sbs quest lol ltd inc llc one ink wiki city guru ninja rocks social studio systems tools technology software security finance bank money capital exchange market trading crypto bitcoin zip mov'
  ).split(/\s+/),
);

/** TLDs that are also very common file extensions or code suffixes. Two-label matches are reported with low confidence. */
const AMBIGUOUS_TLDS = new Set(['py', 'md', 'sh', 'pl', 'rs', 'so', 'zip', 'mov', 'ps', 'pm', 'app']);

const SCHEMES = 'https?|ftps?|sftp|ssh|tcp|udp|wss?|file|smb';

const RE = {
  url: new RegExp(`\\b(?:${SCHEMES})://[^\\s<>"'\`\\\\^{}|]+`, 'gi'),
  ipv4: /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)/g,
  // A trailing "." is allowed (end of sentence) as long as no word character follows it.
  ipv6: /(?<![\w:.])(?:[0-9a-fA-F]{0,4}:){2,7}(?:[0-9a-fA-F]{1,4}|(?:\d{1,3}\.){3}\d{1,3})?(?![\w:]|\.\w)/g,
  // "@" is allowed before (the domain part of an email is reported as a domain too) but not after
  // (so "jo.in@example.com" does not yield the local-part fragment "jo.in").
  domain: /(?<![\w.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,24}|xn--[A-Za-z0-9-]{2,59})(?![\w@-])/g,
  email: /(?<![\w.%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,24}|xn--[A-Za-z0-9-]{2,59})(?![\w-])/g,
  md5: /(?<![A-Za-z0-9])[a-fA-F0-9]{32}(?![A-Za-z0-9])/g,
  sha1: /(?<![A-Za-z0-9])[a-fA-F0-9]{40}(?![A-Za-z0-9])/g,
  sha256: /(?<![A-Za-z0-9])[a-fA-F0-9]{64}(?![A-Za-z0-9])/g,
  winpath: /(?<![\w])[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n\t]{1,64}\\)*[^\\/:*?"<>|\s\r\n\t]*/g,
  unc: /(?<![\w\\])\\\\[A-Za-z0-9_.-]{1,63}\\[A-Za-z0-9_.$-]{1,80}(?:\\[^\\/:*?"<>|\s\r\n\t]+)*/g,
  unixpath: /(?<![\w/.:-])\/(?:usr|etc|var|tmp|home|bin|sbin|opt|root|dev|proc|sys|mnt|lib|lib64|srv|boot|run|media)(?:\/[\w.@%+~=,-]+)+/g,
  registry: /\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG|HKLM|HKCU|HKCR|HKU|HKCC)\\[^\r\n"'<>|]+/gi,
  mutex: /\b(?:Global|Local)\\[A-Za-z0-9_.{}-]{4,}/g,
};

/** Defanging replacements, applied in order. */
export function refang(text: string): string {
  return text
    .replace(/\bh[xX]{2}p(s?)\b/g, 'http$1')
    .replace(/\bf[xX]p(s?)\b/g, 'ftp$1')
    .replace(/\[\s*:\s*\/\/\s*\]|\(\s*:\s*\/\/\s*\)/g, '://')
    .replace(/\[\s*:\s*\]|\(\s*:\s*\)/g, ':')
    .replace(/\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\}/gi, '.')
    .replace(/\[\s*@\s*\]|\(\s*@\s*\)|\[\s*at\s*\]|\(\s*at\s*\)/gi, '@')
    .replace(/\[\s*\/\s*\]/g, '/');
}

interface Span {
  type: IocType;
  start: number;
  end: number;
  raw: string;
}

function trimTrailing(raw: string): string {
  let s = raw;
  for (;;) {
    const last = s[s.length - 1];
    if (!last) break;
    if (/[.,;:!?'"]/.test(last)) s = s.slice(0, -1);
    else if (last === ')' && (s.match(/\(/g)?.length ?? 0) < (s.match(/\)/g)?.length ?? 0)) s = s.slice(0, -1);
    else if (last === ']' && (s.match(/\[/g)?.length ?? 0) < (s.match(/\]/g)?.length ?? 0)) s = s.slice(0, -1);
    else break;
  }
  return s;
}

function* scanAll(text: string, re: RegExp): Generator<{ start: number; raw: string }> {
  re.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    if (m[0].length === 0) {
      re.lastIndex++;
      continue;
    }
    yield { start: m.index, raw: m[0] };
  }
}

/** Finds every candidate span. Validation and confidence are applied afterwards. */
function findSpans(text: string, types: Set<IocType>): Span[] {
  const spans: Span[] = [];
  const push = (type: IocType, start: number, raw: string) => spans.push({ type, start, end: start + raw.length, raw });
  if (types.has('url')) for (const { start, raw } of scanAll(text, RE.url)) push('url', start, trimTrailing(raw));
  if (types.has('email')) for (const { start, raw } of scanAll(text, RE.email)) push('email', start, raw);
  if (types.has('ipv4')) for (const { start, raw } of scanAll(text, RE.ipv4)) push('ipv4', start, raw);
  if (types.has('ipv6')) for (const { start, raw } of scanAll(text, RE.ipv6)) push('ipv6', start, raw);
  if (types.has('domain')) for (const { start, raw } of scanAll(text, RE.domain)) push('domain', start, raw);
  if (types.has('sha256')) for (const { start, raw } of scanAll(text, RE.sha256)) push('sha256', start, raw);
  if (types.has('sha1')) for (const { start, raw } of scanAll(text, RE.sha1)) push('sha1', start, raw);
  if (types.has('md5')) for (const { start, raw } of scanAll(text, RE.md5)) push('md5', start, raw);
  if (types.has('filepath')) {
    for (const { start, raw } of scanAll(text, RE.winpath)) push('filepath', start, raw.replace(/[\s.,;:'")\]]+$/, ''));
    for (const { start, raw } of scanAll(text, RE.unc)) push('filepath', start, raw.replace(/[\s.,;:'")\]]+$/, ''));
    for (const { start, raw } of scanAll(text, RE.unixpath)) push('filepath', start, raw.replace(/[.,;:'")\]]+$/, ''));
  }
  if (types.has('registry')) for (const { start, raw } of scanAll(text, RE.registry)) push('registry', start, raw.replace(/[\s.,;:'")\]]+$/, ''));
  if (types.has('mutex')) for (const { start, raw } of scanAll(text, RE.mutex)) push('mutex', start, raw);
  return spans.filter((s) => s.raw.length > 0);
}

interface Validated {
  key: string;
  value: string;
  confidence: IocConfidence;
  notes: string[];
}

function validate(span: Span): Validated | null {
  const { type, raw } = span;
  switch (type) {
    case 'ipv4': {
      const n = parseIPv4(raw);
      if (n === null) return null;
      const notes: string[] = [];
      let confidence: IocConfidence = 'high';
      const octets = raw.split('.').map(Number);
      if (octets.every((o) => o <= 9) || (octets[1] === 0 && octets[2] === 0 && octets[3] === 0)) {
        confidence = 'low';
        notes.push('Looks like a version number (e.g. an assembly or file version), not a network address.');
      }
      const cls = classifyIPv4(n);
      if (!cls.isPublic) {
        notes.push(`${cls.description}.`);
        if (confidence === 'high') confidence = 'medium';
      }
      return { key: raw, value: raw, confidence, notes };
    }
    case 'ipv6': {
      if (raw === '::' || raw.length < 3) return null;
      const p = parseIPv6(raw);
      if (!p) return null;
      return { key: formatIPv6(p.value), value: raw, confidence: 'high', notes: [] };
    }
    case 'domain': {
      const labels = raw.split('.');
      const tld = labels[labels.length - 1].toLowerCase();
      if (!tld.startsWith('xn--') && !TLDS.has(tld)) return null;
      // Skip dotted version strings and IPs that slipped through ("1.2.3.com" is not a plausible host).
      if (labels.every((l) => /^\d+$/.test(l.replace(/-/g, '0')))) return null;
      const notes: string[] = [];
      let confidence: IocConfidence = 'high';
      if (labels.length === 2 && AMBIGUOUS_TLDS.has(tld)) {
        confidence = 'low';
        notes.push(`".${tld}" is also a common file extension or code suffix.`);
      }
      if (raw !== raw.toLowerCase() && raw !== raw.toUpperCase()) {
        confidence = 'low';
        notes.push('Mixed case, which is typical of code identifiers (for example System.IO); real hostnames are usually lower-case.');
      }
      return { key: raw.toLowerCase(), value: raw, confidence, notes };
    }
    case 'email': {
      const at = raw.lastIndexOf('@');
      const dom = raw.slice(at + 1);
      const tld = dom.split('.').pop()!.toLowerCase();
      // The "@" is a strong signal, so an unlisted TLD lowers confidence instead of dropping the match
      // (the built-in TLD list is a subset of all registered TLDs).
      if (!tld.startsWith('xn--') && !TLDS.has(tld)) {
        return { key: raw.toLowerCase(), value: raw, confidence: 'medium', notes: [`".${tld}" is not in the built-in TLD list; verify it is a real or internal domain.`] };
      }
      return { key: raw.toLowerCase(), value: raw, confidence: 'high', notes: [] };
    }
    case 'url': {
      const m = /^([a-z]+):\/\/([^/?#\s]+)/i.exec(raw);
      if (!m || m[2].length < 1) return null;
      const host = m[2].replace(/^.*@/, '').replace(/:\d+$/, '');
      if (host.length < 1) return null;
      return { key: raw, value: raw, confidence: 'high', notes: [] };
    }
    case 'md5':
    case 'sha1':
    case 'sha256': {
      const lower = raw.toLowerCase();
      if (/^(.)\1+$/.test(lower)) return null; // 000…0, fff…f
      const notes: string[] = [];
      let confidence: IocConfidence = 'high';
      if (KNOWN_EMPTY_HASHES[lower]) {
        confidence = 'low';
        notes.push(`${KNOWN_EMPTY_HASHES[lower]}; not specific to any sample.`);
      } else if (type === 'md5') {
        confidence = 'medium';
        notes.push('32 hex characters may also be an NTLM hash or a GUID without dashes.');
      }
      return { key: lower, value: raw, confidence, notes };
    }
    case 'filepath':
    case 'registry': {
      if (raw.length < 5) return null;
      return { key: raw.toLowerCase(), value: raw, confidence: 'high', notes: [] };
    }
    case 'mutex':
      return { key: raw.toLowerCase(), value: raw, confidence: 'low', notes: ['Matches the Global\\/Local\\ naming convention only; verify it is really a mutex.'] };
  }
}

export interface ExtractOptions {
  types?: readonly IocType[];
  /** Convert defanged text (hxxp, [.]) before scanning. Offsets then refer to the refanged text. */
  refang?: boolean;
  includeLowConfidence?: boolean;
  maxResults?: number;
}

const RANK: Record<IocConfidence, number> = { high: 3, medium: 2, low: 1 };

export function extractIocs(input: string, opts: ExtractOptions = {}): IocMatch[] {
  const text = opts.refang ? refang(input) : input;
  const types = new Set<IocType>(opts.types ?? IOC_TYPES);
  const spans = findSpans(text, types);
  const map = new Map<string, IocMatch>();
  for (const span of spans) {
    const v = validate(span);
    if (!v) continue;
    const id = `${span.type}\u0000${v.key}`;
    const existing = map.get(id);
    if (existing) {
      existing.count++;
      continue;
    }
    map.set(id, { type: span.type, value: v.value, key: v.key, count: 1, confidence: v.confidence, notes: v.notes, firstOffset: span.start });
  }
  let out = [...map.values()];
  if (!opts.includeLowConfidence) out = out.filter((m) => m.confidence !== 'low');
  out.sort((a, b) => IOC_TYPES.indexOf(a.type) - IOC_TYPES.indexOf(b.type) || RANK[b.confidence] - RANK[a.confidence] || a.firstOffset - b.firstOffset);
  return opts.maxResults ? out.slice(0, opts.maxResults) : out;
}

// ---------------------------------------------------------------------------
// Defang

function defangHost(host: string): string {
  return host.includes(':') && !/\.\d+$/.test(host) ? host : host.replace(/\./g, '[.]');
}

export function defangValue(value: string, type: IocType): string {
  switch (type) {
    case 'url': {
      const m = /^([a-z]+):\/\/([^/?#]*)(.*)$/is.exec(value);
      if (!m) return value;
      const scheme = m[1].replace(/^http/i, 'hxxp').replace(/^ftp/i, 'fxp');
      const hostPort = m[2];
      const at = hostPort.lastIndexOf('@');
      const userinfo = at >= 0 ? hostPort.slice(0, at + 1) : '';
      const hp = at >= 0 ? hostPort.slice(at + 1) : hostPort;
      const portMatch = /^(.*?)(:\d+)?$/.exec(hp)!;
      const host = portMatch[1].startsWith('[') ? portMatch[1] : defangHost(portMatch[1]);
      return `${scheme}://${userinfo}${host}${portMatch[2] ?? ''}${m[3]}`;
    }
    case 'email': {
      const at = value.lastIndexOf('@');
      return `${value.slice(0, at)}[@]${value.slice(at + 1).replace(/\./g, '[.]')}`;
    }
    case 'domain':
    case 'ipv4':
      return value.replace(/\./g, '[.]');
    case 'ipv6':
      return value.replace(/:/g, '[:]');
    default:
      return value;
  }
}

const DEFANG_TYPES: IocType[] = ['url', 'email', 'ipv4', 'ipv6', 'domain'];

/** Defangs URLs, emails, IPs and domains inside free text, leaving everything else untouched. */
export function defangText(input: string): string {
  const spans = findSpans(input, new Set(DEFANG_TYPES))
    .map((s) => ({ s, v: validate(s) }))
    .filter((x) => x.v)
    .map((x) => x.s)
    .sort((a, b) => a.start - b.start || b.end - b.start - (a.end - a.start));
  let out = '';
  let pos = 0;
  for (const s of spans) {
    if (s.start < pos) continue; // covered by a longer span (e.g. domain inside URL)
    out += input.slice(pos, s.start) + defangValue(s.raw, s.type);
    pos = s.end;
  }
  return out + input.slice(pos);
}

export function refangText(input: string): string {
  return refang(input);
}
