/**
 * Static URL analysis for phishing triage. Nothing is fetched: redirects are NOT followed, only destinations that are
 * written inside the URL (query parameters, known security-gateway wrappers, Base64 values) are unwrapped.
 * Findings are heuristics, not verdicts.
 */
import { inspectFilename } from '../filetype';
import { refang } from '../ioc';
import { classifyIPv4, formatIPv4, parseInetAton, parseIPv4 } from '../net';
import { analyzeDomain, maxSeverityOf, splitHost, type Severity } from './domain';

export interface UrlFinding {
  severity: Severity;
  code: string;
  message: string;
}

export interface UnwrapInfo {
  /** What kind of wrapper or parameter the destination came from. */
  via: string;
  url: string;
  /** The wrapper's own host is a legitimate service (security gateway or big-site redirector), so it is not an indicator. */
  benignHost?: boolean;
}

export interface UrlAnalysis {
  input: string;
  ok: boolean;
  error?: string;
  /** Input after converting defanged text (hxxp, [.]). */
  refanged: string;
  scheme: string;
  host: string;
  hostKind: 'domain' | 'ipv4' | 'ipv6' | 'ip-obfuscated' | 'none';
  port: string;
  path: string;
  query: string;
  fragment: string;
  /** Normalised form from the WHATWG URL parser (what a browser would request). */
  normalized: string;
  params: { name: string; value: string }[];
  /** Destination embedded in this URL, if any. */
  embedded?: UnwrapInfo;
  /** Analysis of the embedded destination (recursive, depth-limited). */
  nested?: UrlAnalysis;
  findings: UrlFinding[];
  maxSeverity: Severity | 'none';
}

export const SHORTENERS = new Set(['bit.ly', 't.co', 'tinyurl.com', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'shorturl.at', 't.ly', 'lnkd.in', 'rb.gy', 'tiny.cc', 'bl.ink', 's.id', 'v.gd', 'soo.gd', 'lnk.to', 'urlz.fr', 'x.co', 'adf.ly', 'bit.do', 'mcaf.ee', 'amzn.to', 'fb.me', 'youtu.be']);

const REDIRECT_PARAMS = new Set(['url', 'u', 'redirect', 'redirect_uri', 'redirect_url', 'redirecturl', 'return', 'returnurl', 'return_to', 'returnto', 'next', 'continue', 'dest', 'destination', 'goto', 'target', 'link', 'to', 'out', 'r', 'ru', 'rurl', 'forward', 'q', 'a', 'uri', 'redir', 'back']);
const SCHEMELESS_OK = new Set(['javascript', 'data', 'mailto', 'tel', 'vbscript', 'blob', 'about', 'file', 'sms']);
const MAX_DEPTH = 5;

/** One round of percent-decoding; returns the input unchanged if it is malformed. A literal "+" stays a plus. */
const safeDecode = (s: string): string => {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
};

function tryBase64Url(value: string): string | null {
  const v = value.trim();
  if (!/^aHR0c/.test(v)) return null; // "http" in Base64
  try {
    const bin = atob(v.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(v.length / 4) * 4, '='));
    return /^https?:\/\//i.test(bin) ? bin : null;
  } catch {
    return null;
  }
}

/** Finds a destination URL written inside `u`. Returns null when none is found. */
export function findEmbeddedUrl(u: URL): UnwrapInfo | null {
  const host = u.hostname.toLowerCase();
  const get = (n: string) => u.searchParams.get(n);

  if (host.endsWith('safelinks.protection.outlook.com') && get('url')) return { via: 'Microsoft Defender Safe Links', url: get('url')!, benignHost: true };
  if (host === 'urldefense.proofpoint.com' && /^\/v2\/url/.test(u.pathname) && get('u')) {
    return { via: 'Proofpoint URL Defense v2', url: safeDecode(get('u')!.replace(/-/g, '%').replace(/_/g, '/')), benignHost: true };
  }
  if (host === 'urldefense.com' && u.pathname.startsWith('/v3/__')) {
    const m = /\/v3\/__(.+?)__;/.exec(u.pathname + u.search);
    if (m) return { via: 'Proofpoint URL Defense v3 (a "*" marks a character the encoder replaced; the real value is not recoverable offline)', url: m[1], benignHost: true };
  }
  if (/(^|\.)google\.[a-z.]+$/.test(host) && u.pathname === '/url') {
    const t = get('q') ?? get('url');
    if (t) return { via: 'Google redirector', url: t, benignHost: true };
  }
  if (host === 'linkprotect.cudasvc.com' && get('a')) return { via: 'Barracuda Link Protect', url: get('a')!, benignHost: true };
  if (host === 'l.facebook.com' && u.pathname === '/l.php' && get('u')) return { via: 'Facebook link shim', url: get('u')!, benignHost: true };

  for (const [name, value] of u.searchParams) {
    if (!REDIRECT_PARAMS.has(name.toLowerCase())) continue;
    // URLSearchParams has already percent-decoded once; decode again only for a double-encoded "https%3A..." value.
    const decoded = /^https?%3a/i.test(value) ? safeDecode(value) : value;
    if (/^(?:https?:)?\/\/\S+/i.test(decoded)) return { via: `parameter "${name}"`, url: decoded };
    const b = tryBase64Url(value);
    if (b) return { via: `Base64 in parameter "${name}"`, url: b };
  }
  return null;
}

function emptyAnalysis(input: string, error: string): UrlAnalysis {
  return { input, ok: false, error, refanged: input, scheme: '', host: '', hostKind: 'none', port: '', path: '', query: '', fragment: '', normalized: '', params: [], findings: [], maxSeverity: 'none' };
}

const DEFAULT_PORTS: Record<string, string> = { 'http:': '80', 'https:': '443', 'ftp:': '21' };

export function analyzeUrl(input: string, depth = 0): UrlAnalysis {
  const findings: UrlFinding[] = [];
  const add = (severity: Severity, code: string, message: string) => findings.push({ severity, code, message });
  const trimmed = input.trim();
  if (!trimmed) return emptyAnalysis(input, 'Empty input.');
  if (/\s/.test(trimmed)) return emptyAnalysis(input, 'Contains whitespace; analyse one URL per line.');

  const refanged = refang(trimmed);
  if (refanged !== trimmed) add('info', 'defanged', 'The input was defanged (for example hxxp or [.]); it was converted back before analysis.');

  let text = refanged;
  const sm = /^([a-z][a-z0-9+.-]*):/i.exec(text);
  const hasScheme = !!sm && (text.slice(sm[0].length).startsWith('//') || SCHEMELESS_OK.has(sm[1].toLowerCase()));
  if (!hasScheme) {
    text = (text.startsWith('//') ? 'http:' : 'http://') + text.replace(/^\/\//, '');
    add('info', 'no-scheme', 'No scheme was given; http:// was assumed.');
  }

  let u: URL;
  try {
    u = new URL(text);
  } catch {
    return { ...emptyAnalysis(input, 'Not a valid URL (the browser URL parser rejected it).'), refanged, findings };
  }
  const scheme = u.protocol;

  if (['javascript:', 'data:', 'vbscript:'].includes(scheme)) add('high', 'script-scheme', `The "${scheme}" scheme runs or embeds content instead of linking to a site.`);
  else if (scheme === 'file:') add('medium', 'file-scheme', 'A file: link points at a local file or network share (SMB), which can leak NTLM credentials when opened on Windows.');
  else if (scheme === 'http:') add('low', 'http', 'Not encrypted (http). Credentials or data entered on the page can be read in transit.');
  else if (scheme === 'ftp:') add('low', 'ftp', 'FTP is unencrypted.');

  // Host: inspect the raw authority first, because the URL parser silently normalises obfuscated forms.
  const rawAuth = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i.exec(text)?.[1] ?? '';
  const at = rawAuth.lastIndexOf('@');
  const rawUserinfo = at >= 0 ? rawAuth.slice(0, at) : '';
  const rawHostPort = at >= 0 ? rawAuth.slice(at + 1) : rawAuth;
  const rawHost = rawHostPort.startsWith('[') ? rawHostPort.slice(0, rawHostPort.indexOf(']') + 1) : rawHostPort.replace(/:\d*$/, '');
  const host = u.hostname.toLowerCase();
  let hostKind: UrlAnalysis['hostKind'] = 'none';

  if (rawUserinfo) {
    const looksLikeSite = /[.:]/.test(rawUserinfo) && /[a-z]/i.test(rawUserinfo);
    add(looksLikeSite ? 'high' : 'medium', 'userinfo', looksLikeSite
      ? `Everything before the "@" ("${rawUserinfo}") is a username, not the destination. The browser goes to ${host || rawHostPort}. This is a common way to make a link look like it points to a trusted site.`
      : `The URL contains credentials ("${rawUserinfo}@"), which is unusual in a link sent by email.`);
  }

  if (host) {
    if (host.startsWith('[')) {
      hostKind = 'ipv6';
      add('high', 'ip-host', `The link uses an IPv6 address (${host}) instead of a domain name.`);
    } else if (parseIPv4(host) !== null || parseInetAton(host) !== null || /^\d+$/.test(rawHost) || /^0x[0-9a-f]+$/i.test(rawHost)) {
      const n = parseIPv4(host) ?? parseInetAton(host);
      const resolved = n !== null ? formatIPv4(n) : host;
      const obfuscated = rawHost !== resolved && rawHost.length > 0;
      hostKind = obfuscated ? 'ip-obfuscated' : 'ipv4';
      const scope = n !== null ? classifyIPv4(n) : null;
      add('high', 'ip-host', obfuscated
        ? `The host "${rawHost}" is an obfuscated way of writing the IP address ${resolved} (integer, hex, octal or shortened forms are used to dodge filters).`
        : `The link uses a raw IP address (${resolved}) instead of a domain name.`);
      if (scope && !scope.isPublic) add('medium', 'private-ip', `${resolved} is a non-public address (${scope.description}); a link to it from an external email is either internal or an attempt to reach inside the recipient's network.`);
    } else {
      hostKind = 'domain';
      const d = analyzeDomain(host);
      if (!d.valid) add('medium', 'bad-host', `The host "${host}" is not a normal domain name: ${d.error}`);
      for (const f of d.findings) findings.push({ severity: f.severity, code: `domain:${f.code}`, message: f.message });
      const reg = splitHost(host).registrable;
      if (SHORTENERS.has(reg)) add('low', 'shortener', `${reg} is a link shortener: the real destination is hidden and cannot be resolved here without making a request.`);
    }
  } else if (!['javascript:', 'data:', 'vbscript:', 'mailto:', 'tel:'].includes(scheme)) add('medium', 'no-host', 'The URL has no host.');

  const defPort = DEFAULT_PORTS[scheme];
  if (u.port && defPort && u.port !== defPort) add('low', 'port', `Non-standard port ${u.port}.`);

  const lastSeg = safeDecode(u.pathname.split('/').filter(Boolean).pop() ?? '');
  if (lastSeg.includes('.')) {
    for (const f of inspectFilename(lastSeg)) {
      if (f.severity === 'info') continue;
      add(f.severity === 'critical' || f.severity === 'high' ? 'high' : f.severity === 'medium' ? 'medium' : 'low', `file:${f.rule}`, `The link ends in "${lastSeg}": ${f.detail}`);
    }
  }
  const pctCount = (u.pathname + u.search).match(/%[0-9a-f]{2}/gi)?.length ?? 0;
  if (pctCount >= 10 && pctCount / Math.max(1, (u.pathname + u.search).length) > 0.2) add('low', 'heavy-encoding', 'A large share of the path/query is percent-encoded, which can hide content from simple filters.');
  if (trimmed.length > 300) add('info', 'long-url', `${trimmed.length} characters long.`);

  const params = [...u.searchParams].map(([name, value]) => ({ name, value }));
  const embedded = findEmbeddedUrl(u) ?? undefined;
  let nested: UrlAnalysis | undefined;
  if (embedded) {
    add('info', 'wrapped', `This URL wraps another destination (${embedded.via}). The destination is analysed separately below.`);
    if (depth < MAX_DEPTH) nested = analyzeUrl(embedded.url, depth + 1);
    else add('low', 'depth', `Stopped unwrapping after ${MAX_DEPTH} nested URLs.`);
    if (nested && nested.maxSeverity !== 'none' && ['high', 'medium'].includes(nested.maxSeverity)) add(nested.maxSeverity as Severity, 'wrapped-risk', 'The wrapped destination has findings of its own (see below); the wrapper does not make it safer.');
  } else if (params.some((p) => REDIRECT_PARAMS.has(p.name.toLowerCase()) && /^https?%3a|^https?:\/\//i.test(p.value))) {
    add('info', 'redirect-param', 'A parameter holds a URL; this may be an open redirect.');
  }

  return {
    input, ok: true, refanged, scheme, host, hostKind, port: u.port, path: u.pathname, query: u.search, fragment: u.hash, normalized: u.href, params,
    embedded, nested, findings, maxSeverity: maxSeverityOf(findings),
  };
}

/** The innermost destination written inside the URL, and every hop on the way there. */
export function unwrapChain(a: UrlAnalysis): { via: string; url: string }[] {
  const chain: { via: string; url: string }[] = [];
  for (let cur: UrlAnalysis | undefined = a; cur?.embedded; cur = cur.nested) chain.push(cur.embedded);
  return chain;
}

export function finalDestination(a: UrlAnalysis): UrlAnalysis {
  let cur = a;
  while (cur.nested) cur = cur.nested;
  return cur;
}
