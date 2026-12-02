/**
 * Domain analysis for phishing triage: punycode (RFC 3492), script mixing, homoglyph "skeletons", brand look-alikes
 * and structural heuristics.
 *
 * Everything here is HEURISTIC. The brand list, confusable table, suffix list and TLD list are small, hand-picked and
 * deliberately incomplete (no Public Suffix List and no full Unicode confusables data are bundled). A clean result
 * means "nothing matched", never "safe".
 */

// ---------------------------------------------------------------------------
// Punycode (RFC 3492)

const BASE = 36;
const TMIN = 1;
const TMAX = 26;
const SKEW = 38;
const DAMP = 700;
const INITIAL_BIAS = 72;
const INITIAL_N = 128;

function adapt(delta: number, numPoints: number, first: boolean): number {
  delta = first ? Math.floor(delta / DAMP) : delta >> 1;
  delta += Math.floor(delta / numPoints);
  let k = 0;
  while (delta > ((BASE - TMIN) * TMAX) >> 1) {
    delta = Math.floor(delta / (BASE - TMIN));
    k += BASE;
  }
  return k + Math.floor(((BASE - TMIN + 1) * delta) / (delta + SKEW));
}

const digitToChar = (d: number) => String.fromCharCode(d < 26 ? d + 97 : d + 22);
function charToDigit(c: number): number {
  if (c >= 48 && c <= 57) return c - 22; // 0-9 -> 26-35
  if (c >= 65 && c <= 90) return c - 65;
  if (c >= 97 && c <= 122) return c - 97;
  return -1;
}

/** Decodes the part of a label after "xn--". Throws on malformed input. */
export function punycodeDecode(input: string): string {
  const out: number[] = [];
  let basic = input.lastIndexOf('-');
  if (basic < 0) basic = 0;
  for (let j = 0; j < basic; j++) {
    const c = input.charCodeAt(j);
    if (c >= 0x80) throw new Error('non-ASCII character in the basic part');
    out.push(c);
  }
  let n = INITIAL_N;
  let i = 0;
  let bias = INITIAL_BIAS;
  for (let idx = basic > 0 ? basic + 1 : 0; idx < input.length; ) {
    const oldi = i;
    for (let w = 1, k = BASE; ; k += BASE) {
      if (idx >= input.length) throw new Error('truncated input');
      const digit = charToDigit(input.charCodeAt(idx++));
      if (digit < 0) throw new Error('invalid digit');
      i += digit * w;
      const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
      if (digit < t) break;
      w *= BASE - t;
      if (w > 2 ** 40) throw new Error('overflow');
    }
    const len = out.length + 1;
    bias = adapt(i - oldi, len, oldi === 0);
    n += Math.floor(i / len);
    i %= len;
    if (n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff)) throw new Error('code point out of range');
    out.splice(i++, 0, n);
  }
  return String.fromCodePoint(...out);
}

/** Encodes a Unicode label (without the "xn--" prefix). */
export function punycodeEncode(input: string): string {
  const cps = Array.from(input, (c) => c.codePointAt(0)!);
  let out = cps.filter((c) => c < 0x80).map((c) => String.fromCharCode(c)).join('');
  const basicLen = out.length;
  let handled = basicLen;
  if (basicLen > 0) out += '-';
  let n = INITIAL_N;
  let delta = 0;
  let bias = INITIAL_BIAS;
  while (handled < cps.length) {
    const m = Math.min(...cps.filter((c) => c >= n));
    delta += (m - n) * (handled + 1);
    n = m;
    for (const c of cps) {
      if (c < n) delta++;
      if (c === n) {
        let q = delta;
        for (let k = BASE; ; k += BASE) {
          const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
          if (q < t) break;
          out += digitToChar(t + ((q - t) % (BASE - t)));
          q = Math.floor((q - t) / (BASE - t));
        }
        out += digitToChar(q);
        bias = adapt(delta, handled + 1, handled === basicLen);
        delta = 0;
        handled++;
      }
    }
    delta++;
    n++;
  }
  return out;
}

export interface UnicodeDomain {
  ascii: string;
  unicode: string;
  /** Labels whose "xn--" payload could not be decoded. */
  badLabels: string[];
}

/** Converts between ASCII (punycode) and Unicode forms label by label. No IDNA mapping/validation is applied beyond NFC. */
export function convertDomain(domain: string): UnicodeDomain {
  const labels = domain.normalize('NFC').split('.');
  const ascii: string[] = [];
  const uni: string[] = [];
  const badLabels: string[] = [];
  for (const l of labels) {
    if (/^xn--/i.test(l)) {
      try {
        uni.push(punycodeDecode(l.slice(4).toLowerCase()));
      } catch {
        badLabels.push(l);
        uni.push(l);
      }
      ascii.push(l.toLowerCase());
    } else if (/[^\x00-\x7f]/.test(l)) {
      ascii.push('xn--' + punycodeEncode(l));
      uni.push(l);
    } else {
      ascii.push(l);
      uni.push(l);
    }
  }
  return { ascii: ascii.join('.'), unicode: uni.join('.'), badLabels };
}

// ---------------------------------------------------------------------------
// Scripts and look-alikes

const SCRIPTS = ['Latin', 'Cyrillic', 'Greek', 'Armenian', 'Hebrew', 'Arabic', 'Han', 'Hiragana', 'Katakana', 'Hangul', 'Devanagari', 'Thai'] as const;
const SCRIPT_RE = SCRIPTS.map((s) => [s, new RegExp(`\\p{Script=${s}}`, 'u')] as const);

export function scriptsOf(text: string): string[] {
  const found = new Set<string>();
  for (const ch of text) {
    if (!/\p{L}|\p{M}/u.test(ch)) continue; // digits, hyphen, etc. are script-neutral
    const hit = SCRIPT_RE.find(([, re]) => re.test(ch));
    found.add(hit ? hit[0] : 'Other');
  }
  return [...found];
}

/** Non-Latin letters that are visually near-identical to a Latin letter in common fonts. Deliberately conservative. */
const LOOKALIKE: Record<string, string> = {
  а: 'a', с: 'c', е: 'e', о: 'o', р: 'p', х: 'x', у: 'y', і: 'i', ј: 'j', ѕ: 's', ԁ: 'd', һ: 'h', ԛ: 'q', ԝ: 'w', ӏ: 'l', ǃ: '!',
  ο: 'o', ν: 'v', ρ: 'p', α: 'a', ι: 'i', κ: 'k', ɡ: 'g', ı: 'i', ɑ: 'a', ⅼ: 'l', ｏ: 'o',
};

/** Folds look-alike characters and common digit/letter swaps to a plain ASCII "skeleton" for comparison with brand names. */
export interface CharInfo {
  char: string;
  /** "U+0430" form. */
  codepoint: string;
  /** Script of a letter, otherwise "Digit" or "Symbol". */
  script: string;
  /** The ASCII letter a person is likely to read it as, when the table or NFKC knows one. */
  lookalike: string | null;
  /** Not ASCII, so it would be sent as punycode. */
  nonAscii: boolean;
}

/** One row per code point, for showing exactly which characters a domain is made of. */
export function describeChars(text: string): CharInfo[] {
  return Array.from(text, (ch) => {
    const cp = ch.codePointAt(0) ?? 0;
    const isLetter = /\p{L}|\p{M}/u.test(ch);
    const hit = isLetter ? SCRIPT_RE.find(([, re]) => re.test(ch)) : undefined;
    const folded = ch.normalize('NFKC').toLowerCase();
    const viaNfkc = cp > 0x7f && folded !== ch.toLowerCase() && /^[\x21-\x7e]+$/.test(folded) ? folded : null;
    return {
      char: ch,
      codepoint: `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`,
      script: isLetter ? (hit?.[0] ?? 'Other') : /\p{N}/u.test(ch) ? 'Digit' : 'Symbol',
      lookalike: LOOKALIKE[ch] ?? viaNfkc,
      nonAscii: cp > 0x7f,
    };
  });
}

export function skeleton(label: string, oneAs: 'l' | 'i' = 'l'): string {
  let s = label.normalize('NFKC').toLowerCase();
  s = Array.from(s, (c) => LOOKALIKE[c] ?? c).join('');
  return s.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/0/g, 'o').replace(/1/g, oneAs);
}

export function damerauLevenshtein(a: string, b: string): number {
  const d: number[][] = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 0; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
  }
  return d[a.length][b.length];
}

export function shannonEntropy(s: string): number {
  if (!s) return 0;
  const counts = new Map<string, number>();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

// ---------------------------------------------------------------------------
// Suffix handling (approximate)

const TWO_LEVEL_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'net.uk', 'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'co.nz', 'org.nz', 'net.nz', 'govt.nz', 'ac.nz',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp', 'com.br', 'net.br', 'org.br', 'gov.br', 'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn', 'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in',
  'co.za', 'org.za', 'com.mx', 'com.ar', 'com.tr', 'com.sg', 'com.hk', 'com.tw', 'co.kr', 'or.kr', 'co.il', 'com.ua', 'com.pl', 'com.my', 'com.ph', 'com.vn', 'com.pk', 'com.bd', 'com.ng', 'co.ke', 'com.eg', 'com.sa', 'com.co', 'com.pe',
]);

/** Free / shared hosting platforms where anyone can register a subdomain (a subset of the PSL "private" section). */
export const SHARED_HOSTING = new Set([
  'github.io', 'gitlab.io', 'pages.dev', 'workers.dev', 'netlify.app', 'vercel.app', 'herokuapp.com', 'web.app', 'firebaseapp.com', 'appspot.com', 'blogspot.com', 'wordpress.com',
  'weebly.com', 'wixsite.com', 'azurewebsites.net', 'azurestaticapps.net', 'cloudfront.net', 's3.amazonaws.com', 'r2.dev', 'glitch.me', 'repl.co', 'replit.dev', 'ngrok.io', 'ngrok-free.app',
  'trycloudflare.com', 'duckdns.org', 'ddns.net', 'no-ip.org', '000webhostapp.com', 'storage.googleapis.com', 'weeblysite.com', 'myshopify.com', 'framer.app', 'bubbleapps.io', 'onrender.com', 'fly.dev',
]);

export interface SuffixSplit {
  registrable: string;
  suffix: string;
  /** Labels left of the registrable domain, joined. */
  subdomain: string;
  sharedHosting: boolean;
}

/** Approximates the registrable ("organizational") domain. Not the real Public Suffix List; see module note. */
export function splitHost(host: string): SuffixSplit {
  const labels = host.split('.');
  let suffixLabels = 1;
  let shared = false;
  for (let n = Math.min(3, labels.length - 1); n >= 1; n--) {
    const cand = labels.slice(-n).join('.');
    if (SHARED_HOSTING.has(cand)) {
      suffixLabels = n;
      shared = true;
      break;
    }
    if (n === 2 && TWO_LEVEL_SUFFIXES.has(cand)) {
      suffixLabels = 2;
      break;
    }
  }
  const take = Math.min(labels.length, suffixLabels + 1);
  return { registrable: labels.slice(-take).join('.'), suffix: labels.slice(-suffixLabels).join('.'), subdomain: labels.slice(0, labels.length - take).join('.'), sharedHosting: shared };
}

export const registrableDomain = (host: string) => splitHost(host).registrable;

/** Relaxed DMARC-style alignment, approximated with {@link splitHost}. */
export function domainsAligned(a: string, b: string, mode: 'relaxed' | 'strict' = 'relaxed'): boolean {
  const x = a.toLowerCase().replace(/\.$/, '');
  const y = b.toLowerCase().replace(/\.$/, '');
  if (!x || !y) return false;
  return mode === 'strict' ? x === y : splitHost(x).registrable === splitHost(y).registrable;
}

// ---------------------------------------------------------------------------
// Brand and TLD data (small on purpose)

interface Brand {
  name: string;
  /** Registrable domains known to belong to the brand. */
  domains: string[];
}

export const BRANDS: Brand[] = [
  { name: 'paypal', domains: ['paypal.com', 'paypal.me', 'paypalobjects.com'] },
  { name: 'google', domains: ['google.com', 'gmail.com', 'googleapis.com', 'gstatic.com', 'youtube.com', 'googleusercontent.com', 'goo.gl'] },
  { name: 'microsoft', domains: ['microsoft.com', 'microsoftonline.com', 'live.com', 'office.com', 'office365.com', 'outlook.com', 'windows.com', 'azure.com', 'sharepoint.com', 'onedrive.com', 'bing.com', 'msn.com'] },
  { name: 'office365', domains: ['office.com', 'office365.com', 'microsoftonline.com'] },
  { name: 'outlook', domains: ['outlook.com', 'live.com', 'office.com'] },
  { name: 'sharepoint', domains: ['sharepoint.com'] },
  { name: 'onedrive', domains: ['onedrive.com', 'live.com', 'sharepoint.com'] },
  { name: 'apple', domains: ['apple.com', 'icloud.com'] },
  { name: 'icloud', domains: ['icloud.com', 'apple.com'] },
  { name: 'amazon', domains: ['amazon.com', 'amazonaws.com', 'amazon.co.uk', 'amazon.de', 'amazon.in', 'amazon.ca', 'amazon.co.jp', 'a.co'] },
  { name: 'facebook', domains: ['facebook.com', 'fb.com', 'fbcdn.net', 'meta.com', 'messenger.com'] },
  { name: 'instagram', domains: ['instagram.com'] },
  { name: 'whatsapp', domains: ['whatsapp.com', 'whatsapp.net'] },
  { name: 'netflix', domains: ['netflix.com', 'nflxvideo.net'] },
  { name: 'linkedin', domains: ['linkedin.com', 'licdn.com'] },
  { name: 'dropbox', domains: ['dropbox.com', 'dropboxusercontent.com'] },
  { name: 'docusign', domains: ['docusign.com', 'docusign.net'] },
  { name: 'github', domains: ['github.com', 'githubusercontent.com'] },
  { name: 'adobe', domains: ['adobe.com', 'adobelogin.com'] },
  { name: 'zoom', domains: ['zoom.us', 'zoom.com'] },
  { name: 'coinbase', domains: ['coinbase.com'] },
  { name: 'binance', domains: ['binance.com'] },
  { name: 'twitter', domains: ['twitter.com', 'x.com', 't.co'] },
  { name: 'spotify', domains: ['spotify.com'] },
  { name: 'ebay', domains: ['ebay.com'] },
  { name: 'walmart', domains: ['walmart.com'] },
  { name: 'fedex', domains: ['fedex.com'] },
  { name: 'usps', domains: ['usps.com'] },
  { name: 'chase', domains: ['chase.com'] },
  { name: 'wellsfargo', domains: ['wellsfargo.com'] },
  { name: 'bankofamerica', domains: ['bankofamerica.com'] },
  { name: 'hsbc', domains: ['hsbc.com'] },
  { name: 'paytm', domains: ['paytm.com'] },
  { name: 'phonepe', domains: ['phonepe.com'] },
  { name: 'flipkart', domains: ['flipkart.com'] },
  { name: 'hdfcbank', domains: ['hdfcbank.com'] },
  { name: 'icicibank', domains: ['icicibank.com'] },
];

/** Every registrable domain this tool knows to belong to some brand; those are never flagged as look-alikes of another brand. */
const KNOWN_OFFICIAL = new Set(BRANDS.flatMap((b) => b.domains));

/** TLDs that appear disproportionately in abuse reports. Many legitimate sites use them too, so this is a weak signal. */
export const ABUSED_TLDS = new Set(['zip', 'mov', 'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'click', 'country', 'stream', 'gdn', 'loan', 'work', 'men', 'download', 'racing', 'win', 'bid', 'review', 'support', 'rest', 'monster', 'icu', 'cyou', 'sbs']);

export const LURE_WORDS = ['login', 'signin', 'sign-in', 'secure', 'account', 'verify', 'verification', 'update', 'bank', 'wallet', 'support', 'billing', 'password', 'auth', 'confirm', 'recover', 'unlock', 'invoice', 'payment', 'suspend', 'webmail'];

// ---------------------------------------------------------------------------
// Analysis

export type Severity = 'high' | 'medium' | 'low' | 'info';
const RANK: Record<Severity, number> = { high: 3, medium: 2, low: 1, info: 0 };

export interface DomainFinding {
  severity: Severity;
  code: string;
  message: string;
}

export interface DomainAnalysis {
  input: string;
  valid: boolean;
  error?: string;
  ascii: string;
  unicode: string;
  labels: string[];
  registrable: string;
  suffix: string;
  subdomain: string;
  scripts: string[];
  /** ASCII skeleton of the registrable label (what a person might read it as). */
  skeleton: string;
  findings: DomainFinding[];
  maxSeverity: Severity | 'none';
}

export function maxSeverityOf(findings: { severity: Severity }[]): Severity | 'none' {
  let best: Severity | 'none' = 'none';
  for (const f of findings) if (best === 'none' || RANK[f.severity] > RANK[best]) best = f.severity;
  return best;
}

export function analyzeDomain(raw: string): DomainAnalysis {
  const findings: DomainFinding[] = [];
  const add = (severity: Severity, code: string, message: string) => findings.push({ severity, code, message });
  const input = raw;
  const empty = (error: string): DomainAnalysis => ({ input, valid: false, error, ascii: '', unicode: '', labels: [], registrable: '', suffix: '', subdomain: '', scripts: [], skeleton: '', findings, maxSeverity: 'none' });

  let host = raw.trim().replace(/^\*\./, '').replace(/\.$/, '');
  if (!host) return empty('Empty domain.');
  host = host.normalize('NFC').toLowerCase();
  if (/[\s/\\@:?#]/.test(host)) return empty('Not a bare domain name (contains whitespace or URL punctuation). Use the URL tools for full URLs.');

  const conv = convertDomain(host);
  const labels = conv.ascii.split('.');
  if (conv.ascii.length > 253) return empty('Longer than 253 characters.');
  if (labels.some((l) => l === '')) return empty('Contains an empty label (consecutive dots).');
  const tooLong = labels.find((l) => l.length > 63);
  if (tooLong) return empty(`A label is longer than 63 characters (${tooLong.length}).`);
  if (labels.some((l) => !/^[a-z0-9_-]+$/.test(l))) return empty('Contains characters that are not valid in a hostname after punycode conversion.');
  if (labels.length < 2) return empty('A single label is not a public domain name.');
  if (conv.badLabels.length) add('medium', 'bad-punycode', `Invalid punycode label(s): ${conv.badLabels.join(', ')}. Malformed "xn--" labels are sometimes used to confuse parsers.`);
  if (labels.some((l) => /^-|-$/.test(l))) add('low', 'hyphen-edge', 'A label starts or ends with a hyphen, which is not valid in hostnames.');
  if (labels.some((l) => l.includes('_'))) add('info', 'underscore', 'Contains an underscore: valid in DNS records but not in hostnames.');

  const uni = conv.unicode.split('.');
  const split = splitHost(conv.ascii);
  const regLabel = split.registrable.split('.')[0];
  const uniReg = uni.slice(-split.registrable.split('.').length)[0];
  const scripts = scriptsOf(conv.unicode);
  const sk = skeleton(uniReg);

  const isIdn = conv.ascii !== conv.unicode;
  if (isIdn) add('low', 'idn', `Internationalised domain: shows as "${conv.unicode}"; the DNS name is "${conv.ascii}".`);
  for (const l of uni) {
    const sc = scriptsOf(l);
    if (sc.length > 1) add('high', 'mixed-script', `The label "${l}" mixes ${sc.join(' and ')} characters, a classic homograph technique.`);
  }
  if (isIdn && /[^\x00-\x7f]/.test(uniReg) && sk !== uniReg.toLowerCase() && /^[a-z0-9-]+$/.test(sk)) {
    add('high', 'confusable', `Every character of "${uniReg}" can be mapped to a Latin look-alike; it can read as "${sk}".`);
  } else if (isIdn && scripts.length === 1 && scripts[0] !== 'Latin') {
    add('info', 'single-script', `The name is written entirely in ${scripts[0]}; no look-alike mapping to Latin was found.`);
  }

  // Brand checks (skipped for domains this tool knows to be official for any brand)
  if (!KNOWN_OFFICIAL.has(split.registrable)) {
    const variants = [...new Set([sk, skeleton(uniReg, 'i')])];
    const obfuscatedForm = (name: string) => uniReg.toLowerCase() !== name;
    const subSk = skeleton(split.subdomain);
    for (const b of BRANDS) {
      const exact = variants.includes(b.name);
      const tokens = new Set(variants.flatMap((v) => v.split('-')));
      if (exact) {
        const obf = obfuscatedForm(b.name);
        add(obf ? 'high' : 'medium', 'brand-lookalike', obf
          ? `"${regLabel}" reads as "${b.name}" after folding look-alike characters, but ${split.registrable} is not one of the domains this tool knows for it (${b.domains[0]}).`
          : `Uses the brand name "${b.name}" under .${split.suffix}. Brands do own regional domains, so verify; it is not one of the domains this tool knows (${b.domains[0]}).`);
      } else if (b.name.length >= 6 && variants.some((v) => v.length >= 6 && damerauLevenshtein(v, b.name) === 1)) {
        add('medium', 'typosquat', `"${regLabel}" is one edit away from "${b.name}" (possible typosquat of ${b.domains[0]}).`);
      } else if (tokens.has(b.name) || (b.name.length >= 6 && variants.some((v) => v.includes(b.name)))) {
        add('medium', 'brand-in-name', `Contains the brand name "${b.name}" but is registered as ${split.registrable}, not ${b.domains[0]}.`);
      }
      if (!split.subdomain) continue;
      const dHit = b.domains.find((d) => subSk === d || subSk.endsWith('.' + d) || subSk.includes(d + '.'));
      if (dHit) add('high', 'brand-in-subdomain', `"${dHit}" appears as a subdomain of ${split.registrable}. What counts is the registrable domain (${split.registrable}), not what appears first.`);
      else if (b.name.length >= 5 && subSk.split(/[.-]/).includes(b.name)) add('medium', 'brand-subdomain', `The subdomain mentions "${b.name}" but the site is ${split.registrable}.`);
    }
    // Related brands (microsoft/outlook/office365...) can report the same fact twice.
    const seen = new Set<string>();
    for (let i = findings.length - 1; i >= 0; i--) {
      const f = findings[i];
      const key = f.code === 'brand-in-subdomain' ? f.code + f.message : f.code + f.message.slice(0, 48);
      if (seen.has(key)) findings.splice(i, 1);
      else seen.add(key);
    }
  }

  const lure = LURE_WORDS.filter((w) => conv.ascii.replace(new RegExp(`${split.suffix.replace(/\./g, '\\.')}$`), '').includes(w));
  if (lure.length) add('low', 'lure-words', `Contains words common in credential-phishing hostnames: ${lure.slice(0, 5).join(', ')}.`);
  const tld = labels[labels.length - 1];
  if (ABUSED_TLDS.has(tld)) add('low', 'abused-tld', `".${tld}" appears disproportionately in abuse reports. Many legitimate sites use it, so this is a weak signal.`);
  if (split.sharedHosting) add('low', 'shared-hosting', `Hosted on ${split.suffix}, a platform where anyone can create a subdomain. Judge the account, not the platform name.`);
  if (labels.length >= 5) add('low', 'deep-subdomain', `${labels.length} labels deep; long subdomain chains are used to push the real domain out of view.`);
  if (conv.ascii.length >= 50) add('low', 'long', `${conv.ascii.length} characters long.`);
  if ((regLabel.match(/-/g) ?? []).length >= 3) add('low', 'many-hyphens', 'Three or more hyphens in the registered name.');
  if (regLabel.length >= 8 && (regLabel.match(/\d/g) ?? []).length / regLabel.length >= 0.4) add('low', 'digit-heavy', 'The registered name is mostly digits.');
  if (regLabel.length >= 12 && !/^xn--/.test(regLabel) && shannonEntropy(regLabel) >= 3.5) add('low', 'random-looking', `The registered name looks random (entropy ${shannonEntropy(regLabel).toFixed(2)} bits/char); algorithmically generated names look like this, but so do some brands.`);

  return { input, valid: true, ascii: conv.ascii, unicode: conv.unicode, labels, registrable: split.registrable, suffix: split.suffix, subdomain: split.subdomain, scripts, skeleton: sk, findings, maxSeverity: maxSeverityOf(findings) };
}
