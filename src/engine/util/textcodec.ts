/**
 * Text and byte codecs for the utility tools: strict hex parsing, text<->bytes conversion and URL helpers.
 * Pure functions (no DOM). JSON and XML formatting live in jsonformat.ts / xmlformat.ts and are re-exported here.
 */
import { concatBytes } from '../bytes';
import { describeChar, findLoneSurrogate, offsetToLineCol } from './textpos';

export * from './textpos';
export * from './jsonformat';
export * from './xmlformat';

// ---------------------------------------------------------------------------
// Hex

export type HexParse = { ok: true; bytes: Uint8Array } | { ok: false; error: string; offset: number };

const HEX_SEPARATOR = /[\s:,\-;]/;
const isHexDigit = (c: string) => /^[0-9a-fA-F]$/.test(c);

function where(text: string, offset: number): string {
  const { line, column } = offsetToLineCol(text, offset);
  return `position ${offset + 1} (line ${line}, column ${column})`;
}

/**
 * Strict hex parser. Accepts whitespace, ":" "," "-" ";" separators, "0x" prefixes and "\x" escapes.
 * Every group of digits (text between separators/prefixes) must hold an even number of digits, so "123 4" is rejected
 * instead of being silently re-aligned. Errors carry the 0-based offset of the problem.
 */
export function parseHexStrict(input: string): HexParse {
  const out = new Uint8Array(Math.ceil(input.length / 2));
  let n = 0;
  let hi = -1;
  let groupDigits = 0;
  let groupStart = 0;

  const closeGroup = (): HexParse | null => {
    if (groupDigits % 2 === 1) {
      return {
        ok: false,
        offset: groupStart,
        error: `The group of ${groupDigits} hex digit${groupDigits === 1 ? '' : 's'} starting at ${where(input, groupStart)} has an odd length. Every byte needs two digits (write 05, not 5).`,
      };
    }
    groupDigits = 0;
    return null;
  };

  for (let i = 0; i < input.length; i++) {
    const c = input[i];
    if (c === '0' && groupDigits === 0 && (input[i + 1] === 'x' || input[i + 1] === 'X')) {
      i++; // "0x" prefix at the start of a group
      continue;
    }
    if (isHexDigit(c)) {
      if (groupDigits === 0) groupStart = i;
      const v = parseInt(c, 16);
      if (hi === -1) hi = v;
      else {
        out[n++] = (hi << 4) | v;
        hi = -1;
      }
      groupDigits++;
      continue;
    }
    if (c === '\\') {
      if (input[i + 1] === 'x' || input[i + 1] === 'X') {
        const err = closeGroup();
        if (err) return err;
        i++;
        continue;
      }
      return { ok: false, offset: i, error: `Backslash at ${where(input, i)} is not followed by "x". Only \\xNN escapes are understood.` };
    }
    if (HEX_SEPARATOR.test(c)) {
      const err = closeGroup();
      if (err) return err;
      continue;
    }
    const hint = c === 'x' || c === 'X' ? ' A "0x" prefix is only allowed at the start of a group; put a separator before it.' : '';
    return { ok: false, offset: i, error: `Invalid hex character ${describeChar(c)} at ${where(input, i)}.${hint}` };
  }
  const err = closeGroup();
  if (err) return err;
  return { ok: true, bytes: out.slice(0, n) };
}

export type HexSeparator = 'space' | 'none' | 'colon' | '0x' | '\\x';

export function formatHex(bytes: Uint8Array, opts: { separator?: HexSeparator; uppercase?: boolean } = {}): string {
  const sep = opts.separator ?? 'space';
  const parts: string[] = new Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    let h = bytes[i].toString(16).padStart(2, '0');
    if (opts.uppercase) h = h.toUpperCase();
    parts[i] = sep === '0x' ? `0x${h}` : sep === '\\x' ? `\\x${h}` : h;
  }
  const joiner = sep === 'space' || sep === '0x' ? ' ' : sep === 'colon' ? ':' : '';
  return parts.join(joiner);
}

// ---------------------------------------------------------------------------
// Text <-> bytes

export type TextEncodingId = 'utf-8' | 'ascii' | 'utf-16le';

export const TEXT_ENCODINGS: { id: TextEncodingId; label: string }[] = [
  { id: 'utf-8', label: 'UTF-8' },
  { id: 'ascii', label: 'ASCII' },
  { id: 'utf-16le', label: 'UTF-16LE' },
];

export interface DecodedText {
  text: string;
  /** False when some bytes could not be decoded in the chosen encoding (they show as U+FFFD). */
  valid: boolean;
  notes: string[];
  /** ASCII only: the first bytes >= 0x80 (offset into the byte array). */
  nonAscii: { offset: number; byte: number }[];
  nonAsciiCount: number;
}

function strictDecodes(bytes: Uint8Array, label: string): boolean {
  try {
    new TextDecoder(label, { fatal: true, ignoreBOM: true }).decode(bytes);
    return true;
  } catch {
    return false;
  }
}

export function decodeBytes(bytes: Uint8Array, enc: TextEncodingId): DecodedText {
  const notes: string[] = [];
  const empty = { nonAscii: [] as { offset: number; byte: number }[], nonAsciiCount: 0 };
  if (enc === 'ascii') {
    const nonAscii: { offset: number; byte: number }[] = [];
    let nonAsciiCount = 0;
    const chars: string[] = new Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) {
      const b = bytes[i];
      if (b < 0x80) chars[i] = String.fromCharCode(b);
      else {
        chars[i] = '�';
        nonAsciiCount++;
        if (nonAscii.length < 100) nonAscii.push({ offset: i, byte: b });
      }
    }
    if (nonAsciiCount) {
      notes.push(`${nonAsciiCount.toLocaleString()} byte${nonAsciiCount === 1 ? ' is' : 's are'} 0x80 or above and not ASCII (first at byte offset ${nonAscii[0].offset}). They are shown as U+FFFD; try UTF-8 or UTF-16LE.`);
    }
    return { text: chars.join(''), valid: nonAsciiCount === 0, notes, nonAscii, nonAsciiCount };
  }
  if (enc === 'utf-16le') {
    if (bytes.length % 2 === 1) notes.push('Odd number of bytes: the final byte cannot form a UTF-16 code unit and is shown as U+FFFD.');
    if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) notes.push('Starts with a UTF-16LE byte order mark (FF FE); it is kept as U+FEFF at the start of the text.');
    const text = new TextDecoder('utf-16le', { ignoreBOM: true }).decode(bytes);
    const valid = strictDecodes(bytes, 'utf-16le');
    if (!valid && bytes.length % 2 === 0) notes.push('Contains unpaired surrogate code units, which are shown as U+FFFD.');
    return { text, valid, notes, ...empty };
  }
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) notes.push('Starts with a UTF-8 byte order mark (EF BB BF); it is kept as U+FEFF at the start of the text.');
  const text = new TextDecoder('utf-8', { ignoreBOM: true }).decode(bytes);
  const valid = strictDecodes(bytes, 'utf-8');
  if (!valid) notes.push('Some byte sequences are not valid UTF-8 and are shown as U+FFFD. The data may be in another encoding (Latin-1, UTF-16) or binary.');
  return { text, valid, notes, ...empty };
}

export type EncodeTextResult = { ok: true; bytes: Uint8Array; notes: string[] } | { ok: false; error: string };

export function encodeText(text: string, enc: TextEncodingId): EncodeTextResult {
  const notes: string[] = [];
  if (enc === 'ascii') {
    const out = new Uint8Array(text.length);
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      if (code > 0x7f) {
        const cp = text.codePointAt(i) ?? code;
        return { ok: false, error: `Character ${describeChar(String.fromCodePoint(cp))} at position ${i + 1} is not ASCII. Choose UTF-8 or UTF-16LE.` };
      }
      out[i] = code;
    }
    return { ok: true, bytes: out, notes };
  }
  if (enc === 'utf-16le') {
    const out = new Uint8Array(text.length * 2);
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      out[i * 2] = code & 0xff;
      out[i * 2 + 1] = code >> 8;
    }
    if (findLoneSurrogate(text) >= 0) notes.push('The text contains an unpaired surrogate; it was written as a raw 16-bit unit.');
    return { ok: true, bytes: out, notes };
  }
  if (findLoneSurrogate(text) >= 0) notes.push('The text contains an unpaired surrogate, which UTF-8 cannot represent; it was written as U+FFFD (EF BF BD).');
  return { ok: true, bytes: new TextEncoder().encode(text), notes };
}

// ---------------------------------------------------------------------------
// URL percent-encoding

export type UrlEncodeMode = 'component' | 'uri';

export type UrlEncodeResult = { ok: true; value: string } | { ok: false; error: string };

export function encodeUrlText(text: string, mode: UrlEncodeMode): UrlEncodeResult {
  try {
    return { ok: true, value: mode === 'component' ? encodeURIComponent(text) : encodeURI(text) };
  } catch {
    const at = findLoneSurrogate(text);
    return { ok: false, error: `The text contains an unpaired UTF-16 surrogate${at >= 0 ? ` at position ${at + 1}` : ''}, which cannot be percent-encoded as UTF-8.` };
  }
}

export interface UrlDecoded {
  text: string;
  bytes: Uint8Array;
  escapes: number;
  validUtf8: boolean;
  notes: string[];
}

export type UrlDecodeResult = ({ ok: true } & UrlDecoded) | { ok: false; error: string; offset: number };

/**
 * Percent-decoder that reports malformed escapes with their position (decodeURIComponent only throws "URI malformed").
 * Escapes that are not valid UTF-8 are tolerated and flagged instead of refused, because forensic URLs often use Latin-1.
 */
export function decodeUrlText(input: string, opts: { plusAsSpace?: boolean } = {}): UrlDecodeResult {
  const enc = new TextEncoder();
  const chunks: Uint8Array[] = [];
  let esc: number[] = [];
  const flushEsc = () => {
    if (esc.length) {
      chunks.push(Uint8Array.from(esc));
      esc = [];
    }
  };
  let last = 0;
  let escapes = 0;
  const re = /%|\+/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(input)) !== null) {
    if (m[0] === '+' && !opts.plusAsSpace) continue;
    if (m.index > last) {
      flushEsc();
      chunks.push(enc.encode(input.slice(last, m.index)));
      last = m.index;
    }
    if (m[0] === '+') {
      esc.push(0x20);
      last = m.index + 1;
      continue;
    }
    const hex = input.slice(m.index + 1, m.index + 3);
    if (!/^[0-9a-fA-F]{2}$/.test(hex)) {
      const bad = input.slice(m.index, m.index + 3);
      return { ok: false, offset: m.index, error: `Malformed percent-escape ${JSON.stringify(bad)} at ${where(input, m.index)}. A "%" must be followed by exactly two hex digits; write a literal percent sign as %25.` };
    }
    esc.push(parseInt(hex, 16));
    escapes++;
    last = m.index + 3;
    re.lastIndex = last;
  }
  flushEsc();
  if (last < input.length) chunks.push(enc.encode(input.slice(last)));

  const bytes = concatBytes(chunks);
  const text = new TextDecoder('utf-8', { ignoreBOM: true }).decode(bytes);
  const validUtf8 = strictDecodes(bytes, 'utf-8');
  const notes: string[] = [];
  if (!validUtf8) notes.push('The decoded bytes are not valid UTF-8 (shown as U+FFFD). The URL may use another charset such as Latin-1, where %E9 is é.');
  if (/%[0-9a-fA-F]{2}/.test(text)) notes.push('The output still contains percent-escapes. It may be double-encoded (for example %2527 decodes to %27); decode again to see the next layer.');
  if (bytes.includes(0)) notes.push('The decoded data contains a NUL byte (%00), which attackers use to truncate strings in some parsers.');
  if (/\r|\n/.test(text)) notes.push('The decoded data contains a CR or LF (%0d / %0a). In header or log contexts this is a CRLF-injection pattern.');
  return { ok: true, text, bytes, escapes, validUtf8, notes };
}

export interface ParsedUrl {
  href: string;
  /** Scheme without the trailing colon. */
  scheme: string;
  username: string;
  password: string;
  hostname: string;
  /** Explicit port, or "" when absent or equal to the scheme default. */
  port: string;
  pathname: string;
  search: string;
  hash: string;
  origin: string;
  params: { name: string; value: string }[];
  notes: string[];
}

export type ParseUrlResult = { ok: true; value: ParsedUrl } | { ok: false; error: string };

const DEFAULT_PORTS: Record<string, string> = { http: '80', https: '443', ftp: '21', ws: '80', wss: '443' };
const SPECIAL = new Set(['http', 'https', 'ftp', 'ws', 'wss', 'file']);

/** Notes on how the WHATWG parser changed the text, so the analyst knows the parsed view is not the raw string. */
function normalisationNotes(input: string, url: URL): string[] {
  const notes: string[] = [];
  const scheme = url.protocol.slice(0, -1);
  if (input !== input.trim()) notes.push('Leading or trailing whitespace and control characters were removed.');
  if (/[\t\n\r]/.test(input.trim())) notes.push('ASCII tab and newline characters inside the URL were removed (the WHATWG parser deletes them everywhere).');
  const m = /^\s*([a-z][a-z0-9+.-]*):/i.exec(input);
  if (m && m[1] !== scheme) notes.push('The scheme was lower-cased.');

  const auth = /^\s*[a-z][a-z0-9+.-]*:[\\/]{2}([^\\/?#]*)/i.exec(input);
  if (auth) {
    const authority = auth[1];
    const at = authority.lastIndexOf('@');
    const hostPort = at >= 0 ? authority.slice(at + 1) : authority;
    let rawHost = hostPort;
    let rawPort = '';
    if (hostPort.startsWith('[')) {
      const close = hostPort.indexOf(']');
      rawHost = hostPort.slice(0, close + 1);
      rawPort = hostPort.slice(close + 1).replace(/^:/, '');
    } else {
      const colon = hostPort.lastIndexOf(':');
      if (colon >= 0) {
        rawHost = hostPort.slice(0, colon);
        rawPort = hostPort.slice(colon + 1);
      }
    }
    if (at >= 0) notes.push(`The URL contains credentials (userinfo) before the "@". Everything before the "@" is NOT the host: the real host is "${url.hostname}". Phishing URLs use this to disguise the destination.`);
    if (rawHost && rawHost !== url.hostname) {
      if (rawHost.toLowerCase() === url.hostname) notes.push('The host was lower-cased.');
      else if (/^\[/.test(rawHost)) notes.push(`The IPv6 host was rewritten in compressed form: ${rawHost} became ${url.hostname}.`);
      else if (/^(\d|0x)/i.test(rawHost) && /^\d+\.\d+\.\d+\.\d+$/.test(url.hostname)) notes.push(`The host "${rawHost}" is a non-standard IPv4 notation (decimal, hex, octal or shortened) and was converted to ${url.hostname}. Filters that match the raw host text can be bypassed this way.`);
      else if (url.hostname.includes('xn--') && /[^\x00-\x7f]/.test(rawHost)) notes.push(`The internationalised host was converted to punycode: ${url.hostname}.`);
      else if (/%/.test(rawHost)) notes.push(`Percent-escapes in the host were decoded: ${url.hostname}.`);
      else notes.push(`The host was normalised from "${rawHost}" to "${url.hostname}".`);
    }
    if (rawPort && url.port === '' && DEFAULT_PORTS[scheme] === String(Number(rawPort))) notes.push(`The explicit port :${rawPort} is the default for ${scheme} and was dropped.`);
    const rest = input.trim().slice(input.trim().indexOf(authority) + authority.length);
    const rawPath = rest.split(/[?#]/)[0];
    if (SPECIAL.has(scheme) && /\\/.test(rest.split('#')[0])) notes.push('Backslashes were treated as forward slashes (the WHATWG rule for http, https, ftp, ws, wss and file URLs).');
    if (SPECIAL.has(scheme) && rawPath === '') notes.push('An empty path was normalised to "/".');
    if (/(^|\/|%2f)\.{1,2}(\/|%2f|$)|%2e/i.test(rawPath) && rawPath !== url.pathname) notes.push('Dot segments (. and ..) in the path were resolved, so the path shown differs from the text.');
  }
  return notes;
}

/** Parses with `new URL()`. A base URL lets relative references (/a/b?x=1) be resolved. */
export function parseUrlText(input: string, base?: string): ParseUrlResult {
  const text = input.trim();
  if (!text) return { ok: false, error: 'Enter a URL to parse.' };
  let baseUrl: string | undefined;
  if (base && base.trim()) {
    try {
      baseUrl = new URL(base.trim()).href;
    } catch {
      return { ok: false, error: 'The base URL is not a valid absolute URL.' };
    }
  }
  let url: URL;
  try {
    url = new URL(text, baseUrl);
  } catch {
    const noScheme = !/^[a-z][a-z0-9+.-]*:/i.test(text);
    return {
      ok: false,
      error: noScheme && !baseUrl
        ? 'This is not an absolute URL: it has no scheme. Add one such as https://, or enter a base URL to resolve a relative reference.'
        : 'The WHATWG URL parser rejected this text (for example an invalid host, port or unmatched bracket).',
    };
  }
  const scheme = url.protocol.slice(0, -1);
  return {
    ok: true,
    value: {
      href: url.href,
      scheme,
      username: url.username,
      password: url.password,
      hostname: url.hostname,
      port: url.port,
      pathname: url.pathname,
      search: url.search,
      hash: url.hash,
      origin: url.origin,
      params: [...url.searchParams].map(([name, value]) => ({ name, value })),
      notes: normalisationNotes(text, url),
    },
  };
}
