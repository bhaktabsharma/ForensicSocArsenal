/**
 * MIME message parsing (RFC 2045-2049, 2231) working on raw bytes so attachments decode byte-for-byte.
 * Nothing is rendered or executed. Limits on parts, nesting and size protect the tab from MIME bombs.
 */
import { detectBest, SIGNATURE_HEADER_BYTES, type SignatureMatch } from '../signatures';
import { inspectFilename, validateFileType, type NameFinding, type TypeValidation } from '../filetype';
import { decodeMimeWords, parseHeaderBlock, type HeaderField } from './text';

export interface MimeLimits {
  maxParts: number;
  maxDepth: number;
}
export const DEFAULT_LIMITS: MimeLimits = { maxParts: 2000, maxDepth: 12 };

export type PartKind = 'multipart' | 'body' | 'inline' | 'attachment' | 'message';

export interface MimePart {
  /** "1", "1.2", ... position in the tree. */
  path: string;
  depth: number;
  headers: HeaderField[];
  /** Lower-case type/subtype; defaults to text/plain per RFC 2045. */
  contentType: string;
  params: Record<string, string>;
  charset: string;
  disposition: string;
  /** Decoded filename from Content-Disposition (preferred) or Content-Type name. */
  filename: string;
  contentId: string;
  transferEncoding: string;
  kind: PartKind;
  /** Decoded size in bytes (0 for multipart containers). */
  size: number;
  /** Decoded content of a leaf part. */
  data?: Uint8Array;
  children: MimePart[];
  issues: string[];
}

export interface ParsedMessage {
  root: MimePart;
  headers: HeaderField[];
  /** Every part, depth-first. */
  parts: MimePart[];
  attachments: MimePart[];
  text: string;
  html: string;
  issues: string[];
  truncated: boolean;
}

// ---------------------------------------------------------------------------
// Byte/text plumbing

export function binaryString(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 8192) out += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192) as unknown as number[]);
  return out;
}

export function fromBinary(s: string): Uint8Array {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff;
  return out;
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_LOOKUP = (() => {
  const t = new Int16Array(256).fill(-1);
  for (let i = 0; i < 64; i++) t[B64.charCodeAt(i)] = i;
  t['-'.charCodeAt(0)] = 62;
  t['_'.charCodeAt(0)] = 63;
  return t;
})();

/** RFC 2045 §6.8: characters outside the alphabet are ignored. Returns how many non-whitespace characters were skipped. */
export function decodeMimeBase64(input: string): { bytes: Uint8Array; ignored: number } {
  const out = new Uint8Array(Math.ceil((input.length * 3) / 4));
  let o = 0;
  let acc = 0;
  let bits = 0;
  let ignored = 0;
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    if (c === 61) break; // '=' padding ends the data
    const v = c < 256 ? B64_LOOKUP[c] : -1;
    if (v < 0) {
      if (c !== 10 && c !== 13 && c !== 32 && c !== 9) ignored++;
      continue;
    }
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 0xff;
    }
  }
  return { bytes: out.slice(0, o), ignored };
}

export function decodeQuotedPrintable(input: string): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < input.length; i++) {
    const c = input[i];
    if (c === '=') {
      if (input[i + 1] === '\r' && input[i + 2] === '\n') i += 2;
      else if (input[i + 1] === '\n') i += 1;
      else if (/^[0-9A-Fa-f]{2}$/.test(input.slice(i + 1, i + 3))) {
        out.push(parseInt(input.slice(i + 1, i + 3), 16));
        i += 2;
      } else out.push(0x3d);
    } else out.push(input.charCodeAt(i) & 0xff);
  }
  return Uint8Array.from(out);
}

export function decodeText(bytes: Uint8Array, charset: string): { text: string; issue?: string } {
  const cs = (charset || 'utf-8').toLowerCase();
  try {
    return { text: new TextDecoder(cs, { fatal: false }).decode(bytes) };
  } catch {
    return { text: new TextDecoder('utf-8').decode(bytes), issue: `Unknown charset "${charset}"; decoded as UTF-8.` };
  }
}

// ---------------------------------------------------------------------------
// Parameterised header values (Content-Type, Content-Disposition) with RFC 2231

function splitParams(s: string): string[] {
  const parts: string[] = [];
  let cur = '';
  let q = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) {
      cur += c;
      if (c === '\\' && i + 1 < s.length) cur += s[++i];
      else if (c === '"') q = false;
    } else if (c === '"') {
      q = true;
      cur += c;
    } else if (c === ';') {
      parts.push(cur);
      cur = '';
    } else cur += c;
  }
  parts.push(cur);
  return parts;
}

function pctDecode(s: string, charset: string): string {
  const bytes: number[] = [];
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '%' && /^[0-9A-Fa-f]{2}$/.test(s.slice(i + 1, i + 3))) {
      bytes.push(parseInt(s.slice(i + 1, i + 3), 16));
      i += 2;
    } else bytes.push(s.charCodeAt(i) & 0xff);
  }
  return decodeText(Uint8Array.from(bytes), charset).text;
}

export function parseParameterized(value: string): { main: string; params: Record<string, string> } {
  const segs = splitParams(value);
  const main = segs[0].replace(/\([^)]*\)/g, '').trim().toLowerCase();
  const raw: { name: string; value: string }[] = [];
  for (const seg of segs.slice(1)) {
    const eq = seg.indexOf('=');
    if (eq <= 0) continue;
    let v = seg.slice(eq + 1).trim();
    if (v.length >= 2 && v.startsWith('"') && v.endsWith('"')) v = v.slice(1, -1).replace(/\\(.)/g, '$1');
    raw.push({ name: seg.slice(0, eq).trim().toLowerCase(), value: v });
  }
  const params: Record<string, string> = {};
  const groups = new Map<string, { idx: number; value: string; encoded: boolean }[]>();
  for (const { name, value: v } of raw) {
    const m = /^(.+?)(?:\*(\d+))?(\*)?$/.exec(name)!;
    if (!name.includes('*')) {
      if (!(name in params)) params[name] = v;
      continue;
    }
    const base = m[1];
    const list = groups.get(base) ?? [];
    list.push({ idx: m[2] === undefined ? 0 : Number(m[2]), value: v, encoded: m[3] === '*' });
    groups.set(base, list);
  }
  for (const [base, list] of groups) {
    list.sort((a, b) => a.idx - b.idx);
    let charset = 'utf-8';
    let out = '';
    list.forEach((p, i) => {
      let v = p.value;
      if (i === 0 && p.encoded) {
        const m = /^([^']*)'[^']*'(.*)$/s.exec(v);
        if (m) {
          charset = m[1] || 'utf-8';
          v = m[2];
        }
      }
      out += p.encoded ? pctDecode(v, charset) : v;
    });
    if (!(base in params)) params[base] = out;
  }
  return { main, params };
}

// ---------------------------------------------------------------------------
// Parser

interface Ctx {
  limits: MimeLimits;
  count: number;
  parts: MimePart[];
  issues: string[];
  truncated: boolean;
}

function findHeaderEnd(s: string, from: number): { headEnd: number; bodyStart: number } {
  if (s.startsWith('\r\n', from)) return { headEnd: from, bodyStart: from + 2 };
  if (s[from] === '\n') return { headEnd: from, bodyStart: from + 1 };
  const a = s.indexOf('\r\n\r\n', from);
  const b = s.indexOf('\n\n', from);
  if (a >= 0 && (b < 0 || a < b)) return { headEnd: a + 2, bodyStart: a + 4 };
  if (b >= 0) return { headEnd: b + 1, bodyStart: b + 2 };
  return { headEnd: s.length, bodyStart: s.length };
}

function splitMultipart(body: string, boundary: string): { parts: string[]; closed: boolean } {
  const delim = '--' + boundary;
  const parts: string[] = [];
  let closed = false;
  let pos = 0;
  let partStart = -1;
  while (pos <= body.length) {
    const i = body.indexOf(delim, pos);
    if (i < 0) break;
    const atLineStart = i === 0 || body[i - 1] === '\n';
    const after = body.slice(i + delim.length, i + delim.length + 2);
    const isClose = after === '--';
    const lineOk = isClose || after === '' || /^[ \t\r\n]/.test(after);
    if (!atLineStart || !lineOk) {
      pos = i + delim.length;
      continue;
    }
    if (partStart >= 0) {
      let end = i;
      if (body[end - 1] === '\n') end--;
      if (body[end - 1] === '\r') end--;
      parts.push(body.slice(partStart, end));
    }
    if (isClose) {
      closed = true;
      partStart = -1;
      break;
    }
    const eol = body.indexOf('\n', i);
    partStart = eol < 0 ? body.length : eol + 1;
    pos = partStart;
  }
  if (partStart >= 0) parts.push(body.slice(partStart));
  return { parts, closed };
}

function parsePart(src: string, path: string, depth: number, ctx: Ctx): MimePart {
  const issues: string[] = [];
  const { headEnd, bodyStart } = findHeaderEnd(src, 0);
  const headText = src.slice(0, headEnd);
  const headers = parseHeaderBlock(headText.length ? headText + '\n' : '').fields;
  const get = (n: string) => headers.find((h) => h.key === n)?.value ?? '';
  const ct = parseParameterized(get('content-type') || 'text/plain');
  const cd = parseParameterized(get('content-disposition'));
  const contentType = /^[a-z0-9.+-]+\/[a-z0-9.+-]+$/.test(ct.main) ? ct.main : 'text/plain';
  if (get('content-type') && contentType === 'text/plain' && ct.main !== 'text/plain') issues.push(`Malformed Content-Type "${ct.main}"; treated as text/plain.`);
  const cte = (get('content-transfer-encoding') || '7bit').toLowerCase().trim();
  const rawName = cd.params.filename ?? ct.params.name ?? '';
  const filename = decodeMimeWords(rawName).text;
  const body = src.slice(bodyStart);

  const part: MimePart = {
    path, depth, headers, contentType, params: ct.params, charset: ct.params.charset ?? '', disposition: cd.main, filename, contentId: get('content-id').replace(/^<|>$/g, ''),
    transferEncoding: cte, kind: 'body', size: 0, children: [], issues,
  };
  ctx.parts.push(part);
  ctx.count++;
  return fill(part, body, ctx);
}

function fill(part: MimePart, body: string, ctx: Ctx): MimePart {
  const { issues, depth, contentType } = part;
  if (contentType.startsWith('multipart/')) {
    part.kind = 'multipart';
    const boundary = part.params.boundary;
    if (!boundary) {
      issues.push('multipart without a boundary parameter; content kept as one block.');
      part.kind = 'body';
      part.data = fromBinary(body);
      part.size = part.data.length;
      return part;
    }
    if (depth >= ctx.limits.maxDepth) {
      issues.push(`Nesting deeper than ${ctx.limits.maxDepth} levels; not parsed further.`);
      ctx.truncated = true;
      return part;
    }
    const { parts, closed } = splitMultipart(body, boundary);
    if (!closed) issues.push('The closing boundary is missing; the message may be truncated.');
    parts.forEach((p, i) => {
      if (ctx.count >= ctx.limits.maxParts) {
        if (!ctx.truncated) ctx.issues.push(`More than ${ctx.limits.maxParts} parts; the rest were not parsed.`);
        ctx.truncated = true;
        return;
      }
      part.children.push(parsePart(p, `${part.path}.${i + 1}`, depth + 1, ctx));
    });
    return part;
  }

  // Leaf: decode the transfer encoding
  let data: Uint8Array;
  if (part.transferEncoding === 'base64') {
    const r = decodeMimeBase64(body);
    data = r.bytes;
    if (r.ignored > 0) issues.push(`${r.ignored} character(s) outside the Base64 alphabet were skipped while decoding (RFC 2045 says to ignore them).`);
  } else if (part.transferEncoding === 'quoted-printable') data = decodeQuotedPrintable(body);
  else {
    data = fromBinary(body);
    if (!['7bit', '8bit', 'binary'].includes(part.transferEncoding)) issues.push(`Unknown Content-Transfer-Encoding "${part.transferEncoding}"; kept as-is.`);
  }
  part.data = data;
  part.size = data.length;

  if (contentType === 'message/rfc822' && depth < ctx.limits.maxDepth) {
    part.kind = 'message';
    part.children.push(parsePart(binaryString(data), `${part.path}.1`, depth + 1, ctx));
    return part;
  }
  const isText = contentType === 'text/plain' || contentType === 'text/html';
  if (part.disposition === 'attachment' || (part.filename && !(isText && part.disposition === 'inline'))) part.kind = 'attachment';
  else if (isText) part.kind = 'body';
  else if (part.disposition === 'inline' || part.contentId) part.kind = 'inline';
  else part.kind = 'attachment';
  return part;
}

export function parseMime(bytes: Uint8Array, limits: Partial<MimeLimits> = {}): ParsedMessage {
  const ctx: Ctx = { limits: { ...DEFAULT_LIMITS, ...limits }, count: 0, parts: [], issues: [], truncated: false };
  const src = binaryString(bytes).replace(/^\s*From [^\r\n]*\r?\n/, '');
  const root = parsePart(src, '1', 0, ctx);
  const attachments = ctx.parts.filter((p) => p.kind === 'attachment' || p.kind === 'message');
  let text = '';
  let html = '';
  for (const p of ctx.parts) {
    if (p.kind !== 'body' || !p.data) continue;
    const dec = decodeText(p.data, p.charset);
    if (dec.issue) p.issues.push(dec.issue);
    if (p.contentType === 'text/plain' && !text) text = dec.text;
    else if (p.contentType === 'text/html' && !html) html = dec.text;
  }
  return { root, headers: root.headers, parts: ctx.parts, attachments, text, html, issues: ctx.issues, truncated: ctx.truncated };
}

// ---------------------------------------------------------------------------
// Attachment inspection

export interface AttachmentReport {
  path: string;
  filename: string;
  declaredType: string;
  disposition: string;
  size: number;
  detected: SignatureMatch | null;
  validation: TypeValidation;
  nameFindings: NameFinding[];
  /** ZIP local header says the entry is encrypted (general-purpose flag bit 0). */
  encryptedZip: boolean;
  /** Declared type and detected content disagree. */
  typeMismatch: boolean;
  notes: string[];
}

export function inspectAttachment(part: MimePart): AttachmentReport {
  const data = part.data ?? new Uint8Array(0);
  const head = data.subarray(0, Math.max(SIGNATURE_HEADER_BYTES, 64));
  const filename = part.filename || '(no filename)';
  const detected = detectBest(head);
  const validation = validateFileType(part.filename || '', head);
  const nameFindings = part.filename ? inspectFilename(part.filename) : [];
  const encryptedZip = data.length > 8 && data[0] === 0x50 && data[1] === 0x4b && data[2] === 0x03 && data[3] === 0x04 && (data[6] & 1) === 1;
  const notes: string[] = [];
  let typeMismatch = false;
  if (detected && part.contentType !== 'application/octet-stream' && detected.mime && detected.mime !== part.contentType && !part.contentType.startsWith('text/')) {
    typeMismatch = true;
    notes.push(`Declared as ${part.contentType} but the content looks like ${detected.name} (${detected.mime}).`);
  }
  if (encryptedZip) notes.push('This ZIP is password-protected, so mail scanners could not look inside it. Password-protected archives are a common way to deliver malware.');
  if (part.kind === 'message') notes.push('An attached email (message/rfc822). Its own headers and attachments are listed separately.');
  return { path: part.path, filename, declaredType: part.contentType, disposition: part.disposition || '(none)', size: part.size, detected, validation, nameFindings, encryptedZip, typeMismatch, notes };
}
