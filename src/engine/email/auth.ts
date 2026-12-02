/**
 * Email authentication headers: Authentication-Results (RFC 8601), Received-SPF (RFC 7208 §9.1) and DKIM-Signature
 * (RFC 6376). This module PARSES what the headers claim. It never verifies a signature or queries DNS.
 *
 * Forensic caveat: any header can be forged by the sender. An Authentication-Results header is only meaningful when
 * it was added by a server you trust, and (per RFC 8601 §5) a receiver should strip pre-existing ones that claim its
 * own identity. So results are reported per header with their position, never merged into one verdict.
 */
import { domainsAligned } from './domain';
import { getAll, normDomain, type HeaderField } from './text';

export type Severity = 'high' | 'medium' | 'low' | 'info';
export interface AuthFinding {
  severity: Severity;
  code: string;
  message: string;
}

// ---------------------------------------------------------------------------
// Authentication-Results

export interface AuthMethodResult {
  method: string;
  result: string;
  reason?: string;
  /** ptype.property -> value, e.g. "smtp.mailfrom" -> "a@example.com". */
  props: Record<string, string>;
  comment?: string;
}

export interface AuthResultsHeader {
  /** Header position in the message (0 = top). */
  index: number;
  authservId: string;
  version?: string;
  results: AuthMethodResult[];
  raw: string;
  noResults: boolean;
}

function splitTop(s: string, sep: string): string[] {
  const parts: string[] = [];
  let cur = '';
  let depth = 0;
  let q = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) {
      cur += c;
      if (c === '\\') cur += s[++i] ?? '';
      else if (c === '"') q = false;
      continue;
    }
    if (c === '"') q = true;
    else if (c === '(') depth++;
    else if (c === ')' && depth > 0) depth--;
    if (c === sep && depth === 0) {
      parts.push(cur);
      cur = '';
    } else cur += c;
  }
  parts.push(cur);
  return parts;
}

function takeComments(s: string): { text: string; comments: string[] } {
  const comments: string[] = [];
  let out = '';
  let depth = 0;
  let cur = '';
  let q = false;
  for (const c of s) {
    if (q) {
      out += c;
      if (c === '"') q = false;
    } else if (depth > 0) {
      if (c === '(') {
        depth++;
        cur += c;
      } else if (c === ')') {
        depth--;
        if (depth === 0) {
          comments.push(cur.trim());
          cur = '';
        } else cur += c;
      } else cur += c;
    } else if (c === '(') depth = 1;
    else {
      if (c === '"') q = true;
      out += c;
    }
  }
  return { text: out.replace(/\s+/g, ' ').trim(), comments };
}

const unq = (v: string) => (v.length >= 2 && v.startsWith('"') && v.endsWith('"') ? v.slice(1, -1).replace(/\\(.)/g, '$1') : v);

export function parseAuthenticationResults(f: HeaderField): AuthResultsHeader {
  const segments = splitTop(f.value, ';');
  const head = takeComments(segments[0]).text;
  const [authservId = '', version] = head.split(/\s+/);
  const results: AuthMethodResult[] = [];
  let noResults = false;
  for (const seg of segments.slice(1)) {
    const { text, comments } = takeComments(seg);
    if (!text) continue;
    if (/^none$/i.test(text)) {
      noResults = true;
      continue;
    }
    const m = /^([A-Za-z0-9_-]+(?:\/\d+)?)\s*=\s*([A-Za-z0-9_-]+)(.*)$/.exec(text);
    if (!m) continue;
    const res: AuthMethodResult = { method: m[1].toLowerCase(), result: m[2].toLowerCase(), props: {}, comment: comments[0] };
    const rest = m[3];
    const reason = /\breason\s*=\s*("(?:[^"\\]|\\.)*"|\S+)/i.exec(rest);
    if (reason) res.reason = unq(reason[1]);
    for (const p of rest.matchAll(/\b([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\s*=\s*("(?:[^"\\]|\\.)*"|[^\s;]+)/g)) res.props[p[1].toLowerCase()] = unq(p[2]);
    results.push(res);
  }
  return { index: f.index, authservId, version, results, raw: f.value, noResults: noResults && results.length === 0 };
}

// ---------------------------------------------------------------------------
// Received-SPF

export interface ReceivedSpf {
  index: number;
  result: string;
  comment?: string;
  /** key=value pairs such as client-ip, envelope-from, helo, identity, receiver, mechanism. */
  props: Record<string, string>;
  raw: string;
}

export function parseReceivedSpf(f: HeaderField): ReceivedSpf {
  const { text, comments } = takeComments(f.value);
  const result = (/^([A-Za-z]+)/.exec(text)?.[1] ?? '').toLowerCase();
  const props: Record<string, string> = {};
  for (const m of text.matchAll(/\b([A-Za-z][A-Za-z0-9_-]*)\s*=\s*("(?:[^"\\]|\\.)*"|[^;\s]+)/g)) props[m[1].toLowerCase()] = unq(m[2]).replace(/;$/, '');
  return { index: f.index, result, comment: comments[0], props, raw: f.value };
}

// ---------------------------------------------------------------------------
// DKIM-Signature

export interface DkimSignature {
  index: number;
  tags: Record<string, string>;
  version: string;
  algorithm: string;
  domain: string;
  selector: string;
  headersSigned: string[];
  canonicalization: { header: string; body: string };
  bodyHash: string;
  signatureBytes: number | null;
  signedAt: number | null;
  expiresAt: number | null;
  identity: string;
  bodyLimit: number | null;
  findings: AuthFinding[];
  raw: string;
}

export function parseTagList(value: string): { tags: Record<string, string>; duplicates: string[]; malformed: string[] } {
  const tags: Record<string, string> = {};
  const duplicates: string[] = [];
  const malformed: string[] = [];
  for (const part of value.split(';')) {
    const t = part.trim();
    if (!t) continue;
    const eq = t.indexOf('=');
    if (eq <= 0) {
      malformed.push(t.slice(0, 40));
      continue;
    }
    const name = t.slice(0, eq).trim().toLowerCase();
    const v = t.slice(eq + 1).replace(/\s+/g, ' ').trim();
    if (name in tags) duplicates.push(name);
    else tags[name] = v;
  }
  return { tags, duplicates, malformed };
}

const b64Bytes = (s: string): number | null => {
  const t = s.replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(t) || t.length % 4 === 1) return null;
  return Math.floor((t.length * 3) / 4) - (t.endsWith('==') ? 2 : t.endsWith('=') ? 1 : 0);
};

export function analyzeDkimSignature(f: HeaderField, fromDomain?: string, nowSec = Math.floor(Date.now() / 1000)): DkimSignature {
  const { tags, duplicates, malformed } = parseTagList(f.value);
  const findings: AuthFinding[] = [];
  const add = (severity: Severity, code: string, message: string) => findings.push({ severity, code, message });
  const num = (k: string): number | null => (tags[k] !== undefined && /^\d+$/.test(tags[k]) ? Number(tags[k]) : null);

  for (const r of ['v', 'a', 'b', 'bh', 'd', 'h', 's']) if (tags[r] === undefined) add('high', 'missing-tag', `Required tag "${r}=" is missing, so this is not a valid DKIM signature.`);
  if (duplicates.length) add('medium', 'duplicate-tag', `Tag(s) repeated: ${[...new Set(duplicates)].join(', ')}. RFC 6376 §3.2 makes a signature with duplicate tags invalid.`);
  if (malformed.length) add('low', 'malformed', `Unparseable fragment(s): ${malformed.join(', ')}.`);
  if (tags.v !== undefined && tags.v !== '1') add('high', 'version', `Version is "${tags.v}"; only 1 is defined.`);

  const algorithm = (tags.a ?? '').toLowerCase();
  if (algorithm === 'rsa-sha1') add('medium', 'sha1', 'rsa-sha1 is deprecated: RFC 8301 says signers must not use it and verifiers must not accept it.');
  else if (algorithm && !['rsa-sha256', 'ed25519-sha256'].includes(algorithm)) add('medium', 'algorithm', `Unrecognised algorithm "${algorithm}".`);

  const headersSigned = (tags.h ?? '').split(':').map((x) => x.trim().toLowerCase()).filter(Boolean);
  if (tags.h !== undefined && !headersSigned.includes('from')) add('high', 'from-unsigned', 'The From header is not in h=. RFC 6376 §5.4 requires it to be signed, so this signature is invalid and proves nothing about the sender.');
  const unsignedCommon = ['subject', 'date', 'to'].filter((h) => tags.h !== undefined && !headersSigned.includes(h));
  if (unsignedCommon.length && headersSigned.includes('from')) add('low', 'unsigned-headers', `Not covered by the signature: ${unsignedCommon.join(', ')}. Those headers could be altered after signing.`);

  const bodyLimit = num('l');
  if (tags.l !== undefined) add('medium', 'body-length', `l=${tags.l} limits how much of the body is signed; content appended after that point is not covered (RFC 6376 §8.2).`);

  const d = normDomain(tags.d ?? '');
  const identity = tags.i ?? '';
  const idDomain = identity.includes('@') ? normDomain(identity.slice(identity.lastIndexOf('@') + 1)) : normDomain(identity);
  if (identity && d && idDomain && idDomain !== d && !idDomain.endsWith('.' + d)) add('high', 'identity-domain', `i= (${identity}) is not in the signing domain d=${d}, which RFC 6376 §6.1.1 requires; the signature is invalid.`);
  if (fromDomain && d) {
    if (!domainsAligned(d, fromDomain, 'strict') && domainsAligned(d, fromDomain, 'relaxed')) add('info', 'relaxed-aligned', `d=${d} is not identical to the From domain (${fromDomain}) but shares its registrable domain (relaxed alignment, approximate).`);
    else if (!domainsAligned(d, fromDomain, 'relaxed')) add('medium', 'not-aligned', `d=${d} is unrelated to the From domain (${fromDomain}). A valid signature from another domain proves that domain signed it, not the From address; DMARC would not count it.`);
  }

  const signedAt = num('t');
  const expiresAt = num('x');
  if (expiresAt !== null && expiresAt < nowSec) add('low', 'expired', `x= says the signature expired ${new Date(expiresAt * 1000).toISOString()}. Expiry is normal for old mail; it matters only if you are verifying now.`);
  if (signedAt !== null && signedAt > nowSec + 300) add('medium', 'future-timestamp', `t= is in the future (${new Date(signedAt * 1000).toISOString()}) relative to this device's clock.`);
  if (signedAt !== null && expiresAt !== null && expiresAt < signedAt) add('medium', 'expiry-before-signing', 'x= is earlier than t=.');

  const bh = tags.bh ? b64Bytes(tags.bh) : null;
  if (tags.bh && bh === null) add('medium', 'bh-invalid', 'bh= is not valid Base64.');
  else if (bh !== null) {
    const expect = algorithm.endsWith('sha256') ? 32 : algorithm.endsWith('sha1') ? 20 : null;
    if (expect !== null && bh !== expect) add('medium', 'bh-length', `bh= decodes to ${bh} bytes but ${algorithm} produces ${expect}.`);
  }
  const sigBytes = tags.b ? b64Bytes(tags.b) : null;
  if (tags.b && sigBytes === null) add('medium', 'b-invalid', 'b= is not valid Base64.');
  if (sigBytes !== null && algorithm === 'ed25519-sha256' && sigBytes !== 64) add('medium', 'b-length', `An Ed25519 signature is 64 bytes; b= is ${sigBytes}.`);
  if (sigBytes !== null && algorithm.startsWith('rsa-') && sigBytes < 128) add('medium', 'weak-key', `b= is ${sigBytes * 8} bits, which implies an RSA key under 1024 bits (RFC 8301 forbids signing or verifying below 1024). The actual key size lives in DNS and was not checked.`);

  const [hc, bc] = (tags.c ?? 'simple/simple').toLowerCase().split('/');
  add('info', 'not-verified', 'Parsed only. The cryptographic signature was NOT verified: that needs the public key from DNS and the exact original message bytes.');

  return {
    index: f.index, tags, version: tags.v ?? '', algorithm, domain: d, selector: tags.s ?? '', headersSigned, canonicalization: { header: hc || 'simple', body: bc || hc || 'simple' },
    bodyHash: tags.bh ?? '', signatureBytes: sigBytes, signedAt, expiresAt, identity, bodyLimit, findings, raw: f.value,
  };
}

// ---------------------------------------------------------------------------
// Whole-message summary

export interface AuthSummary {
  authResults: AuthResultsHeader[];
  receivedSpf: ReceivedSpf[];
  dkim: DkimSignature[];
  /** ARC sets are listed, not validated. */
  arc: { instance: number; kind: string; raw: string }[];
  findings: AuthFinding[];
}

export function analyzeAuthentication(fields: HeaderField[], fromDomain?: string, nowSec?: number): AuthSummary {
  const authResults = getAll(fields, 'authentication-results').map(parseAuthenticationResults);
  const receivedSpf = getAll(fields, 'received-spf').map(parseReceivedSpf);
  const dkim = getAll(fields, 'dkim-signature').map((f) => analyzeDkimSignature(f, fromDomain, nowSec));
  const arc: AuthSummary['arc'] = [];
  for (const kind of ['arc-authentication-results', 'arc-message-signature', 'arc-seal']) {
    for (const f of getAll(fields, kind)) arc.push({ instance: Number(/\bi=(\d+)/.exec(f.value)?.[1] ?? 0), kind, raw: f.value });
  }
  const findings: AuthFinding[] = [];
  const add = (severity: Severity, code: string, message: string) => findings.push({ severity, code, message });

  const ids = new Set(authResults.map((a) => a.authservId.toLowerCase()).filter(Boolean));
  if (authResults.length > 1) {
    add('medium', 'multiple-ar', `${authResults.length} Authentication-Results headers from ${ids.size} authserv-id(s): ${[...ids].join(', ')}. Only the one added by your own receiving server can be trusted; senders can forge the others.`);
  }
  if (authResults.length === 0 && receivedSpf.length === 0 && dkim.length === 0) add('info', 'no-auth-headers', 'No authentication headers are present (common when headers were stripped or the message was never received by an authenticating server).');

  for (const a of authResults) {
    for (const r of a.results) {
      if (r.method === 'dkim' && r.result === 'pass' && dkim.length === 0) add('medium', 'dkim-pass-no-signature', `Authentication-Results #${a.index} reports dkim=pass but the message has no DKIM-Signature header. That is inconsistent, and a sign the result may be forged.`);
      if (r.method === 'spf' && r.result === 'pass' && r.props['smtp.mailfrom'] && fromDomain) {
        const mf = normDomain(r.props['smtp.mailfrom'].includes('@') ? r.props['smtp.mailfrom'].split('@').pop()! : r.props['smtp.mailfrom']);
        if (mf && !domainsAligned(mf, fromDomain)) add('low', 'spf-not-aligned', `spf=pass applies to ${mf}, not to the From domain ${fromDomain}; DMARC would not count it as aligned.`);
      }
      if (r.method === 'dmarc' && r.result === 'fail') add('medium', 'dmarc-fail', `Authentication-Results #${a.index} reports dmarc=fail${r.props['policy.dmarc'] ? ` (policy ${r.props['policy.dmarc']})` : ''}.`);
    }
  }
  return { authResults, receivedSpf, dkim, arc, findings };
}
