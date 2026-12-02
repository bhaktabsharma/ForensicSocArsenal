/**
 * JSON Web Token inspection. DECODE ONLY: signatures are never verified here, so nothing in this module can say a
 * token is authentic. Findings describe properties of the text that are worth a human look.
 */
import { scanJson } from './jsonformat';
import { describeDelta, formatInstantNs } from './timestamps';

export const JWT_NOT_VERIFIED = 'The signature was NOT verified. Decoded content is attacker-controlled input until the signature is checked with the correct key by the issuing system.';

export type FindingSeverity = 'high' | 'medium' | 'info';

export interface JwtFinding {
  id: string;
  severity: FindingSeverity;
  message: string;
}

export interface JwtClaimRow {
  name: string;
  meaning: string;
  value: unknown;
  /** For exp / nbf / iat: UTC time and distance from "now". */
  time?: { iso: string | null; relative: string | null };
}

export interface JwtDecoded {
  ok: true;
  kind: 'jws';
  header: Record<string, unknown>;
  payload: unknown;
  payloadText: string;
  /** False when the payload is not a JSON object (a JWS may carry any bytes). */
  payloadIsJsonObject: boolean;
  signature: { present: boolean; bytes: number; hex: string };
  claims: JwtClaimRow[];
  findings: JwtFinding[];
  verified: false;
  notice: string;
}

export type JwtResult = JwtDecoded | { ok: false; error: string; kind?: 'jwe'; header?: Record<string, unknown> };

const CLAIM_MEANING: Record<string, string> = {
  iss: 'Issuer',
  sub: 'Subject',
  aud: 'Audience',
  exp: 'Expiration time',
  nbf: 'Not valid before',
  iat: 'Issued at',
  jti: 'Token ID',
};

/** Strict-alphabet base64url decode. Throws Error with a readable reason. */
export function base64UrlDecode(seg: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(seg)) throw new Error('contains characters outside the base64url alphabet');
  if (seg.length % 4 === 1) throw new Error('has an impossible length for base64 (one stray character)');
  const std = seg.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((seg.length + 3) % 4);
  const bin = atob(std);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const utf8 = new TextDecoder('utf-8', { fatal: true });
const hexOf = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

/** Removes surrounding whitespace, quotes and an "Authorization: Bearer" prefix. */
export function cleanTokenText(input: string): string {
  let t = input.trim();
  t = t.replace(/^authorization\s*:\s*/i, '').replace(/^bearer\s+/i, '');
  t = t.replace(/^["'`]|["'`]$/g, '').trim();
  return t.replace(/\s+/g, '');
}

const EXPECTED_SIG_BYTES: Record<string, number> = { HS256: 32, HS384: 48, HS512: 64, ES256: 64, ES384: 96, ES512: 132, ES256K: 64, EDDSA: 64 };

function parseJsonPart(bytes: Uint8Array, what: string): { value: unknown; text: string; dupWarnings: string[] } | { error: string } {
  let text: string;
  try {
    text = utf8.decode(bytes);
  } catch {
    return { error: `The ${what} is not valid UTF-8 text.` };
  }
  const scan = scanJson(text);
  if (!scan.ok) return { error: `The ${what} is not valid JSON: ${scan.error.message} (line ${scan.error.line}, column ${scan.error.column}).` };
  const dupWarnings = scan.warnings.map((w) => `${what}: ${w.message}`);
  return { value: JSON.parse(text) as unknown, text, dupWarnings };
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** `nowSec` is injectable so results are testable; the UI passes the current time. */
export function analyzeJwt(input: string, nowSec: number = Date.now() / 1000): JwtResult {
  const token = cleanTokenText(input);
  if (!token) return { ok: false, error: 'Paste a JWT.' };
  const parts = token.split('.');
  if (parts.length !== 3 && parts.length !== 5) {
    return { ok: false, error: `A JWT has 3 dot-separated parts (JWS) or 5 (JWE); this text has ${parts.length}.` };
  }

  const findings: JwtFinding[] = [];
  const add = (id: string, severity: FindingSeverity, message: string) => findings.push({ id, severity, message });

  let headerBytes: Uint8Array;
  try {
    headerBytes = base64UrlDecode(parts[0]);
  } catch (e) {
    return { ok: false, error: `The header ${(e as Error).message}.` };
  }
  const h = parseJsonPart(headerBytes, 'header');
  if ('error' in h) return { ok: false, error: h.error };
  if (!isObject(h.value)) return { ok: false, error: 'The header must be a JSON object.' };
  const header = h.value;

  if (parts.length === 5) {
    return { ok: false, kind: 'jwe', header, error: 'This is an encrypted token (JWE, 5 parts). Its payload cannot be read without the decryption key; only the header is shown.' };
  }

  let payloadBytes: Uint8Array;
  try {
    payloadBytes = base64UrlDecode(parts[1]);
  } catch (e) {
    return { ok: false, error: `The payload ${(e as Error).message}.` };
  }
  let sigBytes: Uint8Array = new Uint8Array(0);
  let sigProblem: string | null = null;
  try {
    sigBytes = base64UrlDecode(parts[2]);
  } catch (e) {
    sigProblem = `The signature part ${(e as Error).message}.`;
  }

  let payload: unknown;
  let payloadText: string;
  let payloadIsJsonObject = false;
  const p = parseJsonPart(payloadBytes, 'payload');
  if ('error' in p) {
    payloadText = hexOf(payloadBytes);
    payload = null;
    add('payload-not-json', 'info', `${p.error} It is shown as hex. A JWS may legitimately carry any bytes, but a JWT claims set must be a JSON object.`);
  } else {
    payload = p.value;
    payloadText = p.text;
    payloadIsJsonObject = isObject(p.value);
    if (!payloadIsJsonObject) add('payload-not-object', 'info', 'The payload is JSON but not an object, so it is not a valid JWT claims set.');
  }
  for (const w of h.dupWarnings) add('dup-header', 'info', w);
  if ('dupWarnings' in p) for (const w of p.dupWarnings) add('dup-payload', 'info', w);

  // -- Header analysis -------------------------------------------------------
  const algRaw = header.alg;
  const alg = typeof algRaw === 'string' ? algRaw : null;
  if (algRaw === undefined) add('alg-missing', 'high', 'The header has no "alg". A verifier that defaults to "none" or guesses the algorithm can be tricked.');
  else if (alg === null) add('alg-type', 'medium', `"alg" is ${JSON.stringify(algRaw)}, not a string.`);
  else if (alg.toLowerCase() === 'none') {
    add('alg-none', 'high', `"alg" is "${alg}": the token declares itself unsigned. Any verifier that honours this accepts forged tokens (classic JWT "alg none" attack).`);
    if (alg !== 'none') add('alg-none-case', 'high', 'The spelling of "none" is not lower-case, a common filter-bypass variant.');
  } else if (/^HS(256|384|512)$/.test(alg)) {
    add('alg-hs', 'info', `${alg} is a symmetric MAC: whoever can verify the token can also forge it. If a server expecting RS*/ES* also accepts HS*, the public key can be abused as the HMAC secret (algorithm confusion).`);
  }
  for (const k of ['jku', 'x5u']) {
    if (k in header) add(`hdr-${k}`, 'medium', `The header contains "${k}", a URL the verifier may fetch keys from (${JSON.stringify(header[k])}). Unless the verifier restricts it to an allow-list, an attacker can point it at their own key set (SSRF / key injection).`);
  }
  for (const k of ['jwk', 'x5c']) {
    if (k in header) add(`hdr-${k}`, 'medium', `The header embeds its own key material ("${k}"). A verifier must never trust a key that arrives inside the token it is validating.`);
  }
  if (typeof header.kid === 'string' && /(\.\.|[\\/]|['";|`$<>]|%00|\u0000)/.test(header.kid)) {
    add('kid-injection', 'medium', `"kid" contains characters used in path-traversal or injection probes (${JSON.stringify(header.kid)}). If the server uses it to look up a key in a file or database, it may be exploitable.`);
  } else if ('kid' in header) {
    add('kid-present', 'info', '"kid" is chosen by whoever creates the token; a server must treat it as untrusted input when looking up the key.');
  }
  if ('crit' in header) add('hdr-crit', 'info', '"crit" lists header extensions the verifier must understand; a verifier that ignores it may skip a required check.');
  if (typeof header.typ === 'string' && header.typ.toUpperCase() !== 'JWT' && header.typ.toUpperCase() !== 'AT+JWT') add('typ-unusual', 'info', `"typ" is ${JSON.stringify(header.typ)}, not "JWT".`);

  // -- Signature ---------------------------------------------------------------
  const sigPresent = parts[2].length > 0;
  if (sigProblem) add('sig-encoding', 'medium', sigProblem);
  if (!sigPresent && alg && alg.toLowerCase() !== 'none') add('sig-empty', 'medium', `The signature part is empty although "alg" is "${alg}". It cannot be valid.`);
  if (sigPresent && alg && alg.toLowerCase() === 'none') add('sig-with-none', 'medium', 'A signature is present although "alg" is "none".');
  const expected = alg ? EXPECTED_SIG_BYTES[alg.toUpperCase()] : undefined;
  if (expected !== undefined && sigPresent && !sigProblem && sigBytes.length !== expected) {
    add('sig-length', 'medium', `${alg} signatures are ${expected} bytes; this one is ${sigBytes.length}. It cannot be a valid ${alg} signature.`);
  }
  if (/[+/=]/.test(parts.join(''))) add('not-base64url', 'info', 'A part uses "+", "/" or "=" , which are not part of base64url. Strict JWT libraries reject this; lenient ones accept it.');

  // -- Claims -------------------------------------------------------------------
  const claims: JwtClaimRow[] = [];
  if (payloadIsJsonObject) {
    const obj = payload as Record<string, unknown>;
    const order = ['iss', 'sub', 'aud', 'exp', 'nbf', 'iat', 'jti'];
    const names = [...order.filter((k) => k in obj), ...Object.keys(obj).filter((k) => !order.includes(k))];
    for (const name of names) {
      const row: JwtClaimRow = { name, meaning: CLAIM_MEANING[name] ?? 'Custom or application claim', value: obj[name] };
      if (name === 'exp' || name === 'nbf' || name === 'iat') {
        const v = obj[name];
        if (typeof v === 'number' && Number.isFinite(v)) {
          const sec = v > 1e11 ? v / 1000 : v;
          if (v > 1e11) add(`${name}-ms`, 'info', `"${name}" (${v}) looks like milliseconds. JWT NumericDate values are seconds; libraries that read this as seconds see a date thousands of years away.`);
          const iso = formatInstantNs(BigInt(Math.round(sec * 1000)) * 1_000_000n);
          row.time = { iso, relative: describeDelta(sec - nowSec) };
        } else {
          row.time = { iso: null, relative: null };
          add(`${name}-type`, 'medium', `"${name}" is ${JSON.stringify(v)}, not a number. Some libraries coerce strings, others skip the check.`);
        }
      }
      claims.push(row);
    }
    const num = (k: string) => (typeof obj[k] === 'number' && Number.isFinite(obj[k] as number) ? (obj[k] as number) : null);
    const exp = num('exp');
    const nbf = num('nbf');
    const iat = num('iat');
    const toSec = (v: number) => (v > 1e11 ? v / 1000 : v);
    if (exp === null && !('exp' in obj)) add('exp-missing', 'info', 'There is no "exp" claim: the token never expires on its own.');
    if (exp !== null) {
      if (toSec(exp) < nowSec) add('expired', 'info', `Expired ${describeDelta(toSec(exp) - nowSec)} (judged against this device's clock).`);
      if (iat !== null && toSec(exp) - toSec(iat) > 366 * 86_400) add('long-lived', 'info', `Lifetime ("exp" minus "iat") is about ${Math.round((toSec(exp) - toSec(iat)) / 86_400)} days.`);
    }
    if (nbf !== null && toSec(nbf) > nowSec) add('nbf-future', 'info', `Not valid yet: "nbf" is ${describeDelta(toSec(nbf) - nowSec)}.`);
    if (iat !== null && toSec(iat) > nowSec + 300) add('iat-future', 'info', `"iat" is ${describeDelta(toSec(iat) - nowSec)}: issued in the future, so either the clocks disagree or the token is forged.`);
    if (!('aud' in obj) && !('iss' in obj)) add('no-aud-iss', 'info', 'Neither "iss" nor "aud" is present, so the token cannot be tied to an issuer or intended recipient.');
  }

  const order: Record<FindingSeverity, number> = { high: 0, medium: 1, info: 2 };
  findings.sort((a, b) => order[a.severity] - order[b.severity]);

  return {
    ok: true,
    kind: 'jws',
    header,
    payload,
    payloadText,
    payloadIsJsonObject,
    signature: { present: sigPresent, bytes: sigBytes.length, hex: hexOf(sigBytes) },
    claims,
    findings,
    verified: false,
    notice: JWT_NOT_VERIFIED,
  };
}
