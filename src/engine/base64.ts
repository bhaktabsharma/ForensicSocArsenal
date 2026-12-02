export interface Base64Decode {
  bytes: Uint8Array;
  /** Things the decoder tolerated or stripped, so the analyst knows what was changed in the INPUT text (never in decoded bytes). */
  notes: string[];
  urlSafe: boolean;
  /** MIME type from a data: URI prefix, if present. */
  mime: string | null;
}

const STD = /^[A-Za-z0-9+/]*$/;

/**
 * Tolerant Base64 / Base64URL decoder for forensic inputs: handles data: URIs, PEM armor, MIME line wrapping,
 * missing padding and the URL-safe alphabet. Throws an Error with the position of the first invalid character.
 */
export function decodeBase64Loose(input: string, maxChars = 200_000_000): Base64Decode {
  const notes: string[] = [];
  let s = input;
  let mime: string | null = null;
  if (s.length > maxChars) throw new Error(`Input is larger than the ${maxChars.toLocaleString()}-character limit.`);

  const dataUri = /^\s*data:([^;,]*)((?:;[^;,]*)*),/i.exec(s);
  if (dataUri) {
    if (!/;base64/i.test(dataUri[2])) throw new Error('This data: URI is not Base64-encoded.');
    mime = dataUri[1] || null;
    s = s.slice(dataUri[0].length);
    notes.push(`Removed data: URI prefix${mime ? ` (${mime})` : ''}.`);
  }
  if (/-----BEGIN [A-Z0-9 ]+-----/.test(s)) {
    s = s.replace(/-----(BEGIN|END) [A-Z0-9 ]+-----/g, '').replace(/^[A-Za-z-]+:.*$/gm, '');
    notes.push('Removed PEM armor lines.');
  }
  const stripped = s.replace(/\s+/g, '');
  if (stripped.length !== s.length) notes.push('Removed whitespace and line breaks.');
  s = stripped;
  if (!s) throw new Error('There is no Base64 data to decode.');

  const urlSafe = /[-_]/.test(s);
  if (urlSafe) {
    if (/[+/]/.test(s)) throw new Error('Mixes the standard (+ /) and URL-safe (- _) alphabets, which is not valid Base64.');
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    notes.push('Input uses the URL-safe alphabet (- and _).');
  }

  const padMatch = /=+$/.exec(s);
  const pad = padMatch ? padMatch[0].length : 0;
  const body = pad ? s.slice(0, -pad) : s;
  if (!STD.test(body)) {
    const i = [...body].findIndex((c) => !/[A-Za-z0-9+/]/.test(c));
    throw new Error(`Invalid Base64 character ${JSON.stringify(body[i])} at position ${i + 1} (after removing whitespace).`);
  }
  if (body.length % 4 === 1) throw new Error('Invalid Base64 length: a single leftover character cannot encode a byte (data is truncated or not Base64).');
  const needed = (4 - (body.length % 4)) % 4;
  if (pad > 2 || (pad > 0 && pad !== needed)) throw new Error(`Incorrect padding: ${pad} "=" found, ${needed} expected.`);
  if (pad === 0 && needed > 0) notes.push(`Padding was missing; ${needed} "=" assumed.`);

  const bin = atob(body + '='.repeat(needed));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return { bytes, notes, urlSafe, mime };
}

export function encodeBase64(bytes: Uint8Array, opts: { urlSafe?: boolean; padding?: boolean } = {}): string {
  let bin = '';
  const CH = 0x8000;
  for (let i = 0; i < bytes.length; i += CH) bin += String.fromCharCode(...bytes.subarray(i, i + CH));
  let out = btoa(bin);
  if (opts.urlSafe) out = out.replace(/\+/g, '-').replace(/\//g, '_');
  if (opts.padding === false) out = out.replace(/=+$/, '');
  return out;
}
