import { describe, expect, it } from 'vitest';
import { decodeDos, describeDelta, formatInstantNs, instantToEpochs, interpretTimestamp, parseNumeric, plausibleFirst, unixUnitByMagnitude, type TsFormatId } from './timestamps';
import { analyzeJwt, base64UrlDecode, cleanTokenText } from './jwt';
import { generateUuids, parseUuid, uuidV4, uuidV7 } from './uuid';

const T = '2023-11-14T22:13:20.000Z'; // Unix 1700000000

const iso = (input: string, id: TsFormatId) => {
  const r = interpretTimestamp(input);
  if (!r.ok) throw new Error(r.error);
  return r.result.candidates.find((c) => c.id === id)!.iso;
};

describe('timestamps: known values (each epoch checked against an independent calculation)', () => {
  it.each<[string, TsFormatId]>([
    ['1700000000', 'unix-s'],
    ['1700000000000', 'unix-ms'],
    ['1700000000000000', 'unix-us'],
    ['1700000000000000000', 'unix-ns'],
    ['133444736000000000', 'filetime'], // 13344473600 s − 11644473600 s
    ['13344473600000000', 'webkit'],
    ['721692800', 'mac'], // 1700000000 − 978307200
    ['3782844800', 'hfs'], // 1700000000 + 2082844800
    ['638355968000000000', 'dotnet'], // (1700000000 + 62135596800) × 10^7
    ['1466872234', 'dos'],
  ])('%s as %s', (value, id) => {
    const got = iso(value, id);
    expect(got).toBe(id === 'dos' ? '2023-11-14T22:13:20' : T);
  });
  it('OLE dates', () => {
    expect(iso('45244.5', 'ole')).toBe('2023-11-14T12:00:00.000Z');
    expect(iso('25569', 'ole')).toBe('1970-01-01T00:00:00.000Z');
    expect(iso('0', 'ole')).toBe('1899-12-30T00:00:00.000Z');
  });
  it('keeps full precision where a double cannot', () => {
    expect(iso('133444736000000001', 'filetime')).toBe('2023-11-14T22:13:20.0000001Z');
    expect(iso('1700000000123456789', 'unix-ns')).toBe('2023-11-14T22:13:20.123456789Z');
    expect(iso('1700000000.25', 'unix-s')).toBe('2023-11-14T22:13:20.250Z');
  });
  it('epoch zero and negative values', () => {
    expect(iso('0', 'unix-s')).toBe('1970-01-01T00:00:00.000Z');
    expect(iso('-1', 'unix-s')).toBe('1969-12-31T23:59:59.000Z');
    expect(iso('-1500', 'unix-ms')).toBe('1969-12-31T23:59:58.500Z');
    expect(iso('0', 'filetime')).toBe('1601-01-01T00:00:00.000Z');
    expect(iso('0', 'dotnet')).toBe('0001-01-01T00:00:00.000Z');
    expect(iso('0', 'webkit')).toBe('1601-01-01T00:00:00.000Z');
    expect(iso('0', 'hfs')).toBe('1904-01-01T00:00:00.000Z');
    expect(iso('0', 'mac')).toBe('2001-01-01T00:00:00.000Z');
  });
  it('hex input and range limits', () => {
    expect(iso('0x1D9167E1C1F9000', 'filetime')).toBe(iso(String(BigInt('0x1D9167E1C1F9000')), 'filetime'));
    expect(iso('99999999999999999999999', 'unix-s')).toBeNull();
    expect(iso('253402300800', 'unix-s')).toBe('+010000-01-01T00:00:00.000Z');
  });
});

describe('timestamps: ambiguity and plausibility', () => {
  it('lists several interpretations and picks none', () => {
    const r = interpretTimestamp('1700000000');
    expect(r.ok).toBe(true);
    if (r.ok) {
      const plaus = r.result.candidates.filter((c) => c.plausible).map((c) => c.id);
      expect(plaus).toContain('unix-s');
      expect(r.result.candidates).toHaveLength(11);
      expect(plausibleFirst(r.result.candidates)[0].plausible).toBe(true);
      expect(plausibleFirst(r.result.candidates)).toHaveLength(11);
    }
  });
  it('a FILETIME-sized number is plausible only as FILETIME', () => {
    const r = interpretTimestamp('133444736000000000');
    if (!r.ok) throw new Error(r.error);
    expect(r.result.candidates.filter((c) => c.plausible).map((c) => c.id)).toEqual(['filetime']);
  });
  it('rejects text instead of guessing separators', () => {
    for (const bad of ['', 'abc', '1,700,000,000', '1_000', '12.3.4', '0x', '1e9']) expect(interpretTimestamp(bad).ok, bad).toBe(false);
    expect(parseNumeric('+5').ok).toBe(true);
  });
  it('unit by magnitude is only a suggestion with clear bands', () => {
    expect(unixUnitByMagnitude('1700000000')).toBe('unix-s');
    expect(unixUnitByMagnitude('1700000000000')).toBe('unix-ms');
    expect(unixUnitByMagnitude('1700000000000000')).toBe('unix-us');
    expect(unixUnitByMagnitude('1700000000000000000')).toBe('unix-ns');
    expect(unixUnitByMagnitude('x')).toBeNull();
  });
});

describe('timestamps: DOS/FAT', () => {
  it('decodes fields and rejects impossible dates', () => {
    const ok = decodeDos(1466872234n);
    expect('iso' in ok && ok.iso).toBe('2023-11-14T22:13:20');
    expect('error' in decodeDos(0n)).toBe(true); // month 0
    expect('error' in decodeDos(BigInt((((2023 - 1980) << 9) | (2 << 5) | 30) * 65536))).toBe(true); // 30 Feb
    expect('error' in decodeDos(0x1_0000_0000n)).toBe(true);
    expect('error' in decodeDos(BigInt(((43 << 9) | (11 << 5) | 14) * 65536 + (25 << 11)))).toBe(true); // hour 25
  });
  it('is labelled as non-UTC', () => {
    const r = interpretTimestamp('1466872234');
    if (!r.ok) throw new Error();
    const dos = r.result.candidates.find((c) => c.id === 'dos')!;
    expect(dos.utc).toBe(false);
    expect(dos.note).toMatch(/not UTC/);
  });
});

describe('timestamps: date to epoch values', () => {
  it('produces the same numbers the decoder accepts (round trip through every format)', () => {
    const ms = Date.UTC(2023, 10, 14, 22, 13, 20, 0);
    const vals = instantToEpochs(ms);
    const byId = Object.fromEntries(vals.map((v) => [v.id, v.value]));
    expect(byId['unix-s']).toBe('1700000000');
    expect(byId['unix-ms']).toBe('1700000000000');
    expect(byId['unix-us']).toBe('1700000000000000');
    expect(byId['unix-ns']).toBe('1700000000000000000');
    expect(byId['filetime']).toBe('133444736000000000');
    expect(byId['webkit']).toBe('13344473600000000');
    expect(byId['mac']).toBe('721692800.000');
    expect(byId['hfs']).toBe('3782844800');
    expect(byId['dotnet']).toBe('638355968000000000');
    expect(byId['ole']).toBe('45244.925925926');
    expect(byId['dos']).toBe('1466872234');
    for (const v of vals) expect(iso(v.value!, v.id), v.id).toMatch(/^2023-11-14T22:13:20/);
  });
  it('handles dates before 1970 and outside the DOS range', () => {
    const vals = instantToEpochs(Date.UTC(1969, 11, 31, 23, 59, 59));
    expect(vals.find((v) => v.id === 'unix-s')!.value).toBe('-1');
    expect(vals.find((v) => v.id === 'dos')!.value).toBeNull();
    expect(vals.find((v) => v.id === 'mac')!.value).toMatch(/^-/);
  });
  it('formatInstantNs and describeDelta', () => {
    expect(formatInstantNs(0n)).toBe('1970-01-01T00:00:00.000Z');
    expect(formatInstantNs(-1n)).toBe('1969-12-31T23:59:59.999999999Z');
    expect(describeDelta(3 * 3600 + 5 * 60)).toBe('in 3 h 5 min');
    expect(describeDelta(-(2 * 86400 + 4 * 3600))).toBe('2 d 4 h ago');
    expect(describeDelta(0)).toBe('now');
  });
});

// --- JWT ---------------------------------------------------------------------------------------------------------
const b64u = (s: string | Uint8Array) => {
  const bytes = typeof s === 'string' ? new TextEncoder().encode(s) : s;
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const jwt = (header: unknown, payload: unknown, sig: string | Uint8Array = '') => `${b64u(typeof header === 'string' ? header : JSON.stringify(header))}.${b64u(typeof payload === 'string' ? payload : JSON.stringify(payload))}.${typeof sig === 'string' ? sig : b64u(sig)}`;
const NOW = 1_700_000_000;
const ids = (t: string, now = NOW) => {
  const r = analyzeJwt(t, now);
  if (!r.ok) throw new Error(r.error);
  return r.findings.map((f) => f.id);
};

describe('JWT decoding', () => {
  it('decodes a normal HS256 token and always says the signature is not verified', () => {
    const sig = new Uint8Array(32).fill(7);
    const r = analyzeJwt(jwt({ alg: 'HS256', typ: 'JWT' }, { iss: 'me', sub: 'u1', aud: 'api', exp: NOW + 3600, iat: NOW - 60, role: 'admin' }, sig), NOW);
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.verified).toBe(false);
      expect(r.notice).toMatch(/NOT verified/);
      expect(r.header).toEqual({ alg: 'HS256', typ: 'JWT' });
      expect(r.signature).toMatchObject({ present: true, bytes: 32 });
      expect(r.claims.map((c) => c.name)).toEqual(['iss', 'sub', 'aud', 'exp', 'iat', 'role']);
      const exp = r.claims.find((c) => c.name === 'exp')!;
      expect(exp.time).toEqual({ iso: '2023-11-14T23:13:20.000Z', relative: 'in 1 h' });
      expect(r.findings.some((f) => f.severity === 'high')).toBe(false);
    }
  });
  it('flags alg none, including odd spellings, and a missing alg', () => {
    expect(ids(jwt({ alg: 'none' }, { sub: 'a' }))).toContain('alg-none');
    expect(ids(jwt({ alg: 'NoNe' }, { sub: 'a' }))).toEqual(expect.arrayContaining(['alg-none', 'alg-none-case']));
    expect(ids(jwt({ typ: 'JWT' }, { sub: 'a' }))).toContain('alg-missing');
    const r = analyzeJwt(jwt({ alg: 'none' }, { sub: 'a' }), NOW);
    if (r.ok) expect(r.findings[0].severity).toBe('high');
  });
  it('flags header key-injection vectors and suspicious kid', () => {
    expect(ids(jwt({ alg: 'RS256', jku: 'https://evil.example/k.json' }, { sub: 'a' }, new Uint8Array(256)))).toContain('hdr-jku');
    expect(ids(jwt({ alg: 'RS256', jwk: { kty: 'RSA' } }, { sub: 'a' }, new Uint8Array(256)))).toContain('hdr-jwk');
    expect(ids(jwt({ alg: 'HS256', kid: '../../dev/null' }, { sub: 'a' }, new Uint8Array(32)))).toContain('kid-injection');
    expect(ids(jwt({ alg: 'HS256', kid: "' OR 1=1--" }, { sub: 'a' }, new Uint8Array(32)))).toContain('kid-injection');
    expect(ids(jwt({ alg: 'HS256', kid: 'key-2023' }, { sub: 'a' }, new Uint8Array(32)))).toContain('kid-present');
  });
  it('evaluates exp / nbf / iat against the supplied clock', () => {
    expect(ids(jwt({ alg: 'HS256' }, { exp: NOW - 10 }, new Uint8Array(32)))).toContain('expired');
    expect(ids(jwt({ alg: 'HS256' }, { exp: NOW + 10 }, new Uint8Array(32)))).not.toContain('expired');
    expect(ids(jwt({ alg: 'HS256' }, { nbf: NOW + 1000 }, new Uint8Array(32)))).toContain('nbf-future');
    expect(ids(jwt({ alg: 'HS256' }, { iat: NOW + 99999 }, new Uint8Array(32)))).toContain('iat-future');
    expect(ids(jwt({ alg: 'HS256' }, { sub: 'x' }, new Uint8Array(32)))).toContain('exp-missing');
    expect(ids(jwt({ alg: 'HS256' }, { iat: NOW, exp: NOW + 3 * 366 * 86400 }, new Uint8Array(32)))).toContain('long-lived');
  });
  it('catches wrong claim types and millisecond timestamps', () => {
    expect(ids(jwt({ alg: 'HS256' }, { exp: '1700000000' }, new Uint8Array(32)))).toContain('exp-type');
    const ms = ids(jwt({ alg: 'HS256' }, { exp: (NOW + 60) * 1000 }, new Uint8Array(32)));
    expect(ms).toContain('exp-ms');
    expect(ms).not.toContain('expired');
  });
  it('checks signature presence and length against the algorithm', () => {
    expect(ids(jwt({ alg: 'HS256' }, { sub: 'a' }, ''))).toContain('sig-empty');
    expect(ids(jwt({ alg: 'HS256' }, { sub: 'a' }, new Uint8Array(10)))).toContain('sig-length');
    expect(ids(jwt({ alg: 'ES256' }, { sub: 'a' }, new Uint8Array(64)))).not.toContain('sig-length');
    expect(ids(jwt({ alg: 'none' }, { sub: 'a' }, new Uint8Array(5)))).toContain('sig-with-none');
  });
  it('tolerates a non-JSON payload (shown as hex) and reports duplicate keys', () => {
    const r = analyzeJwt(jwt({ alg: 'HS256' }, 'plain text', new Uint8Array(32)), NOW);
    expect(r.ok && !r.payloadIsJsonObject && r.payloadText).toBe('706c61696e2074657874');
    expect(ids(jwt({ alg: 'HS256' }, '{"sub":"a","sub":"b"}', new Uint8Array(32)))).toContain('dup-payload');
  });
  it('strips Bearer prefixes and quotes', () => {
    const t = jwt({ alg: 'HS256' }, { sub: 'a' }, new Uint8Array(32));
    expect(cleanTokenText(`Authorization: Bearer "${t}"`)).toBe(t);
    expect(analyzeJwt(`Bearer ${t}\n`, NOW).ok).toBe(true);
  });
  it('explains JWE and malformed input without throwing', () => {
    const jwe = `${b64u('{"alg":"RSA-OAEP","enc":"A256GCM"}')}.a.b.c.d`;
    const r = analyzeJwt(jwe, NOW);
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.kind).toBe('jwe');
      expect(r.header).toMatchObject({ enc: 'A256GCM' });
    }
    for (const bad of ['', 'a.b', 'a.b.c.d', '!!!.e30.', `${b64u('[]')}.e30.`, `${b64u('{bad')}.e30.`, 'e30.@@@.', 'e30.A.']) {
      const x = analyzeJwt(bad, NOW);
      expect(x.ok, bad).toBe(false);
    }
  });
  it('strict base64url decoding', () => {
    expect(Array.from(base64UrlDecode('AQID'))).toEqual([1, 2, 3]);
    expect(Array.from(base64UrlDecode('-_8'))).toEqual([251, 255]);
    expect(() => base64UrlDecode('a+b')).toThrow();
    expect(() => base64UrlDecode('A')).toThrow();
  });
});

// --- UUID --------------------------------------------------------------------------------------------------------
describe('UUID generation', () => {
  it('v4 has the right version/variant and is unique', () => {
    const set = new Set<string>();
    for (let i = 0; i < 500; i++) {
      const u = uuidV4();
      expect(u).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
      set.add(u);
    }
    expect(set.size).toBe(500);
  });
  it('v7 embeds the time, and a same-millisecond batch stays unique and sorted', () => {
    const now = 1_645_557_742_000;
    const list = generateUuids('v7', 3000, now);
    expect(new Set(list).size).toBe(3000);
    expect([...list].sort()).toEqual(list);
    for (const u of list) expect(u).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(list[0].replace(/-/g, '').slice(0, 12)).toBe('017f22e279b0');
    const p = parseUuid(uuidV7(now));
    expect(p.ok && p.timestamp?.iso).toBe('2022-02-22T19:22:22.000Z');
  });
  it('limits batch size', () => {
    expect(generateUuids('v4', 1_000_000)).toHaveLength(10_000);
    expect(generateUuids('v4', -5)).toHaveLength(0);
  });
});

describe('UUID inspection', () => {
  it('decodes the RFC 9562 v1 and v7 example vectors', () => {
    const v1 = parseUuid('C232AB00-9414-11EC-B3C8-9F6BDECED846');
    expect(v1.ok).toBe(true);
    if (v1.ok) {
      expect(v1.version).toBe(1);
      expect(v1.timestamp?.iso).toBe('2022-02-22T19:22:22.000Z');
      expect(v1.clockSequence).toBe(0x33c8);
      expect(v1.node).toMatchObject({ hex: '9f:6b:de:ce:d8:46', multicast: true });
      expect(v1.canonical).toBe('c232ab00-9414-11ec-b3c8-9f6bdeced846');
    }
    const v7 = parseUuid('017F22E2-79B0-7CC3-98C4-DC0C0C07398F');
    expect(v7.ok && v7.version).toBe(7);
    expect(v7.ok && v7.timestamp?.iso).toBe('2022-02-22T19:22:22.000Z');
  });
  it('decodes v6 (reordered v1) to the same instant as the matching v1', () => {
    // RFC 9562 A.2: v6 example for the same timestamp
    const v6 = parseUuid('1EC9414C-232A-6B00-B3C8-9F6BDECED846');
    expect(v6.ok && v6.version).toBe(6);
    expect(v6.ok && v6.timestamp?.iso).toBe('2022-02-22T19:22:22.000Z');
  });
  it('accepts braces, urn and bare forms; rejects the rest', () => {
    const c = '550e8400-e29b-41d4-a716-446655440000';
    for (const form of [c, c.toUpperCase(), `{${c}}`, `urn:uuid:${c}`, c.replace(/-/g, '')]) {
      const r = parseUuid(form);
      expect(r.ok && r.canonical, form).toBe(c);
    }
    for (const bad of ['', 'xyz', c.slice(1), `${c}0`, '550e8400e29b41d4a71644665544000g']) expect(parseUuid(bad).ok, bad).toBe(false);
  });
  it('identifies nil, max, v4, name-based and non-RFC variants', () => {
    expect(parseUuid('00000000-0000-0000-0000-000000000000')).toMatchObject({ isNil: true, version: null });
    expect(parseUuid('ffffffff-ffff-ffff-ffff-ffffffffffff')).toMatchObject({ isMax: true });
    const v4 = parseUuid('550e8400-e29b-41d4-a716-446655440000');
    expect(v4.ok && v4.version).toBe(4);
    expect(v4.ok && v4.variant).toMatch(/RFC/);
    expect(v4.ok && v4.timestamp).toBeUndefined();
    const v5 = parseUuid('886313e1-3b8a-5372-9b90-0c9aee199e5d');
    expect(v5.ok && v5.version).toBe(5);
    const ms = parseUuid('6ba7b810-9dad-11d1-c0b4-00c04fd430c8');
    expect(ms.ok && ms.variant).toMatch(/Microsoft/);
    expect(ms.ok && ms.timestamp).toBeUndefined();
  });
});
