import { describe, expect, it } from 'vitest';
import { decodeBase64Loose, encodeBase64 } from './base64';

const text = (s: string) => new TextDecoder().decode(decodeBase64Loose(s).bytes);

describe('decodeBase64Loose', () => {
  it('decodes standard, unpadded, wrapped and URL-safe input', () => {
    expect(text('SGVsbG8=')).toBe('Hello');
    expect(text('SGVsbG8')).toBe('Hello');
    expect(text('SGVs\r\nbG8=\n')).toBe('Hello');
    expect(decodeBase64Loose('_-8').bytes).toEqual(new Uint8Array([0xff, 0xef]));
    expect(decodeBase64Loose('_-8').urlSafe).toBe(true);
  });

  it('reports what it stripped from the input', () => {
    const r = decodeBase64Loose('data:text/plain;base64,SGVsbG8=');
    expect(r.mime).toBe('text/plain');
    expect(r.notes.join(' ')).toMatch(/data: URI/);
    expect(decodeBase64Loose('SGVsbG8').notes.join(' ')).toMatch(/Padding was missing/);
    expect(decodeBase64Loose('-----BEGIN CERTIFICATE-----\nSGVsbG8=\n-----END CERTIFICATE-----').notes.join(' ')).toMatch(/PEM/);
  });

  it('rejects invalid input with a precise reason', () => {
    expect(() => decodeBase64Loose('SGVs*G8=')).toThrow(/position 5/);
    expect(() => decodeBase64Loose('A')).toThrow(/length/);
    expect(() => decodeBase64Loose('SGVsbG8===')).toThrow(/padding/i);
    expect(() => decodeBase64Loose('SG+s_G8=')).toThrow(/alphabets/);
    expect(() => decodeBase64Loose('   ')).toThrow(/no Base64/);
    expect(() => decodeBase64Loose('data:text/plain,hello')).toThrow(/not Base64/);
    expect(() => decodeBase64Loose('AAAA', 2)).toThrow(/limit/);
  });

  it('round-trips arbitrary bytes, including all 256 values and large buffers', () => {
    const all = Uint8Array.from({ length: 256 }, (_, i) => i);
    expect(decodeBase64Loose(encodeBase64(all)).bytes).toEqual(all);
    const big = new Uint8Array(200_000).map((_, i) => (i * 31) & 0xff);
    expect(decodeBase64Loose(encodeBase64(big, { urlSafe: true, padding: false })).bytes).toEqual(big);
  });
});
