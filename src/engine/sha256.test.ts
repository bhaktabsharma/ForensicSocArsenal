import { describe, expect, it } from 'vitest';
import { base64Decode, base64NoPad, sha256, toHex } from './sha256';

const enc = (s: string) => new TextEncoder().encode(s);

describe('sha256', () => {
  it('matches the FIPS 180-4 and NIST vectors', () => {
    expect(toHex(sha256(enc('')))).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(toHex(sha256(enc('abc')))).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(toHex(sha256(enc('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')))).toBe('248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
  });
  it('handles lengths around the block boundary (55, 56, 64 bytes)', () => {
    // hashlib.sha256(b'a'*N).hexdigest() computed independently
    expect(toHex(sha256(enc('a'.repeat(55))))).toBe('9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318');
    expect(toHex(sha256(enc('a'.repeat(56))))).toBe('b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a');
    expect(toHex(sha256(enc('a'.repeat(64))))).toBe('ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb');
  });
});

describe('base64 helpers', () => {
  it('encodes without padding', () => {
    expect(base64NoPad(enc('Man'))).toBe('TWFu');
    expect(base64NoPad(enc('Ma'))).toBe('TWE');
    expect(base64NoPad(enc('M'))).toBe('TQ');
  });
  it('decodes strictly', () => {
    expect(new TextDecoder().decode(base64Decode('TWFu')!)).toBe('Man');
    expect(new TextDecoder().decode(base64Decode('TWE=')!)).toBe('Ma');
    expect(base64Decode('TW!u')).toBeNull();
    expect(base64Decode('T')).toBeNull();
    expect(base64Decode('')).toBeNull();
  });
});
