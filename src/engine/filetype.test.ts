import { describe, expect, it } from 'vitest';
import { detectBest, detectSignatures, analyzeText, extensionOf, SIGNATURE_HEADER_BYTES } from './signatures';
import { detectMime, inspectFilename, maxSeverity, validateFileType } from './filetype';
import { fromHex } from './bytes';

const hex = (s: string) => fromHex(s);
const ascii = (s: string) => new TextEncoder().encode(s);
const pad = (b: Uint8Array, n: number) => {
  const out = new Uint8Array(Math.max(n, b.length));
  out.set(b);
  return out;
};

describe('signature detection', () => {
  it('identifies common formats from their magic bytes', () => {
    expect(detectBest(hex('89504E470D0A1A0A0000000D'))?.id).toBe('png');
    expect(detectBest(hex('FFD8FFE000104A464946'))?.id).toBe('jpeg');
    expect(detectBest(ascii('%PDF-1.7\n'))?.id).toBe('pdf');
    expect(detectBest(hex('377ABCAF271C0004'))?.id).toBe('7z');
    expect(detectBest(hex('1F8B0800'))?.id).toBe('gzip');
    expect(detectBest(hex('7F454C46020101'))?.id).toBe('elf');
    expect(detectBest(hex('D0CF11E0A1B11AE1'))?.id).toBe('ole2');
  });

  it('matches wildcard patterns (WebP, WAV, AVI)', () => {
    expect(detectBest(hex('52494646 24000000 57454250'))?.id).toBe('webp');
    expect(detectBest(hex('52494646 24000000 57415645'))?.id).toBe('wav');
    expect(detectBest(hex('52494646 24000000 41564920'))?.id).toBe('avi');
    expect(detectSignatures(hex('52494646 24000000 41564920')).some((m) => m.id === 'webp')).toBe(false);
  });

  it('detects signatures at non-zero offsets (tar, prefetch, GPT, ISO)', () => {
    const tar = pad(new Uint8Array(0), 512);
    tar.set(ascii('ustar'), 257);
    expect(detectBest(tar)?.id).toBe('tar');
    expect(detectBest(hex('00000000 53434341 00000000'))?.id).toBe('pf-scca');
    const gpt = pad(new Uint8Array(0), 600);
    gpt.set(ascii('EFI PART'), 512);
    expect(detectSignatures(gpt).some((m) => m.id === 'gpt')).toBe(true);
    const iso = pad(new Uint8Array(0), 0x8001 + 10);
    iso.set(ascii('CD001'), 0x8001);
    expect(detectBest(iso)?.id).toBe('iso9660');
    expect(SIGNATURE_HEADER_BYTES).toBeGreaterThan(0x8001 + 5);
  });

  it('upgrades MZ to a PE only when the PE header is really present', () => {
    const pe = pad(hex('4D5A'), 256);
    pe[0x3c] = 0x80;
    pe.set(hex('50450000'), 0x80);
    expect(detectBest(pe)?.id).toBe('pe');
    const dos = pad(hex('4D5A'), 256);
    dos[0x3c] = 0x80; // points to zeros, not "PE\0\0"
    const m = detectBest(dos)!;
    expect(m.id).toBe('mz');
    expect(m.note).toMatch(/without a PE signature/);
  });

  it('disambiguates CAFEBABE between Java classes and Mach-O fat binaries', () => {
    expect(detectBest(hex('CAFEBABE00000034'))?.id).toBe('java-class');
    expect(detectBest(hex('CAFEBABE00000002'))?.id).toBe('macho-fat');
  });

  it('identifies ISO base media brands and ZIP-based containers', () => {
    expect(detectBest(hex('00000018 66747970 68656963 00000000'))?.name).toMatch(/HEIC/);
    expect(detectBest(hex('00000018 66747970 6D703432 00000000'))?.mime).toBe('video/mp4');
    const name = ascii('[Content_Types].xml');
    const docx = pad(hex('504B0304 14000600 08000000 0000'), 30 + name.length);
    docx[26] = name.length;
    docx.set(name, 30);
    expect(detectBest(docx)?.id).toBe('ooxml');
  });

  it('returns no match for random or empty data', () => {
    expect(detectSignatures(new Uint8Array(0))).toEqual([]);
    expect(detectBest(hex('0102030405060708'))).toBeNull();
  });

  it('classifies text vs binary', () => {
    expect(analyzeText(ascii('hello world\nsecond line\n')).encoding).toBe('ascii');
    expect(analyzeText(ascii('héllo wörld, ünïcode')).encoding).toBe('utf-8');
    expect(analyzeText(hex('EFBBBF68690A')).encoding).toBe('utf-8-bom');
    expect(analyzeText(hex('00010203FF00FEFD')).isText).toBe(false);
    expect(analyzeText(new Uint8Array(0)).isText).toBe(false);
  });

  it('extracts extensions safely', () => {
    expect(extensionOf('a.tar.gz')).toBe('gz');
    expect(extensionOf('C:\\dir\\File.PDF')).toBe('pdf');
    expect(extensionOf('.bashrc')).toBe('');
    expect(extensionOf('noext')).toBe('');
    expect(extensionOf('trailingdot.')).toBe('');
  });
});

describe('mime and type validation', () => {
  const png = hex('89504E470D0A1A0A0000000D');
  const pe = (() => {
    const b = pad(hex('4D5A'), 256);
    b[0x3c] = 0x80;
    b.set(hex('50450000'), 0x80);
    return b;
  })();

  it('detects mime from content and compares with the extension', () => {
    const ok = detectMime('photo.png', png);
    expect(ok.contentMime).toBe('image/png');
    expect(ok.agreement).toBe('match');
    const bad = detectMime('photo.pdf', png);
    expect(bad.agreement).toBe('mismatch');
  });

  it('flags an executable hidden behind a document extension as critical', () => {
    const v = validateFileType('invoice.pdf', pe);
    expect(v.verdict).toBe('mismatch');
    expect(v.severity).toBe('critical');
  });

  it('accepts matching extensions, including ZIP-based Office extensions', () => {
    expect(validateFileType('a.png', png).verdict).toBe('match');
    const zip = hex('504B0304 14000000 0000');
    expect(validateFileType('report.docx', zip).verdict).toBe('match');
  });

  it('handles empty files, missing extensions and text', () => {
    expect(validateFileType('x.bin', new Uint8Array(0)).verdict).toBe('empty');
    expect(validateFileType('README', ascii('hello')).verdict).toBe('no-extension');
    expect(validateFileType('notes.txt', ascii('plain text here')).verdict).toBe('match');
    expect(validateFileType('fake.png', ascii('plain text here')).verdict).toBe('mismatch');
  });
});

describe('filename inspection', () => {
  const rules = (n: string) => inspectFilename(n).map((f) => f.rule);

  it('flags double extensions with an executable final extension', () => {
    expect(rules('invoice.pdf.exe')).toContain('double-extension');
    expect(maxSeverity(inspectFilename('invoice.pdf.exe'))).toBe('high');
  });

  it('flags right-to-left override characters as critical', () => {
    const f = inspectFilename('invoice\u202Egpj.exe');
    expect(f.find((x) => x.rule === 'bidi-override')?.severity).toBe('critical');
  });

  it('flags trailing dots/spaces, padding and macro documents', () => {
    expect(rules('report.exe ')).toContain('trailing-dot-space');
    expect(rules('invoice.pdf          .exe')).toContain('padding-spaces');
    expect(rules('budget.xlsm')).toContain('macro-document');
  });

  it('flags mixed-script homoglyph names', () => {
    expect(rules('p\u0430ypal-statement.pdf')).toContain('mixed-script'); // Cyrillic "а"
  });

  it('does not flag an ordinary document', () => {
    expect(inspectFilename('quarterly-report.pdf')).toEqual([]);
    expect(maxSeverity([])).toBe('none');
  });

  it('flags path traversal and alternate data streams', () => {
    expect(rules('..\\..\\windows\\system32\\a.dll')).toContain('path-traversal');
    expect(rules('notes.txt:hidden.exe')).toContain('stream-syntax');
  });
});
