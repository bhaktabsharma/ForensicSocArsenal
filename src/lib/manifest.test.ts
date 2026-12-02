import { describe, expect, it } from 'vitest';
import { manifestCsv, manifestJson, sha256sumText } from './manifest';

const H = 'a'.repeat(64);
const meta = { generatedAt: '2026-11-28T00:00:00.000Z', analyst: 'chan', caseId: 'CASE-1' };

describe('manifest', () => {
  it('writes sha256sum-compatible lines (two spaces) and escapes awkward names', () => {
    expect(sha256sumText([{ name: 'a.bin', size: 1, sha256: H }])).toBe(`${H}  a.bin\n`);
    expect(sha256sumText([{ name: 'a\\b', size: 1, sha256: H }])).toBe(`\\${H}  a\\\\b\n`);
  });

  it('neutralises spreadsheet formulas in CSV file names', () => {
    const csv = manifestCsv([{ name: '=HYPERLINK("http://x")', size: 1, sha256: H }], meta);
    expect(csv).toContain(`"'=HYPERLINK(""http://x"")"`);
    expect(csv.split('\r\n')[0]).toBe('evidence_id,filename,size_bytes,last_modified_utc,sha256,generated_utc,analyst,case_id');
  });

  it('adds md5/sha1 columns only when present', () => {
    expect(manifestCsv([{ name: 'a', size: 1, sha256: H, md5: 'b'.repeat(32) }], meta).split('\r\n')[0]).toContain('md5,sha1');
  });

  it('JSON keeps metadata and notes that content is excluded', () => {
    const j = manifestJson([{ name: 'a', size: 2, sha256: H, lastModified: 0 }], meta);
    expect(j.files[0]).toMatchObject({ filename: 'a', sizeBytes: 2, sha256: H, lastModifiedUtc: null });
    expect(j.note).toMatch(/not included/);
    expect(j.caseId).toBe('CASE-1');
  });
});
