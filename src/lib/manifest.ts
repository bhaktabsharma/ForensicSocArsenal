import { toCsv } from './csv';

export interface ManifestRow {
  name: string;
  size: number;
  /** Browser-reported last-modified time (ms since epoch), if known. */
  lastModified?: number | null;
  sha256: string;
  md5?: string;
  sha1?: string;
  evidenceId?: string;
}

export interface ManifestMeta {
  generatedAt: string;
  analyst?: string;
  caseId?: string | null;
}

const iso = (ms?: number | null) => (ms ? new Date(ms).toISOString() : '');

export function manifestCsv(rows: ManifestRow[], meta: ManifestMeta): string {
  const extra = rows.some((r) => r.md5) || rows.some((r) => r.sha1);
  const headers = ['evidence_id', 'filename', 'size_bytes', 'last_modified_utc', 'sha256', ...(extra ? ['md5', 'sha1'] : []), 'generated_utc', 'analyst', 'case_id'];
  return toCsv(headers, rows.map((r) => [r.evidenceId ?? '', r.name, r.size, iso(r.lastModified), r.sha256, ...(extra ? [r.md5 ?? '', r.sha1 ?? ''] : []), meta.generatedAt, meta.analyst ?? '', meta.caseId ?? '']));
}

export function manifestJson(rows: ManifestRow[], meta: ManifestMeta) {
  return {
    format: 'dfir-platform-evidence-manifest',
    version: 1,
    generatedAt: meta.generatedAt,
    analyst: meta.analyst ?? '',
    caseId: meta.caseId ?? null,
    note: 'File content is not included. SHA-256 values were computed in the analyst\'s browser from read-only file handles.',
    files: rows.map((r) => ({ evidenceId: r.evidenceId ?? null, filename: r.name, sizeBytes: r.size, lastModifiedUtc: iso(r.lastModified) || null, sha256: r.sha256, md5: r.md5 ?? null, sha1: r.sha1 ?? null })),
  };
}

/** GNU coreutils "sha256sum -c" compatible lines. Names containing backslash or newline are escaped as coreutils does. */
export function sha256sumText(rows: ManifestRow[]): string {
  return rows
    .map((r) => {
      const needsEscape = /[\\\n]/.test(r.name);
      const name = needsEscape ? r.name.replace(/\\/g, '\\\\').replace(/\n/g, '\\n') : r.name;
      return `${needsEscape ? '\\' : ''}${r.sha256}  ${name}`;
    })
    .join('\n') + '\n';
}
