import { useState } from 'react';
import { Download } from 'lucide-react';
import { FileDropzone } from '../../components/FileDropzone';
import { ActionBar, Badge, Field, Notice, Panel, type Tone } from '../../components/ui';
import { ALGO_LABEL, HASH_ALGORITHMS, normalizeHash, parseChecksumFile, type HashAlgorithm, type HashResult } from '../../engine/hashing';
import { useAnalysis } from '../../hooks/useAnalysis';
import { useLoadedFiles } from '../../hooks/useLoadedFiles';
import { downloadCsv, fileStamp } from '../../lib/export';
import { runTask } from '../../workers/client';
import type { ToolDef } from '../../registry/types';
import { RunStatus } from '../kit';

type Status = 'verified' | 'mismatch' | 'renamed' | 'unlisted';
interface Row { name: string; size: number; status: Status; algorithm: HashAlgorithm | null; expected: string; actual: string; detail: string }
interface Out { rows: Row[]; missing: { filename: string; hash: string }[]; skipped: string[] }

const baseName = (p: string) => p.replace(/\\/g, '/').split('/').pop() ?? p;
const TONE: Record<Status, Tone> = { verified: 'ok', mismatch: 'danger', renamed: 'warn', unlisted: 'neutral' };
const LABEL: Record<Status, string> = { verified: 'verified', mismatch: 'MISMATCH', renamed: 'hash matches a different name', unlisted: 'not listed' };

/** `tool.params.mode`: "checksum-file" (list of sums + files) or "sha256" (one file + one expected SHA-256). */
export default function Integrity({ tool }: { tool: ToolDef }) {
  const single = tool.params?.mode === 'sha256';
  const files = useLoadedFiles({ multiple: !single });
  const [text, setText] = useState('');
  const a = useAnalysis<Out>();

  const run = () =>
    a.run(
      async ({ signal, progress }) => {
        const skipped: string[] = [];
        let entries = single
          ? (() => {
              const h = normalizeHash(text);
              return h ? [{ hash: h, filename: files.files[0].file.name, algorithm: 'sha256' as HashAlgorithm | null }] : [];
            })()
          : parseChecksumFile(text);
        if (single) entries = entries.filter((e) => e.hash.length === 64 && /^[0-9a-f]+$/.test(e.hash));
        if (entries.length === 0) throw new Error(single ? 'Enter a valid 64-character SHA-256 value.' : 'No checksum lines were recognised. Expected "<hash>  <filename>" or "SHA256 (file) = <hash>".');
        const algos = [...new Set(entries.map((e) => e.algorithm).filter((x): x is HashAlgorithm => !!x))];
        for (const e of entries) if (!e.algorithm) skipped.push(`${e.filename}: ${e.hash.length}-digit hash is not a supported algorithm length`);

        const rows: Row[] = [];
        const hashes: HashResult[] = [];
        const n = files.files.length;
        for (const [i, lf] of files.files.entries()) {
          hashes.push(await runTask('hash', { blob: lf.file, algos }, { signal, onProgress: (d, t) => progress(i * 1000 + (t ? (d / t) * 1000 : 1000), n * 1000) }));
        }
        const matchedEntries = new Set<number>();
        files.files.forEach((lf, i) => {
          const named = entries.map((e, k) => ({ e, k })).filter(({ e }) => single || baseName(e.filename) === lf.file.name);
          const hit = named.find(({ e }) => e.algorithm && hashes[i][e.algorithm] === e.hash);
          if (hit) {
            matchedEntries.add(hit.k);
            rows.push({ name: lf.file.name, size: lf.file.size, status: 'verified', algorithm: hit.e.algorithm, expected: hit.e.hash, actual: hit.e.hash, detail: 'Recomputed hash equals the listed value.' });
            return;
          }
          if (named.length > 0) {
            const e = named[0].e;
            named.forEach(({ k }) => matchedEntries.add(k));
            rows.push({ name: lf.file.name, size: lf.file.size, status: 'mismatch', algorithm: e.algorithm, expected: e.hash, actual: e.algorithm ? (hashes[i][e.algorithm] ?? '') : '', detail: 'The file differs from the listed value: it was modified, corrupted, or the list belongs to a different file.' });
            return;
          }
          const other = entries.map((e, k) => ({ e, k })).find(({ e }) => e.algorithm && hashes[i][e.algorithm] === e.hash);
          if (other) {
            matchedEntries.add(other.k);
            rows.push({ name: lf.file.name, size: lf.file.size, status: 'renamed', algorithm: other.e.algorithm, expected: other.e.hash, actual: other.e.hash, detail: `Content equals the entry listed as "${other.e.filename}", so the file was renamed.` });
            return;
          }
          rows.push({ name: lf.file.name, size: lf.file.size, status: 'unlisted', algorithm: null, expected: '', actual: '', detail: 'No entry in the list refers to this file name or content.' });
        });
        const missing = entries.filter((_, k) => !matchedEntries.has(k)).map((e) => ({ filename: e.filename, hash: e.hash }));
        return { rows, missing: single ? [] : missing, skipped };
      },
      { input: `${files.files.length} file(s) against ${single ? 'an expected SHA-256' : 'a checksum list'}` },
    );

  const r = a.result;
  const counts = r ? (['verified', 'mismatch', 'renamed', 'unlisted'] as Status[]).map((s) => [s, r.rows.filter((x) => x.status === s).length] as const) : [];

  return (
    <div className="space-y-4">
      <Panel title="Input">
        <div className="space-y-3">
          {single ? (
            <Field label="Expected SHA-256" hint="Spaces, a sha256: prefix and 0x are ignored."><input className="input mono" value={text} onChange={(e) => setText(e.target.value)} placeholder="64 hexadecimal characters" /></Field>
          ) : (
            <Field label="Checksum list" hint="The contents of a SHA256SUMS / MD5SUMS file, or lines like 'SHA256 (file.bin) = …'. Names are matched by base name."><textarea className="input mono" rows={6} value={text} onChange={(e) => setText(e.target.value)} placeholder={'e3b0c442…  report.pdf\nd41d8cd9…  notes.txt'} spellCheck={false} /></Field>
          )}
          <FileDropzone api={files} hint={single ? 'The file to verify' : 'The files to check, several at once'} />
          <ActionBar onRun={run} runLabel="Verify" running={a.running} disabled={!text.trim() || files.files.length === 0} onCancel={a.cancel} onReset={() => { a.reset(); files.clear(); setText(''); }} />
          <RunStatus a={a} />
        </div>
      </Panel>
      {r && (
        <Panel title="Results" actions={<button className="btn btn-sm" onClick={() => downloadCsv(['file', 'size_bytes', 'status', 'algorithm', 'expected', 'actual', 'detail'], r.rows.map((x) => [x.name, x.size, x.status, x.algorithm ?? '', x.expected, x.actual, x.detail]), `integrity-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
          <div className="space-y-3">
            <div className="flex flex-wrap gap-2">{counts.map(([s, c]) => <Badge key={s} tone={c > 0 ? TONE[s] : 'neutral'}>{c} {s}</Badge>)}{r.missing.length > 0 && <Badge tone="warn">{r.missing.length} listed but not supplied</Badge>}</div>
            <div className="overflow-x-auto"><table className="tbl"><thead><tr><th>File</th><th>Status</th><th>Expected</th><th>Computed</th></tr></thead><tbody>
              {r.rows.map((x, i) => (
                <tr key={i}>
                  <td><div className="break-all">{x.name}</div><div className="text-xs text-muted">{x.size.toLocaleString()} bytes</div></td>
                  <td><Badge tone={TONE[x.status]}>{LABEL[x.status]}</Badge><div className="mt-1 max-w-xs text-xs text-muted">{x.detail}</div></td>
                  <td className="mono break-all">{x.expected ? <>{x.algorithm && <span className="font-sans text-xs text-muted">{ALGO_LABEL[x.algorithm]} </span>}{x.expected}</> : '—'}</td>
                  <td className="mono break-all">{x.actual || (x.status === 'unlisted' ? '—' : '')}</td>
                </tr>
              ))}
            </tbody></table></div>
            {r.missing.length > 0 && <Notice tone="warn" title="Listed but no matching file was supplied"><ul className="mt-1 list-disc pl-5">{r.missing.map((m, i) => <li key={i} className="break-all">{m.filename}</li>)}</ul></Notice>}
            {r.skipped.length > 0 && <Notice tone="warn" title="Entries that could not be checked"><ul className="mt-1 list-disc pl-5">{r.skipped.map((m, i) => <li key={i} className="break-all">{m}</li>)}</ul></Notice>}
            <Notice>A match shows the file is bit-for-bit what the list describes. It does not show the list itself is trustworthy: obtain checksums from a source separate from the download.</Notice>
          </div>
        </Panel>
      )}
    </div>
  );
}
