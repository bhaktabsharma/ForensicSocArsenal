import { useState } from 'react';
import { Download, FolderPlus } from 'lucide-react';
import { FileDropzone } from '../../components/FileDropzone';
import { ActionBar, CopyButton, Notice, Panel } from '../../components/ui';
import { db } from '../../db/db';
import { addEvidence } from '../../db/repo';
import { useAnalysis } from '../../hooks/useAnalysis';
import { useLoadedFiles } from '../../hooks/useLoadedFiles';
import { downloadJson, downloadText, fileStamp } from '../../lib/export';
import { errorMessage } from '../../lib/format';
import { manifestCsv, manifestJson, sha256sumText, type ManifestMeta, type ManifestRow } from '../../lib/manifest';
import { notify } from '../../lib/notify';
import { getPrefs } from '../../lib/prefs';
import { runTask } from '../../workers/client';
import { RunStatus } from '../kit';

interface Out { rows: ManifestRow[]; meta: ManifestMeta }

export default function Manifest() {
  const files = useLoadedFiles({ multiple: true });
  const [extra, setExtra] = useState(false);
  const [busy, setBusy] = useState(false);
  const a = useAnalysis<Out>();
  const [rows, setRows] = useState<ManifestRow[]>([]);

  const run = () =>
    a.run(async ({ signal, progress }) => {
      const out: ManifestRow[] = [];
      const n = files.files.length;
      for (const [i, lf] of files.files.entries()) {
        const row: ManifestRow = { name: lf.file.name, size: lf.file.size, lastModified: lf.file.lastModified || null, sha256: '', evidenceId: lf.evidenceId };
        if (extra) {
          const h = await runTask('hash', { blob: lf.file, algos: ['md5', 'sha1', 'sha256'] }, { signal, onProgress: (d, t) => progress(i * 1000 + (t ? (d / t) * 1000 : 1000), n * 1000) });
          Object.assign(row, { sha256: h.sha256 ?? '', md5: h.md5, sha1: h.sha1 });
        } else {
          row.sha256 = lf.sha256 ?? (await files.ensureHash(lf.id)) ?? (await runTask('hash', { blob: lf.file, algos: ['sha256'] }, { signal, onProgress: (d, t) => progress(i * 1000 + (t ? (d / t) * 1000 : 1000), n * 1000) })).sha256 ?? '';
        }
        out.push(row);
      }
      const p = getPrefs();
      setRows(out);
      return { rows: out, meta: { generatedAt: new Date().toISOString(), analyst: p.analyst, caseId: p.currentCaseId } };
    }, { input: `${files.files.length} file(s)` });

  const r = a.result;
  const register = async () => {
    if (!r) return;
    setBusy(true);
    try {
      const p = getPrefs();
      let added = 0;
      let existing = 0;
      const next = [...rows];
      for (const [i, row] of next.entries()) {
        const dup = await db.evidence.where('sha256').equals(row.sha256).filter((e) => e.caseId === p.currentCaseId).first();
        if (dup) {
          existing++;
          next[i] = { ...row, evidenceId: dup.id };
          continue;
        }
        const lf = files.files.find((f) => f.file.name === row.name && f.file.size === row.size);
        const ev = await addEvidence({ caseId: p.currentCaseId, filename: row.name, size: row.size, lastModified: row.lastModified ?? null, sha256: row.sha256, hashes: { sha256: row.sha256, md5: row.md5, sha1: row.sha1 }, mime: lf?.file.type, detectedType: lf?.detectedLabel, actor: p.analyst, acquisitionMethod: 'Hashed with the Evidence Hash Manifest Generator (read-only browser file handle)' });
        added++;
        next[i] = { ...row, evidenceId: ev.id };
      }
      setRows(next);
      notify('success', `Registered ${added} evidence record${added === 1 ? '' : 's'}`, existing ? `${existing} file${existing === 1 ? ' was' : 's were'} already registered in this scope.` : undefined);
    } catch (e) {
      notify('error', 'Could not register evidence', errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const meta = r?.meta;
  const stamp = fileStamp();
  return (
    <div className="space-y-4">
      <Panel title="Files">
        <div className="space-y-3">
          <FileDropzone api={files} hint="Add every file to include in the manifest" />
          <label className="flex items-center gap-1.5 text-[13px]"><input type="checkbox" checked={extra} onChange={(e) => setExtra(e.target.checked)} /> Also compute MD5 and SHA-1 (slower on large files)</label>
          <ActionBar onRun={run} runLabel="Generate manifest" running={a.running} disabled={files.files.length === 0} onCancel={a.cancel} onReset={() => { a.reset(); files.clear(); setRows([]); }} />
          <RunStatus a={a} />
        </div>
      </Panel>
      {r && meta && (
        <Panel
          title={`Manifest (${rows.length} file${rows.length === 1 ? '' : 's'})`}
          actions={
            <>
              <CopyButton text={() => sha256sumText(rows)} label="Copy sha256sum" />
              <button className="btn btn-sm" onClick={() => downloadText(manifestCsv(rows, meta), `manifest-${stamp}.csv`, 'text/csv;charset=utf-8')}><Download size={13} /> CSV</button>
              <button className="btn btn-sm" onClick={() => downloadJson(manifestJson(rows, meta), `manifest-${stamp}.json`)}><Download size={13} /> JSON</button>
              <button className="btn btn-sm" onClick={() => downloadText(sha256sumText(rows), `SHA256SUMS-${stamp}.txt`)}><Download size={13} /> sha256sum</button>
              <button className="btn btn-sm btn-primary" onClick={() => void register()} disabled={busy}><FolderPlus size={13} /> Register all as evidence</button>
            </>
          }
        >
          <div className="space-y-3">
            <div className="overflow-x-auto"><table className="tbl"><thead><tr><th>File</th><th>Size</th><th>Modified (UTC)</th><th>SHA-256</th>{extra && <th>MD5 / SHA-1</th>}<th>Evidence</th></tr></thead><tbody>
              {rows.map((x, i) => (
                <tr key={i}>
                  <td className="break-all">{x.name}</td><td>{x.size.toLocaleString()}</td>
                  <td className="mono whitespace-nowrap">{x.lastModified ? new Date(x.lastModified).toISOString() : '—'}</td>
                  <td className="mono break-all">{x.sha256}</td>
                  {extra && <td className="mono break-all">{x.md5}<br />{x.sha1}</td>}
                  <td className="mono">{x.evidenceId ?? '—'}</td>
                </tr>
              ))}
            </tbody></table></div>
            <div className="text-xs text-muted">Generated {meta.generatedAt}{meta.analyst ? ` by ${meta.analyst}` : ''}{meta.caseId ? ` for ${meta.caseId}` : ''}. The sha256sum export works with <span className="mono">sha256sum -c</span> when run in the folder holding the files.</div>
            <Notice>The manifest records what the browser exposes: the file name (never a full path), size, last-modified time and hashes. File content is not stored anywhere.</Notice>
          </div>
        </Panel>
      )}
    </div>
  );
}
