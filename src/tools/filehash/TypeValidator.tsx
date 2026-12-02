import { Download } from 'lucide-react';
import { FileDropzone } from '../../components/FileDropzone';
import { ActionBar, Badge, Panel, type Tone } from '../../components/ui';
import { useAnalysis } from '../../hooks/useAnalysis';
import { useLoadedFiles } from '../../hooks/useLoadedFiles';
import { readSlice } from '../../engine/bytes';
import { validateFileType, type TypeValidation } from '../../engine/filetype';
import { SIGNATURE_HEADER_BYTES } from '../../engine/signatures';
import { downloadCsv, fileStamp } from '../../lib/export';
import { RunStatus } from '../kit';

const TONE: Record<TypeValidation['severity'], Tone> = { ok: 'ok', info: 'neutral', warning: 'warn', critical: 'danger' };

export default function TypeValidator() {
  const files = useLoadedFiles({ multiple: true });
  const a = useAnalysis<{ name: string; v: TypeValidation }[]>();
  const run = () => a.run(async ({ progress }) => {
    const out = [];
    for (const [i, lf] of files.files.entries()) { out.push({ name: lf.file.name, v: validateFileType(lf.file.name, await readSlice(lf.file, 0, SIGNATURE_HEADER_BYTES)) }); progress(i + 1, files.files.length); }
    return out;
  }, { input: `${files.files.length} file(s)` });
  const rows = a.result ?? [];
  return (
    <div className="space-y-4">
      <Panel title="Files"><div className="space-y-3">
        <FileDropzone api={files} hint="Any files; only headers are read" />
        <ActionBar onRun={run} runLabel="Validate types" running={a.running} disabled={!files.files.length} onCancel={a.cancel} onReset={() => { a.reset(); files.clear(); }} />
        <RunStatus a={a} />
      </div></Panel>
      {rows.length > 0 && (
        <Panel title="Results" actions={<button className="btn btn-sm" onClick={() => downloadCsv(['file', 'verdict', 'severity', 'extension', 'detected', 'message'], rows.map((r) => [r.name, r.v.verdict, r.v.severity, r.v.extension, r.v.detected?.name ?? '', r.v.message]), `type-validation-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>} pad={false}>
          <div className="overflow-x-auto"><table className="tbl"><thead><tr><th>File</th><th>Verdict</th><th>Detected</th><th>Explanation</th></tr></thead><tbody>
            {rows.map((r, i) => <tr key={i}><td className="max-w-[16rem] break-all">{r.name}</td><td><Badge tone={TONE[r.v.severity]}>{r.v.verdict}</Badge></td><td>{r.v.detected?.name ?? (r.v.text.isText ? `Text (${r.v.text.encoding})` : '—')}</td><td>{r.v.message}</td></tr>)}
          </tbody></table></div>
        </Panel>
      )}
    </div>
  );
}
