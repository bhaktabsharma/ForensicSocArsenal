import { FileDropzone } from '../../components/FileDropzone';
import { ActionBar, Badge, EmptyState, Mono, Notice, Panel } from '../../components/ui';
import { useAnalysis } from '../../hooks/useAnalysis';
import { readSlice } from '../../engine/bytes';
import { detectSignatures, SIGNATURE_HEADER_BYTES, type SignatureMatch } from '../../engine/signatures';
import { FileSearch } from 'lucide-react';
import { RunStatus, useSingleFile } from '../kit';

export default function SignatureDetector() {
  const { api, file } = useSingleFile();
  const a = useAnalysis<{ matches: SignatureMatch[]; size: number }>();
  const run = () => a.run(async () => ({ matches: detectSignatures(await readSlice(file!, 0, SIGNATURE_HEADER_BYTES)), size: file!.size }), { input: file!.name });
  const tone = { high: 'ok', medium: 'accent', low: 'warn' } as const;
  return (
    <div className="space-y-4">
      <Panel title="File"><div className="space-y-3">
        <FileDropzone api={api} hint="Any file; only the header is read" />
        <ActionBar onRun={run} runLabel="Detect signature" running={a.running} disabled={!file} onCancel={a.cancel} onReset={() => { a.reset(); api.clear(); }} />
        <RunStatus a={a} />
      </div></Panel>
      {a.result && (a.result.size === 0 ? <Notice tone="warn" title="Empty file">There are no bytes to identify.</Notice> : a.result.matches.length === 0 ? (
        <EmptyState icon={FileSearch} title="No known signature matched">The file may be plain text, a format not in the signature database, corrupt, or encrypted. This is not evidence that it is safe.</EmptyState>
      ) : (
        <Panel title={`${a.result.matches.length} matching signature${a.result.matches.length > 1 ? 's' : ''}`} pad={false}>
          <div className="overflow-x-auto"><table className="tbl"><thead><tr><th>Format</th><th>Confidence</th><th>Offset</th><th>Matched bytes</th><th>Extensions</th><th>MIME</th></tr></thead><tbody>
            {a.result.matches.map((m, i) => (
              <tr key={m.id + i}><td><div className="font-medium">{m.name}</div>{m.note && <div className="text-xs text-muted">{m.note}</div>}</td><td><Badge tone={tone[m.confidence]}>{m.confidence}</Badge></td><td className="mono">0x{m.offset.toString(16)}</td><td><Mono>{m.matchedHex}</Mono></td><td>{m.extensions.map((e) => `.${e}`).join(' ')}</td><td className="mono">{m.mime}</td></tr>
            ))}
          </tbody></table></div>
        </Panel>
      ))}
    </div>
  );
}
