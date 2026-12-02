import { FileDropzone } from '../../components/FileDropzone';
import { ActionBar, Badge, Mono, Notice, Panel } from '../../components/ui';
import { useAnalysis } from '../../hooks/useAnalysis';
import { readSlice } from '../../engine/bytes';
import { buildHexRows } from '../../engine/hexdump';
import { detectSignatures, SIGNATURES, type SignatureMatch } from '../../engine/signatures';
import { hex, hexByte, RunStatus, useSingleFile } from '../kit';

const HEAD = 64;
interface Out { bytes: Uint8Array; matches: (SignatureMatch & { pattern: string; len: number })[] }

export default function MagicBytes() {
  const { api, file } = useSingleFile();
  const a = useAnalysis<Out>();
  const run = () => a.run(async () => {
    const bytes = await readSlice(file!, 0, HEAD + 512);
    const matches = detectSignatures(bytes).map((m) => { const def = SIGNATURES.find((s) => s.id === m.id)!; return { ...m, pattern: def.pattern, len: def.pattern.split(/\s+/).length }; });
    return { bytes: bytes.subarray(0, HEAD), matches };
  }, { input: file!.name });
  const r = a.result;
  const covered = (i: number) => r?.matches.some((m) => i >= m.offset && i < m.offset + m.len);
  return (
    <div className="space-y-4">
      <Panel title="File"><div className="space-y-3">
        <FileDropzone api={api} hint="Any file; only the first bytes are read" />
        <ActionBar onRun={run} runLabel="Analyze header" running={a.running} disabled={!file} onCancel={a.cancel} onReset={() => { a.reset(); api.clear(); }} />
        <RunStatus a={a} />
      </div></Panel>
      {r && (r.bytes.length === 0 ? <Notice tone="warn" title="Empty file">There are no bytes to analyse.</Notice> : (
        <>
          <Panel title={`First ${r.bytes.length} bytes`}>
            <pre className="mono overflow-x-auto leading-6" aria-label="Header bytes">{buildHexRows(r.bytes).map((row) => (
              <div key={row.offset}><span className="text-muted">{hex(row.offset)}  </span>{row.bytes.map((b, i) => <span key={i} className={covered(row.offset + i) ? 'rounded-sm bg-accent-soft font-semibold text-accent' : ''}>{hexByte(b)} </span>)}{' '.repeat((16 - row.bytes.length) * 3)}<span className="text-muted"> |{row.ascii}|</span></div>
            ))}</pre>
            <p className="mt-2 text-xs text-muted">Highlighted bytes are the ones a signature matched.</p>
          </Panel>
          <Panel title="Matching signatures" pad={false}>
            {r.matches.length === 0 ? <p className="p-4 text-[13px] text-muted">No signature in the database matches these bytes.</p> : (
              <div className="overflow-x-auto"><table className="tbl"><thead><tr><th>Format</th><th>Offset</th><th>Pattern</th><th>Confidence</th></tr></thead><tbody>
                {r.matches.map((m, i) => <tr key={m.id + i}><td>{m.name}{m.note && <div className="text-xs text-muted">{m.note}</div>}</td><td className="mono">0x{m.offset.toString(16)}</td><td><Mono>{m.pattern}</Mono>{m.pattern.includes('??') && <div className="text-xs text-muted">?? = any byte</div>}</td><td><Badge tone={m.confidence === 'high' ? 'ok' : m.confidence === 'medium' ? 'accent' : 'warn'}>{m.confidence}</Badge></td></tr>)}
              </tbody></table></div>
            )}
          </Panel>
        </>
      ))}
    </div>
  );
}
