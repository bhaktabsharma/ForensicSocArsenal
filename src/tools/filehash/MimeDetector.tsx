import { FileDropzone } from '../../components/FileDropzone';
import { ActionBar, Badge, KV, Mono, Notice, Panel } from '../../components/ui';
import { useAnalysis } from '../../hooks/useAnalysis';
import { readSlice } from '../../engine/bytes';
import { detectMime, type MimeDetection } from '../../engine/filetype';
import { SIGNATURE_HEADER_BYTES } from '../../engine/signatures';
import { RunStatus, useSingleFile } from '../kit';

export default function MimeDetector() {
  const { api, file } = useSingleFile();
  const a = useAnalysis<MimeDetection>();
  const run = () => a.run(async () => detectMime(file!.name, await readSlice(file!, 0, SIGNATURE_HEADER_BYTES), file!.type), { input: file!.name });
  const r = a.result;
  return (
    <div className="space-y-4">
      <Panel title="File"><div className="space-y-3">
        <FileDropzone api={api} hint="Any file; only the header is read" />
        <ActionBar onRun={run} runLabel="Detect MIME type" running={a.running} disabled={!file} onCancel={a.cancel} onReset={() => { a.reset(); api.clear(); }} />
        <RunStatus a={a} />
      </div></Panel>
      {r && (
        <Panel title="Result">
          <div className="space-y-3">
            {r.agreement === 'mismatch' && <Notice tone="warn" title="Content and extension disagree">The content looks like {r.contentMime} but the extension .{r.extension} implies {r.extensionMime}.</Notice>}
            {r.agreement === 'match' && <Notice tone="ok" title="Content, extension and type agree" >No disagreement found between the first bytes and the file name.</Notice>}
            <KV rows={[
              ['Content-based MIME', r.contentMime ? <Mono key="c">{r.contentMime}</Mono> : 'unknown'], ['Detected format', r.signature ? <span key="s">{r.signature.name} <Badge>{r.signature.confidence} confidence</Badge></span> : r.text.isText ? `Text (${r.text.encoding})` : 'no signature matched'],
              ['Extension', r.extension ? `.${r.extension}` : '(none)'], ['Extension-implied MIME', r.extensionMime ? <Mono key="e">{r.extensionMime}</Mono> : '—'], ['Browser-declared MIME', r.declaredMime ? <Mono key="d">{r.declaredMime}</Mono> : '(none)'],
            ]} />
            {r.notes.map((n) => <p key={n} className="text-xs text-muted">{n}</p>)}
          </div>
        </Panel>
      )}
    </div>
  );
}
