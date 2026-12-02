import { useEffect, useState } from 'react';
import { Download } from 'lucide-react';
import { FileDropzone } from '../../components/FileDropzone';
import { ActionBar, ErrorBanner, KV, Notice, Panel } from '../../components/ui';
import { decodeBase64Loose } from '../../engine/base64';
import { downloadBlob, formatBytes } from '../../engine/bytes';
import { detectMime } from '../../engine/filetype';
import { ALGO_LABEL, type HashResult } from '../../engine/hashing';
import { formatHexdump } from '../../engine/hexdump';
import { useAnalysis } from '../../hooks/useAnalysis';
import { useLoadedFiles } from '../../hooks/useLoadedFiles';
import { runTask } from '../../workers/client';
import { RunStatus } from '../kit';
import { CopyButton } from '../../components/ui';
import { TextIn } from '../util/shared';

const MAX_TEXT = 100 * 1024 * 1024;

interface Out {
  bytes: Uint8Array;
  notes: string[];
  urlSafe: boolean;
  mime: string | null;
  hashes: HashResult;
  type: ReturnType<typeof detectMime>;
}

export default function Base64FileDecoder() {
  const [text, setText] = useState('');
  const files = useLoadedFiles({ multiple: false });
  const [fileText, setFileText] = useState<string | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const a = useAnalysis<Out>();
  const f = files.files[0]?.file ?? null;

  useEffect(() => {
    setFileText(null);
    setFileError(null);
    if (!f) return;
    if (f.size > MAX_TEXT) return setFileError(`This file is ${formatBytes(f.size)}; text files above ${formatBytes(MAX_TEXT)} are not loaded as Base64 input.`);
    let alive = true;
    f.text().then((t) => alive && setFileText(t)).catch(() => alive && setFileError('The file could not be read as text.'));
    return () => { alive = false; };
  }, [f]);

  const source = fileText ?? text;
  const run = () =>
    a.run(async ({ signal }) => {
      const d = decodeBase64Loose(source);
      const hashes = await runTask('hash', { blob: new Blob([d.bytes as BlobPart]), algos: ['md5', 'sha1', 'sha256'] }, { signal });
      const type = detectMime('decoded.bin', d.bytes.subarray(0, 4096));
      return { ...d, hashes, type };
    }, { input: `${source.length.toLocaleString()} characters of Base64` });

  const r = a.result;
  return (
    <div className="space-y-4">
      <Panel title="Base64 input">
        <div className="space-y-3">
          <TextIn label="Paste Base64, Base64URL, a data: URI or a PEM block" value={text} onChange={setText} rows={6} hint="Or add a text file that contains Base64; the file takes precedence over the pasted text." />
          <FileDropzone api={files} hint="Optional: a text file containing Base64" />
          {fileError && <ErrorBanner message={fileError} />}
          <ActionBar onRun={run} runLabel="Decode" running={a.running} disabled={!source.trim()} onCancel={a.cancel} onReset={() => { a.reset(); files.clear(); setText(''); }} />
          <RunStatus a={a} />
        </div>
      </Panel>
      {r && (
        <Panel title="Decoded bytes">
          <div className="space-y-3">
            {r.bytes.length === 0 && <Notice tone="warn">The input decoded to zero bytes.</Notice>}
            <KV rows={[
              ['Size', `${r.bytes.length.toLocaleString()} bytes (${formatBytes(r.bytes.length)})`],
              ['Alphabet', r.urlSafe ? 'Base64URL' : 'Standard Base64'],
              ['Detected type', r.type.signature ? `${r.type.signature.name} (${r.type.signature.confidence} confidence)` : r.type.text.isText ? 'Looks like text' : 'No known signature'],
              ...(r.type.contentMime ? ([['Content MIME', r.type.contentMime]] as [string, string][]) : []),
              ...(r.mime ? ([['data: URI declared', r.mime]] as [string, string][]) : []),
              ...(['md5', 'sha1', 'sha256'] as const).map((al): [string, React.ReactNode] => [ALGO_LABEL[al], <span key={al} className="mono break-all">{r.hashes[al]} <CopyButton text={r.hashes[al] ?? ''} /></span>]),
            ]} />
            {r.notes.map((n, i) => <Notice key={i} tone="warn">{n}</Notice>)}
            {r.mime && r.type.contentMime && r.mime !== r.type.contentMime && <Notice tone="warn" title="Declared type differs from content">The data: URI says {r.mime} but the bytes look like {r.type.contentMime}.</Notice>}
            {r.bytes.length > 0 && <pre className="mono max-h-72 overflow-auto rounded border border-line bg-bg2 p-2 text-xs" aria-label="First bytes">{formatHexdump(r.bytes.subarray(0, 256))}{r.bytes.length > 256 ? '\n…' : ''}</pre>}
            <button className="btn" onClick={() => downloadBlob(r.bytes as BlobPart, 'decoded.bin')} disabled={r.bytes.length === 0}><Download size={14} /> Download decoded bytes</button>
            <p className="text-xs text-muted">The file is saved as decoded.bin so nothing opens it automatically. Decoded content may be malicious: it is never executed, rendered or previewed here, only shown as hex.</p>
          </div>
        </Panel>
      )}
    </div>
  );
}
