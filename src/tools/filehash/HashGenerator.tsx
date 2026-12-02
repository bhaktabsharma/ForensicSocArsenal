import { useState } from 'react';
import { Download } from 'lucide-react';
import { FileDropzone } from '../../components/FileDropzone';
import { ActionBar, Badge, CopyButton, Field, Panel } from '../../components/ui';
import { useAnalysis } from '../../hooks/useAnalysis';
import { useLoadedFiles } from '../../hooks/useLoadedFiles';
import { ALGO_LABEL, HASH_ALGORITHMS, hashText, normalizeHash, type HashAlgorithm, type HashResult } from '../../engine/hashing';
import { downloadCsv, downloadJson, fileStamp } from '../../lib/export';
import { formatBytes } from '../../lib/format';
import { runTask } from '../../workers/client';
import type { ToolDef } from '../../registry/types';
import { RunStatus, Segmented } from '../kit';

interface Row {
  name: string;
  size: number;
  hashes: HashResult;
}

/** Shared by the MD5 / SHA-1 / SHA-256 / SHA-384 / SHA-512 / Multi-Hash tools; `tool.params.algos` selects the algorithms. */
export default function HashGenerator({ tool }: { tool: ToolDef }) {
  const preset = (tool.params?.algos as HashAlgorithm[]) ?? ['sha256'];
  const multi = !!tool.params?.multi;
  const [algos, setAlgos] = useState<HashAlgorithm[]>(preset);
  const [mode, setMode] = useState<'files' | 'text'>('files');
  const [text, setText] = useState('');
  const [expected, setExpected] = useState('');
  const files = useLoadedFiles({ multiple: true });
  const a = useAnalysis<Row[]>();

  const run = () =>
    a.run(
      async ({ signal, progress }) => {
        if (mode === 'text') {
          const bytes = new TextEncoder().encode(text).length;
          return [{ name: '(pasted text, UTF-8)', size: bytes, hashes: await hashText(text, algos) }];
        }
        const out: Row[] = [];
        const n = files.files.length;
        for (const [i, lf] of files.files.entries()) {
          const hashes = await runTask('hash', { blob: lf.file, algos }, { signal, onProgress: (d, t) => progress(i * 1000 + (t ? (d / t) * 1000 : 1000), n * 1000) });
          out.push({ name: lf.file.name, size: lf.file.size, hashes });
        }
        return out;
      },
      { input: mode === 'text' ? 'pasted text' : `${files.files.length} file(s): ${algos.join(', ')}` },
    );

  const rows = a.result ?? [];
  const want = normalizeHash(expected);
  const canRun = mode === 'text' ? text.length > 0 : files.files.length > 0;
  const plain = () => rows.flatMap((r) => algos.map((al) => `${ALGO_LABEL[al]}  ${r.hashes[al]}  ${r.name}`)).join('\n');

  return (
    <div className="space-y-4">
      <Panel title="Input">
        <div className="space-y-3">
          <Segmented label="Input type" value={mode} onChange={setMode} options={[{ id: 'files', label: 'Files' }, { id: 'text', label: 'Text' }]} />
          {mode === 'files' ? <FileDropzone api={files} hint="Any file, several at once" /> : <textarea className="input mono" rows={5} aria-label="Text to hash" placeholder="Paste text. It is hashed as UTF-8 bytes exactly as entered, including line endings." value={text} onChange={(e) => setText(e.target.value)} />}
          {multi && (
            <fieldset className="flex flex-wrap gap-3">
              <legend className="label">Algorithms</legend>
              {HASH_ALGORITHMS.map((al) => (
                <label key={al} className="flex items-center gap-1.5 text-[13px]">
                  <input type="checkbox" checked={algos.includes(al)} onChange={(e) => setAlgos((s) => (e.target.checked ? HASH_ALGORITHMS.filter((x) => x === al || s.includes(x)) : s.filter((x) => x !== al)))} />
                  {ALGO_LABEL[al]}
                </label>
              ))}
            </fieldset>
          )}
          <Field label="Expected hash (optional)" hint="Results that equal this value are marked as a match."><input className="input mono" value={expected} onChange={(e) => setExpected(e.target.value)} placeholder="Paste a known hash to compare" /></Field>
          <ActionBar onRun={run} runLabel="Compute hashes" running={a.running} disabled={!canRun || algos.length === 0} onCancel={a.cancel} onReset={() => { a.reset(); files.clear(); setText(''); setExpected(''); }} />
          <RunStatus a={a} />
        </div>
      </Panel>

      {rows.length > 0 && (
        <Panel
          title={`Results (${rows.length})`}
          actions={
            <>
              <CopyButton text={plain} label="Copy all" />
              <button className="btn btn-sm" onClick={() => downloadCsv(['filename', 'size_bytes', ...algos], rows.map((r) => [r.name, r.size, ...algos.map((al) => r.hashes[al])]), `hashes-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>
              <button className="btn btn-sm" onClick={() => downloadJson(rows, `hashes-${fileStamp()}.json`)}><Download size={13} /> JSON</button>
            </>
          }
        >
          <div className="space-y-4">
            {rows.map((r, i) => (
              <div key={i}>
                <div className="mb-1 flex flex-wrap items-baseline gap-2"><span className="font-medium break-all">{r.name}</span><span className="text-xs text-muted">{formatBytes(r.size)} · {r.size.toLocaleString()} bytes</span></div>
                <div className="space-y-1">
                  {algos.map((al) => {
                    const v = r.hashes[al]!;
                    return (
                      <div key={al} className="flex flex-wrap items-center gap-2">
                        <span className="w-16 text-xs text-muted">{ALGO_LABEL[al]}</span>
                        <code className="mono break-all">{v}</code>
                        <CopyButton text={v} />
                        {want && v === want && <Badge tone="ok">matches expected</Badge>}
                      </div>
                    );
                  })}
                </div>
                {want && !algos.some((al) => r.hashes[al] === want) && <div className="mt-1 text-xs text-warn-fg">None of the computed hashes equals the expected value.</div>}
              </div>
            ))}
          </div>
        </Panel>
      )}
    </div>
  );
}
