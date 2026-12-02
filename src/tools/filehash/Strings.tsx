import { useMemo, useState } from 'react';
import { Download } from 'lucide-react';
import { FileDropzone } from '../../components/FileDropzone';
import { VirtualTable, type Column } from '../../components/VirtualTable';
import { ActionBar, Badge, CopyButton, Field, Notice, Panel } from '../../components/ui';
import type { BlobStringsResult, ExtractedString } from '../../engine/strings';
import { useAnalysis } from '../../hooks/useAnalysis';
import { downloadCsv, downloadText, fileStamp } from '../../lib/export';
import { runTask } from '../../workers/client';
import type { ToolDef } from '../../registry/types';
import { hex, RunStatus, useSingleFile } from '../kit';

const MAX_RESULTS = 500_000;

/** Shared by the Strings, ASCII and Unicode extractors; `tool.params` picks the encodings. */
export default function Strings({ tool }: { tool: ToolDef }) {
  const ascii = tool.params?.ascii !== false;
  const utf16le = tool.params?.utf16le !== false;
  const { api, file } = useSingleFile();
  const [minLength, setMinLength] = useState(6);
  const [scanMB, setScanMB] = useState(512);
  const [filter, setFilter] = useState('');
  const [enc, setEnc] = useState<'all' | 'ascii' | 'utf16le'>('all');
  const a = useAnalysis<BlobStringsResult>();

  const run = () =>
    a.run(({ signal, progress }) => runTask('strings', { blob: file!, opts: { minLength, ascii, utf16le, maxResults: MAX_RESULTS }, maxBytes: scanMB * 1024 * 1024 }, { signal, onProgress: progress }), { input: `${file!.name} (min ${minLength}, ${[ascii && 'ASCII', utf16le && 'UTF-16LE'].filter(Boolean).join('+')})` });

  const r = a.result;
  const rows = useMemo(() => {
    if (!r) return [];
    const f = filter.toLowerCase();
    return r.strings.filter((s) => (enc === 'all' || s.encoding === enc) && (!f || s.value.toLowerCase().includes(f)));
  }, [r, filter, enc]);

  const cols: Column<ExtractedString>[] = [
    { key: 'o', header: 'Offset', width: '110px', render: (s) => <span className="mono">0x{hex(s.offset)}</span> },
    { key: 'e', header: 'Type', width: '80px', render: (s) => (s.encoding === 'ascii' ? 'ASCII' : 'UTF-16LE') },
    { key: 'l', header: 'Length', width: '70px', render: (s) => s.length.toLocaleString() },
    { key: 'v', header: 'String', width: '1fr', render: (s) => <span className="mono" title={s.value}>{s.value}{s.clipped ? ' … (clipped)' : ''}</span> },
  ];

  return (
    <div className="space-y-4">
      <Panel title="Input">
        <div className="space-y-3">
          <FileDropzone api={api} hint="Any file" />
          <div className="flex flex-wrap items-end gap-3">
            <Field label="Minimum length"><input type="number" min={3} max={256} className="input mono !w-24" value={minLength} onChange={(e) => setMinLength(Math.max(3, Math.min(256, Number(e.target.value) || 6)))} /></Field>
            <Field label="Scan limit (MiB)" hint="Only the first part of larger files is scanned."><input type="number" min={1} max={4096} className="input mono !w-28" value={scanMB} onChange={(e) => setScanMB(Math.max(1, Math.min(4096, Number(e.target.value) || 512)))} /></Field>
            <div className="text-xs text-muted">Detecting: {[ascii && 'ASCII', utf16le && 'UTF-16LE'].filter(Boolean).join(' and ')}</div>
          </div>
          <ActionBar onRun={run} runLabel="Extract strings" running={a.running} disabled={!file} onCancel={a.cancel} onReset={() => { a.reset(); api.clear(); setFilter(''); }} />
          <RunStatus a={a} />
        </div>
      </Panel>
      {r && (
        <>
          {r.truncatedInput && <Notice tone="warn" title="Partial scan">Only the first {(r.scannedBytes / 1048576).toFixed(0)} MiB of {(file!.size / 1048576).toFixed(0)} MiB were scanned. Raise the scan limit to cover more.</Notice>}
          {r.truncatedResults && <Notice tone="warn" title="Result limit reached">Output stopped at {MAX_RESULTS.toLocaleString()} strings. Raise the minimum length to reduce noise.</Notice>}
          <Panel
            title={`Strings (${rows.length.toLocaleString()}${rows.length !== r.strings.length ? ` of ${r.strings.length.toLocaleString()}` : ''})`}
            actions={
              <>
                <CopyButton text={() => rows.map((s) => s.value).join('\n')} label="Copy" />
                <button className="btn btn-sm" onClick={() => downloadText(rows.map((s) => `${hex(s.offset)}\t${s.encoding}\t${s.value}`).join('\n'), `strings-${fileStamp()}.txt`)}><Download size={13} /> TXT</button>
                <button className="btn btn-sm" onClick={() => downloadCsv(['offset_hex', 'offset', 'encoding', 'length', 'value'], rows.map((s) => [`0x${s.offset.toString(16)}`, s.offset, s.encoding, s.length, s.value]), `strings-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>
              </>
            }
          >
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <input className="input !w-64" placeholder="Filter (contains, case-insensitive)" value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Filter strings" />
                {ascii && utf16le && (
                  <select className="input !w-auto" value={enc} onChange={(e) => setEnc(e.target.value as typeof enc)} aria-label="Encoding filter">
                    <option value="all">All encodings</option><option value="ascii">ASCII only</option><option value="utf16le">UTF-16LE only</option>
                  </select>
                )}
                <Badge>{(r.scannedBytes / 1048576).toFixed(1)} MiB scanned</Badge>
              </div>
              <VirtualTable rows={rows} columns={cols} getKey={(s, i) => `${s.offset}:${i}`} height={440} empty="No strings match." />
            </div>
          </Panel>
        </>
      )}
    </div>
  );
}
