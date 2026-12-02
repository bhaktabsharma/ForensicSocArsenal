import { useState } from 'react';
import { Download } from 'lucide-react';
import { FileDropzone } from '../../components/FileDropzone';
import { ActionBar, KV, Notice, Panel } from '../../components/ui';
import { VirtualTable, type Column } from '../../components/VirtualTable';
import { readSlice } from '../../engine/bytes';
import type { CompareResult, DiffRange } from '../../engine/fileCompare';
import { buildHexRows } from '../../engine/hexdump';
import { useAnalysis } from '../../hooks/useAnalysis';
import { downloadCsv, fileStamp } from '../../lib/export';
import { runTask } from '../../workers/client';
import { hex, hexByte, RunStatus, useSingleFile } from '../kit';

interface Ctx { start: number; a: Uint8Array; b: Uint8Array; range: DiffRange }

export default function FileCompare() {
  const A = useSingleFile();
  const B = useSingleFile();
  const a = useAnalysis<CompareResult>();
  const [ctx, setCtx] = useState<Ctx | null>(null);
  const run = () => { setCtx(null); return a.run(({ signal, progress }) => runTask('compare', { a: A.file!, b: B.file! }, { signal, onProgress: progress }), { input: `${A.file!.name} vs ${B.file!.name}` }); };
  const r = a.result;

  const open = async (range: DiffRange) => {
    const start = Math.max(0, Math.floor(range.start / 16) * 16 - 16);
    const end = start + 96;
    const [x, y] = await Promise.all([readSlice(A.file!, start, end), readSlice(B.file!, start, end)]);
    setCtx({ start, a: x, b: y, range });
  };

  const cols: Column<DiffRange>[] = [
    { key: 's', header: 'Start', width: '140px', render: (d) => <span className="mono">0x{d.start.toString(16)}</span> },
    { key: 'e', header: 'End', width: '140px', render: (d) => <span className="mono">0x{(d.start + d.length - 1).toString(16)}</span> },
    { key: 'l', header: 'Length', width: '1fr', render: (d) => `${d.length.toLocaleString()} byte${d.length === 1 ? '' : 's'}` },
  ];
  const same = A.lf?.sha256 && B.lf?.sha256 ? A.lf.sha256 === B.lf.sha256 : null;

  return (
    <div className="space-y-4">
      <div className="grid gap-4 md:grid-cols-2">
        <Panel title="File A"><FileDropzone api={A.api} hint="First file" /></Panel>
        <Panel title="File B"><FileDropzone api={B.api} hint="Second file" /></Panel>
      </div>
      <Panel><div className="space-y-3">
        <ActionBar onRun={run} runLabel="Compare files" running={a.running} disabled={!A.file || !B.file} onCancel={a.cancel} onReset={() => { a.reset(); setCtx(null); A.api.clear(); B.api.clear(); }} />
        <RunStatus a={a} />
      </div></Panel>
      {r && (
        <Panel title="Result">
          <div className="space-y-3">
            {r.identical ? <Notice tone="ok" title="Identical">Same size and every byte is equal.</Notice> : <Notice tone="danger" title="Different">{r.sizeA !== r.sizeB ? `The files differ in size (${r.sizeA.toLocaleString()} vs ${r.sizeB.toLocaleString()} bytes)` : 'The files have the same size but differ in content'}{r.firstDifference !== null ? `; the first differing byte is at offset 0x${r.firstDifference.toString(16)}.` : '; the shared part is identical and one file simply ends sooner.'}</Notice>}
            <KV rows={[
              ['Size A / B', `${r.sizeA.toLocaleString()} / ${r.sizeB.toLocaleString()} bytes`],
              ['Bytes compared', r.comparedBytes.toLocaleString()],
              ['Differing bytes (overlap)', r.differingBytes.toLocaleString()],
              ['Bytes in only one file', r.tailBytes.toLocaleString()],
              ...(same !== null ? ([['SHA-256 cross-check', same ? 'Equal' : 'Different']] as [string, string][]) : []),
            ]} />
          </div>
        </Panel>
      )}
      {r && r.ranges.length > 0 && (
        <Panel title={`Differing ranges (${r.ranges.length}${r.rangesTruncated ? '+, list capped' : ''})`} actions={<button className="btn btn-sm" onClick={() => downloadCsv(['start_hex', 'start', 'length'], r.ranges.map((d) => [`0x${d.start.toString(16)}`, d.start, d.length]), `diff-ranges-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
          <div className="space-y-2">
            <VirtualTable rows={r.ranges} columns={cols} getKey={(d) => d.start} onRowClick={(d) => void open(d)} height={260} />
            <p className="text-xs text-muted">Click a range to see both files around it.{r.rangesTruncated ? ' The total count of differing bytes above is exact even though the list is capped.' : ''}</p>
          </div>
        </Panel>
      )}
      {ctx && (
        <Panel title={`Context around 0x${ctx.range.start.toString(16)}`}>
          <div className="grid gap-3 lg:grid-cols-2">
            {([['A', ctx.a, ctx.b], ['B', ctx.b, ctx.a]] as const).map(([label, mine, other]) => (
              <div key={label} className="overflow-x-auto">
                <div className="mb-1 text-xs text-muted">File {label}</div>
                <pre className="mono leading-6">{buildHexRows(mine, ctx.start).map((row) => (
                  <div key={row.offset}><span className="text-muted">{hex(row.offset)}  </span>{row.bytes.map((v, i) => <span key={i} className={other[row.offset - ctx.start + i] !== v ? 'rounded-sm bg-danger-soft text-danger' : ''}>{hexByte(v)} </span>)}</div>
                ))}</pre>
              </div>
            ))}
          </div>
        </Panel>
      )}
    </div>
  );
}
