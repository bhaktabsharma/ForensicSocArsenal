import { useMemo, useState } from 'react';
import { Download } from 'lucide-react';
import { FileDropzone } from '../../components/FileDropzone';
import { ActionBar, Badge, KV, Notice, Panel } from '../../components/ui';
import { type EntropyReport } from '../../engine/entropy';
import { useAnalysis } from '../../hooks/useAnalysis';
import { downloadCsv, fileStamp } from '../../lib/export';
import { runTask } from '../../workers/client';
import { hex, RunStatus, useSingleFile } from '../kit';

const HIGH = 7.2;
const W = 1000;
const H = 180;

export default function EntropyAnalyzer() {
  const { api, file } = useSingleFile();
  const a = useAnalysis<EntropyReport>();
  const [hover, setHover] = useState<number | null>(null);
  const run = () => a.run(({ signal, progress }) => runTask('entropy', { blob: file!, maxBlocks: 512 }, { signal, onProgress: progress }), { input: file!.name });
  const r = a.result;

  const regions = useMemo(() => {
    if (!r) return [];
    const out: { start: number; end: number; avg: number }[] = [];
    let from = -1;
    let sum = 0;
    const close = (to: number) => {
      out.push({ start: from * r.blockSize, end: Math.min(to * r.blockSize, r.size), avg: sum / (to - from) });
      from = -1;
      sum = 0;
    };
    for (let i = 0; i < r.blocks.length; i++) {
      if (r.blocks[i] >= HIGH) {
        if (from < 0) from = i;
        sum += r.blocks[i];
      } else if (from >= 0) close(i);
    }
    if (from >= 0) close(r.blocks.length);
    return out;
  }, [r]);

  const bw = r ? W / Math.max(r.blocks.length, 1) : 0;
  const hb = r && hover !== null ? r.blocks[hover] : null;

  return (
    <div className="space-y-4">
      <Panel title="File">
        <div className="space-y-3">
          <FileDropzone api={api} hint="Any file" />
          <ActionBar onRun={run} runLabel="Analyze entropy" running={a.running} disabled={!file} onCancel={a.cancel} onReset={() => { a.reset(); api.clear(); }} />
          <RunStatus a={a} />
        </div>
      </Panel>
      {r && r.size === 0 && <Notice tone="warn" title="Empty file">There are no bytes to measure.</Notice>}
      {r && r.size > 0 && (
        <>
          <Panel title="Summary" actions={<Badge tone={r.classification.level === 'very-high' ? 'warn' : 'neutral'}>{r.classification.label}</Badge>}>
            <div className="space-y-3">
              <KV rows={[
                ['Overall entropy', <span key="o" className="mono">{r.overall.toFixed(4)} bits per byte (0 to 8)</span>],
                ['Reading', r.classification.description],
                ['Size', `${r.size.toLocaleString()} bytes`],
                ['Block size', `${r.blockSize.toLocaleString()} bytes · ${r.blocks.length} blocks`],
                ['Block range', `${r.min.toFixed(2)} to ${r.max.toFixed(2)}`],
                ['Blocks ≥ 7.2', `${(r.highEntropyRatio * 100).toFixed(1)}%`],
                ['Distinct byte values', `${r.uniqueByteValues} of 256`],
              ]} />
              <Notice>Entropy is statistical evidence only. Compressed archives, media files and encrypted data all score high; it cannot show which, nor that anything is malicious.</Notice>
            </div>
          </Panel>
          <Panel title="Entropy by block" actions={<button className="btn btn-sm" onClick={() => downloadCsv(['block', 'offset_start', 'offset_end', 'entropy_bits_per_byte'], r.blocks.map((b, i) => [i, i * r.blockSize, Math.min((i + 1) * r.blockSize, r.size) - 1, b.toFixed(4)]), `entropy-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
            <div className="space-y-2">
              <svg viewBox={`0 0 ${W} ${H}`} className="w-full rounded border border-line bg-bg2" role="img" aria-label={`Entropy per block across ${r.blocks.length} blocks; overall ${r.overall.toFixed(2)} bits per byte`} onMouseLeave={() => setHover(null)}
                onMouseMove={(e) => { const rect = e.currentTarget.getBoundingClientRect(); setHover(Math.max(0, Math.min(r.blocks.length - 1, Math.floor(((e.clientX - rect.left) / rect.width) * r.blocks.length)))); }}>
                {[2, 4, 6, 8].map((v) => <g key={v}><line x1={0} x2={W} y1={H - (v / 8) * H} y2={H - (v / 8) * H} className="stroke-line" strokeDasharray="4 4" /></g>)}
                <line x1={0} x2={W} y1={H - (HIGH / 8) * H} y2={H - (HIGH / 8) * H} className="stroke-warn" strokeWidth={1.5} />
                {r.blocks.map((b, i) => <rect key={i} x={i * bw} y={H - (b / 8) * H} width={Math.max(bw - 0.3, 0.5)} height={(b / 8) * H} className={b >= HIGH ? 'fill-warn' : 'fill-accent'} opacity={hover === i ? 1 : 0.8} />)}
              </svg>
              <div className="flex flex-wrap justify-between gap-2 text-xs text-muted" aria-live="polite">
                <span>{hb !== null && hover !== null ? `Block ${hover} · bytes 0x${hex(hover * r.blockSize)} to 0x${hex(Math.min((hover + 1) * r.blockSize, r.size) - 1)} · ${hb.toFixed(3)} bits/byte` : 'Hover the chart for block details. The yellow line marks 7.2.'}</span>
                <span>Scale 0 to 8 bits per byte</span>
              </div>
            </div>
          </Panel>
          {regions.length > 0 && (
            <Panel title={`High-entropy regions (${regions.length})`} pad={false}>
              <div className="max-h-72 overflow-auto"><table className="tbl"><thead><tr><th>Start</th><th>End</th><th>Length</th><th>Mean entropy</th></tr></thead><tbody>
                {regions.slice(0, 200).map((g, i) => <tr key={i}><td className="mono">0x{g.start.toString(16)}</td><td className="mono">0x{(g.end - 1).toString(16)}</td><td>{(g.end - g.start).toLocaleString()} bytes</td><td className="mono">{g.avg.toFixed(3)}</td></tr>)}
              </tbody></table></div>
            </Panel>
          )}
        </>
      )}
    </div>
  );
}
