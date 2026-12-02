import { useMemo, useState } from 'react';
import { Badge, ErrorBanner, KV, Notice, Panel } from '../../components/ui';
import { classifyEntropy, shannonFromCounts } from '../../engine/entropy';
import { parseHexStrict } from '../../engine/util/textcodec';
import { inputSizeError } from '../../engine/util/textpos';
import { Segmented } from '../kit';
import { TextIn, useDebounced } from './shared';

const show = (b: number) => (b >= 0x21 && b <= 0x7e ? String.fromCharCode(b) : b === 0x20 ? '␠' : '·');

export default function EntropyCalculator() {
  const [mode, setMode] = useState<'text' | 'hex'>('text');
  const [input, setInput] = useState('');
  const text = useDebounced(input);

  const r = useMemo(() => {
    if (!text) return null;
    const big = inputSizeError(text.length);
    if (big) return { error: big };
    let bytes: Uint8Array;
    if (mode === 'text') bytes = new TextEncoder().encode(text);
    else {
      const p = parseHexStrict(text);
      if (!p.ok) return { error: p.error };
      bytes = p.bytes;
    }
    if (bytes.length === 0) return { error: 'No bytes to measure.' };
    const counts = new Array<number>(256).fill(0);
    for (const b of bytes) counts[b]++;
    const entropy = shannonFromCounts(counts, bytes.length);
    const rows = counts.map((c, b) => ({ b, c })).filter((x) => x.c > 0).sort((a, b) => b.c - a.c || a.b - b.b);
    return { bytes: bytes.length, entropy, unique: rows.length, rows, max: Math.log2(rows.length), cls: classifyEntropy(entropy) };
  }, [text, mode]);

  return (
    <div className="space-y-4">
      <Panel title="Input">
        <div className="space-y-3">
          <Segmented label="Input type" value={mode} onChange={setMode} options={[{ id: 'text', label: 'Text (UTF-8 bytes)' }, { id: 'hex', label: 'Hex bytes' }]} />
          <TextIn label={mode === 'text' ? 'Text' : 'Hex'} value={input} onChange={setInput} rows={6} hint="Entropy is measured over bytes, so non-ASCII characters count as several bytes. Use the Entropy Analyzer for files." />
        </div>
      </Panel>
      {r && 'error' in r && <ErrorBanner message={r.error as string} />}
      {r && !('error' in r) && (
        <>
          <Panel title="Result" actions={<Badge tone={r.cls.level === 'very-high' ? 'warn' : 'neutral'}>{r.cls.label}</Badge>}>
            <div className="space-y-3">
              <KV rows={[
                ['Shannon entropy', <span key="e" className="mono">{r.entropy.toFixed(4)} bits per byte (of a possible 8)</span>],
                ['Bytes', r.bytes.toLocaleString()],
                ['Distinct byte values', `${r.unique} (the entropy of this input cannot exceed ${r.max.toFixed(3)} bits)`],
                ['Reading', r.cls.description],
              ]} />
              {r.bytes < 64 && <Notice tone="warn">Only {r.bytes} byte{r.bytes === 1 ? '' : 's'}: a short sample cannot reach high entropy even when it is random, so this value is unreliable.</Notice>}
              <Notice>The bands describe statistical randomness only. High entropy is consistent with keys, tokens, compressed or encrypted data, but does not prove any of them.</Notice>
            </div>
          </Panel>
          <Panel title={`Byte frequencies (${Math.min(r.rows.length, 64)} of ${r.rows.length} shown)`} pad={false}>
            <div className="max-h-96 overflow-auto">
              <table className="w-full text-[13px]">
                <thead className="sticky top-0 bg-bg2 text-left text-xs text-muted"><tr><th className="px-3 py-1.5">Byte</th><th>Char</th><th>Count</th><th>Share</th><th className="w-1/2"></th></tr></thead>
                <tbody>
                  {r.rows.slice(0, 64).map(({ b, c }) => {
                    const pct = (c / r.bytes) * 100;
                    return (
                      <tr key={b} className="border-t border-line/50">
                        <td className="mono px-3 py-1">0x{b.toString(16).padStart(2, '0')}</td>
                        <td className="mono">{show(b)}</td>
                        <td>{c.toLocaleString()}</td>
                        <td>{pct.toFixed(2)}%</td>
                        <td><div className="h-2 rounded bg-accent/70" style={{ width: `${Math.max(pct, 0.5)}%` }} /></td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Panel>
        </>
      )}
    </div>
  );
}
