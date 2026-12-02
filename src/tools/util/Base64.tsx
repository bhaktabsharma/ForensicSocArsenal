import { useMemo, useState } from 'react';
import { ArrowDownUp, Download } from 'lucide-react';
import { ErrorBanner, KV, Notice, Panel } from '../../components/ui';
import { downloadBlob, toHex } from '../../engine/bytes';
import { decodeBase64Loose, encodeBase64 } from '../../engine/base64';
import { decodeBytes } from '../../engine/util/textcodec';
import { inputSizeError } from '../../engine/util/textpos';
import { Segmented } from '../kit';
import { OutBox, TextIn, useDebounced } from './shared';

export default function Base64Codec() {
  const [mode, setMode] = useState<'encode' | 'decode'>('encode');
  const [input, setInput] = useState('');
  const [urlSafe, setUrlSafe] = useState(false);
  const [padding, setPadding] = useState(true);
  const text = useDebounced(input);

  const r = useMemo(() => {
    if (!text) return null;
    const big = inputSizeError(text.length);
    if (big) return { error: big } as const;
    try {
      if (mode === 'encode') {
        const bytes = new TextEncoder().encode(text);
        return { kind: 'encode' as const, out: encodeBase64(bytes, { urlSafe, padding }), size: bytes.length };
      }
      const d = decodeBase64Loose(text);
      const dec = decodeBytes(d.bytes, 'utf-8');
      return { kind: 'decode' as const, d, dec };
    } catch (e) {
      return { error: e instanceof Error ? e.message : String(e) } as const;
    }
  }, [text, mode, urlSafe, padding]);

  const output = !r || r.error !== undefined ? '' : r.kind === 'encode' ? r.out : r.dec.text;

  return (
    <div className="space-y-4">
      <Panel title="Convert">
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-3">
            <Segmented label="Direction" value={mode} onChange={setMode} options={[{ id: 'encode', label: 'Text → Base64' }, { id: 'decode', label: 'Base64 → Text' }]} />
            {mode === 'encode' && (
              <>
                <label className="flex items-center gap-1.5 text-[13px]"><input type="checkbox" checked={urlSafe} onChange={(e) => setUrlSafe(e.target.checked)} /> URL-safe alphabet (- and _)</label>
                <label className="flex items-center gap-1.5 text-[13px]"><input type="checkbox" checked={padding} onChange={(e) => setPadding(e.target.checked)} /> Padding (=)</label>
              </>
            )}
            <button className="btn btn-sm" disabled={!output} onClick={() => { setInput(output); setMode(mode === 'encode' ? 'decode' : 'encode'); }} title="Use the result as the new input and flip the direction">
              <ArrowDownUp size={13} /> Swap
            </button>
          </div>
          <TextIn label={mode === 'encode' ? 'Text (encoded as UTF-8 bytes)' : 'Base64 or Base64URL'} value={input} onChange={setInput} placeholder={mode === 'encode' ? 'Text to encode' : 'Paste Base64, Base64URL, a data: URI or PEM block'} />
        </div>
      </Panel>

      {r && r.error !== undefined && <ErrorBanner message={r.error} />}
      {r && r.error === undefined && (
        <Panel title="Result">
          <div className="space-y-3">
            <OutBox label={mode === 'encode' ? 'Base64' : 'Decoded as UTF-8 text'} value={output} filename={mode === 'encode' ? 'encoded.b64.txt' : 'decoded.txt'} />
            {r.kind === 'encode' ? (
              <div className="text-xs text-muted">{r.size.toLocaleString()} input bytes → {r.out.length.toLocaleString()} characters.</div>
            ) : (
              <>
                <KV rows={[
                  ['Decoded size', `${r.d.bytes.length.toLocaleString()} bytes`],
                  ['Alphabet', r.d.urlSafe ? 'Base64URL (- and _)' : 'Standard'],
                  ['Valid UTF-8', r.dec.valid ? 'Yes' : 'No: the text above contains U+FFFD replacements'],
                  ...(r.d.mime ? ([['data: URI type', r.d.mime]] as [string, string][]) : []),
                  ['First bytes (hex)', <span key="h" className="mono">{toHex(r.d.bytes.subarray(0, 32), ' ')}{r.d.bytes.length > 32 ? ' …' : ''}</span>],
                ]} />
                {[...r.d.notes, ...r.dec.notes].map((n, i) => <Notice key={i} tone="warn">{n}</Notice>)}
                <button className="btn btn-sm" onClick={() => downloadBlob(r.d.bytes as BlobPart, 'decoded.bin')}><Download size={13} /> Download the exact decoded bytes</button>
              </>
            )}
          </div>
        </Panel>
      )}
    </div>
  );
}
