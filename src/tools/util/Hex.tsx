import { useMemo, useState } from 'react';
import { ErrorBanner, KV, Notice, Panel } from '../../components/ui';
import { decodeBytes, encodeText, formatHex, parseHexStrict, TEXT_ENCODINGS, type HexSeparator, type TextEncodingId } from '../../engine/util/textcodec';
import { contextSnippet, inputSizeError } from '../../engine/util/textpos';
import { Segmented } from '../kit';
import { CaretSnippet, OutBox, SelectField, TextIn, useDebounced } from './shared';

const SEPS: { id: HexSeparator; label: string }[] = [
  { id: 'space', label: '48 65 6c' },
  { id: 'none', label: '48656c' },
  { id: 'colon', label: '48:65:6c' },
  { id: '0x', label: '0x48 0x65' },
  { id: '\\x', label: '\\x48\\x65' },
];

export default function HexCodec() {
  const [mode, setMode] = useState<'to-hex' | 'to-text'>('to-text');
  const [enc, setEnc] = useState<TextEncodingId>('utf-8');
  const [sep, setSep] = useState<HexSeparator>('space');
  const [upper, setUpper] = useState(false);
  const [input, setInput] = useState('');
  const text = useDebounced(input);

  const r = useMemo(() => {
    if (!text) return null;
    const big = inputSizeError(text.length);
    if (big) return { error: big } as const;
    if (mode === 'to-hex') {
      const e = encodeText(text, enc);
      if (!e.ok) return { error: e.error } as const;
      return { kind: 'hex' as const, out: formatHex(e.bytes, { separator: sep, uppercase: upper }), size: e.bytes.length, notes: e.notes };
    }
    const p = parseHexStrict(text);
    if (!p.ok) return { error: p.error, snippet: contextSnippet(text, p.offset) } as const;
    const d = decodeBytes(p.bytes, enc);
    return { kind: 'text' as const, d, size: p.bytes.length };
  }, [text, mode, enc, sep, upper]);

  return (
    <div className="space-y-4">
      <Panel title="Convert">
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-3">
            <Segmented label="Direction" value={mode} onChange={setMode} options={[{ id: 'to-text', label: 'Hex → Text' }, { id: 'to-hex', label: 'Text → Hex' }]} />
            <SelectField label="Text encoding" value={enc} onChange={setEnc} options={TEXT_ENCODINGS} />
            {mode === 'to-hex' && (
              <>
                <SelectField label="Format" value={sep} onChange={setSep} options={SEPS} />
                <label className="flex items-center gap-1.5 text-[13px]"><input type="checkbox" checked={upper} onChange={(e) => setUpper(e.target.checked)} /> Uppercase</label>
              </>
            )}
          </div>
          <TextIn label={mode === 'to-text' ? 'Hex' : 'Text'} value={input} onChange={setInput} placeholder={mode === 'to-text' ? '48 65 6c 6c 6f   (also 0x48, \\x48 and 48:65 forms)' : 'Text to convert'}
            hint={mode === 'to-text' ? 'Every group of digits must have an even length; "123 4" is rejected rather than re-aligned.' : undefined} />
        </div>
      </Panel>
      {r && r.error !== undefined && (
        <>
          <ErrorBanner message={r.error} />
          {'snippet' in r && r.snippet && <CaretSnippet snippet={r.snippet} />}
        </>
      )}
      {r && r.error === undefined && (
        <Panel title="Result">
          <div className="space-y-3">
            <OutBox label={r.kind === 'hex' ? 'Hex' : `Text (${enc.toUpperCase()})`} value={r.kind === 'hex' ? r.out : r.d.text} filename={r.kind === 'hex' ? 'text.hex.txt' : 'decoded.txt'} />
            <KV rows={[['Bytes', r.size.toLocaleString()], ...(r.kind === 'text' ? ([['Valid in this encoding', r.d.valid ? 'Yes' : 'No']] as [string, string][]) : [])]} />
            {(r.kind === 'hex' ? r.notes : r.d.notes).map((n, i) => <Notice key={i} tone="warn">{n}</Notice>)}
          </div>
        </Panel>
      )}
    </div>
  );
}
