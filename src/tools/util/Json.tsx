import { useMemo, useState } from 'react';
import { Badge, ErrorBanner, Notice, Panel } from '../../components/ui';
import { processJson, type JsonIndent } from '../../engine/util/jsonformat';
import { inputSizeError } from '../../engine/util/textpos';
import { Segmented } from '../kit';
import { CaretSnippet, OutBox, TextIn, useDebounced } from './shared';

const INDENTS: { id: string; label: string; v: JsonIndent }[] = [
  { id: '2', label: '2 spaces', v: 2 },
  { id: '4', label: '4 spaces', v: 4 },
  { id: 'tab', label: 'Tab', v: 'tab' },
  { id: 'min', label: 'Minify', v: 'min' },
];

export default function JsonFormatter() {
  const [input, setInput] = useState('');
  const [ind, setInd] = useState('2');
  const text = useDebounced(input);
  const indent = INDENTS.find((i) => i.id === ind)!.v;

  const r = useMemo(() => {
    if (!text.trim()) return null;
    const big = inputSizeError(text.length);
    if (big) return { tooBig: big } as const;
    return processJson(text, indent);
  }, [text, indent]);

  return (
    <div className="space-y-4">
      <Panel title="Input">
        <div className="space-y-3">
          <Segmented label="Layout" value={ind} onChange={setInd} options={INDENTS.map(({ id, label }) => ({ id, label }))} />
          <TextIn label="JSON" value={input} onChange={setInput} rows={10} placeholder='{"paste": "JSON here"}' hint="Formatting re-emits the original tokens, so big numbers, number spelling, key order and duplicate keys are preserved exactly." />
        </div>
      </Panel>
      {r && 'tooBig' in r && <ErrorBanner message={r.tooBig} />}
      {r && 'ok' in r && !r.ok && (
        <Panel title="Invalid JSON">
          <div className="space-y-3">
            <ErrorBanner message={`${r.error.message} (line ${r.error.line}, column ${r.error.column})`} />
            {r.error.snippet && <CaretSnippet snippet={r.error.snippet} />}
            {r.error.engineMessage && <div className="text-xs text-muted">Browser parser message: <span className="mono">{r.error.engineMessage}</span></div>}
          </div>
        </Panel>
      )}
      {r && 'ok' in r && r.ok && (
        <Panel title="Result" actions={<Badge tone="ok">valid JSON</Badge>}>
          <div className="space-y-3">
            <OutBox label={indent === 'min' ? 'Minified' : 'Formatted'} value={r.output} filename="formatted.json" rows={14} extra={<span className="text-xs text-muted">{r.output.length.toLocaleString()} chars</span>} />
            {r.notes.map((n, i) => <Notice key={i} tone="warn">{n}</Notice>)}
            {r.warnings.length > 0 && (
              <Notice tone="warn" title={`${r.warningTotal} thing${r.warningTotal === 1 ? '' : 's'} worth a look${r.warningTotal > r.warnings.length ? ` (first ${r.warnings.length} shown)` : ''}`}>
                <ul className="mt-1 list-disc space-y-0.5 pl-5">
                  {r.warnings.map((w, i) => <li key={i}>Line {w.line}, column {w.column}: {w.message}</li>)}
                </ul>
              </Notice>
            )}
          </div>
        </Panel>
      )}
    </div>
  );
}
