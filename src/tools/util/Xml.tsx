import { useMemo, useState } from 'react';
import { Badge, ErrorBanner, Notice, Panel } from '../../components/ui';
import { extractXmlDeclaration, formatXmlTree, hasInternalDtdSubset, parseXmlErrorText, xmlSafetyError } from '../../engine/util/xmlformat';
import { inputSizeError } from '../../engine/util/textpos';
import { Segmented } from '../kit';
import { OutBox, TextIn, useDebounced } from './shared';

const INDENTS: Record<string, string | null> = { '2': '  ', '4': '    ', tab: '\t', min: null };

type Outcome =
  | { kind: 'error'; message: string; line: number | null; column: number | null }
  | { kind: 'refused'; message: string }
  | { kind: 'ok'; output: string; warnings: string[] };

function run(text: string, indent: string | null): Outcome {
  const big = inputSizeError(text.length);
  if (big) return { kind: 'refused', message: big };
  const unsafe = xmlSafetyError(text);
  if (unsafe) return { kind: 'refused', message: unsafe };
  const doc = new DOMParser().parseFromString(text, 'application/xml');
  const err = doc.getElementsByTagName('parsererror')[0];
  if (err) {
    const info = parseXmlErrorText(err.textContent ?? '');
    return { kind: 'error', message: info.message, line: info.line, column: info.column };
  }
  const warnings: string[] = [];
  if (hasInternalDtdSubset(text)) warnings.push('The DOCTYPE internal subset (the [ … ] part) was not reproduced in the output.');
  const output = formatXmlTree(doc as unknown as Parameters<typeof formatXmlTree>[0], { indent, declaration: extractXmlDeclaration(text) });
  return { kind: 'ok', output, warnings };
}

export default function XmlFormatter() {
  const [input, setInput] = useState('');
  const [ind, setInd] = useState('2');
  const text = useDebounced(input);
  const r = useMemo(() => (text.trim() ? run(text, INDENTS[ind]) : null), [text, ind]);

  return (
    <div className="space-y-4">
      <Panel title="Input">
        <div className="space-y-3">
          <Segmented label="Layout" value={ind} onChange={setInd} options={[{ id: '2', label: '2 spaces' }, { id: '4', label: '4 spaces' }, { id: 'tab', label: 'Tab' }, { id: 'min', label: 'Minify' }]} />
          <TextIn label="XML" value={input} onChange={setInput} rows={10} placeholder="<root><item id='1'/></root>" hint="Whitespace inside text content and in xml:space=&quot;preserve&quot; elements is never changed." />
        </div>
      </Panel>
      {r?.kind === 'refused' && <ErrorBanner message={r.message} />}
      {r?.kind === 'error' && <ErrorBanner message={`Not well-formed XML${r.line ? ` (line ${r.line}${r.column ? `, column ${r.column}` : ''})` : ''}: ${r.message}`} />}
      {r?.kind === 'ok' && (
        <Panel title="Result" actions={<Badge tone="ok">well-formed</Badge>}>
          <div className="space-y-3">
            <OutBox label={ind === 'min' ? 'Minified' : 'Formatted'} value={r.output} filename="formatted.xml" rows={14} />
            {r.warnings.map((w, i) => <Notice key={i} tone="warn">{w}</Notice>)}
          </div>
        </Panel>
      )}
    </div>
  );
}
