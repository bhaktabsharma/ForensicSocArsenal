import { useMemo, useState } from 'react';
import { Notice, Panel } from '../../components/ui';
import { defangText, refangText } from '../../engine/ioc';
import { inputSizeError } from '../../engine/util/textpos';
import { Segmented } from '../kit';
import { OutBox, TextIn, useDebounced } from './shared';

export default function Defanger() {
  const [mode, setMode] = useState<'defang' | 'refang'>('defang');
  const [input, setInput] = useState('');
  const text = useDebounced(input);
  const out = useMemo(() => (text && !inputSizeError(text.length) ? (mode === 'defang' ? defangText(text) : refangText(text)) : ''), [text, mode]);
  const changed = out !== '' && out !== text;

  return (
    <div className="space-y-4">
      <Panel title="Convert">
        <div className="space-y-3">
          <Segmented label="Direction" value={mode} onChange={setMode} options={[{ id: 'defang', label: 'Defang (make safe to share)' }, { id: 'refang', label: 'Refang (restore)' }]} />
          <TextIn label="Text" value={input} onChange={setInput} rows={8} placeholder="Paste a report, log lines or an indicator list. Only URLs, emails, IPs and domains are changed." />
        </div>
      </Panel>
      {out && (
        <Panel title="Result">
          <div className="space-y-3">
            <OutBox label={mode === 'defang' ? 'Defanged text' : 'Refanged text'} value={out} filename={`${mode}ed.txt`} rows={10} />
            {!changed && <Notice>Nothing was changed: no {mode === 'defang' ? 'live indicators' : 'defanged indicators'} were found.</Notice>}
            {mode === 'refang' && changed && <Notice tone="warn">Refanged URLs and domains are live. Do not paste them into a browser or chat client that auto-links them.</Notice>}
          </div>
        </Panel>
      )}
    </div>
  );
}
