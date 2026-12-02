import { useMemo, useState } from 'react';
import { ErrorBanner, Field, KV, Notice, Panel, Tabs } from '../../components/ui';
import { decodeUrlText, encodeUrlText, parseUrlText, type UrlEncodeMode } from '../../engine/util/textcodec';
import { inputSizeError } from '../../engine/util/textpos';
import { Segmented } from '../kit';
import { CaretSnippet, OutBox, TextIn, useDebounced } from './shared';
import { contextSnippet } from '../../engine/util/textpos';

type Tab = 'encode' | 'decode' | 'parse';

export default function UrlCodec() {
  const [tab, setTab] = useState<Tab>('decode');
  const [input, setInput] = useState('');
  const [mode, setMode] = useState<UrlEncodeMode>('component');
  const [plus, setPlus] = useState(false);
  const [base, setBase] = useState('');
  const text = useDebounced(input);

  const r = useMemo(() => {
    if (!text.trim()) return null;
    const big = inputSizeError(text.length);
    if (big) return { error: big } as const;
    if (tab === 'encode') {
      const e = encodeUrlText(text, mode);
      return e.ok ? ({ kind: 'text', value: e.value, notes: [] as string[] } as const) : ({ error: e.error } as const);
    }
    if (tab === 'decode') {
      const d = decodeUrlText(text, { plusAsSpace: plus });
      return d.ok ? ({ kind: 'text', value: d.text, notes: d.notes, escapes: d.escapes } as const) : ({ error: d.error, snippet: contextSnippet(text, d.offset) } as const);
    }
    const p = parseUrlText(text, base);
    return p.ok ? ({ kind: 'parsed', v: p.value } as const) : ({ error: p.error } as const);
  }, [text, tab, mode, plus, base]);

  return (
    <div className="space-y-4">
      <Panel title="Input">
        <div className="space-y-3">
          <Tabs<Tab> value={tab} onChange={setTab} tabs={[{ id: 'decode', label: 'Decode' }, { id: 'encode', label: 'Encode' }, { id: 'parse', label: 'Parse URL' }]} />
          {tab === 'encode' && <Segmented label="Encoding scope" value={mode} onChange={setMode} options={[{ id: 'component', label: 'Component (encodeURIComponent)' }, { id: 'uri', label: 'Full URI (encodeURI)' }]} />}
          {tab === 'decode' && <label className="flex items-center gap-1.5 text-[13px]"><input type="checkbox" checked={plus} onChange={(e) => setPlus(e.target.checked)} /> Treat "+" as a space (form encoding)</label>}
          <TextIn label={tab === 'parse' ? 'URL' : tab === 'encode' ? 'Text' : 'Percent-encoded text'} value={input} onChange={setInput} rows={tab === 'parse' ? 3 : 6} />
          {tab === 'parse' && <Field label="Base URL (optional)" hint="Resolves relative references such as /a/b?x=1."><input className="input mono" value={base} onChange={(e) => setBase(e.target.value)} placeholder="https://example.com/dir/" /></Field>}
        </div>
      </Panel>
      {r && r.error !== undefined && (
        <>
          <ErrorBanner message={r.error} />
          {'snippet' in r && r.snippet && <CaretSnippet snippet={r.snippet} />}
        </>
      )}
      {r && r.error === undefined && r.kind === 'text' && (
        <Panel title="Result">
          <div className="space-y-3">
            <OutBox label={tab === 'encode' ? 'Encoded' : 'Decoded'} value={r.value} filename="url-result.txt" extra={tab === 'decode' ? <button className="btn btn-sm" onClick={() => setInput(r.value)} title="Decode the result again (double-encoded data)">Decode again</button> : undefined} />
            {r.escapes !== undefined && <div className="text-xs text-muted">{r.escapes} percent-escape{r.escapes === 1 ? '' : 's'} decoded.</div>}
            {r.notes.map((n, i) => <Notice key={i} tone="warn">{n}</Notice>)}
          </div>
        </Panel>
      )}
      {r && r.error === undefined && r.kind === 'parsed' && (
        <Panel title="Components">
          <div className="space-y-3">
            <KV rows={[
              ['Scheme', r.v.scheme], ['Username', r.v.username || '—'], ['Password', r.v.password ? '(present)' : '—'], ['Host', r.v.hostname || '—'],
              ['Port', r.v.port || '— (none, or the scheme default)'], ['Path', <span key="p" className="mono">{r.v.pathname}</span>], ['Query', <span key="q" className="mono">{r.v.search || '—'}</span>],
              ['Fragment', <span key="f" className="mono">{r.v.hash || '—'}</span>], ['Origin', r.v.origin], ['Normalised', <span key="h" className="mono">{r.v.href}</span>],
            ]} />
            {r.v.notes.map((n, i) => <Notice key={i} tone="warn">{n}</Notice>)}
            {r.v.params.length > 0 && (
              <table className="w-full text-[13px]">
                <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">#</th><th className="pr-3">Parameter</th><th>Value (decoded)</th></tr></thead>
                <tbody>{r.v.params.map((p, i) => <tr key={i} className="border-t border-line/50"><td className="py-1 pr-3 text-muted">{i + 1}</td><td className="mono pr-3 break-all">{p.name}</td><td className="mono break-all">{p.value}</td></tr>)}</tbody>
              </table>
            )}
            <div className="text-xs text-muted">Parsed by the browser's WHATWG URL parser, which normalises the text; the notes above list what it changed.</div>
          </div>
        </Panel>
      )}
    </div>
  );
}
