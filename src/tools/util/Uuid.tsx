import { useMemo, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { Badge, ErrorBanner, KV, Notice, Panel, Tabs } from '../../components/ui';
import { generateUuids, parseUuid } from '../../engine/util/uuid';
import { inputSizeError } from '../../engine/util/textpos';
import { Segmented } from '../kit';
import { OutBox, TextIn, useDebounced } from './shared';

type Tab = 'generate' | 'inspect';

function Generate() {
  const [kind, setKind] = useState<'v4' | 'v7'>('v4');
  const [count, setCount] = useState(5);
  const [upper, setUpper] = useState(false);
  const [hyphens, setHyphens] = useState(true);
  const [seed, setSeed] = useState(0);
  const list = useMemo(() => {
    void seed;
    return generateUuids(kind, count).map((u) => (hyphens ? u : u.replace(/-/g, '')));
  }, [kind, count, hyphens, seed]);
  const out = (upper ? list.map((u) => u.toUpperCase()) : list).join('\n');

  return (
    <Panel title="Generate">
      <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-3">
          <Segmented label="Version" value={kind} onChange={setKind} options={[{ id: 'v4', label: 'v4 (random)' }, { id: 'v7', label: 'v7 (time-ordered)' }]} />
          <label className="flex items-center gap-1.5 text-[13px]">Count <input type="number" min={1} max={1000} className="input mono !w-20" value={count} onChange={(e) => setCount(Math.max(1, Math.min(1000, Number(e.target.value) || 1)))} /></label>
          <label className="flex items-center gap-1.5 text-[13px]"><input type="checkbox" checked={upper} onChange={(e) => setUpper(e.target.checked)} /> Uppercase</label>
          <label className="flex items-center gap-1.5 text-[13px]"><input type="checkbox" checked={hyphens} onChange={(e) => setHyphens(e.target.checked)} /> Hyphens</label>
          <button className="btn" onClick={() => setSeed((s) => s + 1)}><RefreshCw size={13} /> Generate again</button>
        </div>
        <OutBox label={`${list.length} UUID${list.length === 1 ? '' : 's'}`} value={out} filename={`uuid-${kind}.txt`} rows={Math.min(14, Math.max(4, list.length + 1))} />
        <div className="text-xs text-muted">Random bits come from the browser's cryptographically secure generator. v7 values embed this device's clock, so they reveal when they were made; use v4 where that matters.</div>
      </div>
    </Panel>
  );
}

function Inspect() {
  const [input, setInput] = useState('');
  const text = useDebounced(input);
  const rows = useMemo(() => (inputSizeError(text.length) ? [] : text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).slice(0, 200).map((l) => parseUuid(l))), [text]);
  return (
    <div className="space-y-4">
      <Panel title="UUIDs">
        <TextIn label="One per line (up to 200)" value={input} onChange={setInput} rows={5} placeholder="c232ab00-9414-11ec-b3c8-9e6bdeced846" hint="Also accepts {braces}, urn:uuid: and 32 hex digits without hyphens." />
      </Panel>
      {rows.map((r, i) =>
        !r.ok ? (
          <ErrorBanner key={i} message={r.error} />
        ) : (
          <Panel key={i} title={<span className="mono">{r.canonical}</span>} actions={<Badge tone="accent">{r.versionName}</Badge>}>
            <div className="space-y-2">
              <KV rows={[
                ['Variant', r.variant],
                ...(r.timestamp ? ([['Embedded time', <span key="t" className="mono">{r.timestamp.iso ?? 'out of range'}<span className="font-sans text-xs text-muted"> · {r.timestamp.source}</span></span>]] as [string, React.ReactNode][]) : []),
                ...(r.clockSequence !== undefined ? ([['Clock sequence', String(r.clockSequence)]] as [string, string][]) : []),
                ...(r.node ? ([['Node', <span key="n" className="mono">{r.node.hex}</span>], ['', <span key="nn" className="text-xs text-muted">{r.node.note}</span>]] as [string, React.ReactNode][]) : []),
              ]} />
              {r.notes.map((n, k) => <Notice key={k}>{n}</Notice>)}
            </div>
          </Panel>
        ),
      )}
    </div>
  );
}

export default function UuidTool() {
  const [tab, setTab] = useState<Tab>('generate');
  return (
    <div className="space-y-4">
      <Tabs<Tab> value={tab} onChange={setTab} tabs={[{ id: 'generate', label: 'Generate' }, { id: 'inspect', label: 'Inspect' }]} />
      {tab === 'generate' ? <Generate /> : <Inspect />}
    </div>
  );
}
