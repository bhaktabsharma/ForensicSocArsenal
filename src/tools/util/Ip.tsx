import { useMemo, useState } from 'react';
import { Download } from 'lucide-react';
import { Badge, ErrorBanner, KV, Notice, Panel } from '../../components/ui';
import { VirtualTable, type Column } from '../../components/VirtualTable';
import { inspectIp, type IpInspection } from '../../engine/net';
import { inputSizeError } from '../../engine/util/textpos';
import { downloadCsv, fileStamp } from '../../lib/export';
import { TextIn, useDebounced } from './shared';

const MAX_LINES = 20_000;

export default function IpValidator() {
  const [input, setInput] = useState('');
  const [sel, setSel] = useState<IpInspection | null>(null);
  const text = useDebounced(input);
  const { rows, truncated } = useMemo(() => {
    if (inputSizeError(text.length)) return { rows: [] as IpInspection[], truncated: false };
    const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    return { rows: lines.slice(0, MAX_LINES).map(inspectIp), truncated: lines.length > MAX_LINES };
  }, [text]);

  const cols: Column<IpInspection>[] = [
    { key: 'in', header: 'Input', width: 'minmax(120px,1.2fr)', render: (r) => <span className="mono">{r.input}</span> },
    { key: 'v', header: 'Valid', width: '64px', render: (r) => (r.valid ? <Badge tone="ok">v{r.version}</Badge> : <Badge tone="danger">no</Badge>) },
    { key: 'c', header: 'Canonical', width: 'minmax(120px,1.2fr)', render: (r) => <span className="mono">{r.canonical ?? '—'}</span> },
    { key: 's', header: 'Scope', width: '120px', render: (r) => r.scope?.scope ?? '—' },
    { key: 'p', header: 'Public?', width: '70px', render: (r) => (r.scope ? (r.scope.isPublic ? 'yes' : 'no') : '—') },
  ];

  return (
    <div className="space-y-4">
      <Panel title="Addresses">
        <TextIn label="One per line" value={input} onChange={setInput} rows={6} placeholder={'192.168.1.10\n8.8.8.8\n2001:db8::1\n::ffff:192.0.2.1'} hint="Click a row for the numeric forms, reverse-DNS name and notes. Classification is by address range only: there is no reputation or geolocation lookup." />
      </Panel>
      {truncated && <Notice tone="warn">Only the first {MAX_LINES.toLocaleString()} lines were processed.</Notice>}
      {rows.length > 0 && (
        <Panel title={`Results (${rows.filter((r) => r.valid).length} valid of ${rows.length})`} pad={false}
          actions={<button className="btn btn-sm" onClick={() => downloadCsv(['input', 'valid', 'version', 'canonical', 'expanded', 'decimal', 'hex', 'scope', 'public', 'reverse_dns', 'note'], rows.map((r) => [r.input, r.valid ? 'yes' : 'no', r.version ?? '', r.canonical ?? '', r.expanded ?? '', r.decimal ?? '', r.hex ?? '', r.scope?.scope ?? '', r.scope ? (r.scope.isPublic ? 'yes' : 'no') : '', r.reverseDns ?? '', [r.error, ...r.notes].filter(Boolean).join(' | ')]), `ip-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
          <div className="p-3"><VirtualTable rows={rows} columns={cols} getKey={(r, i) => `${i}:${r.input}`} onRowClick={setSel} height={320} /></div>
        </Panel>
      )}
      {sel && (
        <Panel title={<span className="mono">{sel.input}</span>} actions={<button className="btn btn-sm btn-ghost" onClick={() => setSel(null)}>Close</button>}>
          <div className="space-y-3">
            {sel.error && <ErrorBanner message={sel.error} />}
            {sel.canonical && (
              <KV rows={[
                ['Canonical', <span key="a" className="mono">{sel.canonical}</span>],
                ...(sel.version === 6 ? ([['Expanded', <span key="b" className="mono">{sel.expanded}</span>]] as [string, React.ReactNode][]) : []),
                ['Decimal', <span key="c" className="mono">{sel.decimal}</span>],
                ['Hex', <span key="d" className="mono">{sel.hex}</span>],
                ...(sel.binary ? ([['Binary', <span key="e" className="mono">{sel.binary}</span>]] as [string, React.ReactNode][]) : []),
                ['Scope', sel.scope ? `${sel.scope.description} (${sel.scope.scope})${sel.scope.reference ? ` · ${sel.scope.reference}` : ''}` : '—'],
                ['Reverse DNS name', <span key="f" className="mono">{sel.reverseDns}</span>],
              ]} />
            )}
            {sel.notes.map((n, i) => <Notice key={i} tone="warn">{n}</Notice>)}
          </div>
        </Panel>
      )}
    </div>
  );
}
