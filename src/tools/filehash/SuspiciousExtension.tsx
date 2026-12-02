import { useMemo, useState } from 'react';
import { Panel, Badge, Field, Notice, type Tone } from '../../components/ui';
import { inspectFilename, maxSeverity, type FindingSeverity } from '../../engine/filetype';

const TONE: Record<FindingSeverity, Tone> = { info: 'neutral', low: 'accent', medium: 'warn', high: 'danger', critical: 'danger' };
const MAX_LINES = 5000;

export default function SuspiciousExtension() {
  const [text, setText] = useState('');
  const names = useMemo(() => text.split(/\r?\n/).filter((l) => l.length > 0).slice(0, MAX_LINES), [text]);
  const results = useMemo(() => names.map((n) => ({ n, f: inspectFilename(n) })), [names]);
  const flagged = results.filter((r) => r.f.length);
  const loadFiles = (list: FileList | null) => list?.length && setText((t) => (t ? t + '\n' : '') + [...list].map((f) => f.name).join('\n'));
  return (
    <div className="space-y-4">
      <Panel title="File names" actions={<button className="btn btn-sm" onClick={() => setText('')}>Reset</button>}>
        <div className="space-y-3">
          <Field label="One file name per line" hint="Only the NAME is examined, never file content. Paste a directory listing or pick files to add their names."><textarea className="input mono" rows={6} value={text} onChange={(e) => setText(e.target.value)} placeholder={'invoice.pdf.exe\nreport.docm\nphoto.jpg‮gpj.exe'} /></Field>
          <input type="file" multiple aria-label="Add file names from files" className="text-xs text-muted" onChange={(e) => { loadFiles(e.target.files); e.target.value = ''; }} />
          {names.length === MAX_LINES && <Notice tone="warn">Only the first {MAX_LINES.toLocaleString()} names are examined.</Notice>}
        </div>
      </Panel>
      {names.length > 0 && (
        <Panel title={`${flagged.length} of ${names.length} names flagged`} pad={false}>
          {flagged.length === 0 ? <p className="p-4 text-[13px] text-muted">No heuristic fired for these names. That does not make the files safe: check their content with the File Type Validator.</p> : (
            <div className="overflow-x-auto"><table className="tbl"><thead><tr><th>Name</th><th>Highest</th><th>Findings</th></tr></thead><tbody>
              {flagged.map((r, i) => { const m = maxSeverity(r.f); return <tr key={i}><td className="mono max-w-xs break-all">{[...r.n].map((c) => /[‪-‮⁦-⁩]/.test(c) ? `⟦U+${c.codePointAt(0)!.toString(16).toUpperCase()}⟧` : c).join('')}</td><td>{m !== 'none' && <Badge tone={TONE[m]}>{m}</Badge>}</td><td><ul className="space-y-1">{r.f.map((f) => <li key={f.rule}><Badge tone={TONE[f.severity]}>{f.rule}</Badge> <span className="text-muted">{f.detail}</span></li>)}</ul></td></tr>; })}
            </tbody></table></div>
          )}
        </Panel>
      )}
    </div>
  );
}
