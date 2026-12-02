import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useLiveQuery } from 'dexie-react-hooks';
import { Download, FileText, Plus, Trash2 } from 'lucide-react';
import { db } from '../db/db';
import { addFinding, deleteCase, exportCaseBundle, removeFinding, updateCase } from '../db/repo';
import { CASE_STATUSES, SEVERITIES, type Basis, type CaseRecord, type CaseStatus, type Severity } from '../db/schema';
import { downloadJson, fileStamp } from '../lib/export';
import { errorMessage, formatBytes, formatDateTime, shortHash } from '../lib/format';
import { notify } from '../lib/notify';
import { setPrefs, usePrefs } from '../lib/prefs';
import { Badge, ConfirmDialog, EmptyState, Field, Notice, Panel, SeverityBadge, Tabs } from '../components/ui';

type Tab = 'overview' | 'findings' | 'evidence' | 'iocs' | 'timeline' | 'activity';
const BASIS_LABEL: Record<Basis, string> = { 'parser-output': 'Parser output', heuristic: 'Heuristic', analyst: 'Analyst conclusion' };

function TextArea({ label, value, onSave, hint, rows = 4 }: { label: string; value: string; onSave: (v: string) => void; hint?: string; rows?: number }) {
  const [v, setV] = useState(value);
  const [synced, setSynced] = useState(value);
  if (value !== synced) {
    setSynced(value);
    setV(value);
  }
  return (
    <Field label={label} hint={hint}>
      <textarea className="input" rows={rows} value={v} onChange={(e) => setV(e.target.value)} onBlur={() => v !== value && onSave(v)} />
    </Field>
  );
}

export default function CaseDetail() {
  const { id = '' } = useParams();
  const navigate = useNavigate();
  const prefs = usePrefs();
  const [tab, setTab] = useState<Tab>('overview');
  const [confirm, setConfirm] = useState(false);
  const [cascade, setCascade] = useState(true);
  const [ff, setFf] = useState({ kind: 'finding' as 'finding' | 'observation', basis: 'analyst' as Basis, severity: 'medium' as Severity, title: '', detail: '' });

  const c = useLiveQuery(() => db.cases.get(id), [id]);
  const evidence = useLiveQuery(() => db.evidence.where('caseId').equals(id).toArray(), [id], []);
  const iocs = useLiveQuery(() => db.iocs.where('caseId').equals(id).toArray(), [id], []);
  const timeline = useLiveQuery(() => db.timeline.where('caseId').equals(id).sortBy('tsMs'), [id], []);
  const activity = useLiveQuery(() => db.audit.where('caseId').equals(id).reverse().limit(200).toArray(), [id], []);

  if (c === undefined) return <div className="p-6 text-muted">Loading…</div>;
  if (c === null || !c) return <div className="mx-auto max-w-2xl p-6"><Notice tone="warn" title="Case not found">No case with id {id}. <Link className="underline" to="/cases">Back to cases</Link></Notice></div>;

  const save = (patch: Partial<CaseRecord>) => updateCase(c.id, patch).catch((e) => notify('error', 'Could not save', errorMessage(e)));
  const isCurrent = prefs.currentCaseId === c.id;

  return (
    <div className="mx-auto max-w-5xl space-y-4 p-4 sm:p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <Link to="/cases" className="text-xs text-muted hover:text-accent">← Cases</Link>
          <input className="mt-1 block w-full min-w-[16rem] truncate border-0 bg-transparent p-0 text-xl font-semibold outline-none focus:underline" aria-label="Case title" defaultValue={c.title} key={c.updatedAt + c.title} onBlur={(e) => e.target.value.trim() && e.target.value !== c.title && save({ title: e.target.value.trim() })} />
          <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted">
            <span className="mono">{c.id}</span><SeverityBadge severity={c.severity} /><Badge>{c.status}</Badge>
            <span>created {formatDateTime(c.createdAt)}</span>
            {isCurrent && <Badge tone="accent">current case</Badge>}
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          {!isCurrent && <button className="btn" onClick={() => setPrefs({ currentCaseId: c.id })}>Set as current</button>}
          <Link className="btn" to={`/reports?case=${c.id}`}><FileText size={14} /> Report</Link>
          <button className="btn" onClick={async () => downloadJson(await exportCaseBundle(c.id), `${c.id}-${fileStamp()}.json`)}><Download size={14} /> Export</button>
          <button className="btn btn-danger" onClick={() => setConfirm(true)}><Trash2 size={14} /> Delete</button>
        </div>
      </div>

      <Tabs<Tab>
        value={tab}
        onChange={setTab}
        tabs={[
          { id: 'overview', label: 'Overview' }, { id: 'findings', label: `Findings (${c.findings.length})` }, { id: 'evidence', label: `Evidence (${evidence.length})` },
          { id: 'iocs', label: `IOCs (${iocs.length})` }, { id: 'timeline', label: `Timeline (${timeline.length})` }, { id: 'activity', label: 'Activity' },
        ]}
      />

      {tab === 'overview' && (
        <div className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label="Severity"><select className="input" value={c.severity} onChange={(e) => save({ severity: e.target.value as Severity })}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select></Field>
            <Field label="Status"><select className="input" value={c.status} onChange={(e) => save({ status: e.target.value as CaseStatus })}>{CASE_STATUSES.map((s) => <option key={s}>{s}</option>)}</select></Field>
            <Field label="Analyst"><input className="input" defaultValue={c.analyst} onBlur={(e) => e.target.value !== c.analyst && save({ analyst: e.target.value })} /></Field>
          </div>
          <TextArea label="Investigation description" value={c.description} onSave={(v) => save({ description: v })} />
          <TextArea label="Investigation scope" value={c.scope} onSave={(v) => save({ scope: v })} hint="Appears in the report's scope section." />
          <TextArea label="Notes" value={c.notes} onSave={(v) => save({ notes: v })} rows={6} hint="Working notes. Saved when you click away." />
          <TextArea label="Analyst conclusion" value={c.conclusion} onSave={(v) => save({ conclusion: v })} hint="Your own judgement. Reports label this as an analyst conclusion, separate from tool output." />
        </div>
      )}

      {tab === 'findings' && (
        <div className="space-y-4">
          <Panel title="Add finding or observation">
            <div className="grid gap-3 sm:grid-cols-4">
              <Field label="Type"><select className="input" value={ff.kind} onChange={(e) => setFf({ ...ff, kind: e.target.value as typeof ff.kind })}><option value="finding">Finding</option><option value="observation">Analyst observation</option></select></Field>
              <Field label="Based on" hint="Keeps tool output and judgement apart in reports."><select className="input" value={ff.basis} onChange={(e) => setFf({ ...ff, basis: e.target.value as Basis })}>{(Object.keys(BASIS_LABEL) as Basis[]).map((b) => <option key={b} value={b}>{BASIS_LABEL[b]}</option>)}</select></Field>
              <Field label="Severity"><select className="input" value={ff.severity} onChange={(e) => setFf({ ...ff, severity: e.target.value as Severity })}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select></Field>
              <Field label="Title"><input className="input" value={ff.title} onChange={(e) => setFf({ ...ff, title: e.target.value })} /></Field>
            </div>
            <Field label="Detail"><textarea className="input mt-2" rows={3} value={ff.detail} onChange={(e) => setFf({ ...ff, detail: e.target.value })} /></Field>
            <button className="btn btn-primary mt-3" disabled={!ff.title.trim()} onClick={async () => { await addFinding(c.id, { ...ff, title: ff.title.trim() }); setFf({ ...ff, title: '', detail: '' }); }}><Plus size={14} /> Add</button>
          </Panel>
          {c.findings.length === 0 ? <EmptyState icon={FileText} title="No findings recorded">Record what you found and what it is based on.</EmptyState> : (
            <ul className="space-y-2">
              {c.findings.map((f) => (
                <li key={f.id} className="card-pad flex items-start gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2"><span className="font-medium">{f.title}</span><SeverityBadge severity={f.severity} /><Badge tone={f.basis === 'analyst' ? 'accent' : f.basis === 'heuristic' ? 'warn' : 'neutral'}>{BASIS_LABEL[f.basis]}</Badge><Badge>{f.kind}</Badge></div>
                    {f.detail && <p className="mt-1 text-[13px] break-words whitespace-pre-wrap text-muted">{f.detail}</p>}
                  </div>
                  <button className="btn btn-sm btn-ghost" aria-label={`Remove ${f.title}`} onClick={() => removeFinding(c.id, f.id)}><Trash2 size={13} /></button>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {tab === 'evidence' && (evidence.length === 0 ? (
        <EmptyState icon={FileText} title="No evidence linked" action={<Link className="btn" to="/evidence">Open evidence register</Link>}>Select this as the current case, then register files from the Evidence page or any tool.</EmptyState>
      ) : (
        <div className="card overflow-x-auto"><table className="tbl"><thead><tr><th>ID</th><th>File</th><th>Size</th><th>SHA-256</th><th>Status</th></tr></thead><tbody>
          {evidence.map((e) => <tr key={e.id}><td className="mono">{e.id}</td><td>{e.filename}</td><td>{formatBytes(e.size)}</td><td className="mono" title={e.sha256}>{shortHash(e.sha256, 10)}</td><td>{e.status}</td></tr>)}
        </tbody></table></div>
      ))}

      {tab === 'iocs' && (iocs.length === 0 ? (
        <EmptyState icon={FileText} title="No IOCs linked" action={<Link className="btn" to="/iocs">Open IOC manager</Link>}>IOCs added while this is the current case are filed here.</EmptyState>
      ) : (
        <div className="card overflow-x-auto"><table className="tbl"><thead><tr><th>Type</th><th>Value</th><th>Verdict</th><th>Tags</th></tr></thead><tbody>
          {iocs.map((i) => <tr key={i.id}><td>{i.type}</td><td className="mono break-all">{i.value}</td><td>{i.verdict}</td><td>{i.tags.join(', ')}</td></tr>)}
        </tbody></table></div>
      ))}

      {tab === 'timeline' && (timeline.length === 0 ? (
        <EmptyState icon={FileText} title="No timeline events" action={<Link className="btn" to="/timeline">Open timeline</Link>}>Events added to the timeline under this case appear here.</EmptyState>
      ) : (
        <div className="card overflow-x-auto"><table className="tbl"><thead><tr><th>UTC time</th><th>Source</th><th>Category</th><th>Summary</th></tr></thead><tbody>
          {timeline.slice(0, 100).map((e) => <tr key={e.id}><td className="mono whitespace-nowrap">{e.timestamp}</td><td>{e.source}</td><td>{e.category}</td><td>{e.summary}</td></tr>)}
        </tbody></table>{timeline.length > 100 && <div className="p-3 text-xs text-muted">Showing the first 100 of {timeline.length}. <Link className="underline" to="/timeline">Open the full timeline</Link>.</div>}</div>
      ))}

      {tab === 'activity' && (activity.length === 0 ? <p className="text-[13px] text-muted">No activity recorded for this case yet.</p> : (
        <div className="card overflow-x-auto"><table className="tbl"><thead><tr><th>When</th><th>Action</th><th>Detail</th></tr></thead><tbody>
          {activity.map((a) => <tr key={a.id}><td className="whitespace-nowrap text-muted">{formatDateTime(a.at)}</td><td className="mono">{a.action}</td><td className="break-words">{a.detail}</td></tr>)}
        </tbody></table></div>
      ))}

      <ConfirmDialog
        open={confirm}
        danger
        title={`Delete ${c.id}?`}
        confirmLabel="Delete case"
        message={<>This permanently removes the case “{c.title}” from this browser. This cannot be undone; export it first if you may need it.</>}
        onCancel={() => setConfirm(false)}
        onConfirm={async () => {
          await deleteCase(c.id, cascade);
          if (prefs.currentCaseId === c.id) setPrefs({ currentCaseId: null });
          notify('success', `Deleted ${c.id}`);
          navigate('/cases');
        }}
      >
        <label className="flex items-start gap-2"><input type="checkbox" className="mt-1" checked={cascade} onChange={(e) => setCascade(e.target.checked)} /><span>Also delete its {evidence.length} evidence records, {iocs.length} IOCs and {timeline.length} timeline events. If unchecked they are kept and unassigned.</span></label>
      </ConfirmDialog>
    </div>
  );
}
