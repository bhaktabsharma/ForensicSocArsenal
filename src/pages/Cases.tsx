import { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useLiveQuery } from 'dexie-react-hooks';
import { Briefcase, FolderPlus } from 'lucide-react';
import { db } from '../db/db';
import { createCase } from '../db/repo';
import { CASE_STATUSES, SEVERITIES, type CaseStatus, type Severity } from '../db/schema';
import { formatRelative, errorMessage } from '../lib/format';
import { setPrefs, usePrefs } from '../lib/prefs';
import { EmptyState, ErrorBanner, Field, Modal, SeverityBadge, Badge } from '../components/ui';

export default function Cases() {
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const prefs = usePrefs();
  const [q, setQ] = useState('');
  const [status, setStatus] = useState<CaseStatus | 'all'>('all');
  const [form, setForm] = useState({ title: '', description: '', severity: 'medium' as Severity, scope: '', analyst: prefs.analyst });
  const [error, setError] = useState<string | null>(null);
  const open = params.get('new') === '1';

  const cases = useLiveQuery(() => db.cases.orderBy('updatedAt').reverse().toArray(), [], []);
  const counts = useLiveQuery(async () => {
    const [ev, ioc] = await Promise.all([db.evidence.toArray(), db.iocs.toArray()]);
    const m: Record<string, { ev: number; ioc: number }> = {};
    for (const e of ev) if (e.caseId) (m[e.caseId] ??= { ev: 0, ioc: 0 }).ev++;
    for (const i of ioc) if (i.caseId) (m[i.caseId] ??= { ev: 0, ioc: 0 }).ioc++;
    return m;
  }, [], {} as Record<string, { ev: number; ioc: number }>);

  useEffect(() => {
    if (open) setForm((f) => ({ ...f, analyst: f.analyst || prefs.analyst }));
  }, [open, prefs.analyst]);

  const filtered = cases.filter((c) => (status === 'all' || c.status === status) && `${c.id} ${c.title} ${c.description}`.toLowerCase().includes(q.toLowerCase()));
  const close = () => {
    setParams({}, { replace: true });
    setError(null);
  };

  const submit = async () => {
    try {
      const c = await createCase(form);
      if (!prefs.currentCaseId) setPrefs({ currentCaseId: c.id });
      setForm({ title: '', description: '', severity: 'medium', scope: '', analyst: prefs.analyst });
      close();
      navigate(`/cases/${c.id}`);
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  return (
    <div className="mx-auto max-w-6xl space-y-4 p-4 sm:p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Cases</h1>
          <p className="text-[13px] text-muted">Investigations stored locally in this browser (IndexedDB).</p>
        </div>
        <button className="btn btn-primary" onClick={() => setParams({ new: '1' })}><FolderPlus size={15} /> New case</button>
      </div>

      <div className="flex flex-wrap gap-2">
        <input className="input max-w-xs" placeholder="Search cases…" aria-label="Search cases" value={q} onChange={(e) => setQ(e.target.value)} />
        <select className="input w-auto" aria-label="Filter by status" value={status} onChange={(e) => setStatus(e.target.value as CaseStatus | 'all')}>
          <option value="all">All statuses</option>
          {CASE_STATUSES.map((s) => <option key={s}>{s}</option>)}
        </select>
      </div>

      {cases.length === 0 ? (
        <EmptyState icon={Briefcase} title="No cases yet" action={<button className="btn btn-primary" onClick={() => setParams({ new: '1' })}>Create your first case</button>}>
          Cases collect evidence, IOCs, findings, notes and a timeline. They are stored only on this device; export them to back up or share.
        </EmptyState>
      ) : (
        <div className="card overflow-x-auto">
          <table className="tbl">
            <thead><tr><th>ID</th><th>Title</th><th>Severity</th><th>Status</th><th>Evidence</th><th>IOCs</th><th>Updated</th></tr></thead>
            <tbody>
              {filtered.map((c) => (
                <tr key={c.id}>
                  <td className="mono whitespace-nowrap"><Link className="text-accent hover:underline" to={`/cases/${c.id}`}>{c.id}</Link>{prefs.currentCaseId === c.id && <Badge tone="accent"> current</Badge>}</td>
                  <td className="max-w-xs truncate">{c.title}</td>
                  <td><SeverityBadge severity={c.severity} /></td>
                  <td>{c.status}</td>
                  <td className="tabular-nums">{counts[c.id]?.ev ?? 0}</td>
                  <td className="tabular-nums">{counts[c.id]?.ioc ?? 0}</td>
                  <td className="whitespace-nowrap text-muted">{formatRelative(c.updatedAt)}</td>
                </tr>
              ))}
              {filtered.length === 0 && <tr><td colSpan={7} className="py-6 text-center text-muted">No cases match the filter.</td></tr>}
            </tbody>
          </table>
        </div>
      )}

      <Modal open={open} onClose={close} title="New investigation case" footer={<><button className="btn" onClick={close}>Cancel</button><button className="btn btn-primary" onClick={submit} disabled={!form.title.trim()}>Create case</button></>}>
        <div className="space-y-3">
          {error && <ErrorBanner message={error} />}
          <Field label="Title" htmlFor="case-title"><input id="case-title" className="input" autoFocus value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} placeholder="e.g. Suspicious logon activity on FS01" /></Field>
          <Field label="Description"><textarea className="input min-h-20" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Severity"><select className="input" value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value as Severity })}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select></Field>
            <Field label="Analyst"><input className="input" value={form.analyst} onChange={(e) => setForm({ ...form, analyst: e.target.value })} /></Field>
          </div>
          <Field label="Investigation scope" hint="What is in and out of scope; this appears in the report."><textarea className="input min-h-16" value={form.scope} onChange={(e) => setForm({ ...form, scope: e.target.value })} /></Field>
        </div>
      </Modal>
    </div>
  );
}
