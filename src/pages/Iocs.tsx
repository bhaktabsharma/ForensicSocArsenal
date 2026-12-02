import { useMemo, useRef, useState } from 'react';
import { useLiveQuery } from 'dexie-react-hooks';
import { Crosshair, Download, Plus, Trash2, Upload } from 'lucide-react';
import { db } from '../db/db';
import { addIocs, deleteIocs, updateIoc } from '../db/repo';
import type { IocRecord, Verdict } from '../db/schema';
import { defangValue, IOC_LABEL, IOC_TYPES, type IocConfidence, type IocType } from '../engine/ioc';
import { downloadCsv, downloadJson, fileStamp } from '../lib/export';
import { errorMessage, formatDateTime } from '../lib/format';
import { parseIocImport, validateIoc, type ImportPreview } from '../lib/iocIo';
import { notify } from '../lib/notify';
import { usePrefs } from '../lib/prefs';
import { refang } from '../engine/ioc';
import { Badge, EmptyState, ErrorBanner, Field, Modal, Notice, Panel, Mono, Tabs } from '../components/ui';

const VERDICTS: Verdict[] = ['unknown', 'benign', 'suspicious', 'malicious'];
const VERDICT_TONE = { unknown: 'neutral', benign: 'ok', suspicious: 'warn', malicious: 'danger' } as const;

function EditModal({ ioc, all, onClose }: { ioc: IocRecord; all: IocRecord[]; onClose: () => void }) {
  const [verdict, setVerdict] = useState(ioc.verdict);
  const [rep, setRep] = useState(ioc.reputationNote);
  const [notes, setNotes] = useState(ioc.notes);
  const [tags, setTags] = useState(ioc.tags.join(', '));
  const [conf, setConf] = useState<IocConfidence>(ioc.confidence);
  const related = all.filter((o) => o.id !== ioc.id && (o.tags.some((t) => ioc.tags.includes(t)) || (ioc.caseId && o.caseId === ioc.caseId))).slice(0, 12);
  return (
    <Modal open onClose={onClose} wide title={`${IOC_LABEL[ioc.type]}`} footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary" onClick={async () => { await updateIoc(ioc.id, { verdict, reputationNote: rep, notes, confidence: conf, tags: tags.split(',').map((t) => t.trim()).filter(Boolean) }); onClose(); }}>Save</button></>}>
      <div className="space-y-3">
        <div><div className="label">Value</div><Mono>{ioc.value}</Mono></div>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Analyst verdict" hint="Set by you. No external lookup is performed."><select className="input" value={verdict} onChange={(e) => setVerdict(e.target.value as Verdict)}>{VERDICTS.map((v) => <option key={v}>{v}</option>)}</select></Field>
          <Field label="Confidence"><select className="input" value={conf} onChange={(e) => setConf(e.target.value as IocConfidence)}>{(['high', 'medium', 'low'] as const).map((v) => <option key={v}>{v}</option>)}</select></Field>
        </div>
        <Field label="Reputation information" hint="Where the verdict comes from (a report, a ticket, a lookup you ran yourself)."><input className="input" value={rep} onChange={(e) => setRep(e.target.value)} /></Field>
        <Field label="Tags" hint="Comma separated."><input className="input" value={tags} onChange={(e) => setTags(e.target.value)} /></Field>
        <Field label="Notes"><textarea className="input" rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} /></Field>
        <div className="text-xs text-muted">Source: {ioc.source || '—'} · added {formatDateTime(ioc.createdAt)} · case {ioc.caseId ?? 'none'}</div>
        <div>
          <div className="label">Related indicators (share a tag or the same case)</div>
          {related.length === 0 ? <p className="text-xs text-muted">None. Tag indicators to connect them. A graph view is planned for phase 3.</p> : <ul className="space-y-0.5 text-[13px]">{related.map((r) => <li key={r.id}><Badge>{r.type}</Badge> <Mono>{r.value}</Mono></li>)}</ul>}
        </div>
      </div>
    </Modal>
  );
}

export default function IocsPage() {
  const prefs = usePrefs();
  const all = useLiveQuery(() => db.iocs.orderBy('createdAt').reverse().toArray(), [], []);
  const [tab, setTab] = useState<'list' | 'import'>('list');
  const [q, setQ] = useState('');
  const [typeF, setTypeF] = useState<IocType | 'all'>('all');
  const [verdictF, setVerdictF] = useState<Verdict | 'all'>('all');
  const [scope, setScope] = useState<'all' | 'case'>('all');
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [edit, setEdit] = useState<IocRecord | null>(null);
  const [defang, setDefang] = useState(false);
  const [form, setForm] = useState({ type: 'ipv4' as IocType, value: '', tags: '', source: '' });
  const [err, setErr] = useState<string | null>(null);
  const [importText, setImportText] = useState('');
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [importTags, setImportTags] = useState('');
  const fileIn = useRef<HTMLInputElement>(null);

  const shown = useMemo(
    () => all.filter((i) => (typeF === 'all' || i.type === typeF) && (verdictF === 'all' || i.verdict === verdictF) && (scope === 'all' || i.caseId === prefs.currentCaseId) && `${i.value} ${i.tags.join(' ')} ${i.notes} ${i.source}`.toLowerCase().includes(q.toLowerCase())),
    [all, typeF, verdictF, scope, q, prefs.currentCaseId],
  );

  const add = async () => {
    const value = refang(form.value.trim());
    const bad = validateIoc(form.type, value);
    if (bad) return setErr(bad);
    try {
      const r = await addIocs([{ type: form.type, value, tags: form.tags.split(',').map((t) => t.trim()).filter(Boolean), source: form.source || 'manual entry', caseId: prefs.currentCaseId }]);
      if (r.duplicates) notify('info', 'Already stored', 'That indicator exists in this scope; any new tags were merged.');
      setForm({ ...form, value: '', tags: '' });
      setErr(null);
    } catch (e) {
      setErr(errorMessage(e));
    }
  };

  const runPreview = (text: string) => {
    setImportText(text);
    setPreview(parseIocImport(text));
  };

  const doImport = async () => {
    if (!preview?.items.length) return;
    const tags = importTags.split(',').map((t) => t.trim()).filter(Boolean);
    const r = await addIocs(preview.items.map((i) => ({ ...i, caseId: prefs.currentCaseId, source: i.source || `bulk import (${preview.format})`, tags: [...new Set([...(i.tags ?? []), ...tags])] })));
    notify('success', 'Import finished', `${r.added} added, ${r.duplicates} already present, ${preview.invalid.length + r.invalid.length} rejected.`);
    setPreview(null);
    setImportText('');
    setTab('list');
  };

  const exportRows = () => shown.map((i) => [i.type, defang ? defangValue(i.value, i.type) : i.value, i.verdict, i.confidence, i.tags.join(';'), i.source, i.caseId ?? '', i.reputationNote, i.notes, i.createdAt]);
  const CSV_HEAD = ['type', 'value', 'verdict', 'confidence', 'tags', 'source', 'case_id', 'reputation', 'notes', 'created_utc'];

  return (
    <div className="mx-auto max-w-6xl space-y-4 p-4 sm:p-6">
      <div>
        <h1 className="text-xl font-semibold">IOC Manager</h1>
        <p className="text-[13px] text-muted">Indicators are stored locally and de-duplicated per case. Verdicts are the ones you assign; nothing is looked up externally.</p>
      </div>
      <Tabs value={tab} onChange={setTab} tabs={[{ id: 'list', label: `Indicators (${all.length})` }, { id: 'import', label: 'Bulk import' }]} />

      {tab === 'import' && (
        <Panel title="Bulk import">
          <p className="mb-2 text-[13px] text-muted">Paste CSV (header with <Mono>type,value</Mono>, optional <Mono>tags,verdict,source,confidence,notes</Mono>), a JSON array, or any text, in which case indicators are extracted. Defanged values are refanged.</p>
          <textarea className="input mono" rows={7} value={importText} onChange={(e) => runPreview(e.target.value)} placeholder={'type,value,tags\nipv4,203.0.113.9,c2\ndomain,evil[.]example[.]com,phish'} aria-label="Indicators to import" />
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <button className="btn" onClick={() => fileIn.current?.click()}><Upload size={14} /> Load file…</button>
            <input ref={fileIn} type="file" accept=".csv,.json,.txt,.log" className="hidden" onChange={async (e) => { const f = e.target.files?.[0]; e.target.value = ''; if (f) runPreview(await f.text()); }} />
            <input className="input max-w-xs" placeholder="Add tags to all (comma separated)" value={importTags} onChange={(e) => setImportTags(e.target.value)} aria-label="Tags for all imported indicators" />
          </div>
          {preview && (
            <div className="mt-3 space-y-2">
              <Notice tone={preview.items.length ? 'ok' : 'warn'} title={`${preview.items.length} valid, ${preview.invalid.length} rejected (${preview.format})`}>Files in this scope are de-duplicated on import. Case: {prefs.currentCaseId ?? 'none (unassigned)'}.</Notice>
              {preview.invalid.length > 0 && <details className="text-[13px]"><summary className="cursor-pointer">Rejected rows</summary><ul className="mt-1 space-y-0.5 text-muted">{preview.invalid.slice(0, 30).map((r, i) => <li key={i}><Mono>{r.line}</Mono> — {r.reason}</li>)}</ul></details>}
              <button className="btn btn-primary" disabled={!preview.items.length} onClick={doImport}>Import {preview.items.length} indicators</button>
            </div>
          )}
        </Panel>
      )}

      {tab === 'list' && (
        <>
          <Panel title="Add indicator">
            <div className="grid gap-3 sm:grid-cols-[10rem_1fr_12rem_auto]">
              <Field label="Type"><select className="input" value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value as IocType })}>{IOC_TYPES.map((t) => <option key={t} value={t}>{IOC_LABEL[t]}</option>)}</select></Field>
              <Field label="Value"><input className="input mono" value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} onKeyDown={(e) => e.key === 'Enter' && add()} /></Field>
              <Field label="Tags"><input className="input" value={form.tags} onChange={(e) => setForm({ ...form, tags: e.target.value })} placeholder="c2, phishing" /></Field>
              <div className="flex items-end"><button className="btn btn-primary" onClick={add} disabled={!form.value.trim()}><Plus size={14} /> Add</button></div>
            </div>
            {err && <div className="mt-2"><ErrorBanner message={err} onDismiss={() => setErr(null)} /></div>}
          </Panel>

          <div className="flex flex-wrap items-center gap-2">
            <input className="input max-w-xs" placeholder="Search indicators, tags, notes…" aria-label="Search indicators" value={q} onChange={(e) => setQ(e.target.value)} />
            <select className="input w-auto" aria-label="Filter by type" value={typeF} onChange={(e) => setTypeF(e.target.value as IocType | 'all')}><option value="all">All types</option>{IOC_TYPES.map((t) => <option key={t} value={t}>{IOC_LABEL[t]}</option>)}</select>
            <select className="input w-auto" aria-label="Filter by verdict" value={verdictF} onChange={(e) => setVerdictF(e.target.value as Verdict | 'all')}><option value="all">Any verdict</option>{VERDICTS.map((v) => <option key={v}>{v}</option>)}</select>
            <select className="input w-auto" aria-label="Scope" value={scope} onChange={(e) => setScope(e.target.value as 'all' | 'case')}><option value="all">All cases</option><option value="case" disabled={!prefs.currentCaseId}>Current case only</option></select>
            <div className="flex-1" />
            <label className="flex items-center gap-1.5 text-xs text-muted"><input type="checkbox" checked={defang} onChange={(e) => setDefang(e.target.checked)} /> defang on export</label>
            <button className="btn btn-sm" disabled={!shown.length} onClick={() => downloadCsv(CSV_HEAD, exportRows(), `iocs-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>
            <button className="btn btn-sm" disabled={!shown.length} onClick={() => downloadJson(shown.map((i) => ({ type: i.type, value: defang ? defangValue(i.value, i.type) : i.value, verdict: i.verdict, confidence: i.confidence, tags: i.tags, source: i.source, caseId: i.caseId, reputation: i.reputationNote, notes: i.notes, createdAt: i.createdAt })), `iocs-${fileStamp()}.json`)}><Download size={13} /> JSON</button>
            {sel.size > 0 && <button className="btn btn-sm btn-danger" onClick={async () => { await deleteIocs([...sel]); setSel(new Set()); }}><Trash2 size={13} /> Delete {sel.size}</button>}
          </div>

          {all.length === 0 ? (
            <EmptyState icon={Crosshair} title="No indicators stored">Add one above, import a list, or use the IOC Extractor tool and click “Save to IOC manager”.</EmptyState>
          ) : (
            <div className="card overflow-x-auto">
              <table className="tbl">
                <thead><tr><th className="w-8"><input type="checkbox" aria-label="Select all shown" checked={sel.size > 0 && sel.size === shown.length} onChange={(e) => setSel(e.target.checked ? new Set(shown.map((i) => i.id)) : new Set())} /></th><th>Type</th><th>Value</th><th>Verdict</th><th>Tags</th><th>Case</th></tr></thead>
                <tbody>
                  {shown.slice(0, 500).map((i) => (
                    <tr key={i.id} className="cursor-pointer" onClick={() => setEdit(i)}>
                      <td onClick={(e) => e.stopPropagation()}><input type="checkbox" aria-label={`Select ${i.value}`} checked={sel.has(i.id)} onChange={(e) => setSel((s) => { const n = new Set(s); e.target.checked ? n.add(i.id) : n.delete(i.id); return n; })} /></td>
                      <td className="whitespace-nowrap">{IOC_LABEL[i.type]}</td><td className="mono max-w-md break-all">{i.value}</td>
                      <td><Badge tone={VERDICT_TONE[i.verdict]}>{i.verdict}</Badge></td><td className="text-muted">{i.tags.join(', ')}</td><td className="mono text-muted">{i.caseId ?? '—'}</td>
                    </tr>
                  ))}
                  {shown.length === 0 && <tr><td colSpan={6} className="py-6 text-center text-muted">No indicators match the filters.</td></tr>}
                </tbody>
              </table>
              {shown.length > 500 && <div className="p-3 text-xs text-muted">Showing the first 500 of {shown.length}. Narrow the filters or export to see all.</div>}
            </div>
          )}
        </>
      )}
      {edit && <EditModal ioc={edit} all={all} onClose={() => setEdit(null)} />}
    </div>
  );
}
