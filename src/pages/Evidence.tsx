import { useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { useLiveQuery } from 'dexie-react-hooks';
import { Archive, Download, ShieldCheck, Trash2 } from 'lucide-react';
import { db } from '../db/db';
import { addCustodyEntry, deleteEvidence, recordVerification, updateEvidence } from '../db/repo';
import type { CustodyAction, EvidenceRecord, EvidenceStatus } from '../db/schema';
import { FileDropzone } from '../components/FileDropzone';
import { Badge, ConfirmDialog, CopyButton, EmptyState, Field, KV, Notice, Panel, Mono } from '../components/ui';
import { useLoadedFiles } from '../hooks/useLoadedFiles';
import { downloadJson, downloadText, fileStamp } from '../lib/export';
import { errorMessage, formatBytes, formatDateTime, shortHash } from '../lib/format';
import { manifestCsv, manifestJson, sha256sumText } from '../lib/manifest';
import { notify } from '../lib/notify';
import { usePrefs } from '../lib/prefs';
import { runTask } from '../workers/client';

const STATUSES: EvidenceStatus[] = ['registered', 'in-analysis', 'analyzed', 'flagged'];
const ACTIONS: CustodyAction[] = ['transferred', 'analyzed', 'exported', 'note'];

function VerifyBox({ ev, analyst }: { ev: EvidenceRecord; analyst: string }) {
  const input = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState(0);
  const last = ev.verifications.at(-1);
  const run = async (file: File) => {
    setBusy(true);
    setProgress(0);
    try {
      const r = await runTask('hash', { blob: file, algos: ['sha256'] }, { onProgress: (d, t) => setProgress(t ? d / t : 1) });
      const ok = await recordVerification(ev.id, r.sha256!, analyst);
      notify(ok ? 'success' : 'error', ok ? `${ev.id}: integrity verified` : `${ev.id}: INTEGRITY MISMATCH`, ok ? `${file.name} matches the registered SHA-256.` : `${file.name} does not match the registered SHA-256. The record has been flagged.`);
    } catch (e) {
      notify('error', 'Verification failed', errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="space-y-2">
      <button className="btn" disabled={busy} onClick={() => input.current?.click()}><ShieldCheck size={14} /> {busy ? `Hashing… ${Math.round(progress * 100)}%` : 'Verify against a file…'}</button>
      <input ref={input} type="file" className="hidden" onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ''; if (f) void run(f); }} />
      <p className="text-xs text-muted">Pick the file again; its SHA-256 is recomputed locally and compared with the registered value. The registered hash is never changed.</p>
      {last && <Notice tone={last.ok ? 'ok' : 'danger'} title={last.ok ? 'Last check: match' : 'Last check: MISMATCH'}>{formatDateTime(last.at)}{!last.ok && <> — computed <Mono>{last.sha256}</Mono></>}</Notice>}
    </div>
  );
}

function Detail({ ev, onClose }: { ev: EvidenceRecord; onClose: () => void }) {
  const prefs = usePrefs();
  const cases = useLiveQuery(() => db.cases.toArray(), [], []);
  const [tagText, setTagText] = useState(ev.tags.join(', '));
  const [note, setNote] = useState({ action: 'note' as CustodyAction, text: '' });
  const [confirm, setConfirm] = useState(false);
  const actor = prefs.analyst || 'analyst';
  return (
    <Panel title={`${ev.id} · ${ev.filename}`} actions={<button className="btn btn-sm" onClick={onClose}>Close</button>}>
      <div className="grid gap-5 lg:grid-cols-2">
        <div className="space-y-3">
          <KV rows={[
            ['Original filename', ev.originalFilename], ['Type', ev.detectedType || '—'], ['Declared MIME', ev.mime || '—'], ['Size', `${formatBytes(ev.size)} (${ev.size.toLocaleString()} bytes)`],
            ['Last modified', ev.lastModified ? formatDateTime(ev.lastModified) : '—'], ['Acquired', formatDateTime(ev.acquiredAt)], ['Acquisition method', ev.acquisitionMethod],
          ]} />
          <div>
            <div className="label">Registered hashes (immutable reference)</div>
            {Object.entries(ev.hashes).map(([k, v]) => <div key={k} className="flex flex-wrap items-center gap-2"><span className="w-14 text-xs text-muted uppercase">{k}</span><Mono>{v}</Mono><CopyButton text={v!} /></div>)}
          </div>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Case"><select className="input" value={ev.caseId ?? ''} onChange={(e) => updateEvidence(ev.id, { caseId: e.target.value || null })}><option value="">Unassigned</option>{cases.map((c) => <option key={c.id} value={c.id}>{c.id} · {c.title}</option>)}</select></Field>
            <Field label="Analysis status"><select className="input" value={ev.status} onChange={(e) => updateEvidence(ev.id, { status: e.target.value as EvidenceStatus })}>{STATUSES.map((s) => <option key={s}>{s}</option>)}</select></Field>
          </div>
          <Field label="Description"><textarea className="input" rows={2} defaultValue={ev.description} onBlur={(e) => e.target.value !== ev.description && updateEvidence(ev.id, { description: e.target.value })} /></Field>
          <Field label="Tags" hint="Comma separated."><input className="input" value={tagText} onChange={(e) => setTagText(e.target.value)} onBlur={() => updateEvidence(ev.id, { tags: tagText.split(',').map((t) => t.trim()).filter(Boolean) })} /></Field>
          <VerifyBox ev={ev} analyst={actor} />
          <button className="btn btn-danger btn-sm" onClick={() => setConfirm(true)}><Trash2 size={13} /> Delete record</button>
        </div>
        <div>
          <div className="label">Chain of custody</div>
          <ol className="space-y-2 border-l border-line pl-4">
            {ev.custody.map((c) => (
              <li key={c.id} className="relative text-[13px]">
                <span className="absolute top-1.5 -left-[21px] size-2 rounded-full bg-accent" aria-hidden />
                <div className="flex flex-wrap items-center gap-2"><Badge tone={c.note.startsWith('INTEGRITY MISMATCH') ? 'danger' : 'accent'}>{c.action}</Badge><span className="text-xs text-muted">{formatDateTime(c.at)} · {c.actor}</span></div>
                <div className="break-words">{c.note}</div>
              </li>
            ))}
          </ol>
          <div className="mt-4 space-y-2 rounded-lg border border-line p-3">
            <div className="label">Add custody entry</div>
            <div className="flex gap-2"><select className="input w-36" value={note.action} onChange={(e) => setNote({ ...note, action: e.target.value as CustodyAction })}>{ACTIONS.map((a) => <option key={a}>{a}</option>)}</select><input className="input" placeholder="What happened, to whom, where" value={note.text} onChange={(e) => setNote({ ...note, text: e.target.value })} /></div>
            <button className="btn btn-sm" disabled={!note.text.trim()} onClick={async () => { await addCustodyEntry(ev.id, note.action, note.text, actor); setNote({ ...note, text: '' }); }}>Add entry</button>
            <p className="text-xs text-muted">Entries are append-only in this app; they cannot be edited or removed individually.</p>
          </div>
        </div>
      </div>
      <ConfirmDialog open={confirm} danger title={`Delete ${ev.id}?`} confirmLabel="Delete record" message="This removes the evidence record, its hashes and custody log from this browser. Your original file is not touched. The action is written to the audit log." onCancel={() => setConfirm(false)} onConfirm={async () => { await deleteEvidence(ev.id); setConfirm(false); onClose(); }} />
    </Panel>
  );
}

export default function EvidencePage() {
  const prefs = usePrefs();
  const files = useLoadedFiles({ multiple: true });
  const [q, setQ] = useState('');
  const [selected, setSelected] = useState<string | null>(null);
  const evidence = useLiveQuery(() => db.evidence.orderBy('createdAt').reverse().toArray(), [], []);
  const cases = useLiveQuery(() => db.cases.toArray(), [], []);
  const caseName = useMemo(() => Object.fromEntries(cases.map((c) => [c.id, c.title])), [cases]);
  const shown = evidence.filter((e) => `${e.id} ${e.filename} ${e.sha256} ${e.tags.join(' ')} ${e.detectedType}`.toLowerCase().includes(q.toLowerCase()));
  const sel = evidence.find((e) => e.id === selected);
  const meta = () => ({ generatedAt: new Date().toISOString(), analyst: prefs.analyst, caseId: prefs.currentCaseId });
  const rows = () => shown.map((e) => ({ evidenceId: e.id, name: e.filename, size: e.size, lastModified: e.lastModified, sha256: e.sha256, md5: e.hashes.md5, sha1: e.hashes.sha1 }));

  return (
    <div className="mx-auto max-w-6xl space-y-4 p-4 sm:p-6">
      <div>
        <h1 className="text-xl font-semibold">Evidence</h1>
        <p className="text-[13px] text-muted">Register files by SHA-256, keep a chain of custody and re-verify integrity. File content is never stored; the registered hash is the immutable reference.</p>
      </div>
      <Panel title="Add evidence">
        <FileDropzone api={files} hint="Any file" />
        <p className="mt-2 text-xs text-muted">{prefs.currentCaseId ? <>Evidence is filed under <Mono>{prefs.currentCaseId}</Mono>.</> : 'No case is selected, so records will be unassigned. Pick a case in the top bar to file them.'}</p>
      </Panel>

      <div className="flex flex-wrap items-center gap-2">
        <input className="input max-w-xs" placeholder="Search evidence, hash or tag…" aria-label="Search evidence" value={q} onChange={(e) => setQ(e.target.value)} />
        <div className="flex-1" />
        <button className="btn btn-sm" disabled={!shown.length} onClick={() => downloadText(manifestCsv(rows(), meta()), `evidence-manifest-${fileStamp()}.csv`, 'text/csv;charset=utf-8')}><Download size={13} /> Manifest CSV</button>
        <button className="btn btn-sm" disabled={!shown.length} onClick={() => downloadJson(manifestJson(rows(), meta()), `evidence-manifest-${fileStamp()}.json`)}><Download size={13} /> JSON</button>
        <button className="btn btn-sm" disabled={!shown.length} onClick={() => downloadText(sha256sumText(rows()), `SHA256SUMS-${fileStamp()}.txt`)}><Download size={13} /> sha256sum</button>
      </div>

      {evidence.length === 0 ? (
        <EmptyState icon={Archive} title="No evidence registered">Add a file above and click “Register as evidence”. You will be able to verify it later and export a manifest.</EmptyState>
      ) : (
        <div className="card overflow-x-auto">
          <table className="tbl">
            <thead><tr><th>ID</th><th>File</th><th>Type</th><th>Size</th><th>SHA-256</th><th>Case</th><th>Status</th><th>Integrity</th></tr></thead>
            <tbody>
              {shown.map((e) => {
                const v = e.verifications.at(-1);
                return (
                  <tr key={e.id} className={`cursor-pointer ${selected === e.id ? 'bg-accent-soft' : ''}`} onClick={() => setSelected(e.id)} tabIndex={0} onKeyDown={(ev) => ev.key === 'Enter' && setSelected(e.id)}>
                    <td className="mono">{e.id}</td><td className="max-w-[16rem] truncate" title={e.filename}>{e.filename}</td><td>{e.detectedType || '—'}</td><td className="whitespace-nowrap tabular-nums">{formatBytes(e.size)}</td>
                    <td className="mono" title={e.sha256}>{shortHash(e.sha256, 8)}</td>
                    <td>{e.caseId ? <Link className="text-accent hover:underline" to={`/cases/${e.caseId}`} onClick={(x) => x.stopPropagation()} title={caseName[e.caseId]}>{e.caseId}</Link> : <span className="text-muted">—</span>}</td>
                    <td><Badge tone={e.status === 'flagged' ? 'danger' : 'neutral'}>{e.status}</Badge></td>
                    <td>{v ? <Badge tone={v.ok ? 'ok' : 'danger'}>{v.ok ? 'verified' : 'MISMATCH'}</Badge> : <Badge tone="warn">not re-verified</Badge>}</td>
                  </tr>
                );
              })}
              {shown.length === 0 && <tr><td colSpan={8} className="py-6 text-center text-muted">No evidence matches the search.</td></tr>}
            </tbody>
          </table>
        </div>
      )}
      {sel && <Detail ev={sel} onClose={() => setSelected(null)} />}
    </div>
  );
}
