import { useState } from 'react';
import { useLiveQuery } from 'dexie-react-hooks';
import { Download, Trash2 } from 'lucide-react';
import { db } from '../db/db';
import { SCHEMA_VERSION } from '../db/db';
import type { AuditEntry } from '../db/schema';
import { clearAllData, exportEverything, logAudit } from '../db/repo';
import { downloadCsv, downloadJson, fileStamp } from '../lib/export';
import { formatBytes, formatDateTime } from '../lib/format';
import { notify } from '../lib/notify';
import { setPrefs, usePrefs } from '../lib/prefs';
import { ConfirmDialog, Field, Notice, Panel, KV } from '../components/ui';

export default function SettingsPage() {
  const prefs = usePrefs();
  const [confirm, setConfirm] = useState(false);
  const [typed, setTyped] = useState('');
  const [showLog, setShowLog] = useState(false);
  const counts = useLiveQuery(async () => ({ cases: await db.cases.count(), evidence: await db.evidence.count(), iocs: await db.iocs.count(), timeline: await db.timeline.count(), audit: await db.audit.count() }), [], null);
  const storage = useLiveQuery(async () => (navigator.storage?.estimate ? navigator.storage.estimate() : null), [counts], null);
  const log = useLiveQuery<AuditEntry[], AuditEntry[]>(async () => (showLog ? db.audit.orderBy('id').reverse().limit(200).toArray() : []), [showLog, counts?.audit], []);

  return (
    <div className="mx-auto max-w-3xl space-y-4 p-4 sm:p-6">
      <h1 className="text-xl font-semibold">Settings</h1>

      <Panel title="Appearance and analyst">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Theme"><select className="input" value={prefs.theme} onChange={(e) => setPrefs({ theme: e.target.value as 'dark' | 'light' })}><option value="dark">Dark</option><option value="light">Light</option></select></Field>
          <Field label="Analyst name" hint="Used in chain-of-custody entries and reports."><input className="input" value={prefs.analyst} onChange={(e) => setPrefs({ analyst: e.target.value })} /></Field>
        </div>
      </Panel>

      <Panel title="Files and performance">
        <div className="space-y-3">
          <Field label={`Largest file accepted: ${prefs.maxFileSizeMB >= 1024 ? (prefs.maxFileSizeMB / 1024).toFixed(1) + ' GiB' : prefs.maxFileSizeMB + ' MiB'}`} hint="Files are streamed in chunks, so large files do not need much memory, but whole-file tools take longer. Lower this on slow machines.">
            <input type="range" min={16} max={8192} step={16} className="w-full" value={prefs.maxFileSizeMB} onChange={(e) => setPrefs({ maxFileSizeMB: Number(e.target.value) })} aria-label="Maximum file size in MiB" />
          </Field>
          <label className="flex items-start gap-2 text-[13px]"><input className="mt-1" type="checkbox" checked={prefs.autoHash} onChange={(e) => setPrefs({ autoHash: e.target.checked })} /><span>Compute SHA-256 as soon as a file is added<span className="block text-xs text-muted">Turn off to avoid reading large files until a tool needs them.</span></span></label>
        </div>
      </Panel>

      <Panel title="Local data" actions={<button className="btn btn-sm" onClick={async () => downloadJson(await exportEverything(), `dfir-platform-backup-${fileStamp()}.json`)}><Download size={13} /> Export everything</button>}>
        <KV rows={[
          ['Cases', counts?.cases ?? '…'], ['Evidence records', counts?.evidence ?? '…'], ['IOCs', counts?.iocs ?? '…'], ['Timeline events', counts?.timeline ?? '…'], ['Audit entries', counts?.audit ?? '…'],
          ['Browser storage used', storage?.usage !== undefined ? `${formatBytes(storage.usage)}${storage.quota ? ` of ${formatBytes(storage.quota)}` : ''}` : 'not reported by this browser'], ['Database schema', `v${SCHEMA_VERSION}`],
        ]} />
        <Notice title="Where your data lives">All data is in this browser's IndexedDB on this device. Clearing site data, a private window or a different browser profile will not have it. Export a backup if it matters. File content is never stored, only names, sizes and hashes.</Notice>
        <div className="mt-3 flex flex-wrap gap-2">
          <button className="btn" onClick={() => setShowLog((s) => !s)}>{showLog ? 'Hide' : 'View'} audit log</button>
          <button className="btn btn-danger" onClick={() => { setTyped(''); setConfirm(true); }}><Trash2 size={14} /> Erase all local data…</button>
        </div>
        {showLog && (
          <div className="mt-3">
            <div className="mb-1 flex justify-between text-xs text-muted"><span>Latest {log.length} entries. The log is append-only within the app; it is not tamper-proof against someone with access to the browser profile.</span><button className="underline" onClick={async () => downloadCsv(['id', 'at', 'action', 'subject_type', 'subject_id', 'case_id', 'detail'], (await db.audit.toArray()).map((a) => [a.id, a.at, a.action, a.subjectType, a.subjectId, a.caseId ?? '', a.detail]), `audit-log-${fileStamp()}.csv`)}>Export CSV</button></div>
            <div className="card max-h-80 overflow-auto"><table className="tbl"><thead><tr><th>When</th><th>Action</th><th>Detail</th></tr></thead><tbody>{log.map((a) => <tr key={a.id}><td className="whitespace-nowrap text-muted">{formatDateTime(a.at)}</td><td className="mono">{a.action}</td><td className="break-words">{a.detail}</td></tr>)}</tbody></table></div>
          </div>
        )}
      </Panel>

      <ConfirmDialog open={confirm} danger title="Erase all local data?" confirmLabel="Erase everything" onCancel={() => setConfirm(false)}
        message="This deletes every case, evidence record, IOC, timeline event, favourite and audit entry stored in this browser. It cannot be undone. Export a backup first if you might need it."
        onConfirm={async () => { if (typed !== 'ERASE') return; await clearAllData(); setPrefs({ currentCaseId: null }); void logAudit('data.cleared', 'app', '-', 'user request'); notify('success', 'All local data erased'); setConfirm(false); }}>
        <Field label="Type ERASE to confirm"><input className="input" value={typed} onChange={(e) => setTyped(e.target.value)} autoFocus />{typed !== 'ERASE' && <span className="mt-1 block text-xs text-muted">The button works once the word matches exactly.</span>}</Field>
      </ConfirmDialog>
    </div>
  );
}
