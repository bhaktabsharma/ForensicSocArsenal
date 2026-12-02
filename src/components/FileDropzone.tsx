import { useCallback, useEffect, useRef, useState } from 'react';
import { AlertTriangle, Archive, Check, Eye, EyeOff, FileUp, Loader2, Trash2, X } from 'lucide-react';
import { db } from '../db/db';
import { addEvidence } from '../db/repo';
import { formatBytes } from '../engine/bytes';
import type { LoadedFile, LoadedFilesApi } from '../hooks/useLoadedFiles';
import { errorMessage } from '../lib/format';
import { notify } from '../lib/notify';
import { getPrefs, usePrefs } from '../lib/prefs';
import { Badge, CopyButton, ProgressBar } from './ui';

const IMAGE_MIMES = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/bmp']);

function Preview({ lf }: { lf: LoadedFile }) {
  const [text, setText] = useState<string | null>(null);
  const [url, setUrl] = useState<string | null>(null);
  const isImage = !!lf.detectedMime && IMAGE_MIMES.has(lf.detectedMime);
  const isText = !!lf.detectedLabel?.startsWith('Text');

  useEffect(() => {
    let revoked = false;
    let objectUrl: string | null = null;
    if (isImage) {
      objectUrl = URL.createObjectURL(lf.file);
      setUrl(objectUrl);
    } else if (isText) {
      void lf.file.slice(0, 2048).text().then((t) => !revoked && setText(t));
    }
    return () => {
      revoked = true;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [lf.file, isImage, isText]);

  if (isImage && url) return <img src={url} alt={`Preview of ${lf.file.name}`} className="max-h-40 max-w-full rounded border border-line" />;
  if (isText && text !== null) {
    return <pre className="mono max-h-40 overflow-auto rounded border border-line bg-bg2 p-2 whitespace-pre-wrap break-all">{text}{lf.file.size > 2048 ? '\n…' : ''}</pre>;
  }
  return <div className="text-xs text-muted">No preview for this file type (previews are limited to PNG, JPEG, GIF, WebP, BMP and plain text; nothing is rendered or executed).</div>;
}

function FileRow({ lf, api, showEvidence }: { lf: LoadedFile; api: LoadedFilesApi; showEvidence: boolean }) {
  const [preview, setPreview] = useState(false);
  const [busy, setBusy] = useState(false);

  const register = useCallback(async () => {
    setBusy(true);
    try {
      const sha256 = lf.sha256 ?? (await api.ensureHash(lf.id));
      if (!sha256) throw new Error('Could not compute the SHA-256 hash.');
      const p = getPrefs();
      const dup = await db.evidence.where('sha256').equals(sha256).filter((e) => e.caseId === p.currentCaseId).first();
      if (dup) {
        api.setEvidenceId(lf.id, dup.id);
        notify('info', `Already registered as ${dup.id}`, `${lf.file.name} has the same SHA-256 as an evidence record in this scope.`);
        return;
      }
      const ev = await addEvidence({
        caseId: p.currentCaseId, filename: lf.file.name, size: lf.file.size, lastModified: lf.file.lastModified || null, sha256,
        mime: lf.file.type, detectedType: lf.detectedLabel, actor: p.analyst,
      });
      api.setEvidenceId(lf.id, ev.id);
      notify('success', `Registered ${ev.id}`, p.currentCaseId ? `Added to ${p.currentCaseId}.` : 'No case selected: the record is unassigned.');
    } catch (e) {
      notify('error', 'Could not register evidence', errorMessage(e));
    } finally {
      setBusy(false);
    }
  }, [api, lf]);

  return (
    <li className="rounded-lg border border-line bg-bg2/60 p-3">
      <div className="flex flex-wrap items-start gap-x-3 gap-y-1">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="truncate font-medium" title={lf.file.name}>{lf.file.name}</span>
            <span className="text-xs text-muted tabular-nums">{formatBytes(lf.file.size)}</span>
            {lf.detectedLabel && <Badge tone="accent">{lf.detectedLabel}</Badge>}
            {lf.isEmpty && <Badge tone="warn">empty file</Badge>}
            {lf.status === 'hashing' && <Badge><Loader2 size={11} className="animate-spin" /> hashing</Badge>}
            {lf.status === 'queued' && <Badge>queued</Badge>}
            {lf.status === 'error' && <Badge tone="danger">error</Badge>}
            {lf.evidenceId && <Badge tone="ok"><Archive size={11} /> {lf.evidenceId}</Badge>}
          </div>
          {lf.mimeWarning && (
            <div className="mt-1 flex items-center gap-1.5 text-xs text-warn-fg">
              <AlertTriangle size={12} /> {lf.mimeWarning}
            </div>
          )}
          {lf.error && <div className="mt-1 text-xs text-danger">{lf.error}</div>}
          {lf.sha256 && (
            <div className="mt-1.5 flex flex-wrap items-center gap-2">
              <span className="text-xs text-muted">SHA-256</span>
              <code className="mono break-all">{lf.sha256}</code>
              <CopyButton text={lf.sha256} />
            </div>
          )}
          {lf.status === 'hashing' && <div className="mt-2 max-w-sm"><ProgressBar value={lf.progress} label={`Hashing ${lf.file.name}`} /></div>}
        </div>
        <div className="flex items-center gap-1">
          <button className="btn btn-sm" onClick={() => setPreview((p) => !p)} aria-expanded={preview}>
            {preview ? <EyeOff size={13} /> : <Eye size={13} />} Preview
          </button>
          {showEvidence && (
            <button className="btn btn-sm" onClick={register} disabled={busy || !!lf.evidenceId} title="Record this file (name, size, SHA-256) in the evidence register. File content is not stored.">
              {lf.evidenceId ? <Check size={13} /> : <Archive size={13} />} {lf.evidenceId ? 'Registered' : 'Register as evidence'}
            </button>
          )}
          <button className="btn btn-sm btn-ghost" onClick={() => api.remove(lf.id)} aria-label={`Remove ${lf.file.name}`}>
            <X size={14} />
          </button>
        </div>
      </div>
      {preview && <div className="mt-3"><Preview lf={lf} /></div>}
    </li>
  );
}

/**
 * The one upload component shared by every tool (drag and drop, browse, multi-file, size limit, type sniffing,
 * SHA-256, evidence registration). It only ever reads files; analysis never modifies the original.
 */
export function FileDropzone({ api, hint, showEvidence = true, label }: { api: LoadedFilesApi; hint?: string; showEvidence?: boolean; label?: string }) {
  const [over, setOver] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const prefs = usePrefs();

  return (
    <div className="space-y-3">
      <div
        role="button"
        tabIndex={0}
        aria-label={label ?? (api.multiple ? 'Add files' : 'Choose a file')}
        onClick={() => input.current?.click()}
        onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), input.current?.click())}
        onDragOver={(e) => {
          e.preventDefault();
          setOver(true);
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setOver(false);
          if (e.dataTransfer.files.length) api.add(e.dataTransfer.files);
        }}
        className={`flex cursor-pointer flex-col items-center gap-1 rounded-xl border-2 border-dashed px-4 py-6 text-center transition-colors ${over ? 'border-accent bg-accent-soft' : 'border-line hover:border-accent/60 hover:bg-card-hover'}`}
      >
        <FileUp size={22} className="text-accent" aria-hidden />
        <div className="font-medium">{label ?? (api.multiple ? 'Drop files here or click to browse' : 'Drop a file here or click to browse')}</div>
        <div className="text-xs text-muted">
          {hint ? `${hint} · ` : ''}limit {formatBytes(prefs.maxFileSizeMB * 1024 * 1024)} · files stay on this device and are only read
        </div>
        <input ref={input} type="file" className="hidden" multiple={api.multiple} onChange={(e) => { if (e.target.files?.length) api.add(e.target.files); e.target.value = ''; }} />
      </div>

      {api.rejected.length > 0 && (
        <div role="alert" className="rounded-lg border border-warn/40 bg-warn-soft px-3 py-2 text-[13px]">
          {api.rejected.map((r) => <div key={r}>{r}</div>)}
          <button className="mt-1 text-xs underline" onClick={api.dismissRejected}>Dismiss</button>
        </div>
      )}

      {api.files.length > 0 && (
        <>
          <ul className="space-y-2">
            {api.files.map((f) => <FileRow key={f.id} lf={f} api={api} showEvidence={showEvidence} />)}
          </ul>
          {api.multiple && (
            <button className="btn btn-sm" onClick={api.clear}>
              <Trash2 size={13} /> Clear all
            </button>
          )}
        </>
      )}
    </div>
  );
}
