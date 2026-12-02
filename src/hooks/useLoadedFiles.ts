import { useCallback, useEffect, useRef, useState } from 'react';
import { SIGNATURE_HEADER_BYTES } from '../engine/signatures';
import { detectMime } from '../engine/filetype';
import { formatBytes } from '../engine/bytes';
import { errorMessage } from '../lib/format';
import { getPrefs } from '../lib/prefs';
import { runTask } from '../workers/client';

export interface LoadedFile {
  id: string;
  /** Read-only browser handle. The platform never writes to it. */
  file: File;
  sha256?: string;
  status: 'queued' | 'hashing' | 'ready' | 'error';
  progress: number;
  error?: string;
  detectedLabel?: string;
  detectedMime?: string | null;
  /** Set when the browser-declared MIME type disagrees with the content. */
  mimeWarning?: string;
  isEmpty: boolean;
  evidenceId?: string;
}

export interface LoadedFilesApi {
  files: LoadedFile[];
  rejected: string[];
  multiple: boolean;
  add: (list: FileList | File[]) => void;
  remove: (id: string) => void;
  clear: () => void;
  /** Computes SHA-256 now if auto-hash is off. Resolves to the digest. */
  ensureHash: (id: string) => Promise<string | undefined>;
  setEvidenceId: (id: string, evidenceId: string) => void;
  dismissRejected: () => void;
}

let counter = 0;

/**
 * Shared state for the universal upload component. Files are only ever read: the handle is kept in memory,
 * a SHA-256 is computed in a worker (sequentially, to keep memory and CPU low) and the type is sniffed
 * from the first bytes. Nothing leaves the browser.
 */
export function useLoadedFiles(opts: { multiple?: boolean } = {}): LoadedFilesApi {
  const multiple = opts.multiple ?? false;
  const [files, setFiles] = useState<LoadedFile[]>([]);
  const [rejected, setRejected] = useState<string[]>([]);
  const controllers = useRef(new Map<string, AbortController>());
  const queue = useRef<Promise<unknown>>(Promise.resolve());
  const filesRef = useRef<LoadedFile[]>([]);
  filesRef.current = files;

  useEffect(() => {
    const map = controllers.current;
    return () => map.forEach((c) => c.abort());
  }, []);

  const patch = useCallback((id: string, p: Partial<LoadedFile>) => setFiles((fs) => fs.map((f) => (f.id === id ? { ...f, ...p } : f))), []);

  const hashOne = useCallback(
    (id: string, file: File): Promise<string | undefined> => {
      const c = new AbortController();
      controllers.current.set(id, c);
      const job = queue.current.then(async () => {
        if (c.signal.aborted) return undefined;
        patch(id, { status: 'hashing', progress: 0 });
        try {
          const r = await runTask('hash', { blob: file, algos: ['sha256'] }, { signal: c.signal, onProgress: (d, t) => patch(id, { progress: t ? d / t : 1 }) });
          patch(id, { status: 'ready', progress: 1, sha256: r.sha256 });
          return r.sha256;
        } catch (e) {
          if (!(e instanceof Error && e.name === 'AbortError')) patch(id, { status: 'error', error: errorMessage(e) });
          return undefined;
        } finally {
          controllers.current.delete(id);
        }
      });
      queue.current = job.catch(() => undefined);
      return job;
    },
    [patch],
  );

  const add = useCallback(
    (list: FileList | File[]) => {
      const incoming = Array.from(list);
      const maxBytes = getPrefs().maxFileSizeMB * 1024 * 1024;
      const rej: string[] = [];
      const accepted: LoadedFile[] = [];
      const room = multiple ? Infinity : 1;
      for (const file of incoming.slice(0, multiple ? undefined : 1)) {
        if (file.size > maxBytes) {
          rej.push(`${file.name} (${formatBytes(file.size)}) exceeds the ${formatBytes(maxBytes)} limit. You can raise it in Settings.`);
          continue;
        }
        accepted.push({ id: `f${++counter}`, file, status: getPrefs().autoHash ? 'queued' : 'ready', progress: 0, isEmpty: file.size === 0 });
      }
      if (!multiple && incoming.length > 1) rej.push('This tool takes one file; only the first was used.');
      setRejected(rej);
      if (!accepted.length) return;
      setFiles((prev) => (multiple ? [...prev, ...accepted].slice(0, 200) : accepted.slice(0, room)));
      if (!multiple) controllers.current.forEach((c) => c.abort());

      for (const lf of accepted) {
        // Type sniffing reads only the header.
        void lf.file
          .slice(0, SIGNATURE_HEADER_BYTES)
          .arrayBuffer()
          .then((buf) => {
            const d = detectMime(lf.file.name, new Uint8Array(buf), lf.file.type);
            const label = d.signature ? d.signature.name : d.text.isText ? `Text (${d.text.encoding})` : lf.isEmpty ? 'Empty file' : 'Unknown binary';
            let warn: string | undefined;
            if (lf.file.type && d.contentMime && d.signature && lf.file.type !== d.contentMime && d.agreement === 'mismatch') {
              warn = `Browser reports "${lf.file.type}" but the content looks like "${d.contentMime}".`;
            }
            patch(lf.id, { detectedLabel: label, detectedMime: d.contentMime, mimeWarning: warn });
          })
          .catch(() => patch(lf.id, { detectedLabel: 'Unreadable' }));
        if (getPrefs().autoHash) void hashOne(lf.id, lf.file);
      }
    },
    [multiple, patch, hashOne],
  );

  const remove = useCallback((id: string) => {
    controllers.current.get(id)?.abort();
    setFiles((fs) => fs.filter((f) => f.id !== id));
  }, []);

  const clear = useCallback(() => {
    controllers.current.forEach((c) => c.abort());
    setFiles([]);
    setRejected([]);
  }, []);

  const ensureHash = useCallback(
    async (id: string) => {
      const f = filesRef.current.find((x) => x.id === id);
      if (!f) return undefined;
      return f.sha256 ?? hashOne(id, f.file);
    },
    [hashOne],
  );

  const setEvidenceId = useCallback((id: string, evidenceId: string) => patch(id, { evidenceId }), [patch]);
  const dismissRejected = useCallback(() => setRejected([]), []);

  return { files, rejected, multiple, add, remove, clear, ensureHash, setEvidenceId, dismissRejected };
}
