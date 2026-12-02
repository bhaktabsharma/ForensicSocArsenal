import { useState, type ReactNode } from 'react';
import { FileDropzone } from '../../components/FileDropzone';
import { Notice, SeverityBadge } from '../../components/ui';
import { addIocs } from '../../db/repo';
import type { Severity } from '../../db/schema';
import { useLoadedFiles } from '../../hooks/useLoadedFiles';
import { errorMessage } from '../../lib/format';
import { notify } from '../../lib/notify';
import { getPrefs } from '../../lib/prefs';
import { Segmented } from '../kit';
import { TextIn } from '../util/shared';
import type { UrlAnalysis } from '../../engine/email/urls';
import type { IocConfidence, IocType } from '../../engine/ioc';

/** Emails are read into memory (attachments are decoded in place), so the size is capped. */
export const MAX_EMAIL_BYTES = 32 * 1024 * 1024;

const RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export interface UiFinding {
  severity: Severity;
  code?: string;
  message: string;
}

export const bySeverity = <T extends { severity: string }>(list: T[]): T[] => [...list].sort((a, b) => (RANK[b.severity] ?? 0) - (RANK[a.severity] ?? 0));

export function FindingList({ findings, empty = 'Nothing matched. That does not mean the item is safe.' }: { findings: UiFinding[]; empty?: string }) {
  if (findings.length === 0) return <div className="text-[13px] text-muted">{empty}</div>;
  return (
    <ul className="space-y-2">
      {bySeverity(findings).map((f, i) => (
        <li key={i} className="flex items-start gap-2 text-[13px]">
          <span className="shrink-0"><SeverityBadge severity={f.severity} /></span>
          <span>{f.message}</span>
        </li>
      ))}
    </ul>
  );
}

export function maxSeverity(findings: { severity: string }[]): Severity | null {
  let best: string | null = null;
  for (const f of findings) if (best === null || (RANK[f.severity] ?? 0) > (RANK[best] ?? 0)) best = f.severity;
  return best as Severity | null;
}

export const TRUST_NOTE = (
  <Notice tone="warn" title="Headers are claims, not proof">
    Anyone can write any header. Only the Received headers added by servers <em>you</em> trust (the top of the chain) and authentication results added by <em>your</em> receiving server are reliable; everything below that point can be forged by the sender.
  </Notice>
);

/** Paste-or-file input for email tools. `bytes()` returns the raw message for parsing. */
export function useEmailInput(o: { label: string; placeholder: string; hint?: ReactNode; fileHint: string; rows?: number }) {
  const [mode, setMode] = useState<'paste' | 'file'>('paste');
  const [text, setText] = useState('');
  const files = useLoadedFiles({ multiple: false });
  const file = files.files[0]?.file ?? null;
  const ready = mode === 'paste' ? text.trim().length > 0 : !!file;

  const bytes = async (): Promise<{ bytes: Uint8Array; name: string }> => {
    if (mode === 'paste') return { bytes: new TextEncoder().encode(text), name: 'pasted text' };
    if (!file) throw new Error('Choose a file first.');
    if (file.size > MAX_EMAIL_BYTES) throw new Error(`${file.name} is ${(file.size / 1048576).toFixed(1)} MiB; emails above ${MAX_EMAIL_BYTES / 1048576} MiB are not loaded because the whole message is held in memory.`);
    return { bytes: new Uint8Array(await file.arrayBuffer()), name: file.name };
  };

  const clear = () => {
    setText('');
    files.clear();
  };

  const ui = (
    <div className="space-y-3">
      <Segmented label="Input" value={mode} onChange={setMode} options={[{ id: 'paste', label: 'Paste text' }, { id: 'file', label: 'Open a file' }]} />
      {mode === 'paste' ? (
        <TextIn label={o.label} value={text} onChange={setText} rows={o.rows ?? 10} placeholder={o.placeholder} hint={o.hint} />
      ) : (
        <FileDropzone api={files} hint={o.fileHint} />
      )}
    </div>
  );
  return { ui, ready, bytes, clear, mode, text, setText };
}

export interface SaveIoc {
  type: IocType;
  value: string;
  confidence: IocConfidence;
  notes?: string;
}

/** Indicators for a URL and every destination unwrapped from it. The host of a security-gateway or big-site redirector is not offered as an indicator. */
export function urlIocs(root: UrlAnalysis): SaveIoc[] {
  const out: SaveIoc[] = [];
  for (let cur: UrlAnalysis | undefined = root; cur; cur = cur.nested) {
    if (!cur.ok) continue;
    const wrapper = cur.embedded?.benignHost === true;
    const why = cur.findings.filter((f) => f.severity !== 'info').slice(0, 4).map((f) => f.message).join(' ') || 'Added by the analyst; no heuristic fired.';
    if (/^(?:https?|ftp):$/i.test(cur.scheme)) {
      out.push({ type: 'url', value: cur.normalized, confidence: wrapper ? 'low' : cur.maxSeverity === 'high' ? 'medium' : 'low', notes: wrapper ? `Wrapper (${cur.embedded?.via.replace(/ \(.*$/, '')}) around another URL. Its host is a legitimate service: do not block the host.` : why });
    }
    if (wrapper) continue;
    if (cur.hostKind === 'domain' && cur.host) out.push({ type: 'domain', value: cur.host, confidence: 'low', notes: `Host of ${cur.normalized}` });
    if (cur.hostKind === 'ipv4' && cur.host) out.push({ type: 'ipv4', value: cur.host, confidence: 'low', notes: `Host of ${cur.normalized}` });
  }
  return out;
}

export async function saveIocs(list: SaveIoc[], source: string): Promise<void> {
  try {
    const res = await addIocs(list.map((x) => ({ type: x.type, value: x.value, caseId: getPrefs().currentCaseId, source, confidence: x.confidence, notes: x.notes ?? '' })));
    notify(res.invalid.length ? 'warn' : 'success', `Saved ${res.added} indicator${res.added === 1 ? '' : 's'}`, `${res.duplicates} already existed${res.invalid.length ? `; ${res.invalid.length} rejected as invalid` : ''}.`);
  } catch (e) {
    notify('error', 'Could not save indicators', errorMessage(e));
  }
}

export const decodeHead = (b: Uint8Array): string => new TextDecoder('utf-8').decode(b.subarray(0, Math.min(b.length, 4 * 1024 * 1024)));

export const fmtUtc = (ms: number) => new Date(ms).toISOString().replace('T', ' ').replace(/\.000Z$/, 'Z').replace(/Z$/, ' UTC');
