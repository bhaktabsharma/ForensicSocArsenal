/** Input and time helpers shared by the Windows text-artefact tools. */
import { useState, type ReactNode } from 'react';
import { Plus, X } from 'lucide-react';
import { FileDropzone } from '../../components/FileDropzone';
import { Field } from '../../components/ui';
import { formatBytes } from '../../engine/bytes';
import { readLines, type TextEncoding } from '../../engine/logs/lines';
import { offsetLabel } from '../../engine/logs/syslog';
import { useLoadedFiles } from '../../hooks/useLoadedFiles';
import type { RunCtx } from '../../hooks/useAnalysis';
import type { DecodedBlock } from '../../engine/windows/winCommand';
import { escapeControls } from '../../engine/linux/processParse';
import { num } from '../linux/shared';

export interface LoadedText {
  key: string;
  name: string;
  size: number;
  /** Lines joined with \n. */
  text: string;
  lines: number;
  encoding: TextEncoding;
  /** The reader stopped at a cap or cut long lines. */
  cut: boolean;
  evidenceId?: string;
}

export interface TextSourceOptions {
  hint: string;
  pastePlaceholder?: string;
  /** Per-file byte cap (default 64 MB). */
  maxBytes?: number;
  maxLines?: number;
  maxLineChars?: number;
  multiple?: boolean;
  /** Label for the file list ("Files", "Baseline"). */
  title?: string;
}

const MB = 1024 * 1024;

/** Files and/or pasted text, read as text (UTF-8 or UTF-16 detected), with every cap reported. */
export function useTextSources(o: TextSourceOptions) {
  const files = useLoadedFiles({ multiple: o.multiple ?? true });
  const [pasted, setPasted] = useState<{ key: string; name: string; text: string }[]>([]);
  const [pName, setPName] = useState('');
  const [pText, setPText] = useState('');
  const maxBytes = o.maxBytes ?? 64 * MB;

  const sources = [
    ...files.files.map((f) => ({ key: f.id, name: f.file.name, size: f.file.size, src: f.file as Blob | string, evidenceId: f.evidenceId, pasted: false })),
    ...pasted.map((p) => ({ key: p.key, name: p.name, size: p.text.length, src: p.text as Blob | string, evidenceId: undefined as string | undefined, pasted: true })),
  ];

  const addPasted = () => {
    if (pText.trim() === '') return;
    const n = pasted.length + 1;
    setPasted([...pasted, { key: `paste-${Date.now()}-${n}`, name: pName.trim() || `pasted text ${n}`, text: pText }]);
    setPName('');
    setPText('');
  };

  const load = async (ctx: RunCtx): Promise<LoadedText[]> => {
    const out: LoadedText[] = [];
    let done = 0;
    for (const s of sources) {
      const lines: string[] = [];
      const read = await readLines(s.src, (l) => void lines.push(l), { signal: ctx.signal, maxLines: o.maxLines ?? 1_000_000, maxLineChars: o.maxLineChars ?? 4_000_000, maxBytes });
      out.push({ key: s.key, name: s.name, size: s.size, text: lines.join('\n'), lines: read.lines, encoding: read.encoding, cut: read.stoppedEarly !== null || read.truncatedLines > 0, evidenceId: s.evidenceId });
      ctx.progress(++done, sources.length);
    }
    return out;
  };

  const clear = () => {
    files.clear();
    setPasted([]);
    setPName('');
    setPText('');
  };

  const ui = (
    <div className="space-y-3">
      <FileDropzone api={files} hint={o.hint} />
      <details className="rounded-lg border border-line p-3">
        <summary className="cursor-pointer text-[13px] font-medium">Add pasted text as a file</summary>
        <div className="mt-3 space-y-3">
          <Field label="Name (optional)">
            <input className="input mono" value={pName} onChange={(e) => setPName(e.target.value)} placeholder="pasted.xml" />
          </Field>
          <Field label="Contents">
            <textarea className="input mono" rows={6} value={pText} onChange={(e) => setPText(e.target.value)} spellCheck={false} placeholder={o.pastePlaceholder} />
          </Field>
          <button className="btn btn-sm" disabled={pText.trim() === ''} onClick={addPasted}><Plus size={13} /> Add to the list</button>
        </div>
      </details>
      {pasted.length > 0 && (
        <ul className="space-y-1 text-[13px]">
          {pasted.map((p) => (
            <li key={p.key} className="flex items-center gap-2"><span className="mono break-all">{p.name}</span><span className="text-muted">{formatBytes(p.text.length)}</span><button className="btn btn-sm" aria-label={`Remove ${p.name}`} onClick={() => setPasted(pasted.filter((x) => x.key !== p.key))}><X size={13} /></button></li>
          ))}
        </ul>
      )}
    </div>
  );

  return { ui, sources, count: sources.length, load, clear };
}

/** Notices for caps and encoding, from the loaded texts. */
export function loadNotes(loaded: LoadedText[]): string[] {
  const out: string[] = [];
  const cut = loaded.filter((l) => l.cut).map((l) => l.name);
  if (cut.length) out.push(`These files hit a read limit (size, line count or very long lines) and were read only in part: ${cut.join(', ')}.`);
  const u16 = loaded.filter((l) => l.encoding !== 'utf-8').map((l) => `${l.name} (${l.encoding.toUpperCase()})`);
  if (u16.length) out.push(`Decoded as UTF-16: ${u16.join(', ')}. Windows tools often write UTF-16; the tool detected it from the byte-order mark or byte pattern.`);
  return out;
}

const OFFSETS = [-720, -660, -600, -540, -480, -420, -360, -300, -240, -210, -180, -120, -60, 0, 60, 120, 180, 210, 240, 270, 300, 330, 345, 360, 390, 420, 480, 525, 540, 570, 600, 660, 720, 780];

/** Fixed UTC offset chooser for timestamps that carry no zone. `null` means unset. */
export function OffsetField({ value, onChange, label = 'Time zone of the source machine', hint }: { value: number | null; onChange: (v: number | null) => void; label?: string; hint?: string }) {
  return (
    <Field label={label} hint={hint ?? 'Needed only for times written without a zone. A fixed offset ignores daylight-saving changes.'}>
      <select className="input" value={value === null ? 'none' : String(value)} onChange={(e) => onChange(e.target.value === 'none' ? null : Number(e.target.value))}>
        <option value="none">Not set (times stay unplaced)</option>
        {OFFSETS.map((m) => <option key={m} value={String(m)}>{offsetLabel(m)}</option>)}
      </select>
    </Field>
  );
}

export { num };

/** Decoded base64 content found in a command line or script, shown as plain text with the findings it produced. */
export function DecodedBlocks({ blocks, undecoded }: { blocks: DecodedBlock[]; undecoded: number }) {
  if (blocks.length === 0 && undecoded === 0) return null;
  return (
    <div className="mt-3 space-y-2">
      <div className="text-[13px] font-medium">Decoded content</div>
      {blocks.map((b, i) => (
        <div key={i} className="rounded-lg border border-line p-2.5 text-[13px]">
          <div className="text-xs text-muted">{b.via}{b.depth > 1 ? ' (inside a decoded block)' : ''}: <span className="mono break-all">{escapeControls(b.encoded)}{b.encoded.length >= 80 ? '…' : ''}</span></div>
          <pre className="mono mt-1.5 max-h-48 overflow-auto rounded bg-bg2 p-2 text-xs whitespace-pre-wrap break-all">{escapeControls(b.text)}</pre>
          {b.findings.length > 0 && <div className="mt-1.5 text-xs text-muted">Rules matched in the decoded text: {b.findings.map((f) => f.rule).join(', ')}</div>}
        </div>
      ))}
      {undecoded > 0 && <div className="text-xs text-muted">{num(undecoded)} encoded block{undecoded === 1 ? '' : 's'} did not decode to readable text (binary, compressed or non-Latin content) and {undecoded === 1 ? 'is' : 'are'} not shown.</div>}
    </div>
  );
}
