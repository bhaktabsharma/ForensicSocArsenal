import { useEffect, useId, useState, type ReactNode } from 'react';
import { Download } from 'lucide-react';
import { CopyButton, ErrorBanner } from '../../components/ui';
import { inputSizeError, type Snippet } from '../../engine/util/textpos';
import { downloadText } from '../../lib/export';

/** Delays heavy recomputation while the analyst is still typing or pasting. */
export function useDebounced<T>(value: T, ms = 180): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

/** Editable text area with a character count. Inputs above 5 MB are flagged so callers can skip processing them. */
export function TextIn({ value, onChange, label, rows = 8, placeholder, hint, children }: {
  value: string; onChange: (v: string) => void; label: string; rows?: number; placeholder?: string; hint?: ReactNode; children?: ReactNode;
}) {
  const id = useId();
  const tooBig = inputSizeError(value.length, label);
  return (
    <div className="space-y-1.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <label htmlFor={id} className="label">{label}</label>
        <div className="flex items-center gap-2 text-xs text-muted">
          <span>{value.length.toLocaleString()} chars</span>
          {children}
        </div>
      </div>
      <textarea id={id} className="input mono" rows={rows} spellCheck={false} autoCapitalize="off" autoCorrect="off" value={value} placeholder={placeholder} onChange={(e) => onChange(e.target.value)} />
      {hint && <div className="text-xs text-muted">{hint}</div>}
      {tooBig && <ErrorBanner message={tooBig} />}
    </div>
  );
}

/** Read-only result box with copy and download actions. */
export function OutBox({ value, label, filename, rows = 8, extra }: { value: string; label: string; filename?: string; rows?: number; extra?: ReactNode }) {
  const id = useId();
  return (
    <div className="space-y-1.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <label htmlFor={id} className="label">{label}</label>
        <div className="flex items-center gap-1.5">
          {extra}
          <CopyButton text={value} />
          {filename && (
            <button className="btn btn-sm" onClick={() => downloadText(value, filename)} disabled={!value}>
              <Download size={13} /> Save
            </button>
          )}
        </div>
      </div>
      <textarea id={id} readOnly className="input mono" rows={rows} value={value} spellCheck={false} />
    </div>
  );
}

/** The offending source line with a caret under the error position. */
export function CaretSnippet({ snippet }: { snippet: Snippet }) {
  return (
    <pre className="mono overflow-auto rounded border border-line bg-bg2 p-2 text-xs" aria-label="Error location">
      {snippet.text}
      {'\n'}
      {' '.repeat(snippet.caret)}^
    </pre>
  );
}

export function SelectField<T extends string>({ label, value, onChange, options }: { label: string; value: T; onChange: (v: T) => void; options: { id: T; label: string }[] }) {
  const id = useId();
  return (
    <div className="flex items-center gap-2">
      <label htmlFor={id} className="label !mb-0">{label}</label>
      <select id={id} className="input !w-auto" value={value} onChange={(e) => onChange(e.target.value as T)}>
        {options.map((o) => (
          <option key={o.id} value={o.id}>{o.label}</option>
        ))}
      </select>
    </div>
  );
}
