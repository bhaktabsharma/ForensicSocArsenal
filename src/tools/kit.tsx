import type { ReactNode } from 'react';
import { ErrorBanner, Notice, ProgressBar } from '../components/ui';
import type { useAnalysis } from '../hooks/useAnalysis';
import { useLoadedFiles } from '../hooks/useLoadedFiles';

export type AnalysisApi<T> = ReturnType<typeof useAnalysis<T>>;

/** One-file tools: the shared upload state plus the file handle. */
export function useSingleFile() {
  const api = useLoadedFiles({ multiple: false });
  const lf = api.files[0];
  return { api, lf, file: lf?.file ?? null };
}

/** Progress, error and cancelled states shared by every tool. */
export function RunStatus<T>({ a }: { a: AnalysisApi<T> }): ReactNode {
  if (a.status === 'running') return <ProgressBar value={a.progress} label="Analysis progress" />;
  if (a.status === 'error') return <ErrorBanner message={a.error ?? 'The analysis failed.'} />;
  if (a.status === 'cancelled') return <Notice tone="warn">Cancelled. No result was produced.</Notice>;
  if (a.status === 'done' && a.durationMs !== null) return <div className="text-xs text-muted">Completed in {a.durationMs < 1000 ? `${Math.round(a.durationMs)} ms` : `${(a.durationMs / 1000).toFixed(1)} s`}.</div>;
  return null;
}

export const hex = (n: number, width = 8) => n.toString(16).padStart(width, '0');
export const hexByte = (n: number) => n.toString(16).padStart(2, '0');

export function Segmented<T extends string>({ value, onChange, options, label }: { value: T; onChange: (v: T) => void; options: { id: T; label: string }[]; label: string }) {
  return (
    <div role="radiogroup" aria-label={label} className="inline-flex rounded-lg border border-line p-0.5">
      {options.map((o) => (
        <button key={o.id} role="radio" aria-checked={value === o.id} onClick={() => onChange(o.id)} className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${value === o.id ? 'bg-accent-soft text-accent' : 'text-muted hover:text-fg'}`}>
          {o.label}
        </button>
      ))}
    </div>
  );
}
