import { cloneElement, isValidElement, useEffect, useId, useLayoutEffect, useRef, useState, type ReactElement, type ReactNode } from 'react';
import { AlertTriangle, Check, CircleAlert, Copy, Info, Loader2, Play, RotateCcw, Square, X, type LucideIcon } from 'lucide-react';
import type { Severity } from '../db/schema';
import { copyText } from '../lib/export';
import { CountUp } from './CountUp';
import type { ToolStatus } from '../registry/types';

export type Tone = 'neutral' | 'accent' | 'ok' | 'warn' | 'danger';

const TONE: Record<Tone, string> = {
  neutral: 'border-line text-muted',
  accent: 'border-accent/30 bg-accent-soft text-accent',
  ok: 'border-ok/30 bg-ok-soft text-ok',
  warn: 'border-warn/40 bg-warn-soft text-warn-fg',
  danger: 'border-danger/30 bg-danger-soft text-danger',
};

export function Badge({ tone = 'neutral', children, title }: { tone?: Tone; children: ReactNode; title?: string }) {
  return (
    <span className={`badge ${TONE[tone]}`} title={title}>
      {children}
    </span>
  );
}

const SEV_TONE: Record<Severity, Tone> = { info: 'neutral', low: 'accent', medium: 'warn', high: 'danger', critical: 'danger' };
export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <Badge tone={SEV_TONE[severity]}>
      {severity === 'critical' && <span className="pulse-dot size-1.5 rounded-full bg-current" aria-hidden />}
      {severity}
    </Badge>
  );
}

const STATUS_TONE: Record<ToolStatus, Tone> = { implemented: 'ok', partial: 'warn', planned: 'neutral', unsupported: 'danger' };
export function StatusBadge({ status }: { status: ToolStatus }) {
  return <Badge tone={STATUS_TONE[status]}>{status}</Badge>;
}

export function Notice({ tone = 'accent', title, children }: { tone?: Tone; title?: string; children: ReactNode }) {
  const Icon = tone === 'danger' ? CircleAlert : tone === 'warn' ? AlertTriangle : tone === 'ok' ? Check : Info;
  return (
    <div role={tone === 'danger' ? 'alert' : 'note'} className={`settle flex gap-2.5 rounded-lg border px-3 py-2.5 text-[13px] ${TONE[tone]}`}>
      <Icon size={16} className="mt-0.5 shrink-0" aria-hidden />
      <div className="min-w-0 text-fg">
        {title && <div className="font-semibold">{title}</div>}
        <div className={title ? 'text-muted' : ''}>{children}</div>
      </div>
    </div>
  );
}

export function ErrorBanner({ message, onDismiss }: { message: string; onDismiss?: () => void }) {
  return (
    <div role="alert" className="flex items-start gap-2 rounded-lg border border-danger/30 bg-danger-soft px-3 py-2 text-[13px]">
      <CircleAlert size={16} className="mt-0.5 shrink-0 text-danger" aria-hidden />
      <div className="min-w-0 flex-1 break-words">{message}</div>
      {onDismiss && (
        <button className="text-muted hover:text-fg" onClick={onDismiss} aria-label="Dismiss">
          <X size={14} />
        </button>
      )}
    </div>
  );
}

export function EmptyState({ icon: Icon, title, children, action }: { icon: LucideIcon; title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-2 rounded-xl border border-dashed border-line px-6 py-10 text-center">
      <div className="grid size-10 place-items-center rounded-full bg-accent-soft text-accent">
        <Icon size={20} aria-hidden />
      </div>
      <div className="font-medium">{title}</div>
      {children && <div className="max-w-md text-[13px] text-muted">{children}</div>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function ProgressBar({ value, label }: { value: number | null; label?: string }) {
  const pct = value === null ? null : Math.round(Math.min(1, Math.max(0, value)) * 100);
  return (
    <div className="flex items-center gap-2" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={pct ?? undefined} aria-label={label ?? 'Progress'}>
      <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-line">
        <div className={`h-full rounded-full bg-accent ${pct === null ? 'progress-indeterminate' : 'progress-fill transition-[width] duration-300 ease-out'}`} style={pct === null ? undefined : { width: `${pct}%` }} />
      </div>
      <span className="w-9 text-right text-xs text-muted tabular-nums">{pct === null ? '…' : `${pct}%`}</span>
    </div>
  );
}

export function CopyButton({ text, label = 'Copy', small = true }: { text: string | (() => string); label?: string; small?: boolean }) {
  const [state, setState] = useState<'idle' | 'ok' | 'fail'>('idle');
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  return (
    <button
      type="button"
      className={`btn ${small ? 'btn-sm' : ''}`}
      onClick={async () => {
        const ok = await copyText(typeof text === 'function' ? text() : text);
        setState(ok ? 'ok' : 'fail');
        clearTimeout(timer.current);
        timer.current = setTimeout(() => setState('idle'), 1500);
      }}
    >
      {state === 'ok' ? <Check size={13} className="text-ok" /> : <Copy size={13} />}
      {state === 'ok' ? 'Copied' : state === 'fail' ? 'Copy failed' : label}
    </button>
  );
}

/**
 * Labelled form control. When the child is a plain element (input, select, textarea) its id is wired to the label,
 * and the hint becomes its accessible description, so no caller has to remember htmlFor.
 */
export function Field({ label, hint, children, htmlFor }: { label: string; hint?: string; children: ReactNode; htmlFor?: string }) {
  const auto = useId();
  const own = isValidElement(children) ? (children.props as { id?: string }).id : undefined;
  const id = htmlFor ?? own ?? auto;
  const hintId = hint ? `${id}-hint` : undefined;
  const control =
    isValidElement(children) && typeof children.type === 'string'
      ? cloneElement(children as ReactElement<Record<string, unknown>>, { id, 'aria-describedby': hintId })
      : children;
  return (
    <div>
      <label className="label" htmlFor={id}>
        {label}
      </label>
      {control}
      {hint && (
        <p id={hintId} className="mt-1 text-xs text-muted">
          {hint}
        </p>
      )}
    </div>
  );
}

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: { id: T; label: string }[]; value: T; onChange: (v: T) => void }) {
  const list = useRef<HTMLDivElement>(null);
  const [ink, setInk] = useState<{ x: number; w: number } | null>(null);
  const measure = () => {
    const el = list.current?.querySelector<HTMLElement>('[aria-selected="true"]');
    if (el) setInk({ x: el.offsetLeft, w: el.offsetWidth });
  };
  // Re-measure when the selection or the labels (which carry counts) change, and when the container is resized.
  useLayoutEffect(measure, [value, tabs.map((t) => t.label).join('|')]);
  useEffect(() => {
    if (!list.current || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(measure);
    ro.observe(list.current);
    return () => ro.disconnect();
  }, []);
  return (
    <div role="tablist" ref={list} className="relative flex gap-1 overflow-x-auto border-b border-line">
      {tabs.map((t) => (
        <button
          key={t.id}
          role="tab"
          aria-selected={value === t.id}
          onClick={() => onChange(t.id)}
          className={`whitespace-nowrap px-3 py-1.5 text-[13px] font-medium transition-colors ${value === t.id ? 'text-accent' : 'text-muted hover:text-fg'}`}
        >
          {t.label}
        </button>
      ))}
      {ink && <span aria-hidden className="tabs-ink" style={{ width: ink.w, transform: `translateX(${ink.x}px)` }} />}
    </div>
  );
}

export function Modal({ open, onClose, title, children, footer, wide }: { open: boolean; onClose: () => void; title: string; children: ReactNode; footer?: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const prev = document.activeElement as HTMLElement | null;
    ref.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      prev?.focus?.();
    };
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="backdrop-in fixed inset-0 z-50 grid place-items-center bg-black/50 p-4 backdrop-blur-[2px]" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div ref={ref} tabIndex={-1} role="dialog" aria-modal="true" aria-label={title} className={`card pop-center flex max-h-[90vh] w-full flex-col bg-card-solid outline-none ${wide ? 'max-w-2xl' : 'max-w-md'}`}>
        <div className="flex items-center justify-between border-b border-line px-4 py-3">
          <h2 className="text-sm font-semibold">{title}</h2>
          <button className="text-muted hover:text-fg" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto p-4">{children}</div>
        {footer && <div className="flex justify-end gap-2 border-t border-line px-4 py-3">{footer}</div>}
      </div>
    </div>
  );
}

export function ConfirmDialog({ open, title, message, confirmLabel = 'Confirm', danger, onConfirm, onCancel, children }: {
  open: boolean; title: string; message: ReactNode; confirmLabel?: string; danger?: boolean; onConfirm: () => void; onCancel: () => void; children?: ReactNode;
}) {
  return (
    <Modal
      open={open}
      onClose={onCancel}
      title={title}
      footer={
        <>
          <button className="btn" onClick={onCancel}>Cancel</button>
          <button className={`btn ${danger ? 'btn-danger' : 'btn-primary'}`} onClick={onConfirm}>{confirmLabel}</button>
        </>
      }
    >
      <div className="space-y-3 text-[13px]">
        <div>{message}</div>
        {children}
      </div>
    </Modal>
  );
}

/** Analyze / Cancel / Reset row used by every tool. */
export function ActionBar({ onRun, runLabel = 'Analyze', running, disabled, onCancel, onReset, children }: {
  onRun: () => void; runLabel?: string; running: boolean; disabled?: boolean; onCancel: () => void; onReset: () => void; children?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <button className="btn btn-primary" onClick={onRun} disabled={running || disabled}>
        {running ? <Loader2 size={14} className="animate-spin" /> : <Play size={14} />}
        {running ? 'Working…' : runLabel}
      </button>
      {running && (
        <button className="btn" onClick={onCancel}>
          <Square size={13} /> Cancel
        </button>
      )}
      <button className="btn btn-ghost" onClick={onReset} disabled={running}>
        <RotateCcw size={13} /> Reset
      </button>
      {children}
    </div>
  );
}

export function Panel({ title, actions, children, pad = true }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; pad?: boolean }) {
  return (
    <section className="card settle overflow-hidden">
      {(title || actions) && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-4 py-2.5">
          <h3 className="text-[13px] font-semibold">{title}</h3>
          <div className="flex flex-wrap items-center gap-1.5">{actions}</div>
        </div>
      )}
      <div className={pad ? 'p-4' : ''}>{children}</div>
    </section>
  );
}

export function Stat({ label, value, sub, tone }: { label: string; value: ReactNode; sub?: ReactNode; tone?: Tone }) {
  return (
    <div className="card-pad settle">
      <div className="text-xs font-medium text-muted">{label}</div>
      <div className={`mt-1 text-2xl font-semibold tabular-nums ${tone === 'warn' ? 'text-warn-fg' : tone === 'danger' ? 'text-danger' : tone === 'ok' ? 'text-ok' : ''}`}><CountUp value={value} /></div>
      {sub && <div className="mt-0.5 text-xs text-muted">{sub}</div>}
    </div>
  );
}

export function KV({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(110px,max-content)_1fr] gap-x-4 gap-y-1.5 text-[13px]">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-muted">{k}</dt>
          <dd className="min-w-0 break-words">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Mono({ children, className = '' }: { children: ReactNode; className?: string }) {
  return <span className={`mono break-all ${className}`}>{children}</span>;
}
