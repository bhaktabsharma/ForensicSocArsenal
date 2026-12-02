import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { logAudit } from '../db/repo';
import { errorMessage } from '../lib/format';
import { getPrefs } from '../lib/prefs';

/** Provided by the tool page so runs are attributed to the tool in the audit log. */
export const ToolContext = createContext<{ toolId: string; toolName: string } | null>(null);

export interface RunCtx {
  signal: AbortSignal;
  progress: (done: number, total: number) => void;
}

export interface AnalysisState<T> {
  status: 'idle' | 'running' | 'done' | 'error' | 'cancelled';
  /** 0–1, or null when the total is unknown. */
  progress: number | null;
  result: T | null;
  error: string | null;
  durationMs: number | null;
}

const IDLE: AnalysisState<never> = { status: 'idle', progress: null, result: null, error: null, durationMs: null };

/**
 * Standard run/cancel/reset lifecycle for every tool: progress, cancellation via AbortSignal,
 * centralised error capture and an audit-log entry for each completed run.
 */
export function useAnalysis<T>() {
  const [state, setState] = useState<AnalysisState<T>>(IDLE);
  const ctrl = useRef<AbortController | null>(null);
  const tool = useContext(ToolContext);

  useEffect(() => () => ctrl.current?.abort(), []);

  const run = useCallback(
    async (fn: (ctx: RunCtx) => Promise<T>, meta: { input?: string } = {}) => {
      ctrl.current?.abort();
      const c = new AbortController();
      ctrl.current = c;
      const t0 = performance.now();
      setState({ status: 'running', progress: 0, result: null, error: null, durationMs: null });
      let last = 0;
      try {
        const result = await fn({
          signal: c.signal,
          progress: (done, total) => {
            const now = performance.now();
            // Throttle UI updates so progress reporting never becomes the bottleneck.
            if (now - last < 80 && done < total) return;
            last = now;
            if (!c.signal.aborted) setState((s) => (s.status === 'running' ? { ...s, progress: total > 0 ? done / total : null } : s));
          },
        });
        if (c.signal.aborted) throw Object.assign(new Error('cancelled'), { name: 'AbortError' });
        setState({ status: 'done', progress: 1, result, error: null, durationMs: performance.now() - t0 });
        if (tool) void logAudit('tool.run', 'tool', tool.toolId, `${tool.toolName}${meta.input ? ` — ${meta.input}` : ''}`, getPrefs().currentCaseId);
        return result;
      } catch (e) {
        if (e instanceof Error && e.name === 'AbortError') setState({ ...IDLE, status: 'cancelled' });
        else setState({ status: 'error', progress: null, result: null, error: errorMessage(e), durationMs: performance.now() - t0 });
        return undefined;
      }
    },
    [tool],
  );

  const cancel = useCallback(() => ctrl.current?.abort(), []);
  const reset = useCallback(() => {
    ctrl.current?.abort();
    setState(IDLE);
  }, []);

  return { ...state, running: state.status === 'running', run, cancel, reset };
}
