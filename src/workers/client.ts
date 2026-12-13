import { abortError } from '../engine/bytes';
import type { TaskMap } from './tasks';

export interface RunOptions {
  signal?: AbortSignal;
  onProgress?: (done: number, total: number) => void;
  /** Terminate the worker and reject with a `TimeoutError` after this many milliseconds. Needs a real worker. */
  timeoutMs?: number;
  /**
   * Never fall back to the main thread: reject instead when no worker can be started. For tasks that can run
   * forever (user-supplied regular expressions), where only terminating a worker can stop them.
   */
  requireWorker?: boolean;
}

export function timeoutError(ms: number): Error {
  const e = new Error(`Stopped after ${ms.toLocaleString()} ms. The work was still running, so it was ended.`);
  e.name = 'TimeoutError';
  return e;
}

const noWorker = () => new Error('This browser cannot start a background worker, and this task is only run in one so it can be stopped safely.');

type Msg =
  | { type: 'progress'; done: number; total: number }
  | { type: 'result'; value: unknown }
  | { type: 'error'; message: string };

async function runOnMainThread<K extends keyof TaskMap>(task: K, args: TaskMap[K]['args'], opts: RunOptions): Promise<TaskMap[K]['result']> {
  const { TASKS } = await import('./tasks');
  return (TASKS[task] as (a: TaskMap[K]['args'], c: RunOptions) => Promise<TaskMap[K]['result']>)(args, opts);
}

/**
 * Runs a heavy engine task in a dedicated Web Worker so the UI stays responsive, with progress and
 * cancellation. If workers are unavailable (tests, very old browsers) or fail to start, the same
 * code runs on the main thread instead.
 */
export function runTask<K extends keyof TaskMap>(task: K, args: TaskMap[K]['args'], opts: RunOptions = {}): Promise<TaskMap[K]['result']> {
  if (opts.signal?.aborted) return Promise.reject(abortError());
  if (typeof Worker === 'undefined') return opts.requireWorker ? Promise.reject(noWorker()) : runOnMainThread(task, args, opts);

  return new Promise((resolve, reject) => {
    let worker: Worker;
    try {
      worker = new Worker(new URL('./engine.worker.ts', import.meta.url), { type: 'module' });
    } catch {
      if (opts.requireWorker) reject(noWorker());
      else runOnMainThread(task, args, opts).then(resolve, reject);
      return;
    }
    let started = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const cleanup = () => {
      if (timer !== undefined) clearTimeout(timer);
      opts.signal?.removeEventListener('abort', onAbort);
      worker.terminate();
    };
    const onAbort = () => {
      cleanup();
      reject(abortError());
    };
    opts.signal?.addEventListener('abort', onAbort, { once: true });
    if (opts.timeoutMs !== undefined) {
      timer = setTimeout(() => {
        cleanup();
        reject(timeoutError(opts.timeoutMs as number));
      }, opts.timeoutMs);
    }

    worker.onmessage = (e: MessageEvent<Msg>) => {
      started = true;
      const m = e.data;
      if (m.type === 'progress') opts.onProgress?.(m.done, m.total);
      else if (m.type === 'result') {
        cleanup();
        resolve(m.value as TaskMap[K]['result']);
      } else {
        cleanup();
        reject(new Error(m.message));
      }
    };
    worker.onerror = (ev) => {
      ev.preventDefault();
      cleanup();
      // A worker that never produced a message failed to load (blocked, unsupported): fall back.
      if (!started && !opts.requireWorker) runOnMainThread(task, args, opts).then(resolve, reject);
      else if (!started) reject(noWorker());
      else reject(new Error(ev.message || 'The analysis worker crashed.'));
    };
    worker.postMessage({ task, args });
  });
}
