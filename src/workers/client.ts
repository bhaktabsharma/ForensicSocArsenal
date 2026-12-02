import { abortError } from '../engine/bytes';
import type { TaskMap } from './tasks';

export interface RunOptions {
  signal?: AbortSignal;
  onProgress?: (done: number, total: number) => void;
}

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
  if (typeof Worker === 'undefined') return runOnMainThread(task, args, opts);

  return new Promise((resolve, reject) => {
    let worker: Worker;
    try {
      worker = new Worker(new URL('./engine.worker.ts', import.meta.url), { type: 'module' });
    } catch {
      runOnMainThread(task, args, opts).then(resolve, reject);
      return;
    }
    let started = false;
    const cleanup = () => {
      opts.signal?.removeEventListener('abort', onAbort);
      worker.terminate();
    };
    const onAbort = () => {
      cleanup();
      reject(abortError());
    };
    opts.signal?.addEventListener('abort', onAbort, { once: true });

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
      if (!started) runOnMainThread(task, args, opts).then(resolve, reject);
      else reject(new Error(ev.message || 'The analysis worker crashed.'));
    };
    worker.postMessage({ task, args });
  });
}
