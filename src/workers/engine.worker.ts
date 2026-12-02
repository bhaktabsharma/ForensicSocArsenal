/// <reference lib="webworker" />
import { TASKS, type TaskMap } from './tasks';

interface Request {
  task: keyof TaskMap;
  args: never;
}

// One task per worker: the client terminates the worker on completion or cancellation, which is
// the only reliable way to stop CPU-bound work in the middle of a loop.
self.onmessage = async (e: MessageEvent<Request>) => {
  const { task, args } = e.data;
  try {
    const handler = TASKS[task] as (a: never, ctx: { onProgress: (d: number, t: number) => void }) => Promise<unknown>;
    if (!handler) throw new Error(`Unknown task "${String(task)}".`);
    const value = await handler(args, { onProgress: (done, total) => self.postMessage({ type: 'progress', done, total }) });
    self.postMessage({ type: 'result', value });
  } catch (err) {
    self.postMessage({ type: 'error', message: err instanceof Error ? err.message : String(err) });
  }
};
