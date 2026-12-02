import { useSyncExternalStore } from 'react';

export interface Notice {
  id: number;
  level: 'info' | 'warn' | 'error' | 'success';
  title: string;
  detail?: string;
  at: number;
  read: boolean;
}

let items: Notice[] = [];
let seq = 0;
const listeners = new Set<() => void>();
const emit = () => listeners.forEach((l) => l());

export function notify(level: Notice['level'], title: string, detail?: string): void {
  items = [{ id: ++seq, level, title, detail, at: Date.now(), read: false }, ...items].slice(0, 30);
  emit();
}

export function markAllRead(): void {
  items = items.map((n) => ({ ...n, read: true }));
  emit();
}

export function clearNotices(): void {
  items = [];
  emit();
}

export function useNotices(): Notice[] {
  return useSyncExternalStore(
    (cb) => {
      listeners.add(cb);
      return () => listeners.delete(cb);
    },
    () => items,
  );
}
