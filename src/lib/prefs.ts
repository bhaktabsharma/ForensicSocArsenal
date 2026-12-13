import { useSyncExternalStore } from 'react';

/** User preferences persisted in localStorage (UI conveniences only; investigation data lives in IndexedDB). */
export interface Prefs {
  theme: 'dark' | 'light';
  sidebarCollapsed: boolean;
  expandedCategories: string[];
  currentCaseId: string | null;
  /** Largest file the upload component accepts, in MiB. */
  maxFileSizeMB: number;
  /** Hash files with SHA-256 as soon as they are added. */
  autoHash: boolean;
  analyst: string;
  searchHistory: string[];
}

const KEY = 'dfir.prefs.v1';

function systemTheme(): 'dark' | 'light' {
  try {
    return window.matchMedia?.('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  } catch {
    return 'dark';
  }
}

export const DEFAULT_PREFS: Prefs = {
  theme: 'dark',
  sidebarCollapsed: false,
  expandedCategories: ['file-hash'],
  currentCaseId: null,
  maxFileSizeMB: 1024,
  autoHash: true,
  analyst: '',
  searchHistory: [],
};

function load(): Prefs {
  const base = { ...DEFAULT_PREFS, theme: typeof window === 'undefined' ? 'dark' : systemTheme() };
  try {
    const raw = localStorage.getItem(KEY);
    if (!raw) return base;
    const parsed = JSON.parse(raw) as Partial<Prefs>;
    return { ...base, ...parsed, theme: parsed.theme === 'light' || parsed.theme === 'dark' ? parsed.theme : base.theme };
  } catch {
    return base;
  }
}

let state: Prefs = load();
const listeners = new Set<() => void>();

let themeTimer: ReturnType<typeof setTimeout> | undefined;

function applyTheme(theme: Prefs['theme'], animate = false) {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  if (animate && root.getAttribute('data-theme') !== theme) {
    // A short colour cross-fade; the class is removed again so ordinary hover transitions are not slowed down.
    root.classList.add('theme-switching');
    clearTimeout(themeTimer);
    themeTimer = setTimeout(() => root.classList.remove('theme-switching'), 320);
  }
  root.setAttribute('data-theme', theme);
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', theme === 'dark' ? '#0B1120' : '#F5F8FC');
}

export function getPrefs(): Prefs {
  return state;
}

export function setPrefs(patch: Partial<Prefs>): void {
  state = { ...state, ...patch };
  try {
    localStorage.setItem(KEY, JSON.stringify(state));
  } catch {
    // Storage can be blocked (private mode); preferences then last for the session only.
  }
  if (patch.theme) applyTheme(state.theme, true);
  listeners.forEach((l) => l());
}

export function initTheme(): void {
  applyTheme(state.theme);
}

export function usePrefs(): Prefs {
  return useSyncExternalStore(
    (cb) => {
      listeners.add(cb);
      return () => listeners.delete(cb);
    },
    () => state,
  );
}

export function pushSearchHistory(q: string): void {
  const t = q.trim();
  if (t.length < 2) return;
  setPrefs({ searchHistory: [t, ...state.searchHistory.filter((x) => x !== t)].slice(0, 8) });
}
