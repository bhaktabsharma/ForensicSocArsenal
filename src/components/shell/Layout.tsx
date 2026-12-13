import { Suspense, useEffect, useState } from 'react';
import { Outlet, useLocation } from 'react-router-dom';
import { Loader2 } from 'lucide-react';
import { setPrefs, getPrefs } from '../../lib/prefs';
import { ErrorBoundary } from '../ErrorBoundary';
import { CommandPalette } from './CommandPalette';
import { Sidebar } from './Sidebar';
import { Topbar } from './Topbar';

function isTyping(e: KeyboardEvent): boolean {
  const t = e.target as HTMLElement | null;
  return !!t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable);
}

export function Layout() {
  const [palette, setPalette] = useState(false);
  const [mobileNav, setMobileNav] = useState(false);
  const loc = useLocation();

  useEffect(() => setMobileNav(false), [loc.pathname]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') (e.preventDefault(), setPalette((p) => !p));
      else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'b') (e.preventDefault(), setPrefs({ sidebarCollapsed: !getPrefs().sidebarCollapsed }));
      else if (e.key === '/' && !isTyping(e) && !e.ctrlKey && !e.metaKey) (e.preventDefault(), setPalette(true));
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  return (
    <div className="flex h-full">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:z-50 focus:m-2 focus:rounded focus:bg-accent focus:px-3 focus:py-1.5 focus:text-accent-fg">Skip to content</a>
      <Sidebar mobileOpen={mobileNav} onCloseMobile={() => setMobileNav(false)} />
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar onMenu={() => setMobileNav(true)} onSearch={() => setPalette(true)} />
        <main id="main" className="min-h-0 flex-1 overflow-y-auto">
          <ErrorBoundary resetKey={loc.pathname}>
            <Suspense fallback={<><div className="route-bar" role="progressbar" aria-label="Loading" /><div className="grid place-items-center p-16 text-muted"><Loader2 className="animate-spin" /></div></>}>
              {/* Keyed by route so each page fades in once; opacity only, so layout never jumps. */}
              <div key={loc.pathname} className="route-in">
                <Outlet />
              </div>
            </Suspense>
          </ErrorBoundary>
        </main>
      </div>
      <CommandPalette open={palette} onClose={() => setPalette(false)} />
    </div>
  );
}
