import { useMemo, useState } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import { ChevronRight, PanelLeftClose, PanelLeftOpen, Search, X } from 'lucide-react';
import { setPrefs, usePrefs } from '../../lib/prefs';
import { CATEGORIES } from '../../registry/categories';
import { tokenize } from '../../registry/search';
import { TOOLS, isWorking, toolRoute, toolsInCategory } from '../../registry/tools';
import type { CategoryDef, ToolDef } from '../../registry/types';
import { iconFor } from '../icons';

const ORDER = (t: ToolDef) => (t.kind === 'page' ? 0 : isWorking(t) ? 1 : 2);

function matchesFilter(t: ToolDef, tokens: string[]): boolean {
  if (!tokens.length) return true;
  const hay = `${t.name} ${t.aliases?.join(' ') ?? ''} ${t.keywords.join(' ')}`.toLowerCase();
  return tokens.every((k) => hay.includes(k));
}

export function Sidebar({ mobileOpen, onCloseMobile }: { mobileOpen: boolean; onCloseMobile: () => void }) {
  const prefs = usePrefs();
  const [filter, setFilter] = useState('');
  const loc = useLocation();
  const tokens = tokenize(filter);
  const collapsed = prefs.sidebarCollapsed && !mobileOpen;

  const groups = useMemo(
    () =>
      CATEGORIES.map((c) => {
        const all = toolsInCategory(c.id).slice().sort((a, b) => ORDER(a) - ORDER(b) || a.name.localeCompare(b.name));
        return { c, all, shown: all.filter((t) => matchesFilter(t, tokens)) };
      }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [filter],
  );

  const toggle = (id: string) =>
    setPrefs({ expandedCategories: prefs.expandedCategories.includes(id) ? prefs.expandedCategories.filter((x) => x !== id) : [...prefs.expandedCategories, id] });

  const expandFromCollapsed = (id: string) => {
    setPrefs({ sidebarCollapsed: false, expandedCategories: [...new Set([...prefs.expandedCategories, id])] });
  };

  const total = TOOLS.filter((t) => t.kind === 'tool').length;
  const working = TOOLS.filter((t) => t.kind === 'tool' && isWorking(t)).length;

  return (
    <>
       {mobileOpen && <div className="backdrop-in fixed inset-0 z-30 bg-black/50 lg:hidden" onClick={onCloseMobile} aria-hidden />}
      <aside
        aria-label="Primary navigation"
        className={`glass fixed inset-y-0 left-0 z-40 flex flex-col border-r border-line transition-[transform,width] duration-200 lg:static lg:translate-x-0 ${mobileOpen ? 'translate-x-0' : '-translate-x-full'} ${collapsed ? 'w-[60px]' : 'w-[272px]'}`}
      >
        <div className={`flex h-14 shrink-0 items-center gap-2 border-b border-line ${collapsed ? 'justify-center px-2' : 'px-4'}`}>
          <BrandMark />
          {!collapsed && (
            <div className="min-w-0 flex-1 leading-tight">
              <div className="truncate text-[13px] font-semibold">DFIR &amp; SOC Platform</div>
              <div className="text-[11px] text-muted">{working} of {total} tools working</div>
            </div>
          )}
          {mobileOpen && <button className="btn btn-ghost btn-sm lg:hidden" onClick={onCloseMobile} aria-label="Close navigation"><X size={16} /></button>}
        </div>

        {!collapsed && (
          <div className="relative px-3 pt-3">
            <Search size={14} className="pointer-events-none absolute top-1/2 left-5.5 mt-1.5 -translate-y-1/2 text-muted" aria-hidden />
            <input className="input pl-8" placeholder="Filter tools…" aria-label="Filter sidebar tools" value={filter} onChange={(e) => setFilter(e.target.value)} />
          </div>
        )}

        <nav className="min-h-0 flex-1 overflow-y-auto px-2 py-3">
          {groups.map(({ c, all, shown }) => {
            if (tokens.length && !shown.length) return null;
            const Icon = iconFor(c.icon);
            const hasActive = shown.some((t) => toolRoute(t) === loc.pathname || (t.kind === 'tool' && loc.pathname === `/tool/${t.id}`));
            const open = tokens.length > 0 || prefs.expandedCategories.includes(c.id);
            const workingCount = all.filter(isWorking).length;
            return (
              <CategoryBlock key={c.id} c={c} Icon={Icon} collapsed={collapsed} open={open && !collapsed} hasActive={hasActive} count={`${workingCount}/${all.length}`} onToggle={() => (collapsed ? expandFromCollapsed(c.id) : toggle(c.id))}>
                {shown.map((t) => <ToolLink key={t.id} t={t} onNavigate={onCloseMobile} />)}
              </CategoryBlock>
            );
          })}
          {tokens.length > 0 && groups.every((g) => !g.shown.length) && <p className="px-3 py-4 text-[13px] text-muted">No tools match “{filter}”.</p>}
        </nav>

        <div className="hidden shrink-0 border-t border-line p-2 lg:block">
          <button className={`btn btn-ghost w-full ${collapsed ? 'px-0' : 'justify-start'}`} onClick={() => setPrefs({ sidebarCollapsed: !prefs.sidebarCollapsed })} aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'} title="Toggle sidebar (Ctrl+B)">
            {collapsed ? <PanelLeftOpen size={16} /> : <><PanelLeftClose size={16} /> Collapse</>}
          </button>
        </div>
      </aside>
    </>
  );
}

/** The favicon's lens: its ring draws once when the app opens. */
function BrandMark() {
  return (
    <svg viewBox="0 0 64 64" className="size-8 shrink-0" aria-hidden>
      <rect width="64" height="64" rx="14" fill="var(--accent)" />
      <circle className="lens-ring" cx="28" cy="28" r="14" fill="none" stroke="var(--accent-fg)" strokeWidth="4.5" strokeLinecap="round" />
      <line x1="39" y1="39" x2="51" y2="51" stroke="var(--accent-fg)" strokeWidth="5" strokeLinecap="round" />
      <circle cx="28" cy="28" r="3.2" fill="#FACC15" />
    </svg>
  );
}

function CategoryBlock({ c, Icon, collapsed, open, hasActive, count, onToggle, children }: {
  c: CategoryDef; Icon: ReturnType<typeof iconFor>; collapsed: boolean; open: boolean; hasActive: boolean; count: string; onToggle: () => void; children: React.ReactNode;
}) {
  return (
    <div className="mb-0.5">
      <button
        onClick={onToggle}
        aria-expanded={open}
        title={collapsed ? c.name : c.blurb}
        className={`flex w-full items-center gap-2.5 rounded-lg px-2.5 py-1.5 text-left text-[13px] font-medium transition-colors hover:bg-card-hover ${hasActive ? 'text-accent' : ''} ${collapsed ? 'justify-center' : ''}`}
      >
        <Icon size={16} className="shrink-0" aria-hidden />
        {!collapsed && (
          <>
            <span className="min-w-0 flex-1 truncate">{c.name}</span>
            <span className="text-[11px] font-normal text-muted tabular-nums" title="working / total">{count}</span>
            <ChevronRight size={14} className={`text-muted transition-transform duration-200 ${open ? 'rotate-90' : ''}`} />
          </>
        )}
      </button>
      <div className="reveal-rows" data-open={open} aria-hidden={!open}>
        <div>
          <div className="mt-0.5 mb-1.5 ml-4 border-l border-line pl-1.5" {...(open ? {} : { inert: true })}>{children}</div>
        </div>
      </div>
    </div>
  );
}

function ToolLink({ t, onNavigate }: { t: ToolDef; onNavigate: () => void }) {
  const to = toolRoute(t);
  const Icon = iconFor(t.icon, undefined);
  return (
    <NavLink
      to={to}
      end={t.kind === 'page'}
      onClick={onNavigate}
      className={({ isActive }) =>
        `relative flex items-center gap-2 rounded-md py-1 pr-2 pl-2.5 text-[12.5px] transition-[background-color,color,padding] duration-150 hover:bg-card-hover hover:pl-3 ${isActive ? 'bg-accent-soft font-medium text-accent' : isWorking(t) ? 'text-fg' : 'text-muted'}`
      }
    >
      {({ isActive }) => (
        <>
          {isActive && <span className="absolute top-1 bottom-1 -left-[7px] w-0.5 rounded-full bg-accent" aria-hidden />}
          {t.kind === 'page' && <Icon size={13} className="shrink-0" aria-hidden />}
          <span className="min-w-0 flex-1 truncate">{t.name}</span>
          {t.status === 'planned' && <span className="rounded border border-line px-1 text-[9.5px] leading-4 text-muted uppercase">soon</span>}
          {t.status === 'partial' && <span className="rounded border border-warn/40 px-1 text-[9.5px] leading-4 text-warn-fg uppercase">partial</span>}
        </>
      )}
    </NavLink>
  );
}
