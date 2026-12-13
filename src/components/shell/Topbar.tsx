import { Link, useNavigate } from 'react-router-dom';
import { useLiveQuery } from 'dexie-react-hooks';
import { Bell, Briefcase, Check, ChevronDown, CircleHelp, Menu, Moon, Rocket, Search, Settings, Sun, X } from 'lucide-react';
import { db } from '../../db/db';
import { useFavoriteTools, useRecentTools } from '../../hooks/useToolData';
import { formatRelative } from '../../lib/format';
import { clearNotices, markAllRead, useNotices } from '../../lib/notify';
import { setPrefs, usePrefs } from '../../lib/prefs';
import { toolRoute } from '../../registry/tools';
import { CATEGORY_BY_ID } from '../../registry/categories';
import { SeverityBadge } from '../ui';
import { Popover } from './Popover';

function CaseSelector() {
  const prefs = usePrefs();
  const navigate = useNavigate();
  const cases = useLiveQuery(() => db.cases.orderBy('updatedAt').reverse().toArray(), [], []);
  const current = cases.find((c) => c.id === prefs.currentCaseId);
  return (
    <Popover
      label="Current case"
      width="w-80"
      trigger={({ toggle, open }) => (
        <button className="btn max-w-[220px]" onClick={toggle} aria-expanded={open} aria-haspopup="dialog" title="Current case: evidence and IOCs you add are filed here">
          <Briefcase size={14} className="shrink-0 text-accent" />
          <span className="truncate">{current ? `${current.id} · ${current.title}` : 'No case selected'}</span>
          <ChevronDown size={13} className="shrink-0 text-muted" />
        </button>
      )}
    >
      {(close) => (
        <div className="p-1.5">
          <button className="flex w-full items-center gap-2 rounded-md px-2.5 py-2 text-left text-[13px] hover:bg-card-hover" onClick={() => (setPrefs({ currentCaseId: null }), close())}>
            <span className="flex-1">No case (unassigned)</span>
            {!current && <Check size={14} className="text-accent" />}
          </button>
          {cases.map((c) => (
            <button key={c.id} className="flex w-full items-center gap-2 rounded-md px-2.5 py-2 text-left text-[13px] hover:bg-card-hover" onClick={() => (setPrefs({ currentCaseId: c.id }), close())}>
              <div className="min-w-0 flex-1">
                <div className="truncate font-medium">{c.title}</div>
                <div className="text-xs text-muted">{c.id} · {c.status}</div>
              </div>
              <SeverityBadge severity={c.severity} />
              {c.id === current?.id && <Check size={14} className="text-accent" />}
            </button>
          ))}
          {cases.length === 0 && <p className="px-2.5 py-2 text-[13px] text-muted">No cases yet.</p>}
          <div className="mt-1 flex gap-1 border-t border-line pt-1.5">
            <button className="btn btn-sm flex-1" onClick={() => (navigate('/cases?new=1'), close())}>New case</button>
            <button className="btn btn-sm flex-1" onClick={() => (navigate('/cases'), close())}>Manage cases</button>
          </div>
        </div>
      )}
    </Popover>
  );
}

function QuickLauncher() {
  const favs = useFavoriteTools();
  const recents = useRecentTools(8);
  const navigate = useNavigate();
  const Row = ({ t, close }: { t: (typeof favs)[number]; close: () => void }) => (
    <button className="flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-[13px] hover:bg-card-hover" onClick={() => (navigate(toolRoute(t)), close())}>
      <span className="min-w-0 flex-1 truncate">{t.name}</span>
      <span className="text-[11px] text-muted">{CATEGORY_BY_ID[t.category].name.split(' ')[0]}</span>
    </button>
  );
  return (
    <Popover
      label="Quick tool launcher"
      trigger={({ toggle, open }) => (
        <button className="btn btn-ghost hidden sm:inline-flex" onClick={toggle} aria-expanded={open} aria-label="Quick tool launcher" title="Quick launcher: favorites and recent tools">
          <Rocket size={15} />
        </button>
      )}
    >
      {(close) => (
        <div className="p-1.5">
          <div className="px-2.5 pt-1 pb-1 text-[10.5px] font-semibold tracking-wide text-muted uppercase">Favorites</div>
          {favs.length ? favs.map((t) => <Row key={t.id} t={t} close={close} />) : <p className="px-2.5 pb-1 text-[13px] text-muted">Star a tool on its page to pin it here.</p>}
          <div className="px-2.5 pt-2 pb-1 text-[10.5px] font-semibold tracking-wide text-muted uppercase">Recent</div>
          {recents.length ? recents.map((t) => <Row key={t.id} t={t} close={close} />) : <p className="px-2.5 pb-1 text-[13px] text-muted">Tools you open will appear here.</p>}
        </div>
      )}
    </Popover>
  );
}

function Notifications() {
  const notices = useNotices();
  const unread = notices.filter((n) => !n.read).length;
  const TONE = { info: 'bg-accent', warn: 'bg-warn', error: 'bg-danger', success: 'bg-ok' } as const;
  return (
    <Popover
      label="Notifications"
      trigger={({ toggle, open }) => (
        <button className="btn btn-ghost relative" onClick={() => (toggle(), open && markAllRead())} aria-label={`Notifications${unread ? `, ${unread} unread` : ''}`} aria-expanded={open}>
          <Bell size={15} />
          {unread > 0 && <span className="pulse-dot absolute top-1 right-1.5 size-2 rounded-full bg-warn text-warn" aria-hidden />}
        </button>
      )}
    >
      {(close) => (
        <div>
          <div className="flex items-center justify-between border-b border-line px-3 py-2">
            <span className="text-[13px] font-semibold">Notifications</span>
            <div className="flex gap-1">
              <button className="btn btn-sm btn-ghost" onClick={markAllRead}>Mark read</button>
              <button className="btn btn-sm btn-ghost" onClick={clearNotices}>Clear</button>
              <button className="btn btn-sm btn-ghost" onClick={close} aria-label="Close"><X size={13} /></button>
            </div>
          </div>
          {notices.length === 0 && <p className="px-3 py-6 text-center text-[13px] text-muted">Nothing to report.</p>}
          <ul>
            {notices.map((n) => (
              <li key={n.id} className="flex gap-2.5 border-b border-line/60 px-3 py-2.5 last:border-0">
                <span className={`mt-1.5 size-2 shrink-0 rounded-full ${TONE[n.level]}`} aria-hidden />
                <div className="min-w-0 text-[13px]">
                  <div className="font-medium">{n.title}</div>
                  {n.detail && <div className="break-words text-muted">{n.detail}</div>}
                  <div className="mt-0.5 text-[11px] text-muted">{formatRelative(n.at)}</div>
                </div>
              </li>
            ))}
          </ul>
        </div>
      )}
    </Popover>
  );
}

export function Topbar({ onMenu, onSearch }: { onMenu: () => void; onSearch: () => void }) {
  const prefs = usePrefs();
  return (
    <header className="glass sticky top-0 z-20 flex h-14 shrink-0 items-center gap-2 border-b border-line px-3 sm:px-4 no-print">
      <button className="btn btn-ghost lg:hidden" onClick={onMenu} aria-label="Open navigation"><Menu size={18} /></button>
      <button onClick={onSearch} className="flex h-9 min-w-0 flex-1 items-center gap-2 rounded-lg border border-line bg-bg2/70 px-3 text-left text-[13px] text-muted transition-[border-color,box-shadow] duration-200 hover:border-accent/50 hover:shadow-[0_0_0_3px_var(--accent-soft)] sm:max-w-md" aria-label="Search tools (Ctrl+K)">
        <Search size={15} aria-hidden />
        <span className="flex-1 truncate">Search tools…</span>
        <kbd className="hidden rounded border border-line px-1.5 py-0.5 text-[10px] sm:inline">Ctrl K</kbd>
      </button>
      <div className="flex-1" />
      <QuickLauncher />
      <CaseSelector />
      <Notifications />
      <button className="btn btn-ghost" onClick={() => setPrefs({ theme: prefs.theme === 'dark' ? 'light' : 'dark' })} aria-label={`Switch to ${prefs.theme === 'dark' ? 'light' : 'dark'} theme`} title="Toggle theme">
        <span key={prefs.theme} className="swap-in grid">{prefs.theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}</span>
      </button>
      <Link to="/docs" className="btn btn-ghost hidden sm:inline-flex" aria-label="Help and documentation" title="Help"><CircleHelp size={15} /></Link>
      <Link to="/settings" className="btn btn-ghost hidden sm:inline-flex" aria-label="Settings" title="Settings"><Settings size={15} /></Link>
    </header>
  );
}
