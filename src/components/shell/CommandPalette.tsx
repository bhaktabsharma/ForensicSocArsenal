import { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { CornerDownLeft, History, Moon, PanelLeft, Search, Star, Sun, Clock, FolderPlus } from 'lucide-react';
import { useFavoriteTools, useRecentTools } from '../../hooks/useToolData';
import { pushSearchHistory, setPrefs, usePrefs } from '../../lib/prefs';
import { CATEGORY_BY_ID } from '../../registry/categories';
import { highlight, searchTools, suggestFor } from '../../registry/search';
import { TOOLS, isWorking, toolRoute } from '../../registry/tools';
import type { ToolDef } from '../../registry/types';
import { StatusBadge } from '../ui';

type Item =
  | { kind: 'tool'; tool: ToolDef; group: string }
  | { kind: 'command'; id: string; label: string; icon: typeof Sun; run: () => void; group: string };

function Highlight({ text, q }: { text: string; q: string }) {
  return (
    <>
      {highlight(text, q).map(([s, m], i) => (m ? <mark key={i} className="rounded-sm bg-warn-soft text-inherit underline decoration-warn decoration-2 underline-offset-2">{s}</mark> : <span key={i}>{s}</span>))}
    </>
  );
}

export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [q, setQ] = useState('');
  const [active, setActive] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const navigate = useNavigate();
  const prefs = usePrefs();
  const favorites = useFavoriteTools();
  const recents = useRecentTools(6);

  useEffect(() => {
    if (open) {
      setQ('');
      setActive(0);
      setTimeout(() => input.current?.focus(), 0);
    }
  }, [open]);

  const commands: Item[] = useMemo(
    () => [
      { kind: 'command', id: 'theme', label: `Switch to ${prefs.theme === 'dark' ? 'light' : 'dark'} theme`, icon: prefs.theme === 'dark' ? Sun : Moon, run: () => setPrefs({ theme: prefs.theme === 'dark' ? 'light' : 'dark' }), group: 'Actions' },
      { kind: 'command', id: 'sidebar', label: 'Toggle sidebar', icon: PanelLeft, run: () => setPrefs({ sidebarCollapsed: !prefs.sidebarCollapsed }), group: 'Actions' },
      { kind: 'command', id: 'new-case', label: 'Create a new case', icon: FolderPlus, run: () => navigate('/cases?new=1'), group: 'Actions' },
    ],
    [prefs.theme, prefs.sidebarCollapsed, navigate],
  );

  const items: Item[] = useMemo(() => {
    if (q.trim()) {
      const hits = searchTools(q, TOOLS, 30).map<Item>((h) => ({ kind: 'tool', tool: h.tool, group: 'Results' }));
      const cmd = commands.filter((c) => c.kind === 'command' && c.label.toLowerCase().includes(q.trim().toLowerCase()));
      return [...hits, ...cmd];
    }
    const seen = new Set<string>();
    const out: Item[] = [];
    const add = (tools: ToolDef[], group: string) => tools.forEach((t) => !seen.has(`${group}${t.id}`) && (seen.add(`${group}${t.id}`), out.push({ kind: 'tool', tool: t, group })));
    add(favorites, 'Favorites');
    add(recents, 'Recently used');
    add(TOOLS.filter((t) => t.kind === 'page' && t.category === 'workspace'), 'Workspace');
    return [...out, ...commands];
  }, [q, favorites, recents, commands]);

  useEffect(() => setActive(0), [q]);
  useEffect(() => {
    list.current?.querySelector(`[data-idx="${active}"]`)?.scrollIntoView({ block: 'nearest' });
  }, [active]);

  if (!open) return null;

  const choose = (it: Item) => {
    if (q.trim()) pushSearchHistory(q);
    onClose();
    if (it.kind === 'tool') navigate(toolRoute(it.tool));
    else it.run();
  };

  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === 'ArrowDown') (e.preventDefault(), setActive((a) => Math.min(items.length - 1, a + 1)));
    else if (e.key === 'ArrowUp') (e.preventDefault(), setActive((a) => Math.max(0, a - 1)));
    else if (e.key === 'Enter' && items[active]) (e.preventDefault(), choose(items[active]));
    else if (e.key === 'Escape') onClose();
  };

  let lastGroup = '';
  return (
    <div className="backdrop-in fixed inset-0 z-50 grid place-items-start justify-items-center bg-black/50 p-4 pt-[12vh] backdrop-blur-[2px]" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div role="dialog" aria-modal="true" aria-label="Command palette" className="pop-center glass card w-full max-w-xl overflow-hidden" onKeyDown={onKey}>
        <div className="flex items-center gap-2 border-b border-line px-3">
          <Search size={16} className="text-muted" aria-hidden />
          <input
            ref={input}
            value={q}
            onChange={(e) => setQ(e.target.value)}
            role="combobox"
            aria-expanded="true"
            aria-controls="palette-list"
            aria-activedescendant={items[active] ? `pal-${active}` : undefined}
            placeholder="Search tools by name, keyword or category…"
            className="h-12 flex-1 bg-transparent text-[14px] outline-none placeholder:text-muted"
          />
          <kbd className="rounded border border-line px-1.5 py-0.5 text-[10px] text-muted">Esc</kbd>
        </div>
        <div id="palette-list" role="listbox" ref={list} className="max-h-[52vh] overflow-y-auto p-1.5">
          {items.map((it, idx) => {
            const header = it.group !== lastGroup ? it.group : null;
            lastGroup = it.group;
            return (
              <div key={`${it.group}-${it.kind === 'tool' ? it.tool.id : it.id}`}>
                {header && <div className="px-2.5 pt-2 pb-1 text-[10.5px] font-semibold tracking-wide text-muted uppercase">{header}</div>}
                <div
                  id={`pal-${idx}`}
                  data-idx={idx}
                  role="option"
                  aria-selected={idx === active}
                  onMouseMove={() => setActive(idx)}
                  onClick={() => choose(it)}
                  className={`flex cursor-pointer items-center gap-3 rounded-lg px-2.5 py-2 ${idx === active ? 'bg-accent-soft' : ''}`}
                >
                  {it.kind === 'tool' ? (
                    <>
                      <div className="min-w-0 flex-1">
                        <div className={`truncate text-[13px] font-medium ${isWorking(it.tool) ? '' : 'text-muted'}`}><Highlight text={it.tool.name} q={q} /></div>
                        <div className="truncate text-xs text-muted">{CATEGORY_BY_ID[it.tool.category].name} · <Highlight text={it.tool.description} q={q} /></div>
                      </div>
                      {it.group === 'Favorites' && <Star size={12} className="text-warn-fg" />}
                      {it.group === 'Recently used' && <Clock size={12} className="text-muted" />}
                      {!isWorking(it.tool) && <StatusBadge status={it.tool.status} />}
                    </>
                  ) : (
                    <>
                      <it.icon size={15} className="text-muted" />
                      <span className="flex-1 text-[13px]">{it.label}</span>
                    </>
                  )}
                  {idx === active && <CornerDownLeft size={13} className="text-muted" aria-hidden />}
                </div>
              </div>
            );
          })}
          {q.trim() && !items.some((i) => i.kind === 'tool') && (
            <div className="px-3 py-6 text-center text-[13px]">
              <div className="font-medium">No tools match “{q}”</div>
              <div className="mt-1 text-muted">Try a broader word. Suggestions:</div>
              <div className="mt-2 flex flex-wrap justify-center gap-1.5">
                {suggestFor(q).map((s) => <button key={s} className="btn btn-sm" onClick={() => setQ(s)}>{s}</button>)}
              </div>
            </div>
          )}
          {!q.trim() && prefs.searchHistory.length > 0 && (
            <div className="px-2.5 pt-2 pb-1">
              <div className="pb-1 text-[10.5px] font-semibold tracking-wide text-muted uppercase">Search history</div>
              <div className="flex flex-wrap gap-1.5">
                {prefs.searchHistory.map((h) => <button key={h} className="btn btn-sm" onClick={() => setQ(h)}><History size={11} /> {h}</button>)}
              </div>
            </div>
          )}
        </div>
        <div className="flex items-center justify-between border-t border-line px-3 py-1.5 text-[11px] text-muted">
          <span>↑↓ navigate · ↵ open · Esc close</span>
          <span>{TOOLS.filter((t) => t.kind === 'tool' && isWorking(t)).length} tools working · {TOOLS.filter((t) => t.kind === 'tool' && !isWorking(t)).length} planned</span>
        </div>
      </div>
    </div>
  );
}
