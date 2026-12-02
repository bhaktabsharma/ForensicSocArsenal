import { Suspense, useEffect } from 'react';
import { Link, useParams } from 'react-router-dom';
import { Loader2, Star } from 'lucide-react';
import { ToolContext } from '../hooks/useAnalysis';
import { useIsFavorite } from '../hooks/useToolData';
import { recordToolUse, toggleFavorite } from '../db/repo';
import { CATEGORY_BY_ID } from '../registry/categories';
import { searchTools } from '../registry/search';
import { TOOL_BY_ID, isWorking, toolRoute } from '../registry/tools';
import type { ToolDef } from '../registry/types';
import { COMPONENTS } from '../tools/components';
import { Badge, Notice, Panel, StatusBadge } from '../components/ui';
import { ErrorBoundary } from '../components/ErrorBoundary';

function PlannedView({ tool }: { tool: ToolDef }) {
  const related = searchTools(tool.keywords.slice(0, 2).join(' ')).map((h) => h.tool).filter((t) => t.id !== tool.id && isWorking(t) && t.kind === 'tool').slice(0, 5);
  return (
    <div className="space-y-4">
      <Notice tone={tool.status === 'unsupported' ? 'danger' : 'warn'} title={tool.status === 'unsupported' ? 'Not supported in a browser-only app' : `Planned for phase ${tool.phase}. Not available yet.`}>
        This tool is registered so it can be found and tracked, but it has not been built. The platform does not show simulated results for tools that do not exist.
      </Notice>
      {tool.note && <Panel title="Design note"><p className="text-[13px]">{tool.note}</p></Panel>}
      {related.length > 0 && (
        <Panel title="Related tools you can use today">
          <ul className="grid gap-1.5 sm:grid-cols-2">
            {related.map((t) => (
              <li key={t.id}><Link className="text-accent hover:underline" to={toolRoute(t)}>{t.name}</Link> <span className="text-xs text-muted">— {t.description}</span></li>
            ))}
          </ul>
        </Panel>
      )}
    </div>
  );
}

export default function ToolPage() {
  const { id = '' } = useParams();
  const tool = TOOL_BY_ID[id];
  const fav = useIsFavorite(id);

  useEffect(() => {
    if (tool && isWorking(tool)) void recordToolUse(tool.id);
    document.title = tool ? `${tool.name} · DFIR & SOC Platform` : 'DFIR & SOC Platform';
  }, [tool]);

  if (!tool) {
    return (
      <div className="mx-auto max-w-2xl p-6">
        <Notice tone="warn" title="Tool not found">There is no tool with the id “{id}”. Use search (Ctrl+K) to find what you need.</Notice>
      </div>
    );
  }

  const Comp = tool.component ? COMPONENTS[tool.component] : undefined;
  const cat = CATEGORY_BY_ID[tool.category];

  return (
    <div className="mx-auto max-w-5xl space-y-4 p-4 sm:p-6">
      <header>
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted">
          <span>{cat.name}</span>
          {tool.alsoIn?.map((c) => <span key={c}>· also in {CATEGORY_BY_ID[c].name}</span>)}
        </div>
        <div className="mt-1 flex flex-wrap items-center gap-2">
          <h1 className="text-xl font-semibold">{tool.name}</h1>
          <StatusBadge status={tool.status} />
          <button className={`btn btn-sm btn-ghost ${fav ? 'text-warn-fg' : ''}`} onClick={() => toggleFavorite(tool.id)} aria-pressed={fav} aria-label={fav ? 'Remove from favorites' : 'Add to favorites'}>
            <Star size={15} fill={fav ? 'currentColor' : 'none'} /> {fav ? 'Favorite' : 'Add to favorites'}
          </button>
        </div>
        <p className="mt-1 max-w-3xl text-[13px] text-muted">{tool.description}</p>
        {tool.formats && isWorking(tool) && <p className="mt-1.5 text-xs text-muted"><span className="font-medium text-fg">Supported input:</span> {tool.formats}</p>}
      </header>

      {Comp && isWorking(tool) ? (
        <ToolContext.Provider value={{ toolId: tool.id, toolName: tool.name }}>
          <ErrorBoundary resetKey={tool.id}>
            <Suspense fallback={<div className="grid place-items-center p-12 text-muted"><Loader2 className="animate-spin" /></div>}>
              <Comp key={tool.id} tool={tool} />
            </Suspense>
          </ErrorBoundary>
        </ToolContext.Provider>
      ) : (
        <PlannedView tool={tool} />
      )}

      {isWorking(tool) && (tool.docs || tool.limitations?.length) && (
        <Panel title="About this tool">
          {tool.docs && <p className="text-[13px]">{tool.docs}</p>}
          {tool.limitations && tool.limitations.length > 0 && (
            <div className="mt-3">
              <div className="mb-1 flex items-center gap-2 text-xs font-semibold text-muted uppercase">Technical limitations {tool.status === 'partial' && <Badge tone="warn">partial</Badge>}</div>
              <ul className="list-disc space-y-1 pl-5 text-[13px] text-muted">
                {tool.limitations.map((l) => <li key={l}>{l}</li>)}
              </ul>
            </div>
          )}
        </Panel>
      )}
    </div>
  );
}
