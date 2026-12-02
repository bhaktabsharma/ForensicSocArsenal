import { Link } from 'react-router-dom';
import { CATEGORIES } from '../registry/categories';
import { TOOLS, isWorking, toolsInCategory } from '../registry/tools';
import { Badge, KV, Panel, StatusBadge } from '../components/ui';

const SHORTCUTS: [string, string][] = [['Ctrl/⌘ + K', 'Open the command palette (search tools, favorites, recents, actions)'], ['/', 'Open the command palette when not typing in a field'], ['Ctrl/⌘ + B', 'Collapse or expand the sidebar'], ['↑ ↓ ↵ Esc', 'Navigate, open and close inside the palette']];

export default function DocsPage() {
  const tools = TOOLS.filter((t) => t.kind === 'tool');
  const phases = [...new Set(tools.filter((t) => !isWorking(t)).map((t) => t.phase!))].sort((a, b) => a - b);
  return (
    <div className="mx-auto max-w-3xl space-y-4 p-4 sm:p-6">
      <h1 className="text-xl font-semibold">Help &amp; documentation</h1>

      <Panel title="How it works">
        <ul className="list-disc space-y-1.5 pl-5 text-[13px]">
          <li><b>Everything runs in your browser.</b> The site is static; files you open are read in chunks by JavaScript and WebAssembly on your machine and are never uploaded.</li>
          <li><b>Original evidence is never modified.</b> Tools get a read-only handle to the file. Registering evidence stores the file name, size, timestamps and hashes, <i>not the content</i>; the SHA-256 is the immutable reference you can re-verify against later.</li>
          <li><b>Data stays on this device</b> in IndexedDB (cases, evidence records, IOCs, timeline, audit log). Export backups from Settings.</li>
          <li><b>Offline-capable.</b> After the first load the app shell and all tools are cached by a service worker, so analysis works without a connection.</li>
          <li><b>No simulated results.</b> A tool is either working, or marked <i>planned</i>/<i>unsupported</i> and shows no output.</li>
        </ul>
      </Panel>

      <Panel title="Typical workflow">
        <ol className="list-decimal space-y-1 pl-5 text-[13px]">
          <li>Create a <Link className="text-accent hover:underline" to="/cases?new=1">case</Link> and select it in the top bar.</li>
          <li>Drop evidence into any tool or the <Link className="text-accent hover:underline" to="/evidence">Evidence</Link> page and click “Register as evidence”.</li>
          <li>Analyse with the tools; save extracted indicators to the <Link className="text-accent hover:underline" to="/iocs">IOC manager</Link>, add timeline events, record findings with what they are based on.</li>
          <li>Re-verify evidence before reporting, write your conclusion, then generate a <Link className="text-accent hover:underline" to="/reports">report</Link>.</li>
        </ol>
      </Panel>

      <Panel title="Keyboard shortcuts"><KV rows={SHORTCUTS.map(([k, v]) => [k, v])} /></Panel>

      <Panel title="Tool status">
        <p className="mb-2 text-[13px] text-muted">{tools.filter(isWorking).length} of {tools.length} tools work today. The rest are registered and searchable but clearly marked.</p>
        <div className="mb-3 flex flex-wrap gap-3 text-xs"><span><StatusBadge status="implemented" /> works end to end</span><span><StatusBadge status="partial" /> works, with a documented gap</span><span><StatusBadge status="planned" /> not built yet</span><span><StatusBadge status="unsupported" /> cannot be done in a browser</span></div>
        <div className="card overflow-x-auto"><table className="tbl"><thead><tr><th>Category</th><th>Working</th><th>Planned</th></tr></thead><tbody>
          {CATEGORIES.map((c) => { const t = toolsInCategory(c.id).filter((x) => x.kind === 'tool'); return t.length ? <tr key={c.id}><td>{c.name}</td><td className="tabular-nums">{t.filter(isWorking).length}</td><td className="tabular-nums">{t.filter((x) => !isWorking(x)).length}</td></tr> : null; })}
        </tbody></table></div>
        <p className="mt-2 text-xs text-muted">The full compatibility matrix is generated from the tool registry into <code>docs/TOOL-MATRIX.md</code> in the repository.</p>
      </Panel>

      <Panel title="Roadmap">
        <ul className="space-y-1 text-[13px]">{phases.map((p) => <li key={p}><Badge tone="accent">Phase {p}</Badge> <span className="text-muted">{tools.filter((t) => t.phase === p && !isWorking(t)).length} tools</span></li>)}</ul>
        <p className="mt-2 text-xs text-muted">Phase 1 (this release) is the platform foundation, the file &amp; hash tools and the investigation utilities.</p>
      </Panel>

      <Panel title="Limits to be aware of">
        <ul className="list-disc space-y-1 pl-5 text-[13px] text-muted">
          <li>Heuristics (entropy, signatures, extension checks, indicator extraction) indicate; they do not prove. Each tool lists its own limitations.</li>
          <li>Browsers expose only a file's last-modified time, not its creation or access times, and never its full path.</li>
          <li>Very large files are processed in streams but still take time; use Cancel, or lower the file-size limit in Settings.</li>
          <li>Optional online lookups (planned) will be off by default, will never send evidence automatically, and cannot use secret server-side API keys on a static site.</li>
        </ul>
      </Panel>
    </div>
  );
}
