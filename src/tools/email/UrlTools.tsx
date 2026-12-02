import { useState } from 'react';
import { Download, Save } from 'lucide-react';
import { ActionBar, Badge, CopyButton, KV, Notice, Panel, SeverityBadge } from '../../components/ui';
import { defangValue } from '../../engine/ioc';
import { analyzeUrl, finalDestination, unwrapChain, type UrlAnalysis } from '../../engine/email/urls';
import { useAnalysis } from '../../hooks/useAnalysis';
import { downloadCsv, fileStamp } from '../../lib/export';
import type { ToolDef } from '../../registry/types';
import { RunStatus } from '../kit';
import { TextIn } from '../util/shared';
import { FindingList, saveIocs, urlIocs, type SaveIoc } from './shared';

const MAX_URLS = 500;
type View = 'phishing-url' | 'redirect';

/** URLs are always shown as text, never as links, so that analysing one cannot lead to opening it by accident. */
export default function UrlTools({ tool }: { tool: ToolDef }) {
  const view = ((tool.params?.view as View | undefined) ?? 'phishing-url') as View;
  const [text, setText] = useState('');
  const a = useAnalysis<{ items: UrlAnalysis[]; skipped: number }>();
  const run = () =>
    a.run(async () => {
      const all = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      const lines = view === 'redirect' ? all.slice(0, 1) : all.slice(0, MAX_URLS);
      return { items: lines.map((l) => analyzeUrl(l)), skipped: all.length - lines.length };
    }, { input: `${text.split(/\r?\n/).filter((l) => l.trim()).length} URL(s)` });
  const r = a.result;

  return (
    <div className="space-y-4">
      <Notice tone="accent" title="Analysed as text. Nothing is requested.">
        No URL is opened, fetched or resolved, and results are shown as plain text rather than links. Defanged input (<span className="mono">hxxps://evil[.]example</span>) is converted first.
      </Notice>
      <Panel title={view === 'redirect' ? 'URL' : `URLs (one per line, up to ${MAX_URLS})`}>
        <div className="space-y-3">
          <TextIn label={view === 'redirect' ? 'URL to unwrap' : 'URLs'} value={text} onChange={setText} rows={view === 'redirect' ? 3 : 8} placeholder={view === 'redirect' ? 'https://urldefense.com/v3/__https://example.org/page__;!!…' : 'https://paypa1-secure-login.example.top/verify?id=1\nhxxp://192[.]0[.]2[.]1/login.php'} />
          <ActionBar onRun={run} runLabel={view === 'redirect' ? 'Unwrap' : 'Analyze URLs'} running={a.running} disabled={!text.trim()} onCancel={a.cancel} onReset={() => { a.reset(); setText(''); }} />
          <RunStatus a={a} />
        </div>
      </Panel>
      {r && (view === 'redirect' ? <Redirect items={r.items} /> : <Phishing items={r.items} skipped={r.skipped} />)}
    </div>
  );
}

const levelOf = (u: UrlAnalysis) => u.maxSeverity;

function allIocs(items: UrlAnalysis[]): SaveIoc[] {
  const seen = new Set<string>();
  const out: SaveIoc[] = [];
  for (const root of items) {
    for (const i of urlIocs(root)) {
      const k = `${i.type}\u0000${i.value}`;
      if (!seen.has(k)) {
        seen.add(k);
        out.push(i);
      }
    }
  }
  return out;
}

function Details({ u }: { u: UrlAnalysis }) {
  if (!u.ok) return <Notice tone="warn">{u.error}</Notice>;
  const chain = unwrapChain(u);
  return (
    <div className="space-y-3">
      <KV rows={[
        ['As a browser would request it', <span key="n" className="mono break-all">{u.normalized}</span>],
        ['Scheme', <span key="s" className="mono">{u.scheme || '—'}</span>],
        ['Host', <span key="h" className="mono break-all">{u.host || '—'} <span className="font-sans text-xs text-muted">({u.hostKind})</span></span>],
        ['Port', u.port || 'default'],
        ['Path', <span key="p" className="mono break-all">{u.path || '/'}</span>],
        ['Fragment', u.fragment ? <span key="f" className="mono break-all">#{u.fragment}</span> : '—'],
      ]} />
      <FindingList findings={u.findings} empty="No heuristic fired for this URL. That does not mean it is safe." />
      {u.params.length > 0 && (
        <details>
          <summary className="cursor-pointer text-[13px] text-muted">{u.params.length} query parameter{u.params.length === 1 ? '' : 's'}</summary>
          <table className="mt-2 w-full text-[13px]"><tbody>{u.params.map((p, i) => <tr key={i} className="border-t border-line/50 align-top"><td className="mono py-1 pr-3">{p.name}</td><td className="mono break-all">{p.value}</td></tr>)}</tbody></table>
        </details>
      )}
      {chain.length > 0 && <div className="text-xs text-muted">Wrapped: {chain.length} embedded destination{chain.length === 1 ? '' : 's'} (see the URL Redirect Inspector for the chain).</div>}
    </div>
  );
}

function Phishing({ items, skipped }: { items: UrlAnalysis[]; skipped: number }) {
  const iocs = allIocs(items);
  const bad = items.filter((u) => u.ok && (levelOf(u) === 'high' || levelOf(u) === 'medium')).length;
  return (
    <>
      {skipped > 0 && <Notice tone="warn">{skipped} more line{skipped === 1 ? '' : 's'} beyond the first {MAX_URLS} were not analysed.</Notice>}
      <Panel
        title={`Results (${items.length} URL${items.length === 1 ? '' : 's'}, ${bad} with medium or high findings)`}
        actions={
          <>
            <CopyButton text={() => items.filter((u) => u.ok).map((u) => defangValue(u.refanged, 'url')).join('\n')} label="Copy defanged" />
            <button className="btn btn-sm" onClick={() => downloadCsv(['input', 'valid', 'severity', 'scheme', 'host', 'host_type', 'normalized', 'findings'], items.map((u) => [u.input, u.ok ? 'yes' : 'no', u.maxSeverity, u.scheme, u.host, u.hostKind, u.normalized, u.findings.map((f) => `${f.severity}:${f.code}`).join(' ')]), `url-analysis-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>
            <button className="btn btn-sm btn-primary" disabled={iocs.length === 0} onClick={() => void saveIocs(iocs, 'Phishing URL Analyzer')}><Save size={13} /> Save {iocs.length} to IOC manager</button>
          </>
        }
      >
        <div className="space-y-2">
          {items.map((u, i) => (
            <details key={i} className="rounded border border-line/60 px-3 py-2" open={items.length === 1}>
              <summary className="flex cursor-pointer items-start gap-2 text-[13px]">
                <span className="shrink-0">{u.ok ? (u.maxSeverity === 'none' ? <Badge>no findings</Badge> : <SeverityBadge severity={u.maxSeverity} />) : <Badge tone="warn">invalid</Badge>}</span>
                <span className="mono break-all">{defangValue(u.refanged || u.input, 'url')}</span>
              </summary>
              <div className="mt-3"><Details u={u} /></div>
            </details>
          ))}
        </div>
        <p className="mt-3 text-xs text-muted">Shown defanged. Severity comes from documented heuristics (look-alike hosts, IP hosts, credentials in the URL, shorteners, risky file types, abused TLDs): it is a prompt to look closer, not a verdict. "No findings" never means a URL is safe.</p>
      </Panel>
    </>
  );
}

function Redirect({ items }: { items: UrlAnalysis[] }) {
  const u = items[0];
  if (!u) return null;
  if (!u.ok) return <Notice tone="warn">{u.error}</Notice>;
  const chain = unwrapChain(u);
  const dest = finalDestination(u);
  const shortener = dest.findings.some((f) => f.code === 'shortener');
  const iocs = allIocs([u]);
  const steps = [{ label: 'Input', url: u.refanged, a: u }, ...chain.map((c, i) => ({ label: `Embedded destination ${i + 1} (${c.via})`, url: c.url, a: nestedAt(u, i + 1) }))];
  return (
    <>
      <Panel
        title={chain.length ? `Unwrapped ${chain.length} level${chain.length === 1 ? '' : 's'}` : 'No embedded destination found'}
        actions={<button className="btn btn-sm btn-primary" disabled={iocs.length === 0} onClick={() => void saveIocs(iocs, 'URL Redirect Inspector')}><Save size={13} /> Save {iocs.length} to IOC manager</button>}
      >
        <div className="space-y-3">
          <ol className="space-y-2">
            {steps.map((s, i) => (
              <li key={i} className="rounded border border-line/60 px-3 py-2 text-[13px]">
                <div className="flex flex-wrap items-center gap-2"><span className="font-medium">{s.label}</span>{s.a?.ok && s.a.maxSeverity !== 'none' ? <SeverityBadge severity={s.a.maxSeverity} /> : null}{i === steps.length - 1 && steps.length > 1 ? <Badge tone="accent">final embedded destination</Badge> : null}</div>
                <div className="mono mt-1 break-all">{defangValue(s.url, 'url')}</div>
                {s.a?.ok && <div className="mt-1 text-xs text-muted">Host: <span className="mono">{s.a.host}</span></div>}
              </li>
            ))}
          </ol>
          {chain.length === 0 && <p className="text-[13px] text-muted">This URL does not carry another URL in a pattern this tool recognises (security-gateway wrappers, Google/Facebook redirectors, common redirect parameters, Base64 URLs).</p>}
          {shortener && <Notice tone="warn" title="The final host is a link shortener">Where it leads is stored on the shortener's server and cannot be learned offline. Use a sandbox or the shortener's own preview feature; do not open it from a normal browser.</Notice>}
          <Notice title="Static unwrapping only">
            Only destinations written inside the URL itself are extracted. Server-side redirects (HTTP 30x, meta refresh, JavaScript) are not followed because that would contact the site, so the real landing page may differ from the last item above.
          </Notice>
        </div>
      </Panel>
      <Panel title="Findings across the chain">
        <div className="space-y-3">
          {steps.map((s, i) => s.a && (
            <div key={i}>
              <div className="mb-1 text-xs font-medium text-muted">{s.label}</div>
              <FindingList findings={s.a.findings} empty="No heuristic fired at this level." />
            </div>
          ))}
        </div>
      </Panel>
    </>
  );
}

function nestedAt(u: UrlAnalysis, depth: number): UrlAnalysis | undefined {
  let cur: UrlAnalysis | undefined = u;
  for (let i = 0; i < depth && cur; i++) cur = cur.nested;
  return cur;
}
