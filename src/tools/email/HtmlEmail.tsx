import { Save } from 'lucide-react';
import { ActionBar, Badge, KV, Notice, Panel, SeverityBadge } from '../../components/ui';
import { inspectHtml, type HtmlReport } from '../../engine/email/htmlmail';
import { parseMime } from '../../engine/email/mime';
import { parseAddressList } from '../../engine/email/text';
import { useAnalysis } from '../../hooks/useAnalysis';
import { RunStatus } from '../kit';
import { FindingList, saveIocs, type SaveIoc, urlIocs, useEmailInput } from './shared';

interface Out {
  report: HtmlReport;
  name: string;
  /** Where the HTML came from. */
  origin: string;
  fromDomain: string;
  source: string;
  sourceTruncated: boolean;
}

const SOURCE_CAP = 50_000;
const looksLikeMessage = (t: string) => /^[A-Za-z][A-Za-z0-9-]*:[ \t]*\S/.test(t) && /^content-type:/im.test(t.slice(0, 16384));

export default function HtmlEmail() {
  const inp = useEmailInput({
    label: 'HTML (or a whole email message)',
    placeholder: '<html><body><a href="https://…">Click here</a></body></html>',
    hint: 'A full message source is also accepted; its HTML part is extracted and the From domain is used for comparison.',
    fileHint: '.html, .htm or .eml. The markup is read as text and never rendered.',
    rows: 12,
  });
  const a = useAnalysis<Out>();
  const run = () =>
    a.run(async () => {
      const { bytes, name } = await inp.bytes();
      let html = '';
      let origin = 'treated as HTML';
      let fromDomain = '';
      const head = new TextDecoder('utf-8').decode(bytes.subarray(0, 16384));
      if (looksLikeMessage(head)) {
        const msg = parseMime(bytes);
        if (msg.html) {
          html = msg.html;
          origin = 'text/html part of the message';
          const f = msg.headers.find((h) => h.key === 'from');
          fromDomain = (f ? parseAddressList(f.value)[0]?.domain : '') ?? '';
        } else {
          throw new Error('This looks like an email message but it has no text/html part. Paste the HTML itself if you meant to inspect markup.');
        }
      } else {
        html = new TextDecoder('utf-8').decode(bytes);
      }
      const report = inspectHtml(html, { fromDomain: fromDomain || undefined });
      return { report, name, origin, fromDomain, source: html.slice(0, SOURCE_CAP), sourceTruncated: html.length > SOURCE_CAP };
    }, { input: inp.mode === 'file' ? 'file' : `${inp.text.length.toLocaleString()} characters` });
  const r = a.result;

  return (
    <div className="space-y-4">
      <Notice tone="danger" title="Never rendered, never executed">
        The markup is parsed as data by a small tolerant tokenizer. Nothing is inserted into the page, no image or script is requested, and scripts are only read, never run.
      </Notice>
      <Panel title="HTML">
        <div className="space-y-3">
          {inp.ui}
          <ActionBar onRun={run} runLabel="Inspect HTML" running={a.running} disabled={!inp.ready} onCancel={a.cancel} onReset={() => { a.reset(); inp.clear(); }} />
          <RunStatus a={a} />
        </div>
      </Panel>
      {r && <Report r={r} />}
    </div>
  );
}

function iocsOf(r: Out): SaveIoc[] {
  const out: SaveIoc[] = [];
  const seen = new Set<string>();
  const add = (i: SaveIoc) => {
    const k = `${i.type}|${i.value}`;
    if (i.value && !seen.has(k)) {
      seen.add(k);
      out.push(i);
    }
  };
  for (const l of r.report.links) if (l.analysis?.ok && /^https?:$/i.test(l.analysis.scheme)) for (const i of urlIocs(l.analysis)) add({ ...i, notes: `Link in HTML (shown as "${l.text.slice(0, 60)}"). ${i.notes ?? ''}`.trim() });
  for (const f of r.report.forms) if (/^https?:\/\//i.test(f.action)) add({ type: 'url', value: f.action, confidence: f.hasPassword ? 'medium' : 'low', notes: `Form action${f.hasPassword ? ' (form has a password field)' : ''}` });
  for (const s of r.report.scripts) if (/^https?:\/\//i.test(s.src)) add({ type: 'url', value: s.src, confidence: 'low', notes: 'External script source' });
  for (const i of r.report.images) if (i.kind === 'remote' && /^https?:\/\//i.test(i.src) && (i.tinyOrHidden || i.personalised)) add({ type: 'url', value: i.src, confidence: 'low', notes: 'Tracking-style image' });
  return out;
}

function Report({ r }: { r: Out }) {
  const h = r.report;
  const iocs = iocsOf(r);
  const remoteImages = h.images.filter((i) => i.kind === 'remote');
  return (
    <>
      {h.truncated && <Notice tone="warn">The markup was very large and only part of it was analysed (tokenizer limit reached).</Notice>}
      <Panel title="Overview" actions={<button className="btn btn-sm btn-primary" disabled={iocs.length === 0} onClick={() => void saveIocs(iocs, `HTML Email Inspector: ${r.name}`)}><Save size={13} /> Save {iocs.length} to IOC manager</button>}>
        <KV rows={[
          ['Source', r.origin],
          ['Compared with From domain', r.fromDomain ? <span key="f" className="mono">{r.fromDomain}</span> : 'not available'],
          ['Links', `${h.links.length}`],
          ['Images', `${h.images.length} (${remoteImages.length} remote)`],
          ['Forms', `${h.forms.length}`],
          ['Scripts', `${h.scripts.length}`],
          ['Frames', `${h.frames.length}`],
          ['Visible text', `${h.visibleTextLength.toLocaleString()} characters`],
          ['Hidden text', h.hiddenText.chars ? `${h.hiddenText.chars.toLocaleString()} characters` : 'none found'],
        ]} />
      </Panel>
      <Panel title={`Findings (${h.findings.length})`}><FindingList findings={h.findings} empty="No heuristic fired. Absence of findings does not make the message safe." /></Panel>
      <Panel title={`Links (${h.links.length})`}>
        {h.links.length === 0 ? <div className="text-[13px] text-muted">No links.</div> : (
          <div className="overflow-auto">
            <table className="w-full min-w-[640px] text-[13px]">
              <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Shown to the reader</th><th className="pr-3">Actually points to</th><th>Notes</th></tr></thead>
              <tbody>
                {h.links.map((l, i) => (
                  <tr key={i} className="border-t border-line/50 align-top">
                    <td className="break-all py-1 pr-3">{l.text || <span className="text-muted">(no text)</span>}{l.hidden ? <> <Badge tone="warn">hidden</Badge></> : null}</td>
                    <td className="mono break-all pr-3">{l.href}</td>
                    <td>{l.findings.length === 0 ? <span className="text-muted">—</span> : <ul className="space-y-1">{l.findings.map((f, k) => <li key={k} className="flex items-start gap-1.5 text-xs"><SeverityBadge severity={f.severity} /><span>{f.message}</span></li>)}</ul>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="mt-2 text-xs text-muted">Addresses are plain text here and are not clickable. Click-tracking wrappers in bulk mail are normal; the findings flag what deserves a closer look.</p>
      </Panel>
      {h.forms.length > 0 && (
        <Panel title={`Forms (${h.forms.length})`}>
          <div className="space-y-3">
            {h.forms.map((f, i) => (
              <div key={i} className="rounded border border-line/60 p-3 text-[13px]">
                <KV rows={[['Submits to', <span key="a" className="mono break-all">{f.action || '(same page)'}</span>], ['Method', f.method.toUpperCase() || 'GET'], ['Fields', f.fields.length ? <span key="f" className="mono">{f.fields.map((x) => `${x.name || '(unnamed)'}:${x.type}`).join(', ')}</span> : 'none'], ['Password field', f.hasPassword ? <Badge key="p" tone="danger">yes</Badge> : 'no']]} />
              </div>
            ))}
          </div>
        </Panel>
      )}
      {h.scripts.length > 0 && (
        <Panel title={`Scripts (${h.scripts.length})`}>
          <div className="space-y-3">
            {h.scripts.map((s, i) => (
              <div key={i} className="rounded border border-line/60 p-3 text-[13px]">
                <div className="mb-1 text-xs text-muted">{s.src ? <>External: <span className="mono break-all">{s.src}</span></> : `Inline, ${s.length.toLocaleString()} characters`}</div>
                {s.snippet && <pre className="mono max-h-40 overflow-auto whitespace-pre-wrap break-all text-xs">{s.snippet}</pre>}
              </div>
            ))}
          </div>
        </Panel>
      )}
      {(h.metaRefresh.length > 0 || h.frames.length > 0 || h.baseHref || h.eventHandlers.length > 0) && (
        <Panel title="Other active or redirecting content">
          <KV rows={[
            ['Meta refresh', h.metaRefresh.length ? <span key="m" className="mono break-all">{h.metaRefresh.map((m) => `${m.content}${m.url ? ` → ${m.url}` : ''}`).join(' | ')}</span> : 'none'],
            ['Frames', h.frames.length ? <span key="f" className="mono break-all">{h.frames.map((f) => `${f.tag}: ${f.src}`).join(' | ')}</span> : 'none'],
            ['Base URL', h.baseHref ? <span key="b" className="mono break-all">{h.baseHref}</span> : 'none'],
            ['Inline event handlers', h.eventHandlers.length ? <span key="e" className="mono">{[...new Set(h.eventHandlers)].join(', ')}</span> : 'none'],
          ]} />
        </Panel>
      )}
      {remoteImages.length > 0 && (
        <Panel title={`Remote images (${remoteImages.length})`}>
          <div className="overflow-auto">
            <table className="w-full min-w-[560px] text-[13px]">
              <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Source</th><th className="pr-3">Host</th><th>Notes</th></tr></thead>
              <tbody>{remoteImages.slice(0, 200).map((i, k) => <tr key={k} className="border-t border-line/50 align-top"><td className="mono break-all py-1 pr-3">{i.src}</td><td className="mono pr-3">{i.host}</td><td>{i.tinyOrHidden ? <Badge tone="warn">tiny or hidden</Badge> : null} {i.personalised ? <Badge tone="warn">per-recipient token</Badge> : null}</td></tr>)}</tbody>
            </table>
          </div>
          {remoteImages.length > 200 && <div className="mt-2 text-xs text-muted">First 200 of {remoteImages.length} shown.</div>}
          <p className="mt-2 text-xs text-muted">Loading a remote image tells the sender that the message was opened. This tool never loads them.</p>
        </Panel>
      )}
      {h.hiddenText.chars > 0 && (
        <Panel title="Hidden text sample">
          <pre className="mono max-h-40 overflow-auto whitespace-pre-wrap break-all text-xs">{h.hiddenText.sample}</pre>
          <p className="mt-2 text-xs text-muted">Text styled to be invisible. Hidden preheader text is common in legitimate mail; filler text used to dilute spam filters is not.</p>
        </Panel>
      )}
      <Panel title="Source (shown as text)">
        <details>
          <summary className="cursor-pointer text-[13px] text-muted">Show the analysed markup{r.sourceTruncated ? ` (first ${SOURCE_CAP.toLocaleString()} characters)` : ''}</summary>
          <pre className="mono mt-2 max-h-96 overflow-auto whitespace-pre-wrap break-all text-xs">{r.source}</pre>
        </details>
      </Panel>
    </>
  );
}
