import { useState } from 'react';
import { Download, Save } from 'lucide-react';
import { ActionBar, Badge, CopyButton, KV, Notice, Panel, SeverityBadge } from '../../components/ui';
import { analyzeDomain, describeChars, type CharInfo, type DomainAnalysis } from '../../engine/email/domain';
import { defangValue, refang } from '../../engine/ioc';
import { useAnalysis } from '../../hooks/useAnalysis';
import { downloadCsv, fileStamp } from '../../lib/export';
import type { ToolDef } from '../../registry/types';
import { RunStatus } from '../kit';
import { TextIn } from '../util/shared';
import { FindingList, saveIocs } from './shared';

type View = 'homograph' | 'suspicious';
const MAX_DOMAINS = 300;
const HOMOGRAPH_CODES = new Set(['idn', 'mixed-script', 'confusable', 'single-script', 'brand-lookalike', 'typosquat', 'bad-punycode']);

interface Item {
  input: string;
  host: string;
  a: DomainAnalysis;
  chars: CharInfo[];
}

/** Accepts a bare domain, a URL, an email address or a defanged form, and returns the host part. */
function toHost(line: string): string {
  let t = refang(line.trim());
  if (t.includes('://')) {
    try {
      t = new URL(t).hostname;
    } catch {
      t = t.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0];
    }
  } else {
    t = t.split(/[/?#]/)[0];
  }
  const at = t.lastIndexOf('@');
  if (at >= 0) t = t.slice(at + 1);
  return t.replace(/:\d+$/, '').replace(/\.$/, '');
}

export default function DomainTools({ tool }: { tool: ToolDef }) {
  const view = ((tool.params?.view as View | undefined) ?? 'suspicious') as View;
  const [text, setText] = useState('');
  const a = useAnalysis<{ items: Item[]; skipped: number }>();
  const run = () =>
    a.run(async () => {
      const lines = [...new Set(text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean))];
      const items = lines.slice(0, MAX_DOMAINS).map((l) => {
        const host = toHost(l);
        const an = analyzeDomain(host);
        return { input: l, host, a: an, chars: describeChars(an.valid ? an.unicode : host) };
      });
      return { items, skipped: lines.length - items.length };
    }, { input: `${text.split(/\r?\n/).filter((l) => l.trim()).length} domain(s)` });
  const r = a.result;

  return (
    <div className="space-y-4">
      <Notice tone="warn" title="Heuristics, not a reputation check">
        No domain is looked up, resolved or compared against a live threat feed. Findings come from the domain's own spelling, scripts and structure plus a small built-in list of well-known brands, so a clean result does not mean a domain is trustworthy and a brand that is not on the list cannot be flagged.
      </Notice>
      <Panel title={`Domains (one per line, up to ${MAX_DOMAINS})`}>
        <div className="space-y-3">
          <TextIn label="Domains, hostnames, URLs or email addresses" value={text} onChange={setText} rows={view === 'homograph' ? 4 : 8} placeholder={view === 'homograph' ? 'аррӏе.com\nxn--80ak6aa92e.com\nmicrоsoft-support.com' : 'secure-paypa1-login.example.top\nlogin.microsoftonline.com.verify-account.example.xyz'} hint="URLs and addresses are reduced to their host. Defanged text such as example[.]com is accepted." />
          <ActionBar onRun={run} runLabel={view === 'homograph' ? 'Check look-alikes' : 'Analyze domains'} running={a.running} disabled={!text.trim()} onCancel={a.cancel} onReset={() => { a.reset(); setText(''); }} />
          <RunStatus a={a} />
        </div>
      </Panel>
      {r && (view === 'homograph' ? <Homograph items={r.items} skipped={r.skipped} /> : <Suspicious items={r.items} skipped={r.skipped} />)}
    </div>
  );
}

function SaveBar({ items, source }: { items: Item[]; source: string }) {
  const ok = items.filter((i) => i.a.valid);
  return (
    <>
      <CopyButton text={() => ok.map((i) => defangValue(i.a.ascii, 'domain')).join('\n')} label="Copy defanged" />
      <button
        className="btn btn-sm btn-primary"
        disabled={ok.length === 0}
        onClick={() => void saveIocs(ok.map((i) => ({ type: 'domain' as const, value: i.a.ascii, confidence: 'low' as const, notes: i.a.findings.filter((f) => f.severity !== 'info').slice(0, 3).map((f) => f.message).join(' ') || 'Added by the analyst; no heuristic fired.' })), source)}
      >
        <Save size={13} /> Save {ok.length} to IOC manager
      </button>
    </>
  );
}

function Suspicious({ items, skipped }: { items: Item[]; skipped: number }) {
  return (
    <>
      {skipped > 0 && <Notice tone="warn">{skipped} more domain{skipped === 1 ? '' : 's'} beyond the first {MAX_DOMAINS} were not analysed.</Notice>}
      <Panel
        title={`Results (${items.length})`}
        actions={
          <>
            <button className="btn btn-sm" onClick={() => downloadCsv(['input', 'valid', 'severity', 'ascii', 'unicode', 'registrable', 'suffix', 'findings'], items.map((i) => [i.input, i.a.valid ? 'yes' : 'no', i.a.maxSeverity, i.a.ascii, i.a.unicode, i.a.registrable, i.a.suffix, i.a.findings.map((f) => `${f.severity}:${f.code}`).join(' ')]), `domain-analysis-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>
            <SaveBar items={items} source="Suspicious Domain Detector" />
          </>
        }
      >
        <div className="space-y-2">
          {items.map((i, n) => (
            <details key={n} className="rounded border border-line/60 px-3 py-2" open={items.length === 1}>
              <summary className="flex cursor-pointer items-start gap-2 text-[13px]">
                <span className="shrink-0">{!i.a.valid ? <Badge tone="warn">invalid</Badge> : i.a.maxSeverity === 'none' ? <Badge>no findings</Badge> : <SeverityBadge severity={i.a.maxSeverity} />}</span>
                <span className="mono break-all">{defangValue(i.a.valid ? i.a.unicode : i.host || i.input, 'domain')}</span>
              </summary>
              <div className="mt-3 space-y-3">
                {i.a.valid ? (
                  <>
                    <KV rows={[
                      ['ASCII form (what DNS sees)', <span key="a" className="mono break-all">{defangValue(i.a.ascii, 'domain')}</span>],
                      ['Registrable domain (approximate)', <span key="r" className="mono">{i.a.registrable || '—'}</span>],
                      ['Suffix', <span key="s" className="mono">{i.a.suffix || '—'}</span>],
                      ['Subdomain', <span key="d" className="mono break-all">{i.a.subdomain || '—'}</span>],
                      ['Scripts used', i.a.scripts.join(', ') || 'none (digits and symbols only)'],
                    ]} />
                    <FindingList findings={i.a.findings} empty="No heuristic fired for this domain." />
                  </>
                ) : <Notice tone="warn">{i.a.error}</Notice>}
              </div>
            </details>
          ))}
        </div>
        <p className="mt-3 text-xs text-muted">The registrable domain is approximated with a short list of two-level suffixes and shared-hosting providers, not the full Public Suffix List, so unusual country suffixes may be split in the wrong place.</p>
      </Panel>
    </>
  );
}

function Homograph({ items, skipped }: { items: Item[]; skipped: number }) {
  return (
    <>
      {skipped > 0 && <Notice tone="warn">{skipped} more domain{skipped === 1 ? '' : 's'} beyond the first {MAX_DOMAINS} were not analysed.</Notice>}
      {items.map((i, n) => {
        const relevant = i.a.findings.filter((f) => HOMOGRAPH_CODES.has(f.code));
        const nonAscii = i.chars.filter((c) => c.nonAscii).length;
        return (
          <Panel key={n} title={<span className="mono break-all">{defangValue(i.a.valid ? i.a.unicode : i.host || i.input, 'domain')}</span>} actions={i.a.valid && i.a.maxSeverity !== 'none' ? <SeverityBadge severity={i.a.maxSeverity} /> : undefined}>
            {!i.a.valid ? <Notice tone="warn">{i.a.error}</Notice> : (
              <div className="space-y-3">
                <KV rows={[
                  ['ASCII form (what DNS sees)', <span key="a" className="mono break-all">{defangValue(i.a.ascii, 'domain')}</span>],
                  ['Unicode form (what a person sees)', <span key="u" className="mono break-all">{defangValue(i.a.unicode, 'domain')}</span>],
                  ['Scripts used', i.a.scripts.length ? <span key="s">{i.a.scripts.join(', ')} {i.a.scripts.length > 1 ? <Badge tone="warn">mixed</Badge> : null}</span> : 'none'],
                  ['Reads as (skeleton of the main label)', <span key="k" className="mono">{i.a.skeleton || '—'}</span>],
                  ['Non-ASCII characters', `${nonAscii}`],
                ]} />
                <FindingList findings={relevant} empty="No look-alike or mixed-script pattern was found." />
                <div className="overflow-auto">
                  <table className="w-full min-w-[420px] text-[13px]">
                    <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">#</th><th className="pr-3">Character</th><th className="pr-3">Code point</th><th className="pr-3">Script</th><th>Looks like</th></tr></thead>
                    <tbody>
                      {i.chars.map((c, k) => (
                        <tr key={k} className={`border-t border-line/50 ${c.nonAscii ? 'bg-warn/10' : ''}`}>
                          <td className="py-1 pr-3 text-muted">{k + 1}</td>
                          <td className="mono pr-3 text-base">{c.char}</td>
                          <td className="mono pr-3">{c.codepoint}</td>
                          <td className="pr-3">{c.script}</td>
                          <td className="mono">{c.lookalike ? <>{c.lookalike} {c.nonAscii ? <Badge tone="warn">confusable</Badge> : null}</> : '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <p className="text-xs text-muted">The look-alike column uses a deliberately conservative table of letters that are near-identical in common fonts, plus Unicode compatibility folding. It does not cover every confusable character (see Unicode TR39), and a blank cell does not rule one out.</p>
              </div>
            )}
          </Panel>
        );
      })}
      {items.some((i) => i.a.valid) && <div className="flex justify-end gap-2"><SaveBar items={items} source="Homograph Detector" /></div>}
    </>
  );
}
