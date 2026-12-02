import { useState } from 'react';
import { ActionBar, Badge, Field, KV, Notice, Panel, type Tone } from '../../components/ui';
import { analyzeDkimSignature, type DkimSignature } from '../../engine/email/auth';
import { analyzeDmarc, analyzeSpf, evaluateSpfOffline, type DmarcAnalysis, type SpfAnalysis, type SpfEvaluation } from '../../engine/email/policy';
import { normDomain, parseAddressList, parseHeaderBlock } from '../../engine/email/text';
import { useAnalysis } from '../../hooks/useAnalysis';
import type { ToolDef } from '../../registry/types';
import { RunStatus } from '../kit';
import { TextIn } from '../util/shared';
import { FindingList } from './shared';

type View = 'spf' | 'dmarc' | 'dkim';

export default function PolicyTools({ tool }: { tool: ToolDef }) {
  const view = ((tool.params?.view as View | undefined) ?? 'spf') as View;
  return view === 'dmarc' ? <Dmarc /> : view === 'dkim' ? <Dkim /> : <Spf />;
}

const PASS_TONE = (r: string): Tone => (r === 'pass' ? 'ok' : r === 'fail' ? 'danger' : r === 'softfail' ? 'warn' : 'neutral');
const POLICY_TONE = (p?: string): Tone => (p === 'reject' ? 'ok' : p === 'quarantine' ? 'accent' : p === 'none' ? 'warn' : 'danger');

// ---------------------------------------------------------------------------
// SPF

function Spf() {
  const [text, setText] = useState('');
  const [ip, setIp] = useState('');
  const a = useAnalysis<{ spf: SpfAnalysis; ev: SpfEvaluation | null }>();
  const run = () =>
    a.run(async () => {
      const spf = analyzeSpf(text);
      return { spf, ev: ip.trim() ? evaluateSpfOffline(spf, ip.trim()) : null };
    }, { input: `${text.length.toLocaleString()} characters` });
  const r = a.result;
  return (
    <div className="space-y-4">
      <Notice tone="warn" title="Offline: no DNS lookups">
        Paste the record from <span className="mono">dig TXT example.com</span> (or your DNS provider). Only ip4, ip6 and all can be tested against an address here; <span className="mono">include</span>, <span className="mono">a</span>, <span className="mono">mx</span>, <span className="mono">exists</span>, <span className="mono">ptr</span> and <span className="mono">redirect</span> need DNS, so evaluation stops there and says so.
      </Notice>
      <Panel title="SPF record">
        <div className="space-y-3">
          <TextIn label="TXT record" value={text} onChange={setText} rows={4} placeholder={'v=spf1 ip4:192.0.2.0/24 include:_spf.example.net -all'} hint="Bare record, quoted TXT strings (including split strings) or a zone-file line are accepted." />
          <Field label="Test sending address (optional)" hint="An IPv4 or IPv6 address, evaluated against the pasted record only.">
            <input className="input mono max-w-xs" value={ip} onChange={(e) => setIp(e.target.value)} placeholder="203.0.113.10" spellCheck={false} />
          </Field>
          <ActionBar onRun={run} runLabel="Inspect record" running={a.running} disabled={!text.trim()} onCancel={a.cancel} onReset={() => { a.reset(); setText(''); setIp(''); }} />
          <RunStatus a={a} />
        </div>
      </Panel>
      {r && (
        <>
          {r.ev && (
            <Panel title="Offline evaluation">
              <div className="space-y-2 text-[13px]">
                <div><Badge tone={r.ev.result === 'undetermined' ? 'warn' : PASS_TONE(r.ev.result)}>{r.ev.result}</Badge>{r.ev.term ? <span className="mono ml-2">{r.ev.term}</span> : null}</div>
                <div>{r.ev.explanation}</div>
              </div>
            </Panel>
          )}
          <Panel title={`Findings (${r.spf.findings.length})`}>
            {r.spf.error ? <Notice tone="danger">{r.spf.error}</Notice> : <FindingList findings={r.spf.findings} empty="No problems were found in the syntax of this record." />}
          </Panel>
          {r.spf.ok && (
            <Panel title="Terms">
              <div className="space-y-3">
                <KV rows={[
                  ['Final qualifier', r.spf.allQualifier ? <span key="q" className="mono">{r.spf.allQualifier}all</span> : 'none (no "all")'],
                  ['DNS lookups that count toward the limit of 10', <span key="l" className={r.spf.dnsLookups > 10 ? 'text-danger' : ''}>{r.spf.dnsLookups}{r.spf.dnsLookups > 10 ? ' (over the limit)' : ''}. Counted for this record only; includes are not followed, so the real total is higher.</span>],
                  ['Includes', r.spf.includes.length ? <span key="i" className="mono break-all">{r.spf.includes.join(', ')}</span> : 'none'],
                  ['Redirect', r.spf.redirect ? <span key="r" className="mono">{r.spf.redirect}</span> : 'none'],
                ]} />
                <div className="overflow-auto">
                  <table className="w-full text-[13px]">
                    <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Term</th><th className="pr-3">Meaning</th><th>Notes</th></tr></thead>
                    <tbody>
                      {r.spf.terms.map((t, i) => (
                        <tr key={i} className={`border-t border-line/50 align-top ${t.ignored ? 'opacity-60' : ''}`}>
                          <td className="mono py-1 pr-3 break-all">{t.raw}</td>
                          <td className="pr-3">{t.kind === 'modifier' ? `modifier ${t.name}` : `${QUALIFIER_TEXT[t.qualifier ?? '+']} ${t.name}`}</td>
                          <td className="text-xs">{[t.dnsLookup ? 'needs DNS' : '', t.ignored ? 'ignored (after "all")' : '', t.error ?? ''].filter(Boolean).join('; ')}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </Panel>
          )}
        </>
      )}
    </div>
  );
}

const QUALIFIER_TEXT = { '+': 'pass:', '-': 'fail:', '~': 'softfail:', '?': 'neutral:' } as const;

// ---------------------------------------------------------------------------
// DMARC

function Dmarc() {
  const [text, setText] = useState('');
  const [domain, setDomain] = useState('');
  const a = useAnalysis<DmarcAnalysis>();
  const run = () => a.run(async () => analyzeDmarc(text, domain.trim() || undefined), { input: `${text.length.toLocaleString()} characters` });
  const r = a.result;
  return (
    <div className="space-y-4">
      <Notice tone="warn" title="Offline: no DNS lookups">
        Paste the TXT record published at <span className="mono">_dmarc.&lt;domain&gt;</span>. Nothing is fetched, and external report destinations cannot be confirmed.
      </Notice>
      <Panel title="DMARC record">
        <div className="space-y-3">
          <TextIn label="TXT record" value={text} onChange={setText} rows={3} placeholder="v=DMARC1; p=reject; rua=mailto:dmarc@example.com; adkim=s; aspf=r" />
          <Field label="Policy domain (optional)" hint="Used only to flag report addresses outside that domain.">
            <input className="input mono max-w-xs" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="example.com" spellCheck={false} />
          </Field>
          <ActionBar onRun={run} runLabel="Inspect policy" running={a.running} disabled={!text.trim()} onCancel={a.cancel} onReset={() => { a.reset(); setText(''); setDomain(''); }} />
          <RunStatus a={a} />
        </div>
      </Panel>
      {r && (
        <>
          {!r.ok ? <Notice tone="danger" title="Not a DMARC record">{r.error}</Notice> : (
            <Panel title="What this policy does">
              <div className="space-y-3">
                <p className="text-[13px]">{r.summary}</p>
                <KV rows={[
                  ['Policy (p)', <Badge key="p" tone={POLICY_TONE(r.policy)}>{r.policy ?? 'missing or invalid'}</Badge>],
                  ['Subdomain policy (sp)', r.subdomainPolicy ? <Badge key="sp" tone={POLICY_TONE(r.subdomainPolicy)}>{r.subdomainPolicy}</Badge> : 'inherits p'],
                  ['Applied to (pct)', `${r.pct}% of failing mail`],
                  ['DKIM alignment (adkim)', r.adkim === 's' ? 'strict (domains must match exactly)' : 'relaxed (same registrable domain)'],
                  ['SPF alignment (aspf)', r.aspf === 's' ? 'strict (domains must match exactly)' : 'relaxed (same registrable domain)'],
                  ['Aggregate reports (rua)', r.rua.length ? <span key="a" className="mono break-all">{r.rua.join(', ')}</span> : 'none'],
                  ['Failure reports (ruf)', r.ruf.length ? <span key="f" className="mono break-all">{r.ruf.join(', ')}</span> : 'none'],
                ]} />
              </div>
            </Panel>
          )}
          <Panel title={`Findings (${r.findings.length})`}><FindingList findings={r.findings} empty="No problems were found in the syntax of this record." /></Panel>
          {r.ok && Object.keys(r.tags).length > 0 && (
            <Panel title="All tags as published">
              <table className="w-full text-[13px]"><tbody>{Object.entries(r.tags).map(([k, v]) => <tr key={k} className="border-t border-line/50 align-top"><td className="mono py-1 pr-3">{k}</td><td className="mono break-all">{v}</td></tr>)}</tbody></table>
            </Panel>
          )}
        </>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// DKIM

interface DkimOut {
  sigs: DkimSignature[];
  fromDomain: string;
  fromSource: 'typed' | 'header' | 'none';
}

function Dkim() {
  const [text, setText] = useState('');
  const [from, setFrom] = useState('');
  const a = useAnalysis<DkimOut>();
  const run = () =>
    a.run(async () => {
      let block = text.replace(/^\s+/, '');
      const hasHeaderName = /^[A-Za-z][A-Za-z0-9-]*:/m.test(block);
      if (!hasHeaderName) block = `DKIM-Signature: ${block}`;
      const { fields } = parseHeaderBlock(block);
      let fromDomain = normDomain(from.trim());
      let fromSource: DkimOut['fromSource'] = fromDomain ? 'typed' : 'none';
      if (!fromDomain) {
        const f = fields.find((x) => x.key === 'from');
        const d = f ? parseAddressList(f.value)[0]?.domain : '';
        if (d) {
          fromDomain = normDomain(d);
          fromSource = 'header';
        }
      }
      const sigs = fields.filter((x) => x.key === 'dkim-signature').map((x) => analyzeDkimSignature(x, fromDomain || undefined));
      return { sigs, fromDomain, fromSource };
    }, { input: `${text.length.toLocaleString()} characters` });
  const r = a.result;
  return (
    <div className="space-y-4">
      <Notice tone="danger" title="Parsed, never verified">
        This tool reads the tags of a DKIM-Signature. It does <b>not</b> check the signature: that needs the selector's public key from DNS and the exact bytes of the original message. A well-formed signature here says nothing about authenticity.
      </Notice>
      <Panel title="DKIM-Signature">
        <div className="space-y-3">
          <TextIn label="Signature header, or complete headers" value={text} onChange={setText} rows={8} placeholder={'DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=selector1;\n\th=from:to:subject:date; bh=…; b=…'} hint="Paste just the DKIM-Signature header (with or without its name) or the whole header block to analyse every signature in it." />
          <Field label="From domain (optional)" hint="Checks alignment against it. Taken from the From header automatically when full headers are pasted.">
            <input className="input mono max-w-xs" value={from} onChange={(e) => setFrom(e.target.value)} placeholder="example.com" spellCheck={false} />
          </Field>
          <ActionBar onRun={run} runLabel="Inspect signature" running={a.running} disabled={!text.trim()} onCancel={a.cancel} onReset={() => { a.reset(); setText(''); setFrom(''); }} />
          <RunStatus a={a} />
        </div>
      </Panel>
      {r && (r.sigs.length === 0 ? <Notice tone="warn">No DKIM-Signature header was found in the pasted text.</Notice> : (
        <>
          {r.fromSource === 'header' && <div className="text-xs text-muted">Alignment was checked against the From domain read from the pasted headers: {r.fromDomain}.</div>}
          {r.sigs.map((d, n) => (
            <Panel key={n} title={`Signature ${n + 1} of ${r.sigs.length}`} actions={<Badge tone="warn">not verified</Badge>}>
              <div className="space-y-3">
                <KV rows={[
                  ['Signing domain (d)', <span key="d" className="mono">{d.domain || '—'}</span>],
                  ['Selector (s)', <span key="s" className="mono">{d.selector || '—'}</span>],
                  ['Public key lives at', d.selector && d.domain ? <span key="k" className="mono break-all">{d.selector}._domainkey.{d.domain} (TXT, not fetched)</span> : '—'],
                  ['Algorithm (a)', <span key="a" className="mono">{d.algorithm || '—'}</span>],
                  ['Canonicalization (c)', `${d.canonicalization.header} headers / ${d.canonicalization.body} body`],
                  ['Headers signed (h)', <span key="h" className="mono break-all">{d.headersSigned.join(', ') || '—'}</span>],
                  ['Agent identity (i)', <span key="i" className="mono">{d.identity || 'not set'}</span>],
                  ['Signed at (t)', d.signedAt ? new Date(d.signedAt * 1000).toISOString() : 'not set'],
                  ['Expires (x)', d.expiresAt ? new Date(d.expiresAt * 1000).toISOString() : 'not set'],
                  ['Body length limit (l)', d.bodyLimit === null ? 'not set (whole body signed)' : `${d.bodyLimit} bytes`],
                  ['Body hash (bh)', <span key="bh" className="mono break-all">{d.bodyHash || '—'}</span>],
                  ['Signature (b)', d.signatureBytes === null ? '—' : `${d.signatureBytes} bytes decoded`],
                ]} />
                <FindingList findings={d.findings} />
              </div>
            </Panel>
          ))}
        </>
      ))}
    </div>
  );
}
