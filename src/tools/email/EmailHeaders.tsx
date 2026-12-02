import { useMemo } from 'react';
import { Download, Save } from 'lucide-react';
import { ActionBar, Badge, CopyButton, KV, Notice, Panel, type Tone } from '../../components/ui';
import { addTimelineEvents } from '../../db/repo';
import { analyzeHeaders, type HeaderAnalysis } from '../../engine/email/headers';
import { formatDuration, type ReceivedHop } from '../../engine/email/received';
import { zoneLabel, type Mailbox } from '../../engine/email/text';
import { useAnalysis } from '../../hooks/useAnalysis';
import { downloadCsv, fileStamp } from '../../lib/export';
import { errorMessage } from '../../lib/format';
import { notify } from '../../lib/notify';
import { getPrefs } from '../../lib/prefs';
import type { ToolDef } from '../../registry/types';
import { RunStatus } from '../kit';
import { decodeHead, FindingList, fmtUtc, saveIocs, TRUST_NOTE, useEmailInput } from './shared';

type View = 'headers' | 'sender-ip' | 'auth' | 'timeline';
interface Out {
  h: HeaderAnalysis;
  name: string;
}

const RESULT_TONE = (r: string): Tone => (r === 'pass' ? 'ok' : ['fail', 'permerror', 'temperror', 'hardfail'].includes(r) ? 'danger' : r === 'softfail' ? 'warn' : 'neutral');
const boxes = (l: Mailbox[]) => (l.length ? l.map((m) => (m.display ? `${m.display} <${m.address}>` : m.address)).join(', ') : '—');

const TITLES: Record<View, string> = {
  headers: 'Analyze headers',
  'sender-ip': 'Extract sender IPs',
  auth: 'Summarise authentication',
  timeline: 'Build hop timeline',
};

export default function EmailHeaders({ tool }: { tool: ToolDef }) {
  const view = ((tool.params?.view as View | undefined) ?? 'headers') as View;
  const inp = useEmailInput({
    label: 'Email headers (or the whole message)',
    placeholder: 'Received: from mail.example.com (…)\nFrom: …\nSubject: …',
    hint: 'Gmail: ⋮ → Show original. Outlook: File → Properties → Internet headers. Thunderbird: View → Message Source.',
    fileHint: '.eml, .txt or any saved message. Only the header block is read.',
  });
  const a = useAnalysis<Out>();
  const run = () =>
    a.run(async () => {
      const { bytes, name } = await inp.bytes();
      return { h: analyzeHeaders(decodeHead(bytes)), name };
    }, { input: inp.mode === 'file' ? 'file' : `${inp.text.length.toLocaleString()} characters` });
  const r = a.result;

  return (
    <div className="space-y-4">
      {TRUST_NOTE}
      <Panel title="Message">
        <div className="space-y-3">
          {inp.ui}
          <ActionBar onRun={run} runLabel={TITLES[view]} running={a.running} disabled={!inp.ready} onCancel={a.cancel} onReset={() => { a.reset(); inp.clear(); }} />
          <RunStatus a={a} />
        </div>
      </Panel>
      {r && (view === 'headers' ? <Overview h={r.h} name={r.name} /> : view === 'sender-ip' ? <SenderIps h={r.h} name={r.name} /> : view === 'auth' ? <AuthView h={r.h} /> : <TimelineView h={r.h} name={r.name} />)}
    </div>
  );
}

// ---------------------------------------------------------------------------

function Summary({ h }: { h: HeaderAnalysis }) {
  const s = h.summary;
  const d = s.date;
  return (
    <Panel title="Summary">
      <KV rows={[
        ['From', <span key="f" className="break-all">{boxes(s.from)}</span>],
        ['Reply-To', <span key="r" className="break-all">{boxes(s.replyTo)}</span>],
        ['Return-Path', <span key="p" className="break-all">{boxes(s.returnPath)}</span>],
        ['To', <span key="t" className="break-all">{boxes(s.to)}</span>],
        ['Subject', s.subject || '—'],
        ['Date (as written)', s.dateText ? <span key="d" className="mono">{s.dateText}</span> : '—'],
        ['Date (UTC)', d ? (d.ok ? <span key="u" className="mono">{fmtUtc(d.ms)} <span className="font-sans text-xs text-muted">· written in zone {zoneLabel(d)}</span></span> : <span key="e" className="text-warn">{d.reason}</span>) : '—'],
        ['Message-ID', <span key="m" className="mono break-all">{s.messageId || '—'}</span>],
        ['Mail client', s.mailer || '—'],
        ['Header fields', `${h.fields.length}`],
      ]} />
    </Panel>
  );
}

function HopRows({ h }: { h: HeaderAnalysis }) {
  const deltas = new Map(h.received.timings.map((t) => [t.to, t]));
  return (
    <div className="overflow-auto">
      <table className="w-full min-w-[820px] text-[13px]">
        <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-2">Header</th><th className="pr-2">From (as claimed)</th><th className="pr-2">By</th><th className="pr-2">With</th><th className="pr-2">Addresses</th><th className="pr-2">Time (UTC)</th><th>Since previous hop</th></tr></thead>
        <tbody>
          {h.received.chronological.map((hop, i) => {
            const t = deltas.get(i);
            return (
              <tr key={hop.index} className="border-t border-line/50 align-top">
                <td className="mono py-1 pr-2">#{hop.index + 1}</td>
                <td className="mono break-all pr-2">{hop.fromHost ?? '—'}{hop.helo && hop.helo !== hop.fromHost ? <div className="text-xs text-muted">HELO {hop.helo}</div> : null}</td>
                <td className="mono break-all pr-2">{hop.by ?? '—'}</td>
                <td className="pr-2">{hop.protocol ?? '—'} {hop.tls ? <Badge tone="ok" title="The header shows TLS">TLS</Badge> : null}</td>
                <td className="mono pr-2">{hop.ips.filter((x) => x.where === 'from').map((x) => <div key={x.ip}>{x.ip} <span className="font-sans text-xs text-muted">{x.isPublic ? 'public' : x.scope}</span></div>)}{hop.ips.filter((x) => x.where === 'from').length === 0 ? '—' : null}</td>
                <td className="mono pr-2">{hop.date?.ok ? <>{fmtUtc(hop.date.ms)}<div className="font-sans text-xs text-muted">written {hop.dateText}</div></> : <span className="text-warn" title={hop.dateText}>{hop.date && !hop.date.ok ? hop.date.reason : 'no date'}</span>}</td>
                <td>{t ? <span className={t.flag === 'negative' ? 'text-danger' : t.flag === 'long' ? 'text-warn' : ''}>{formatDuration(t.deltaSeconds)}{t.flag === 'negative' ? ' (backwards)' : ''}</span> : '—'}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function Overview({ h, name }: { h: HeaderAnalysis; name: string }) {
  return (
    <>
      <Panel title={`Findings (${h.findings.filter((f) => f.severity !== 'info').length} notable, ${h.findings.length} total)`}>
        <FindingList findings={h.findings} empty="No inconsistencies were detected in these headers. Forged headers can still look consistent." />
      </Panel>
      <Summary h={h} />
      <Panel title={`Delivery path (${h.received.hops.length} hop${h.received.hops.length === 1 ? '' : 's'}, oldest first)`}>
        {h.received.hops.length === 0 ? <div className="text-[13px] text-muted">No Received headers.</div> : (
          <div className="space-y-2">
            <HopRows h={h} />
            {h.received.totalSeconds !== null && <div className="text-xs text-muted">Oldest to newest dated hop: {formatDuration(h.received.totalSeconds)}. Header # is the position from the top (#1 was added last). Times are the servers' own clocks.</div>}
          </div>
        )}
      </Panel>
      <Panel title={`Candidate sender addresses (${h.ips.length})`}>
        <IpTable h={h} />
      </Panel>
      {(h.auth.authResults.length + h.auth.receivedSpf.length + h.auth.dkim.length > 0) && (
        <Panel title="Authentication claims (see the Email Authentication Analyzer for detail)">
          <ul className="space-y-1 text-[13px]">
            {h.auth.authResults.flatMap((x) => x.results.map((r) => <li key={`${x.index}${r.method}`}><span className="mono">{r.method}</span> <Badge tone={RESULT_TONE(r.result)}>{r.result}</Badge> <span className="text-xs text-muted">by {x.authservId || 'unknown server'} (header #{x.index + 1})</span></li>))}
            {h.auth.dkim.map((d) => <li key={d.index}><span className="mono">DKIM-Signature</span> d={d.domain || '?'} s={d.selector || '?'} <Badge tone="warn">not verified</Badge></li>)}
          </ul>
        </Panel>
      )}
      <Panel title={`All header fields (${h.fields.length})`} actions={<button className="btn btn-sm" onClick={() => downloadCsv(['index', 'name', 'value'], h.fields.map((f) => [f.index + 1, f.name, f.value]), `headers-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
        <details>
          <summary className="cursor-pointer text-[13px] text-muted">Show every header exactly as parsed ({name})</summary>
          <div className="mt-2 max-h-96 overflow-auto">
            <table className="w-full text-[13px]"><tbody>
              {h.fields.map((f) => <tr key={f.index} className="border-t border-line/50 align-top"><td className="mono py-1 pr-3 text-muted">{f.index + 1}</td><td className="mono pr-3 whitespace-nowrap">{f.name}</td><td className="mono break-all">{f.value}</td></tr>)}
            </tbody></table>
          </div>
        </details>
      </Panel>
    </>
  );
}

function IpTable({ h }: { h: HeaderAnalysis }) {
  if (h.ips.length === 0) return <div className="text-[13px] text-muted">No IP addresses were found in the Received, X-Originating-IP, X-Sender-IP or Received-SPF headers.</div>;
  return (
    <div className="overflow-auto">
      <table className="w-full text-[13px]">
        <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Address</th><th className="pr-3">Scope</th><th>Claimed by</th></tr></thead>
        <tbody>
          {h.ips.map((x) => (
            <tr key={`${x.ip}${x.source}`} className="border-t border-line/50">
              <td className="mono py-1 pr-3">{x.ip}</td>
              <td className="pr-3"><Badge tone={x.isPublic ? 'accent' : 'neutral'}>{x.isPublic ? 'public' : x.scope}</Badge></td>
              <td className="text-muted">{x.source}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function SenderIps({ h, name }: { h: HeaderAnalysis; name: string }) {
  const publics = useMemo(() => [...new Map(h.ips.filter((x) => x.isPublic).map((x) => [x.ip, x])).values()], [h]);
  const o = h.oldestPublicIp;
  return (
    <>
      <Panel
        title={`Sender addresses (${h.ips.length})`}
        actions={
          <>
            <CopyButton text={() => publics.map((x) => x.ip).join('\n')} label="Copy public IPs" />
            <button className="btn btn-sm" onClick={() => downloadCsv(['ip', 'scope', 'public', 'source'], h.ips.map((x) => [x.ip, x.scope, x.isPublic ? 'yes' : 'no', x.source]), `sender-ips-${fileStamp()}.csv`)} disabled={h.ips.length === 0}><Download size={13} /> CSV</button>
            <button className="btn btn-sm btn-primary" disabled={publics.length === 0} onClick={() => void saveIocs(publics.map((x) => ({ type: x.version === 4 ? 'ipv4' : 'ipv6', value: x.ip, confidence: x.source.startsWith('Received') ? 'medium' : 'low', notes: `Claimed by ${x.source}. Only hops added by servers you trust are reliable.` })), `Email Sender IP Extractor: ${name}`)}><Save size={13} /> Save {publics.length} public to IOC manager</button>
          </>
        }
      >
        <div className="space-y-3">
          {o ? <Notice tone="accent" title="Oldest public address in the chain (a claim)">{o.ip} appears in {o.source}. If the sender pre-inserted Received headers, this can be fake; confirm that the hop below it was added by a server you trust.</Notice> : <Notice>No public address was found in the Received chain.</Notice>}
          <IpTable h={h} />
          <p className="text-xs text-muted">Private, loopback and documentation ranges are listed but not offered as indicators. Addresses are not looked up or geolocated: that would send them to a third party.</p>
        </div>
      </Panel>
      <Panel title="Findings that affect how far to trust these addresses"><FindingList findings={h.findings.filter((f) => ['time-backwards', 'duplicate-from', 'no-received', 'hop-date', 'many-hops', 'parse-warning'].includes(f.code))} empty="No chain inconsistencies were detected." /></Panel>
    </>
  );
}

function AuthView({ h }: { h: HeaderAnalysis }) {
  const a = h.auth;
  return (
    <>
      <Notice tone="warn" title="These are the results the headers CLAIM">
        Nothing is re-checked here: no DNS lookups, no signature verification. An Authentication-Results header is meaningful only if your own receiving server added it; senders can forge the rest.
      </Notice>
      <Panel title={`Findings (${a.findings.length})`}><FindingList findings={a.findings} empty="No authentication inconsistencies were detected." /></Panel>
      {a.authResults.length === 0 && <Panel title="Authentication-Results"><div className="text-[13px] text-muted">No Authentication-Results headers.</div></Panel>}
      {a.authResults.map((x) => (
        <Panel key={x.index} title={`Authentication-Results, header #${x.index + 1} (added by "${x.authservId || 'unknown'}")`}>
          {x.results.length === 0 ? <div className="text-[13px] text-muted">{x.noResults ? 'The server reported "none": it performed no checks.' : 'No results could be parsed.'}</div> : (
            <table className="w-full text-[13px]">
              <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Method</th><th className="pr-3">Result</th><th>Detail</th></tr></thead>
              <tbody>
                {x.results.map((r, i) => (
                  <tr key={i} className="border-t border-line/50 align-top">
                    <td className="mono py-1 pr-3">{r.method}</td>
                    <td className="pr-3"><Badge tone={RESULT_TONE(r.result)}>{r.result}</Badge></td>
                    <td className="mono break-all text-xs">{[...Object.entries(r.props).map(([k, v]) => `${k}=${v}`), r.reason ? `reason="${r.reason}"` : '', r.comment ? `(${r.comment})` : ''].filter(Boolean).join('  ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
      ))}
      {a.receivedSpf.map((s) => (
        <Panel key={s.index} title={`Received-SPF, header #${s.index + 1}`}>
          <KV rows={[['Result', <Badge key="r" tone={RESULT_TONE(s.result)}>{s.result || 'unknown'}</Badge>], ...Object.entries(s.props).map(([k, v]) => [k, <span key={k} className="mono break-all">{v}</span>] as [string, React.ReactNode]), ...(s.comment ? ([['Comment', s.comment]] as [string, React.ReactNode][]) : [])]} />
        </Panel>
      ))}
      {a.dkim.map((d) => (
        <Panel key={d.index} title={`DKIM-Signature, header #${d.index + 1}`} actions={<Badge tone="warn">signature not verified</Badge>}>
          <div className="space-y-3">
            <KV rows={[
              ['Signing domain (d=)', <span key="d" className="mono">{d.domain || '—'}</span>],
              ['Selector (s=)', <span key="s" className="mono">{d.selector || '—'}</span>],
              ['Algorithm (a=)', <span key="a" className="mono">{d.algorithm || '—'}</span>],
              ['Canonicalization', `${d.canonicalization.header}/${d.canonicalization.body} (header/body)`],
              ['Headers signed (h=)', <span key="h" className="mono break-all">{d.headersSigned.join(', ') || '—'}</span>],
              ['Signed at (t=)', d.signedAt ? new Date(d.signedAt * 1000).toISOString() : '—'],
              ['Expires (x=)', d.expiresAt ? new Date(d.expiresAt * 1000).toISOString() : '—'],
            ]} />
            <FindingList findings={d.findings.filter((f) => f.code !== 'not-verified')} empty="No problems found in the tags of this signature." />
          </div>
        </Panel>
      ))}
      {a.arc.length > 0 && <Panel title="ARC"><div className="text-[13px] text-muted">{a.arc.length} ARC header(s) present (instances {[...new Set(a.arc.map((x) => x.instance))].sort().join(', ')}). They are listed only: the ARC chain is not validated here.</div></Panel>}
    </>
  );
}

function hopSummary(hop: ReceivedHop): string {
  return `Received #${hop.index + 1}: ${hop.fromHost ?? '?'} → ${hop.by ?? '?'}${hop.protocol ? ` (${hop.protocol})` : ''}`;
}

function TimelineView({ h, name }: { h: HeaderAnalysis; name: string }) {
  const dated = h.received.chronological.filter((x) => x.date?.ok);
  const max = Math.max(1, ...h.received.timings.map((t) => Math.max(0, t.deltaSeconds)));
  const deltas = new Map(h.received.timings.map((t) => [t.to, t]));
  const dateOk = h.summary.date?.ok ? h.summary.date : null;

  const add = async () => {
    const events = dated.map((hop) => {
      const d = hop.date as Extract<NonNullable<typeof hop.date>, { ok: true }>;
      return {
        caseId: getPrefs().currentCaseId, timestamp: d.ms, originalTimestamp: hop.dateText ?? '', timezone: zoneLabel(d), source: `email: ${name}`, category: 'email-hop', summary: hopSummary(hop),
        details: [hop.ips.filter((i) => i.where === 'from').map((i) => i.ip).join(', ') && `from address ${hop.ips.filter((i) => i.where === 'from').map((i) => i.ip).join(', ')}`, hop.id && `queue id ${hop.id}`, 'Time is the server clock as written in the Received header; hops below your own trusted servers can be forged.'].filter(Boolean).join('. '),
      };
    });
    if (dateOk) events.push({ caseId: getPrefs().currentCaseId, timestamp: dateOk.ms, originalTimestamp: h.summary.dateText, timezone: zoneLabel(dateOk), source: `email: ${name}`, category: 'email-date-claimed', summary: `Date header (set by the sender): ${h.summary.subject || '(no subject)'}`, details: 'Claimed by the sender; not a server timestamp.' });
    try {
      const n = await addTimelineEvents(events);
      notify('success', 'Added to timeline', `${n} event${n === 1 ? '' : 's'} recorded with the original timestamp text and zone.`);
    } catch (e) {
      notify('error', 'Could not add events', errorMessage(e));
    }
  };

  return (
    <>
      <Panel
        title={`Hop timeline (${dated.length} dated of ${h.received.hops.length})`}
        actions={
          <>
            <button className="btn btn-sm" disabled={dated.length === 0} onClick={() => downloadCsv(['header', 'from', 'by', 'protocol', 'time_as_written', 'utc', 'seconds_since_previous'], h.received.chronological.map((x, i) => [x.index + 1, x.fromHost ?? '', x.by ?? '', x.protocol ?? '', x.dateText ?? '', x.date?.ok ? x.date.iso : '', deltas.get(i)?.deltaSeconds ?? ''] as (string | number)[]), `email-timeline-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>
            <button className="btn btn-sm btn-primary" disabled={dated.length === 0} onClick={() => void add()}><Save size={13} /> Add {dated.length + (dateOk ? 1 : 0)} to timeline</button>
          </>
        }
      >
        {h.received.hops.length === 0 ? <div className="text-[13px] text-muted">No Received headers, so there is no delivery timeline.</div> : (
          <div className="space-y-3">
            <HopRows h={h} />
            <div className="space-y-1" aria-label="Delay between hops">
              {h.received.timings.map((t) => (
                <div key={`${t.from}-${t.to}`} className="flex items-center gap-2 text-xs">
                  <span className="w-28 shrink-0 text-muted">#{h.received.chronological[t.from].index + 1} → #{h.received.chronological[t.to].index + 1}</span>
                  <div className="h-2 flex-1 rounded bg-bg2"><div className={`h-2 rounded ${t.flag === 'negative' ? 'bg-danger' : t.flag === 'long' ? 'bg-warn' : 'bg-accent'}`} style={{ width: `${t.deltaSeconds <= 0 ? 1 : Math.max(1, (t.deltaSeconds / max) * 100)}%` }} /></div>
                  <span className="w-24 shrink-0 text-right mono">{formatDuration(t.deltaSeconds)}</span>
                </div>
              ))}
            </div>
            {dateOk && <p className="text-xs text-muted">The Date header ({h.summary.dateText}) is set by the sender's mail client, so it is listed as claimed, not as a server time.</p>}
          </div>
        )}
      </Panel>
      <Panel title="Findings about timing"><FindingList findings={h.findings.filter((f) => ['time-backwards', 'long-delay', 'hop-date', 'date-after-receipt', 'date-long-before', 'weekday-mismatch', 'bad-date', 'no-received'].includes(f.code))} empty="Timestamps look consistent. They are still only the clocks the servers reported." /></Panel>
    </>
  );
}
