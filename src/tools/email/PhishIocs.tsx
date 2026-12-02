import { useMemo, useState } from 'react';
import { Download, Save } from 'lucide-react';
import { ActionBar, Badge, CopyButton, Notice, Panel, type Tone } from '../../components/ui';
import { formatBytes } from '../../engine/bytes';
import { extractEmailIocs, type EmailIocResult } from '../../engine/email/phishIocs';
import { defangValue, IOC_LABEL, type IocType } from '../../engine/ioc';
import { useAnalysis } from '../../hooks/useAnalysis';
import { downloadCsv, fileStamp } from '../../lib/export';
import { RunStatus } from '../kit';
import { saveIocs, useEmailInput } from './shared';

const CONF_TONE: Record<string, Tone> = { high: 'ok', medium: 'accent', low: 'neutral' };

export default function PhishIocs() {
  const inp = useEmailInput({
    label: 'Email message (.eml source)',
    placeholder: 'Paste the full message source…',
    fileHint: 'A saved .eml / message source. Attachments are decoded and hashed in memory.',
    rows: 10,
  });
  const [priv, setPriv] = useState(false);
  const [defang, setDefang] = useState(true);
  const [filter, setFilter] = useState<IocType | 'all'>('all');
  const a = useAnalysis<{ res: EmailIocResult; name: string }>();
  const run = () =>
    a.run(async () => {
      const { bytes, name } = await inp.bytes();
      return { res: await extractEmailIocs(bytes, { includePrivateIps: priv }), name };
    }, { input: inp.mode === 'file' ? 'file' : `${inp.text.length.toLocaleString()} characters` });
  const r = a.result;

  const types = useMemo(() => (r ? [...new Set(r.res.iocs.map((i) => i.type))] : []), [r]);
  const shown = useMemo(() => (r ? r.res.iocs.filter((i) => filter === 'all' || i.type === filter) : []), [r, filter]);

  return (
    <div className="space-y-4">
      <Notice tone="warn" title="Indicators are candidates, not conclusions">
        Everything found in an email is listed with where it came from and how confident the extraction is. Sender and From domains may be a spoofed victim brand, and links may be legitimate click-tracking; review before blocking anything. Nothing is looked up or sent anywhere.
      </Notice>
      <Panel title="Message">
        <div className="space-y-3">
          {inp.ui}
          <label className="flex items-center gap-1.5 text-[13px]"><input type="checkbox" checked={priv} onChange={(e) => setPriv(e.target.checked)} /> Include private, loopback and reserved IP addresses</label>
          <ActionBar onRun={run} runLabel="Extract indicators" running={a.running} disabled={!inp.ready} onCancel={a.cancel} onReset={() => { a.reset(); inp.clear(); setFilter('all'); }} />
          <RunStatus a={a} />
        </div>
      </Panel>
      {r && (
        <>
          <Panel
            title={`Indicators (${shown.length}${filter === 'all' ? '' : ` of ${r.res.iocs.length}`})`}
            actions={
              <>
                <CopyButton text={() => shown.map((i) => (defang ? defangValue(i.value, i.type) : i.value)).join('\n')} label="Copy" />
                <button className="btn btn-sm" disabled={shown.length === 0} onClick={() => downloadCsv(['type', 'value', 'source', 'confidence', 'note'], shown.map((i) => [i.type, i.value, i.source, i.confidence, i.note ?? '']), `email-iocs-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>
                <button className="btn btn-sm btn-primary" disabled={shown.length === 0} onClick={() => void saveIocs(shown.map((i) => ({ type: i.type, value: i.value, confidence: i.confidence, notes: `${i.source}${i.note ? `. ${i.note}` : ''}` })), `Phishing IOC Extractor: ${r.name}`)}><Save size={13} /> Save {shown.length} to IOC manager</button>
              </>
            }
          >
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-3 text-[13px]">
                <label className="flex items-center gap-1.5">Type
                  <select className="input !w-auto" value={filter} onChange={(e) => setFilter(e.target.value as IocType | 'all')}>
                    <option value="all">All</option>
                    {types.map((t) => <option key={t} value={t}>{IOC_LABEL[t]}</option>)}
                  </select>
                </label>
                <label className="flex items-center gap-1.5"><input type="checkbox" checked={defang} onChange={(e) => setDefang(e.target.checked)} /> Show defanged (saved values are unchanged)</label>
              </div>
              {shown.length === 0 ? <div className="text-[13px] text-muted">No indicators of this kind were found.</div> : (
                <div className="overflow-auto">
                  <table className="w-full min-w-[720px] text-[13px]">
                    <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Type</th><th className="pr-3">Value</th><th className="pr-3">Found in</th><th>Confidence</th></tr></thead>
                    <tbody>
                      {shown.map((i, k) => (
                        <tr key={k} className="border-t border-line/50 align-top">
                          <td className="py-1 pr-3 whitespace-nowrap">{IOC_LABEL[i.type]}</td>
                          <td className="mono break-all pr-3">{defang ? defangValue(i.value, i.type) : i.value}</td>
                          <td className="pr-3 text-xs">{i.source}{i.note ? <div className="mt-0.5 text-muted">{i.note}</div> : null}</td>
                          <td><Badge tone={CONF_TONE[i.confidence]}>{i.confidence}</Badge></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </Panel>
          {r.res.attachments.length > 0 && (
            <Panel title={`Attachment hashes (${r.res.attachments.length})`}>
              <div className="overflow-auto">
                <table className="w-full min-w-[640px] text-[13px]">
                  <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">File</th><th className="pr-3">Size</th><th>SHA-256</th></tr></thead>
                  <tbody>{r.res.attachments.map((x, k) => <tr key={k} className="border-t border-line/50 align-top"><td className="mono break-all py-1 pr-3">{x.part.filename || '(no name)'}</td><td className="pr-3">{formatBytes(x.part.size)}</td><td className="mono break-all text-xs">{x.sha256}</td></tr>)}</tbody>
                </table>
              </div>
            </Panel>
          )}
        </>
      )}
    </div>
  );
}
