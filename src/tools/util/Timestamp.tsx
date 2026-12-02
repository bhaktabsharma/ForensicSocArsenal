import { useMemo, useState } from 'react';
import { Download } from 'lucide-react';
import { Badge, CopyButton, ErrorBanner, Field, KV, Notice, Panel, Tabs } from '../../components/ui';
import { instantToEpochs, interpretTimestamp, plausibleFirst, TS_FORMAT_BY_ID, unixUnitByMagnitude, type TsFormatId } from '../../engine/util/timestamps';
import { inputSizeError } from '../../engine/util/textpos';
import { downloadCsv, fileStamp } from '../../lib/export';
import { parseUserDate } from '../../lib/time';
import type { ToolDef } from '../../registry/types';
import { TextIn, useDebounced } from './shared';

type Tab = 'decode' | 'unix' | 'normalize' | 'epochs';
const START: Record<string, Tab> = { auto: 'decode', unix: 'unix', normalize: 'normalize' };
const UNIX_IDS: TsFormatId[] = ['unix-s', 'unix-ms', 'unix-us', 'unix-ns'];

function ZonePicker({ zone, setZone, offset, setOffset }: { zone: 'UTC' | 'local' | 'offset'; setZone: (z: 'UTC' | 'local' | 'offset') => void; offset: string; setOffset: (v: string) => void }) {
  return (
    <div className="flex flex-wrap items-end gap-3">
      <Field label="Zone for text that has none">
        <select className="input !w-auto" value={zone} onChange={(e) => setZone(e.target.value as 'UTC' | 'local' | 'offset')}>
          <option value="UTC">UTC</option>
          <option value="local">This device ({Intl.DateTimeFormat().resolvedOptions().timeZone})</option>
          <option value="offset">Fixed offset…</option>
        </select>
      </Field>
      {zone === 'offset' && <Field label="Offset"><input className="input mono !w-28" value={offset} onChange={(e) => setOffset(e.target.value)} placeholder="+05:30" aria-label="UTC offset" /></Field>}
    </div>
  );
}

function Decode({ only, suggest }: { only?: TsFormatId[]; suggest?: boolean }) {
  const [input, setInput] = useState('');
  const [all, setAll] = useState(true);
  const text = useDebounced(input);
  const r = useMemo(() => (text.trim() ? interpretTimestamp(text, only) : null), [text, only]);
  const sug = suggest ? unixUnitByMagnitude(text) : null;
  const rows = r && r.ok ? plausibleFirst(r.result.candidates).filter((c) => all || c.plausible) : [];

  return (
    <div className="space-y-4">
      <Panel title="Value">
        <div className="space-y-3">
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-64 flex-1"><Field label="Number" hint="Decimal or 0x… hex. Separators are not guessed."><input className="input mono" value={input} onChange={(e) => setInput(e.target.value)} placeholder="133444736000000000" inputMode="decimal" /></Field></div>
            <button className="btn" onClick={() => setInput(String(Math.floor(Date.now() / 1000)))}>Use current Unix time</button>
          </div>
          <label className="flex items-center gap-1.5 text-[13px]"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} /> Also list interpretations outside 1980–2100</label>
        </div>
      </Panel>
      {r && !r.ok && <ErrorBanner message={r.error} />}
      {r && r.ok && (
        <Panel title="Interpretations" pad={false} actions={<button className="btn btn-sm" onClick={() => downloadCsv(['format', 'epoch', 'unit', 'result', 'utc', 'plausible_1980_2100'], rows.map((c) => [c.label, c.epoch, c.unit, c.iso ?? '', c.utc ? 'yes' : 'no (local time of source)', c.plausible ? 'yes' : 'no']), `timestamp-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
          <div className="space-y-3 p-3">
            <Notice>A bare number does not say which epoch it uses. Every format that can represent it is shown. Choose using the source system, the artifact type or neighbouring records, not the first row.</Notice>
            {sug && <Notice tone="warn">By digit count this looks like <strong>{TS_FORMAT_BY_ID[sug].label.toLowerCase()}</strong>. That is a heuristic: confirm it against the source.</Notice>}
            <div className="overflow-auto">
              <table className="w-full text-[13px]">
                <thead><tr className="text-left text-xs text-muted"><th className="py-1.5 pr-3">Format</th><th className="pr-3">Epoch</th><th className="pr-3">Date and time</th><th /></tr></thead>
                <tbody>
                  {rows.map((c) => (
                    <tr key={c.id} className={`border-t border-line/50 align-top ${c.plausible ? '' : 'opacity-60'}`}>
                      <td className="py-1.5 pr-3 font-medium">{c.label}<div className="text-xs font-normal text-muted">{c.unit}</div></td>
                      <td className="pr-3 whitespace-nowrap">{c.epoch}</td>
                      <td className="pr-3">
                        {c.iso ? <span className="mono break-all">{c.iso}{c.utc ? '' : ' (no zone)'}</span> : <span className="text-muted">—</span>}
                        {c.note && <div className="text-xs text-muted">{c.note}</div>}
                      </td>
                      <td className="whitespace-nowrap">{c.plausible && <Badge tone="ok">plausible</Badge>} {c.iso && <CopyButton text={c.iso} />}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </Panel>
      )}
    </div>
  );
}

function Normalize() {
  const [input, setInput] = useState('');
  const [zone, setZone] = useState<'UTC' | 'local' | 'offset'>('UTC');
  const [offset, setOffset] = useState('+00:00');
  const text = useDebounced(input);
  const zoneValue = zone === 'offset' ? offset : zone;
  const rows = useMemo(() => {
    if (inputSizeError(text.length)) return [];
    return text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).slice(0, 5000).map((line) => {
      const p = parseUserDate(line, zoneValue);
      return p.ok ? { line, ok: true as const, iso: p.value.date.toISOString(), zone: p.value.zoneUsed, explicit: p.value.explicitZone } : { line, ok: false as const, reason: p.reason };
    });
  }, [text, zoneValue]);
  const okCount = rows.filter((r) => r.ok).length;

  return (
    <div className="space-y-4">
      <Panel title="Date and time strings">
        <div className="space-y-3">
          <ZonePicker zone={zone} setZone={setZone} offset={offset} setOffset={setOffset} />
          <TextIn label="One per line" value={input} onChange={setInput} rows={7} placeholder={'2026-11-28 14:30:00\n2026-11-28T09:00:00+05:30\nSat, 28 Nov 2026 10:00:00 GMT'} hint="Text that carries its own zone keeps it. For text without one, the zone chosen above is used and recorded in the output. Ambiguous day/month order is rejected, never guessed." />
        </div>
      </Panel>
      {text.length > 0 && inputSizeError(text.length) && <ErrorBanner message={inputSizeError(text.length)!} />}
      {rows.length > 0 && (
        <Panel title={`Results (${okCount} of ${rows.length} normalised)`} pad={false} actions={<button className="btn btn-sm" onClick={() => downloadCsv(['original_text', 'utc', 'zone_used', 'zone_in_text', 'problem'], rows.map((r) => (r.ok ? [r.line, r.iso, r.zone, r.explicit ? 'yes' : 'no', ''] : [r.line, '', '', '', r.reason])), `normalized-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
          <div className="overflow-auto p-3">
            <table className="w-full text-[13px]">
              <thead><tr className="text-left text-xs text-muted"><th className="py-1.5 pr-3">Original</th><th className="pr-3">UTC</th><th>Interpreted in</th></tr></thead>
              <tbody>
                {rows.map((r, i) => (
                  <tr key={i} className="border-t border-line/50 align-top">
                    <td className="mono py-1.5 pr-3 break-all">{r.line}</td>
                    {r.ok ? (
                      <>
                        <td className="mono pr-3 whitespace-nowrap">{r.iso}</td>
                        <td>{r.zone} {r.explicit ? <span className="text-xs text-muted">(from the text)</span> : <span className="text-xs text-muted">(chosen above)</span>}</td>
                      </>
                    ) : (
                      <td colSpan={2} className="text-warn-fg">Rejected: {r.reason}</td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
    </div>
  );
}

function Epochs() {
  const [input, setInput] = useState('');
  const [zone, setZone] = useState<'UTC' | 'local' | 'offset'>('UTC');
  const [offset, setOffset] = useState('+00:00');
  const p = input.trim() ? parseUserDate(input, zone === 'offset' ? offset : zone) : null;
  const vals = p && p.ok ? instantToEpochs(p.value.date.getTime()) : [];

  return (
    <div className="space-y-4">
      <Panel title="Date and time">
        <div className="space-y-3">
          <ZonePicker zone={zone} setZone={setZone} offset={offset} setOffset={setOffset} />
          <Field label="Date and time" hint="ISO 8601 or an RFC 2822 date. Precision is limited to milliseconds."><input className="input mono" value={input} onChange={(e) => setInput(e.target.value)} placeholder="2026-11-28T14:30:00Z" /></Field>
        </div>
      </Panel>
      {p && !p.ok && <ErrorBanner message={p.reason} />}
      {p && p.ok && (
        <Panel title="Epoch values for this instant">
          <div className="space-y-3">
            <KV rows={[['UTC', <span key="u" className="mono">{p.value.date.toISOString()}</span>], ['Interpreted in', p.value.zoneUsed + (p.value.explicitZone ? ' (from the text)' : ' (chosen above)')]]} />
            <table className="w-full text-[13px]">
              <tbody>
                {vals.map((v) => (
                  <tr key={v.id} className="border-t border-line/50 align-top">
                    <td className="py-1.5 pr-3 font-medium">{v.label}<div className="text-xs font-normal text-muted">{v.unit} since {v.epoch}</div></td>
                    <td className="mono break-all">{v.value ?? '—'}{v.note && <div className="font-sans text-xs text-muted">{v.note}</div>}</td>
                    <td>{v.value && <CopyButton text={v.value} />}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
    </div>
  );
}

export default function TimestampTool({ tool }: { tool: ToolDef }) {
  const [tab, setTab] = useState<Tab>(START[String(tool.params?.tab ?? 'auto')] ?? 'decode');
  return (
    <div className="space-y-4">
      <Tabs<Tab> value={tab} onChange={setTab} tabs={[{ id: 'decode', label: 'Decode a number' }, { id: 'unix', label: 'Unix epoch' }, { id: 'normalize', label: 'Normalise dates' }, { id: 'epochs', label: 'Date → epochs' }]} />
      {tab === 'decode' && <Decode />}
      {tab === 'unix' && <Decode only={UNIX_IDS} suggest />}
      {tab === 'normalize' && <Normalize />}
      {tab === 'epochs' && <Epochs />}
    </div>
  );
}
