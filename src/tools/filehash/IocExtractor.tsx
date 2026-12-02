import { useMemo, useState } from 'react';
import { Download, Save } from 'lucide-react';
import { FileDropzone } from '../../components/FileDropzone';
import { VirtualTable, type Column } from '../../components/VirtualTable';
import { ActionBar, Badge, CopyButton, Notice, Panel } from '../../components/ui';
import { addIocs } from '../../db/repo';
import { defangValue, extractIocs, IOC_LABEL, IOC_TYPES, type IocMatch, type IocType } from '../../engine/ioc';
import { inputSizeError } from '../../engine/util/textpos';
import { useAnalysis } from '../../hooks/useAnalysis';
import { useLoadedFiles } from '../../hooks/useLoadedFiles';
import { downloadCsv, downloadJson, downloadText, fileStamp } from '../../lib/export';
import { errorMessage } from '../../lib/format';
import { notify } from '../../lib/notify';
import { getPrefs } from '../../lib/prefs';
import { runTask } from '../../workers/client';
import { Segmented, RunStatus } from '../kit';
import { TextIn } from '../util/shared';

interface Out { iocs: IocMatch[]; source: string; scannedBytes?: number; truncatedInput?: boolean; stringCount?: number }
const CONF_TONE = { high: 'ok', medium: 'accent', low: 'warn' } as const;
const k = (m: IocMatch) => `${m.type}\u0000${m.key}`;

export default function IocExtractor() {
  const [mode, setMode] = useState<'text' | 'file'>('text');
  const [text, setText] = useState('');
  const files = useLoadedFiles({ multiple: false });
  const [types, setTypes] = useState<IocType[]>([...IOC_TYPES]);
  const [refang, setRefang] = useState(true);
  const [low, setLow] = useState(false);
  const [maxMB, setMaxMB] = useState(256);
  const [filter, setFilter] = useState<IocType | 'all'>('all');
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [saving, setSaving] = useState(false);
  const a = useAnalysis<Out>();
  const file = files.files[0]?.file ?? null;

  const run = () => {
    setPicked(new Set());
    return a.run(async ({ signal, progress }) => {
      if (mode === 'text') {
        const err = inputSizeError(text.length);
        if (err) throw new Error(err);
        return { iocs: extractIocs(text, { types, refang, includeLowConfidence: low }), source: 'pasted text' };
      }
      const r = await runTask('iocFile', { blob: file!, maxBytes: maxMB * 1024 * 1024, types, refang, includeLowConfidence: low }, { signal, onProgress: progress });
      return { ...r, source: file!.name };
    }, { input: mode === 'text' ? `${text.length.toLocaleString()} characters` : file!.name });
  };

  const r = a.result;
  const rows = useMemo(() => (r ? r.iocs.filter((m) => filter === 'all' || m.type === filter) : []), [r, filter]);
  const chosen = r ? r.iocs.filter((m) => picked.has(k(m))) : [];
  const exportRows = chosen.length > 0 ? chosen : rows;
  const toggleAll = (on: boolean) => setPicked(on ? new Set(rows.map(k)) : new Set());

  const save = async () => {
    if (!r || chosen.length === 0) return;
    setSaving(true);
    try {
      const p = getPrefs();
      const res = await addIocs(chosen.map((m) => ({ type: m.type, value: m.value, caseId: p.currentCaseId, source: `IOC Extractor: ${r.source}`, confidence: m.confidence, notes: m.notes.join(' ') })));
      notify(res.invalid.length ? 'warn' : 'success', `Saved ${res.added} indicator${res.added === 1 ? '' : 's'}`, `${res.duplicates} already existed${res.invalid.length ? `; ${res.invalid.length} rejected as invalid` : ''}.`);
    } catch (e) {
      notify('error', 'Could not save indicators', errorMessage(e));
    } finally {
      setSaving(false);
    }
  };

  const cols: Column<IocMatch>[] = [
    { key: 'sel', header: '', width: '28px', render: (m) => <input type="checkbox" aria-label={`Select ${m.value}`} checked={picked.has(k(m))} onChange={(e) => setPicked((s) => { const n = new Set(s); if (e.target.checked) n.add(k(m)); else n.delete(k(m)); return n; })} /> },
    { key: 't', header: 'Type', width: '110px', render: (m) => IOC_LABEL[m.type] },
    { key: 'v', header: 'Value', width: '1fr', render: (m) => <span className="mono" title={m.value}>{m.value}</span> },
    { key: 'c', header: 'Seen', width: '56px', render: (m) => m.count.toLocaleString() },
    { key: 'f', header: 'Confidence', width: '96px', render: (m) => <span title={m.notes.join(' ')}><Badge tone={CONF_TONE[m.confidence]}>{m.confidence}</Badge></span> },
    { key: 'o', header: 'First at', width: '90px', render: (m) => <span className="mono">{m.firstOffset.toString(16)}</span> },
  ];
  const typeCounts = r ? IOC_TYPES.map((t) => [t, r.iocs.filter((m) => m.type === t).length] as const).filter(([, n]) => n > 0) : [];

  return (
    <div className="space-y-4">
      <Panel title="Source">
        <div className="space-y-3">
          <Segmented label="Source" value={mode} onChange={setMode} options={[{ id: 'text', label: 'Pasted text' }, { id: 'file', label: 'File (via its strings)' }]} />
          {mode === 'text' ? <TextIn label="Text" value={text} onChange={setText} rows={8} placeholder="Paste a report, email headers, log lines or a script…" /> : (
            <>
              <FileDropzone api={files} hint="Any file. Binary files are searched through their ASCII and UTF-16LE strings." />
              <label className="flex items-center gap-2 text-[13px]">Scan at most <input type="number" min={1} max={4096} className="input mono !w-24" value={maxMB} onChange={(e) => setMaxMB(Math.max(1, Math.min(4096, Number(e.target.value) || 256)))} /> MiB</label>
            </>
          )}
          <fieldset className="flex flex-wrap gap-x-4 gap-y-1.5">
            <legend className="label">Indicator types</legend>
            {IOC_TYPES.map((t) => <label key={t} className="flex items-center gap-1.5 text-[13px]"><input type="checkbox" checked={types.includes(t)} onChange={(e) => setTypes((s) => (e.target.checked ? IOC_TYPES.filter((x) => x === t || s.includes(x)) : s.filter((x) => x !== t)))} />{IOC_LABEL[t]}</label>)}
          </fieldset>
          <div className="flex flex-wrap gap-4">
            <label className="flex items-center gap-1.5 text-[13px]"><input type="checkbox" checked={refang} onChange={(e) => setRefang(e.target.checked)} /> Convert defanged text first (hxxp, [.], [@])</label>
            <label className="flex items-center gap-1.5 text-[13px]"><input type="checkbox" checked={low} onChange={(e) => setLow(e.target.checked)} /> Include low-confidence matches</label>
          </div>
          <ActionBar onRun={run} runLabel="Extract indicators" running={a.running} disabled={types.length === 0 || (mode === 'text' ? !text.trim() : !file)} onCancel={a.cancel} onReset={() => { a.reset(); files.clear(); setText(''); setPicked(new Set()); }} />
          <RunStatus a={a} />
        </div>
      </Panel>
      {r?.truncatedInput && <Notice tone="warn" title="Partial scan">Only the first {maxMB} MiB were scanned.</Notice>}
      {r && (
        <Panel
          title={`Indicators (${rows.length.toLocaleString()}${rows.length !== r.iocs.length ? ` of ${r.iocs.length.toLocaleString()}` : ''})`}
          actions={
            <>
              <CopyButton text={() => exportRows.map((m) => defangValue(m.value, m.type)).join('\n')} label="Copy defanged" />
              <button className="btn btn-sm" onClick={() => downloadText(exportRows.map((m) => defangValue(m.value, m.type)).join('\n'), `iocs-defanged-${fileStamp()}.txt`)}><Download size={13} /> Defanged TXT</button>
              <button className="btn btn-sm" onClick={() => downloadCsv(['type', 'value', 'count', 'confidence', 'first_offset', 'notes'], exportRows.map((m) => [m.type, m.value, m.count, m.confidence, m.firstOffset, m.notes.join(' ')]), `iocs-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>
              <button className="btn btn-sm" onClick={() => downloadJson({ source: r.source, extractedAt: new Date().toISOString(), indicators: exportRows }, `iocs-${fileStamp()}.json`)}><Download size={13} /> JSON</button>
              <button className="btn btn-sm btn-primary" onClick={() => void save()} disabled={chosen.length === 0 || saving}><Save size={13} /> Save {chosen.length || ''} to IOC manager</button>
            </>
          }
        >
          <div className="space-y-3">
            {r.iocs.length === 0 ? <Notice>No indicators were found{!low ? '. Low-confidence matches are hidden; tick "Include low-confidence matches" to see them' : ''}.</Notice> : (
              <>
                <div className="flex flex-wrap items-center gap-2">
                  <button className={`badge ${filter === 'all' ? 'border-accent text-accent' : ''}`} onClick={() => setFilter('all')}>all {r.iocs.length}</button>
                  {typeCounts.map(([t, n]) => <button key={t} className={`badge ${filter === t ? 'border-accent text-accent' : ''}`} onClick={() => setFilter(t)}>{IOC_LABEL[t]} {n}</button>)}
                  <button className="btn btn-sm btn-ghost" onClick={() => toggleAll(picked.size < rows.length)}>{picked.size < rows.length ? 'Select all shown' : 'Clear selection'}</button>
                </div>
                <VirtualTable rows={rows} columns={cols} getKey={(m) => k(m)} height={420} />
                <p className="text-xs text-muted">Exports and copies use the selected rows, or everything shown when none are selected. Saving needs a selection and goes to the current case ({getPrefs().currentCaseId ?? 'no case selected: global'}). Extraction is pattern-based: confirm before acting. {r.stringCount !== undefined ? `${r.stringCount.toLocaleString()} strings were searched.` : ''}</p>
              </>
            )}
          </div>
        </Panel>
      )}
    </div>
  );
}
