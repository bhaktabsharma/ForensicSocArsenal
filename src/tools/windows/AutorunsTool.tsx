import { useMemo, useState, type ReactNode } from 'react';
import { Download, Save } from 'lucide-react';
import { ActionBar, Badge, KV, Notice, Panel, SeverityBadge, Stat, Tabs } from '../../components/ui';
import { VirtualTable, type Column } from '../../components/VirtualTable';
import { extractIocs } from '../../engine/ioc';
import { escapeControls } from '../../engine/linux/processParse';
import { ipInfo } from '../../engine/logs/ip';
import { analyzeAutorun, AUTORUN_RULES, diffAutoruns, isFlagged, parseAutoruns, type AutorunAnalysis, type AutorunChange, type AutorunEntry } from '../../engine/windows/autoruns';
import { WIN_RULE_INFO, type CommandFinding, type Severity } from '../../engine/windows/winCommand';
import { useAnalysis } from '../../hooks/useAnalysis';
import { downloadCsv, fileStamp } from '../../lib/export';
import type { ToolDef } from '../../registry/types';
import { saveIocs, type SaveIoc } from '../email/shared';
import { RunStatus } from '../kit';
import { FindingsDetail, RuleCatalogue, SeverityStats, SEVERITIES } from '../linux/commandViews';
import { useDebounced } from '../util/shared';
import { DecodedBlocks, loadNotes, num, useTextSources } from './shared';

type TabId = 'entries' | 'categories' | 'findings' | 'changes' | 'read' | 'rules';

interface FileInfo {
  name: string;
  entries: number;
  notes: string[];
}
interface Result {
  entries: AutorunEntry[];
  baseline: AutorunEntry[] | null;
  signatureData: boolean;
  hashData: boolean;
  files: FileInfo[];
  baselineFiles: FileInfo[];
  loadNotes: string[];
  cap: boolean;
}

const MAX_ENTRIES = 200_000;

function parseAll(loaded: { name: string; text: string }[]) {
  const entries: AutorunEntry[] = [];
  const files: FileInfo[] = [];
  let signatureData = false;
  let hashData = false;
  let cap = false;
  for (const l of loaded) {
    const p = parseAutoruns(l.text, l.name, entries.length + 1);
    const room = MAX_ENTRIES - entries.length;
    if (p.entries.length > room) cap = true;
    entries.push(...p.entries.slice(0, Math.max(0, room)));
    signatureData ||= p.signatureData;
    hashData ||= p.hashData;
    files.push({ name: l.name, entries: p.entries.length, notes: p.notes });
  }
  return { entries, files, signatureData, hashData, cap };
}

export default function AutorunsTool({ tool }: { tool: ToolDef }) {
  void tool;
  const main = useTextSources({ hint: 'Drop Autoruns exports: autorunsc -a * -c -h -s (CSV), the -ct tab-separated form, or the Autoruns "Save" CSV. Adding -h (hashes) and -s (verify signatures) makes the export much more useful.' });
  const base = useTextSources({ hint: 'Drop an export from a known-good machine, a gold image, or the same machine earlier.' });
  const a = useAnalysis<Result>();
  const [tab, setTab] = useState<TabId>('entries');
  const [text, setText] = useState('');
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  const [sev, setSev] = useState<'all' | Severity>('all');
  const [cat, setCat] = useState('all');
  const [sel, setSel] = useState<AutorunAnalysis | null>(null);
  const q = useDebounced(text.trim().toLowerCase());

  const run = () =>
    a.run(async (ctx) => {
      const loaded = await main.load(ctx);
      const bl = base.count > 0 ? await base.load(ctx) : [];
      const cur = parseAll(loaded);
      const b = bl.length ? parseAll(bl) : null;
      setTab('entries');
      setSel(null);
      return { entries: cur.entries, baseline: b ? b.entries : null, signatureData: cur.signatureData, hashData: cur.hashData, files: cur.files, baselineFiles: b?.files ?? [], loadNotes: loadNotes([...loaded, ...bl]), cap: cur.cap || !!b?.cap };
    }, { input: `${main.count} file${main.count === 1 ? '' : 's'}${base.count ? ` + ${base.count} baseline` : ''}` });

  const r = a.result;
  const analyses = useMemo(() => (r ? r.entries.map((e) => analyzeAutorun(e, r.signatureData)) : []), [r]);
  const changes = useMemo<AutorunChange[]>(() => (r?.baseline ? diffAutoruns(r.baseline, r.entries) : []), [r]);
  const categories = useMemo(() => {
    const m = new Map<string, { n: number; flagged: number; unverified: number }>();
    for (const x of analyses) {
      const k = x.entry.category || '(none)';
      const c = m.get(k) ?? { n: 0, flagged: 0, unverified: 0 };
      c.n++;
      if (isFlagged(x)) c.flagged++;
      if (x.entry.signature === 'not-verified') c.unverified++;
      m.set(k, c);
    }
    return [...m.entries()].sort((p, c) => c[1].flagged - p[1].flagged || c[1].n - p[1].n || p[0].localeCompare(c[0]));
  }, [analyses]);

  const rows = useMemo(
    () =>
      analyses.filter((x) => {
        if (flaggedOnly && !isFlagged(x)) return false;
        if (sev !== 'all' && !x.findings.some((f) => f.severity === sev)) return false;
        if (cat !== 'all' && (x.entry.category || '(none)') !== cat) return false;
        if (!q) return true;
        const e = x.entry;
        return `${e.entry} ${e.location} ${e.imagePath} ${e.launch} ${e.company} ${e.description} ${e.sha256} ${e.md5}`.toLowerCase().includes(q);
      }),
    [analyses, flaggedOnly, sev, cat, q],
  );

  const bySeverity = useMemo(() => {
    const by: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const x of analyses) for (const f of x.findings) by[f.severity]++;
    return by;
  }, [analyses]);

  const findings = useMemo(() => {
    const out: { x: AutorunAnalysis; f: CommandFinding }[] = [];
    for (const x of analyses) for (const f of x.findings) if (sev === 'all' || f.severity === sev) out.push({ x, f });
    const rank = (s: Severity) => SEVERITIES.length - SEVERITIES.indexOf(s);
    return out.sort((p, c) => rank(c.f.severity) - rank(p.f.severity) || p.x.entry.entry.localeCompare(c.x.entry.entry));
  }, [analyses, sev]);

  const iocs = useMemo<SaveIoc[]>(() => {
    const seen = new Map<string, SaveIoc>();
    const add = (i: SaveIoc) => {
      const k = `${i.type}|${i.value.toLowerCase()}`;
      if (!seen.has(k)) seen.set(k, i);
    };
    for (const x of analyses) {
      if (!x.findings.some((f) => f.severity === 'high' || f.severity === 'critical' || f.severity === 'medium')) continue;
      const e = x.entry;
      const note = `Flagged Autoruns entry "${e.entry}" (${e.category || e.location}).`;
      if (e.sha256) add({ type: 'sha256', value: e.sha256, confidence: 'low', notes: note });
      else if (e.sha1) add({ type: 'sha1', value: e.sha1, confidence: 'low', notes: note });
      else if (e.md5) add({ type: 'md5', value: e.md5, confidence: 'low', notes: note });
      const blob = [e.launch, ...x.decoded.map((d) => d.text)].join('\n').slice(0, 20_000);
      for (const m of extractIocs(blob, { types: ['ipv4', 'url', 'domain'], refang: false })) {
        if (m.type === 'ipv4' && !ipInfo(m.value)?.scope.isPublic) continue;
        add({ type: m.type, value: m.value, confidence: 'low', notes: note });
      }
    }
    return [...seen.values()].slice(0, 500);
  }, [analyses]);

  const sigTone = (e: AutorunEntry) => (e.signature === 'verified' ? <Badge tone="ok">verified</Badge> : e.signature === 'not-verified' ? <Badge tone="warn">not verified</Badge> : <span className="text-muted">—</span>);
  const columns: Column<AutorunAnalysis>[] = [
    { key: 'sev', header: 'Flag', width: '82px', render: (x) => (isFlagged(x) ? <SeverityBadge severity={x.severity} /> : <span className="text-muted">—</span>) },
    { key: 'cat', header: 'Category', width: '150px', render: (x) => escapeControls(x.entry.category) },
    { key: 'entry', header: 'Entry', width: 'minmax(160px, 0.6fr)', render: (x) => <span className="mono">{escapeControls(x.entry.entry)}</span> },
    { key: 'sig', header: 'Signature', width: '110px', render: (x) => sigTone(x.entry) },
    { key: 'co', header: 'Company', width: '150px', render: (x) => escapeControls(x.entry.company) },
    { key: 'img', header: 'Image path', width: 'minmax(300px, 1.2fr)', render: (x) => <span className="mono">{escapeControls(x.entry.missingFile ? `(missing) ${x.entry.imagePath}` : x.entry.imagePath)}</span> },
    { key: 'en', header: 'State', width: '90px', render: (x) => (x.entry.enabled === null ? '—' : x.entry.enabled ? 'enabled' : 'disabled') },
  ];

  const csv = () =>
    downloadCsv(
      ['category', 'entry', 'location', 'enabled', 'signer', 'company', 'description', 'image_path', 'launch_string', 'md5', 'sha1', 'sha256', 'time_as_written', 'max_severity', 'rules'],
      rows.map((x) => { const e = x.entry; return [e.category, e.entry, e.location, e.enabled ?? '', e.signer, e.company, e.description, e.imagePath, e.launch, e.md5, e.sha1, e.sha256, e.time, isFlagged(x) ? x.severity : '', x.findings.map((f) => f.rule).join(' ')]; }),
      `autoruns-${fileStamp()}.csv`,
    );

  const flagged = analyses.filter(isFlagged).length;
  const unverified = analyses.filter((x) => x.entry.signature === 'not-verified').length;

  return (
    <div className="space-y-4">
      <Notice tone="warn" title="This reads an Autoruns export; it does not collect, run or look anything up">
        Findings are leads. Unsigned and unusual autostarts are common on real machines, and every rule says when it is innocent. Hashes are shown so you can check them elsewhere; nothing is sent from this page. The export's Time column is shown as written and is not interpreted.
      </Notice>

      <Panel title="Autoruns exports">
        <div className="space-y-3">
          {main.ui}
          <details className="rounded-lg border border-line p-3">
            <summary className="cursor-pointer text-[13px] font-medium">Compare with a known-good baseline (optional)</summary>
            <div className="mt-3">{base.ui}</div>
          </details>
          <ActionBar onRun={() => void run()} runLabel="Analyze entries" running={a.running} disabled={main.count === 0} onCancel={a.cancel} onReset={() => { a.reset(); main.clear(); base.clear(); setSel(null); }} />
          <RunStatus a={a} />
        </div>
      </Panel>

      {r && (
        <>
          {r.cap && <Notice tone="warn">More than {num(MAX_ENTRIES)} entries were supplied; the rest were not kept.</Notice>}
          {r.loadNotes.map((n) => <Notice key={n} tone="accent">{n}</Notice>)}
          {r.entries.length === 0 && <Notice tone="warn" title="No entries were found">{r.files.flatMap((f) => f.notes).join(' ') || 'The input contained no Autoruns rows.'}</Notice>}
          {r.entries.length > 0 && !r.signatureData && <Notice tone="warn" title="No signature results in this export">Signature rules are off. Re-run autorunsc with -s so each file is verified; without it nothing here can say whether a file is signed.</Notice>}
          {r.entries.length > 0 && !r.hashData && <Notice tone="accent">No hash columns in this export (autorunsc -h adds them).</Notice>}

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
            <Stat label="Entries" value={num(r.entries.length)} sub={`${num(r.files.length)} file${r.files.length === 1 ? '' : 's'}`} />
            <Stat label="Flagged" value={num(flagged)} tone={bySeverity.high + bySeverity.critical > 0 ? 'danger' : flagged ? 'warn' : undefined} sub="any rule above info" />
            <Stat label="Not verified" value={r.signatureData ? num(unverified) : '—'} sub={r.signatureData ? 'signature missing or failed' : 'no signature data'} tone={unverified > 0 ? 'warn' : undefined} />
            <Stat label="Categories" value={num(categories.length)} />
            <Stat label="Changes vs baseline" value={r.baseline ? num(changes.length) : '—'} sub={r.baseline ? `${num(r.baseline.length)} baseline entries` : 'no baseline given'} />
          </div>

          <Tabs value={tab} onChange={setTab} tabs={[
            { id: 'entries', label: `Entries (${num(r.entries.length)})` },
            { id: 'categories', label: 'By category' },
            { id: 'findings', label: `Findings (${num(findings.length)})` },
            ...(r.baseline ? [{ id: 'changes' as TabId, label: `Changes (${num(changes.length)})` }] : []),
            { id: 'read', label: 'What was read' },
            { id: 'rules', label: 'Rules' },
          ]} />

          {tab === 'entries' && (
            <>
              <div className="flex flex-wrap items-center gap-3 text-[13px]">
                <label className="flex items-center gap-1.5">Contains <input className="input !w-56" value={text} onChange={(e) => setText(e.target.value)} placeholder="name, path, company or hash" /></label>
                <label className="flex items-center gap-1.5">Category <select aria-label="Category" className="input !w-auto" value={cat} onChange={(e) => setCat(e.target.value)}><option value="all">All</option>{categories.map(([k]) => <option key={k} value={k}>{k}</option>)}</select></label>
                <label className="flex items-center gap-1.5">Severity <select aria-label="Severity" className="input !w-auto" value={sev} onChange={(e) => setSev(e.target.value as 'all' | Severity)}><option value="all">All</option>{SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}</select></label>
                <label className="flex items-center gap-1.5"><input type="checkbox" checked={flaggedOnly} onChange={(e) => setFlaggedOnly(e.target.checked)} /> Flagged only</label>
              </div>
              <Panel title={`Entries (${num(rows.length)}${rows.length !== analyses.length ? ` of ${num(analyses.length)}` : ''})`} actions={
                <>
                  <button className="btn btn-sm" disabled={rows.length === 0} onClick={csv}><Download size={13} /> CSV</button>
                  <button className="btn btn-sm btn-primary" disabled={iocs.length === 0} onClick={() => void saveIocs(iocs, 'Autoruns export')}><Save size={13} /> Save {num(iocs.length)} indicator{iocs.length === 1 ? '' : 's'}</button>
                </>
              }>
                <VirtualTable rows={rows} columns={columns} getKey={(x) => x.entry.id} onRowClick={(x) => setSel(x)} height={420} scrollX empty="No entries match." />
                {sel && <EntryDetail x={sel} onClose={() => setSel(null)} />}
              </Panel>
            </>
          )}

          {tab === 'categories' && (
            <Panel title="Entries by category">
              <div className="overflow-auto">
                <table className="w-full min-w-[520px] text-[13px]">
                  <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Category</th><th className="pr-3">Entries</th><th className="pr-3">Flagged</th><th>Not verified</th></tr></thead>
                  <tbody>
                    {categories.map(([k, c]) => (
                      <tr key={k} className="border-t border-line/50"><td className="py-1.5 pr-3"><button className="underline-offset-2 hover:underline" onClick={() => { setCat(k); setTab('entries'); }}>{k}</button></td><td className="pr-3 tabular-nums">{num(c.n)}</td><td className="pr-3 tabular-nums">{num(c.flagged)}</td><td className="tabular-nums">{r.signatureData ? num(c.unverified) : '—'}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="mt-3 text-xs text-muted">A category that is missing here was not in the export (for example, autorunsc without -a * only lists some). Absence of a category is not evidence that nothing autostarts there.</p>
            </Panel>
          )}

          {tab === 'findings' && (
            <div className="space-y-4">
              <SeverityStats by={bySeverity} />
              <Panel title={`Findings (${num(findings.length)})`} actions={<button className="btn btn-sm" disabled={findings.length === 0} onClick={() => downloadCsv(['severity', 'rule', 'title', 'category', 'entry', 'match'], findings.map(({ x, f }) => [f.severity, f.rule, f.title, x.entry.category, x.entry.entry, f.match]), `autoruns-findings-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
                <label className="mb-3 flex items-center gap-1.5 text-[13px]">Severity <select aria-label="Severity" className="input !w-auto" value={sev} onChange={(e) => setSev(e.target.value as 'all' | Severity)}><option value="all">All</option>{SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}</select></label>
                {findings.length === 0 ? <div className="text-[13px] text-muted">No rule matched. That is not proof the entries are safe: see the limits on the Rules tab.</div> : (
                  <ul className="space-y-2">
                    {findings.slice(0, 300).map(({ x, f }, i) => (
                      <li key={`${x.entry.id}-${f.rule}-${i}`} className="rounded-lg border border-line p-2.5 text-[13px]">
                        <div className="flex flex-wrap items-center gap-2"><SeverityBadge severity={f.severity} /><span className="font-medium">{f.title}</span><span className="mono text-xs text-muted">{f.rule}</span><span className="ml-auto mono text-xs text-muted break-all">{escapeControls(x.entry.entry)}</span></div>
                        <div className="mono mt-1.5 rounded bg-bg2 px-2 py-1 text-xs break-all">{escapeControls(f.match)}</div>
                        <div className="mt-1.5"><span className="text-muted">Why it matters: </span>{f.why}</div>
                        <div className="mt-0.5"><span className="text-muted">Often innocent when: </span>{f.benign}</div>
                      </li>
                    ))}
                  </ul>
                )}
                {findings.length > 300 && <div className="mt-2 text-xs text-muted">{num(findings.length - 300)} more are in the CSV export.</div>}
              </Panel>
            </div>
          )}

          {tab === 'changes' && r.baseline && (
            <Panel title={`Changes against the baseline (${num(changes.length)})`} actions={<button className="btn btn-sm" disabled={changes.length === 0} onClick={() => downloadCsv(['change', 'category', 'entry', 'image_path', 'details'], changes.map((c) => { const e = (c.current ?? c.baseline) as AutorunEntry; return [c.kind, e.category, e.entry, e.imagePath, c.changes.join(' | ')]; }), `autoruns-changes-${fileStamp()}.csv`)}><Download size={13} /> CSV</button>}>
              <p className="mb-3 text-xs text-muted">Entries are matched on location, name and image path (case-insensitive). The same entry name with a different image path appears as one removed and one added entry. A new entry is not malicious by itself, and a baseline from a different build will differ.</p>
              {changes.length === 0 ? <div className="text-[13px] text-muted">No differences found.</div> : (
                <ul className="space-y-2">
                  {changes.slice(0, 400).map((c, i) => {
                    const e = (c.current ?? c.baseline) as AutorunEntry;
                    return (
                      <li key={`${c.key}-${i}`} className="rounded-lg border border-line p-2.5 text-[13px]">
                        <div className="flex flex-wrap items-center gap-2"><Badge tone={c.kind === 'added' ? 'warn' : c.kind === 'changed' ? 'accent' : 'neutral'}>{c.kind}</Badge><span className="font-medium">{escapeControls(e.entry)}</span><span className="text-muted">{escapeControls(e.category)}</span></div>
                        <div className="mono mt-1.5 text-xs break-all text-muted">{escapeControls(e.imagePath)}</div>
                        {c.changes.map((t, k) => <div key={k} className="mono mt-1 text-xs break-all">{escapeControls(t)}</div>)}
                      </li>
                    );
                  })}
                </ul>
              )}
              {changes.length > 400 && <div className="mt-2 text-xs text-muted">{num(changes.length - 400)} more are in the CSV export.</div>}
            </Panel>
          )}

          {tab === 'read' && (
            <Panel title="What was read">
              <div className="overflow-auto">
                <table className="w-full min-w-[640px] text-[13px]">
                  <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">File</th><th className="pr-3">Entries</th><th>Notes</th></tr></thead>
                  <tbody>
                    {[...r.files.map((f) => ({ ...f, set: 'input' })), ...r.baselineFiles.map((f) => ({ ...f, set: 'baseline' }))].map((f, i) => (
                      <tr key={i} className="border-t border-line/50 align-top"><td className="py-1.5 pr-3 mono break-all">{escapeControls(f.name)} {f.set === 'baseline' && <Badge>baseline</Badge>}</td><td className="pr-3">{num(f.entries)}</td><td className="text-muted">{f.notes.length ? f.notes.map((n, k) => <div key={k}>{n}</div>) : '—'}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="mt-4 border-t border-line/50 pt-3">
                <div className="mb-1 text-[13px] font-medium">Not covered</div>
                <ul className="list-disc space-y-0.5 pl-5 text-[13px] text-muted">
                  <li>Anything Autoruns itself does not list, and anything it did not collect (check the categories and whether it ran elevated and against the right profiles).</li>
                  <li>Signatures are Autoruns' own verification result at collection time; this tool does not check certificates.</li>
                  <li>File hashes are not looked up anywhere. Search them yourself, and remember that an unknown hash means only that, not that a file is clean or malicious.</li>
                </ul>
              </div>
            </Panel>
          )}

          {tab === 'rules' && (
            <>
              <RuleCatalogue rules={[...AUTORUN_RULES, ...WIN_RULE_INFO]} title="Autoruns rules and the shared Windows command-line rules applied to every launch string" />
              <p className="text-xs text-muted">Rule lists are fixed and short. Signature rules use only what the export says. "Uncommon location" categories are a fixed list; some security and VPN products legitimately use them. Path rules judge names, not real permissions. Written from the documented Autoruns CSV columns and tested on synthetic exports, not on a corpus of real ones.</p>
            </>
          )}
        </>
      )}
    </div>
  );
}

function EntryDetail({ x, onClose }: { x: AutorunAnalysis; onClose: () => void }) {
  const e = x.entry;
  const rows: [string, ReactNode][] = [
    ['Entry', <span key="e" className="mono break-all">{escapeControls(e.entry)}</span>],
    ['Location', <span key="l" className="mono break-all">{escapeControls(e.location)}</span>],
    ['Category / profile', `${e.category || '—'} / ${e.profile || '—'}`],
    ['State', e.enabled === null ? 'not stated' : e.enabled ? 'enabled' : 'disabled'],
    ['Description', escapeControls(e.description) || '—'],
    ['Company / version', `${escapeControls(e.company) || '—'} / ${escapeControls(e.version) || '—'}`],
    ['Signer', escapeControls(e.signer) || '—'],
    ['Image path', <span key="i" className="mono break-all">{escapeControls(e.imagePath) || '—'}{e.missingFile ? ' (file not found when collected)' : ''}</span>],
    ['Launch string', <span key="s" className="mono break-all">{escapeControls(e.launch) || '—'}</span>],
    ['Hashes', e.md5 || e.sha1 || e.sha256 ? <span key="h" className="mono block break-all">{e.md5 && `MD5 ${e.md5}`}{e.sha1 && <><br />SHA-1 {e.sha1}</>}{e.sha256 && <><br />SHA-256 {e.sha256}</>}</span> : '—'],
    ['Time (as written)', escapeControls(e.time) || '—'],
    ['From', <span key="f" className="mono">{escapeControls(e.file)}, row {e.row}</span>],
  ];
  return (
    <div className="mt-3 rounded-lg border border-line p-3 text-[13px]">
      <div className="mb-2 flex items-center justify-between"><span className="font-semibold">Entry details</span><button className="btn btn-sm" onClick={onClose}>Close</button></div>
      <KV rows={rows} />
      <DecodedBlocks blocks={x.decoded} undecoded={x.undecoded} />
      <div className="mt-3"><FindingsDetail findings={x.findings} /></div>
    </div>
  );
}
