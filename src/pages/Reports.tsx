import { useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useLiveQuery } from 'dexie-react-hooks';
import { Download, ExternalLink, FileText } from 'lucide-react';
import { db } from '../db/db';
import { logAudit } from '../db/repo';
import { downloadCsv, downloadJson, downloadText, fileStamp } from '../lib/export';
import { usePrefs } from '../lib/prefs';
import { buildReportHtml, buildReportJson, SECTION_IDS, SECTION_LABEL, type ReportInput, type SectionId } from '../reports/buildReport';
import { TOOL_BY_ID } from '../registry/tools';
import { EmptyState, Field, Notice, Panel } from '../components/ui';

type Dataset = 'evidence' | 'iocs' | 'timeline' | 'findings';

export default function ReportsPage() {
  const prefs = usePrefs();
  const [params] = useSearchParams();
  const cases = useLiveQuery(() => db.cases.orderBy('updatedAt').reverse().toArray(), [], []);
  const [chosen, setChosen] = useState(params.get('case') ?? '');
  const caseId = chosen || prefs.currentCaseId || cases[0]?.id || '';
  const [sections, setSections] = useState<Record<SectionId, boolean>>(Object.fromEntries(SECTION_IDS.map((s) => [s, true])) as Record<SectionId, boolean>);
  const [dataset, setDataset] = useState<Dataset>('evidence');
  const [generatedAt, setGeneratedAt] = useState(() => new Date().toISOString());

  const data = useLiveQuery(async () => {
    if (!caseId) return null;
    const [c, evidence, iocs, timeline, audit] = await Promise.all([
      db.cases.get(caseId), db.evidence.where('caseId').equals(caseId).toArray(), db.iocs.where('caseId').equals(caseId).toArray(),
      db.timeline.where('caseId').equals(caseId).sortBy('tsMs'), db.audit.where('caseId').equals(caseId).filter((a) => a.action === 'tool.run').toArray(),
    ]);
    return c ? { c, evidence, iocs, timeline, audit } : null;
  }, [caseId]);

  const input: ReportInput | null = useMemo(() => {
    if (!data) return null;
    const toolRuns = data.audit.map((a) => ({ toolName: TOOL_BY_ID[a.subjectId]?.name ?? a.subjectId, at: a.at, detail: a.detail.replace(/^.*? — /, '') }));
    const usedIds = [...new Set(data.audit.map((a) => a.subjectId))];
    const toolLimitations = usedIds.map((id) => TOOL_BY_ID[id]).filter((t) => t?.limitations?.length).map((t) => ({ toolName: t.name, limitations: t.limitations! }));
    return { case: data.c, evidence: data.evidence, iocs: data.iocs, timeline: data.timeline, toolRuns, toolLimitations, generatedAt, analyst: prefs.analyst, sections };
  }, [data, generatedAt, prefs.analyst, sections]);

  const html = useMemo(() => (input ? buildReportHtml(input) : ''), [input]);
  const stamp = () => `${caseId}-${fileStamp()}`;
  const audit = (what: string) => logAudit('report.export', 'case', caseId, what, caseId);

  const csv = () => {
    if (!data) return;
    if (dataset === 'evidence') downloadCsv(['id', 'filename', 'size', 'sha256', 'md5', 'sha1', 'status', 'acquired'], data.evidence.map((e) => [e.id, e.filename, e.size, e.sha256, e.hashes.md5 ?? '', e.hashes.sha1 ?? '', e.status, e.acquiredAt]), `${stamp()}-evidence.csv`);
    if (dataset === 'iocs') downloadCsv(['type', 'value', 'verdict', 'confidence', 'tags', 'source'], data.iocs.map((i) => [i.type, i.value, i.verdict, i.confidence, i.tags.join(';'), i.source]), `${stamp()}-iocs.csv`);
    if (dataset === 'timeline') downloadCsv(['timestamp_utc', 'original', 'timezone', 'source', 'category', 'summary'], data.timeline.map((e) => [e.timestamp, e.originalTimestamp, e.timezone, e.source, e.category, e.summary]), `${stamp()}-timeline.csv`);
    if (dataset === 'findings') downloadCsv(['kind', 'basis', 'severity', 'title', 'detail'], data.c.findings.map((f) => [f.kind, f.basis, f.severity, f.title, f.detail]), `${stamp()}-findings.csv`);
    void audit(`csv:${dataset}`);
  };

  const printable = () => {
    const url = URL.createObjectURL(new Blob([html], { type: 'text/html;charset=utf-8' }));
    window.open(url, '_blank', 'noopener');
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
    void audit('print view');
  };

  return (
    <div className="mx-auto max-w-6xl space-y-4 p-4 sm:p-6">
      <div>
        <h1 className="text-xl font-semibold">Reports</h1>
        <p className="text-[13px] text-muted">Reports keep raw evidence records, parser output, heuristic findings and analyst conclusions visibly separate. They are generated locally from the data in this browser.</p>
      </div>

      {cases.length === 0 ? (
        <EmptyState icon={FileText} title="No cases to report on" action={<Link className="btn btn-primary" to="/cases?new=1">Create a case</Link>}>A report is built from a case's evidence, IOCs, timeline, findings and conclusion.</EmptyState>
      ) : (
        <div className="grid gap-4 lg:grid-cols-[18rem_1fr]">
          <div className="space-y-4">
            <Panel title="Report settings">
              <div className="space-y-3">
                <Field label="Case"><select className="input" value={caseId} onChange={(e) => setChosen(e.target.value)}>{cases.map((c) => <option key={c.id} value={c.id}>{c.id} · {c.title}</option>)}</select></Field>
                <fieldset>
                  <legend className="label">Sections</legend>
                  <div className="space-y-1">
                    {SECTION_IDS.map((s) => <label key={s} className="flex items-center gap-2 text-[13px]"><input type="checkbox" checked={sections[s]} onChange={(e) => setSections({ ...sections, [s]: e.target.checked })} />{SECTION_LABEL[s]}</label>)}
                  </div>
                </fieldset>
                <button className="btn btn-sm" onClick={() => setGeneratedAt(new Date().toISOString())}>Refresh data</button>
              </div>
            </Panel>
            <Panel title="Export">
              <div className="flex flex-col gap-2">
                <button className="btn" disabled={!input} onClick={() => { downloadText(html, `${stamp()}-report.html`, 'text/html;charset=utf-8'); void audit('html'); }}><Download size={14} /> HTML report</button>
                <button className="btn" disabled={!input} onClick={() => { downloadJson(buildReportJson(input!), `${stamp()}-report.json`); void audit('json'); }}><Download size={14} /> JSON</button>
                <div className="flex gap-2"><select className="input" aria-label="CSV dataset" value={dataset} onChange={(e) => setDataset(e.target.value as Dataset)}><option value="evidence">Evidence</option><option value="iocs">IOCs</option><option value="timeline">Timeline</option><option value="findings">Findings</option></select><button className="btn" disabled={!data} onClick={csv}><Download size={14} /> CSV</button></div>
                <button className="btn" disabled={!input} onClick={printable}><ExternalLink size={14} /> Printable view (PDF)</button>
                <p className="text-xs text-muted">PDF: open the printable view, then use the browser's Print → Save as PDF. There is no built-in PDF generator yet.</p>
              </div>
            </Panel>
          </div>
          <div>
            {html ? (
              // sandbox="" blocks scripts, forms, popups and same-origin access: the preview cannot affect the app.
              <iframe title="Report preview" sandbox="" srcDoc={html} className="h-[75vh] w-full rounded-xl border border-line bg-white" />
            ) : <Notice tone="warn" title="Select a case">Choose a case to preview its report.</Notice>}
          </div>
        </div>
      )}
    </div>
  );
}
