import type { Basis, CaseRecord, EvidenceRecord, Finding, IocRecord, TimelineEvent } from '../db/schema';
import { escapeHtml as h } from '../lib/export';

export const SECTION_IDS = ['overview', 'scope', 'evidence', 'tools', 'observations', 'iocs', 'timeline', 'detections', 'limitations', 'conclusion', 'custody'] as const;
export type SectionId = (typeof SECTION_IDS)[number];

export const SECTION_LABEL: Record<SectionId, string> = {
  overview: 'Case overview', scope: 'Investigation scope', evidence: 'Evidence inventory and hashes', tools: 'Tools used and methodology', observations: 'Observations',
  iocs: 'IOC findings', timeline: 'Timeline', detections: 'Detection results', limitations: 'Limitations', conclusion: 'Analyst conclusion', custody: 'Chain of custody',
};

export interface ReportInput {
  case: CaseRecord;
  evidence: EvidenceRecord[];
  iocs: IocRecord[];
  timeline: TimelineEvent[];
  toolRuns: { toolName: string; at: string; detail: string }[];
  toolLimitations: { toolName: string; limitations: string[] }[];
  generatedAt: string;
  analyst: string;
  sections: Record<SectionId, boolean>;
}

const TIMELINE_CAP = 300;
const BASIS_LABEL: Record<Basis, string> = { 'parser-output': 'Parser output', heuristic: 'Heuristic finding', analyst: 'Analyst conclusion' };

const CSS = `
:root{color-scheme:light}body{font:14px/1.55 system-ui,-apple-system,Segoe UI,sans-serif;color:#172033;max-width:900px;margin:32px auto;padding:0 20px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 8px;padding-bottom:4px;border-bottom:2px solid #2563eb}h3{font-size:14px;margin:14px 0 4px}
table{border-collapse:collapse;width:100%;font-size:12.5px;margin:6px 0}th,td{border:1px solid #d8e0ec;padding:5px 8px;text-align:left;vertical-align:top;word-break:break-word}th{background:#f1f5fb}
code{font:12px ui-monospace,Menlo,Consolas,monospace;word-break:break-all}.muted{color:#64748b}.tag{display:inline-block;border:1px solid #cbd5e1;border-radius:4px;padding:0 6px;font-size:11px;margin-right:4px}
.raw{background:#eef4ff;border-color:#bfd3fb}.parser{background:#f1f5f9}.heur{background:#fff8db;border-color:#f3dd7a}.ana{background:#e8f7ef;border-color:#a7dcc0}
.legend{border:1px solid #d8e0ec;border-radius:8px;padding:10px 14px;margin:14px 0;font-size:12.5px}.sev-critical,.sev-high{color:#b91c1c;font-weight:600}
@media print{body{margin:0;max-width:none}h2{break-after:avoid}tr{break-inside:avoid}}`;

function table(headers: string[], rows: string[][]): string {
  if (!rows.length) return '<p class="muted">None recorded.</p>';
  return `<table><thead><tr>${headers.map((x) => `<th>${h(x)}</th>`).join('')}</tr></thead><tbody>${rows.map((r) => `<tr>${r.join('')}</tr>`).join('')}</tbody></table>`;
}
const td = (v: unknown, cls = '') => `<td${cls ? ` class="${cls}"` : ''}>${h(v)}</td>`;
const tdCode = (v: unknown) => `<td><code>${h(v)}</code></td>`;

function findingRows(fs: Finding[]): string[][] {
  return fs.map((f) => [`<td><span class="tag ${f.basis === 'analyst' ? 'ana' : f.basis === 'heuristic' ? 'heur' : 'parser'}">${h(BASIS_LABEL[f.basis])}</span></td>`, `<td class="sev-${h(f.severity)}">${h(f.severity)}</td>`, td(f.title), td(f.detail)]);
}

/** Builds a self-contained, script-free HTML report. Every dynamic value is HTML-escaped. */
export function buildReportHtml(r: ReportInput): string {
  const on = (s: SectionId) => r.sections[s];
  const c = r.case;
  const out: string[] = [];
  const sec = (id: SectionId, body: string) => out.push(`<section><h2>${h(SECTION_LABEL[id])}</h2>${body}</section>`);

  if (on('overview')) {
    sec('overview', table(['Field', 'Value'], [
      ['Case ID', c.id], ['Title', c.title], ['Severity', c.severity], ['Status', c.status], ['Analyst', c.analyst || r.analyst || '—'], ['Created', c.createdAt], ['Last updated', c.updatedAt],
    ].map(([k, v]) => [td(k), td(v)])) + (c.description ? `<h3>Description</h3><p>${h(c.description).replace(/\n/g, '<br>')}</p>` : ''));
  }
  if (on('scope')) sec('scope', c.scope ? `<p>${h(c.scope).replace(/\n/g, '<br>')}</p>` : '<p class="muted">No scope statement was recorded for this case.</p>');
  if (on('evidence')) {
    sec('evidence', `<p class="muted">Raw evidence records. Hashes were computed locally in the analyst's browser from read-only file handles; file content is not stored by the platform.</p>` +
      table(['ID', 'File', 'Size (bytes)', 'Type', 'Acquired', 'Status', 'Last integrity check'], r.evidence.map((e) => {
        const v = e.verifications.at(-1);
        return [tdCode(e.id), td(e.filename), td(e.size), td(e.detectedType || '—'), td(e.acquiredAt), td(e.status), td(v ? `${v.ok ? 'match' : 'MISMATCH'} (${v.at})` : 'not re-verified')];
      })) +
      `<h3>Hashes</h3>` + table(['ID', 'Algorithm', 'Digest'], r.evidence.flatMap((e) => Object.entries(e.hashes).map(([k, v]) => [tdCode(e.id), td(k.toUpperCase()), tdCode(v)]))));
  }
  if (on('tools')) {
    const names = [...new Set(r.toolRuns.map((t) => t.toolName))];
    sec('tools', `<p><b>Methodology.</b> Artifacts were examined with browser-based static analysis tools. Files were opened read-only and processed locally; no content was uploaded and no sample was executed. Hash values are SHA-256 unless stated. Tool output is labelled as parser output or heuristic; analyst conclusions are labelled as such.</p>` +
      (names.length ? `<p><b>Tools used in this case:</b> ${names.map(h).join(', ')}.</p>` + table(['When (UTC)', 'Tool', 'Input'], r.toolRuns.slice(0, 200).map((t) => [td(t.at), td(t.toolName), td(t.detail)])) : '<p class="muted">No tool runs were recorded against this case.</p>'));
  }
  if (on('observations')) sec('observations', `<p class="muted">Analyst observations: statements the analyst recorded, not tool output.</p>` + table(['Basis', 'Severity', 'Title', 'Detail'], findingRows(c.findings.filter((f) => f.kind === 'observation'))));
  if (on('iocs')) {
    sec('iocs', `<p class="muted">Indicators with the verdict assigned by the analyst. The platform performed no external reputation lookups.</p>` +
      table(['Type', 'Value', 'Verdict', 'Confidence', 'Tags', 'Source'], r.iocs.map((i) => [td(i.type), tdCode(i.value), td(i.verdict), td(i.confidence), td(i.tags.join(', ')), td(i.source)])));
  }
  if (on('timeline')) {
    const ev = r.timeline.slice(0, TIMELINE_CAP);
    sec('timeline', `<p class="muted">Normalised UTC time with the original timestamp text and the zone it was interpreted in.</p>` +
      table(['UTC', 'Original', 'Zone', 'Source', 'Category', 'Summary'], ev.map((e) => [tdCode(e.timestamp), td(e.originalTimestamp), td(e.timezone), td(e.source), td(e.category), td(e.summary)])) +
      (r.timeline.length > TIMELINE_CAP ? `<p class="muted">Showing the first ${TIMELINE_CAP} of ${r.timeline.length} events. Export the timeline for the full set.</p>` : ''));
  }
  if (on('detections')) sec('detections', `<p class="muted">Findings produced by parsers or heuristics. A heuristic indicates something worth examining; it is not proof.</p>` + table(['Basis', 'Severity', 'Title', 'Detail'], findingRows(c.findings.filter((f) => f.kind === 'finding'))));
  if (on('limitations')) {
    sec('limitations', `<ul><li>Analysis ran in a web browser on static, user-supplied files; live acquisition and execution of samples are out of scope.</li><li>Heuristic results (entropy, signatures, extension checks, indicator extraction) can produce false positives and false negatives.</li><li>Timestamps are shown as recorded by the source; zone interpretation is stated per event.</li>` +
      r.toolLimitations.map((t) => `<li><b>${h(t.toolName)}:</b> ${t.limitations.map(h).join(' ')}</li>`).join('') + '</ul>');
  }
  if (on('conclusion')) sec('conclusion', c.conclusion ? `<p class="tag ana">Analyst conclusion</p><p>${h(c.conclusion).replace(/\n/g, '<br>')}</p>` : '<p class="muted">No conclusion has been recorded.</p>');
  if (on('custody')) {
    sec('custody', r.evidence.length ? r.evidence.map((e) => `<h3>${h(e.id)} · ${h(e.filename)}</h3>` + table(['When (UTC)', 'Action', 'By', 'Note'], e.custody.map((x) => [td(x.at), td(x.action), td(x.actor), td(x.note)]))).join('') : '<p class="muted">No evidence recorded.</p>');
  }

  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:"><title>${h(c.id)} — ${h(c.title)}</title><style>${CSS}</style></head><body>
<h1>${h(c.title)}</h1><div class="muted">${h(c.id)} · generated ${h(r.generatedAt)}${r.analyst ? ` by ${h(r.analyst)}` : ''}</div>
<div class="legend"><b>How to read this report.</b> <span class="tag raw">Raw evidence</span> recorded file metadata and hashes · <span class="tag parser">Parser output</span> what a tool extracted · <span class="tag heur">Heuristic finding</span> a rule-based indicator, not proof · <span class="tag ana">Analyst conclusion</span> the analyst's own judgement.</div>
${out.join('\n')}
<p class="muted" style="margin-top:32px">Generated locally by the DFIR &amp; SOC Investigation Platform. Contents reflect the data stored in the analyst's browser at the time of generation.</p></body></html>`;
}

export function buildReportJson(r: ReportInput) {
  const s = r.sections;
  return {
    format: 'dfir-platform-report', version: 1, generatedAt: r.generatedAt, analyst: r.analyst,
    case: s.overview || s.scope || s.conclusion ? { id: r.case.id, title: r.case.title, severity: r.case.severity, status: r.case.status, description: r.case.description, scope: r.case.scope, conclusion: { basis: 'analyst', text: r.case.conclusion } } : undefined,
    evidence: s.evidence || s.custody ? r.evidence : undefined,
    iocs: s.iocs ? r.iocs : undefined,
    timeline: s.timeline ? r.timeline : undefined,
    observations: s.observations ? r.case.findings.filter((f) => f.kind === 'observation') : undefined,
    detections: s.detections ? r.case.findings.filter((f) => f.kind === 'finding') : undefined,
    toolRuns: s.tools ? r.toolRuns : undefined,
    limitations: s.limitations ? r.toolLimitations : undefined,
  };
}
