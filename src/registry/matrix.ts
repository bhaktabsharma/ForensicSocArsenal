import { CATEGORIES } from './categories';
import { TOOLS, toolsInCategory } from './tools';
import type { ToolDef, ToolStatus } from './types';

const LABEL: Record<ToolStatus, string> = { implemented: 'Implemented', partial: 'Partial', planned: 'Planned', unsupported: 'Unsupported' };

export function summarize(tools: ToolDef[] = TOOLS) {
  const by: Record<ToolStatus, number> = { implemented: 0, partial: 0, planned: 0, unsupported: 0 };
  for (const t of tools) by[t.status]++;
  return { total: tools.length, ...by };
}

/** Generates docs/TOOL-MATRIX.md from the registry so the documentation can never drift from the code. */
export function buildMatrix(): string {
  const s = summarize();
  const t = summarize(TOOLS.filter((x) => x.kind === 'tool'));
  const lines: string[] = [
    '# Tool compatibility matrix',
    '',
    '_Generated from `src/registry/tools.ts` by `npm run docs:matrix`. Do not edit by hand._',
    '',
    `**${t.total} tools:** ${t.implemented} implemented, ${t.partial} partial, ${t.planned} planned, ${t.unsupported} unsupported.`,
    '',
    `Plus ${s.total - t.total} in-app pages (Dashboard, Cases, Evidence, IOC Manager, Timeline, Reports, Settings, Help), which are listed below with the tools of their category. Registry total: ${s.total} entries.`,
    '',
    '| Status | Meaning |',
    '| --- | --- |',
    '| Implemented | Works end to end for the documented formats and has unit-tested logic. |',
    '| Partial | Works, but part of the specified behaviour is not covered yet (see limitations). |',
    '| Planned | Not built yet. Shown in the app as "planned" and never as a working tool. |',
    '| Unsupported | Cannot be done reliably in a static browser app (reason given). |',
    '',
  ];
  for (const c of CATEGORIES) {
    const tools = toolsInCategory(c.id);
    if (!tools.length) continue;
    lines.push(`## ${c.name}`, '', '| Tool | Status | Phase | Formats / notes |', '| --- | --- | --- | --- |');
    for (const t of tools) {
      const dup = t.category !== c.id ? ` _(also listed under ${CATEGORIES.find((x) => x.id === t.category)!.name})_` : '';
      const detail = t.status === 'implemented' || t.status === 'partial' ? (t.formats ?? (t.kind === 'page' ? 'In-app page' : '')) : (t.note ?? '');
      const lim = t.status === 'partial' && t.limitations?.length ? ` Limitation: ${t.limitations[0]}` : '';
      lines.push(`| ${t.name}${dup} | ${LABEL[t.status]} | ${t.phase ?? (t.status === 'implemented' || t.status === 'partial' ? '1' : '')} | ${(detail + lim).replace(/\|/g, '\\|')} |`);
    }
    lines.push('');
  }
  return lines.join('\n');
}
