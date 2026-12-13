import type { ReactNode } from 'react';
import { Badge, Panel, SeverityBadge, Stat } from '../../components/ui';
import type { Category, CommandFinding, Severity } from '../../engine/linux/commandRules';
import type { RuleSummary } from '../../engine/linux/findings';
import { num } from './shared';

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
const RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
export const sevRank = (s: Severity) => RANK[s];

export const CATEGORY_LABEL: Record<Category, string> = {
  execution: 'execution',
  persistence: 'persistence',
  'defense-evasion': 'defence evasion',
  'credential-access': 'credential access',
  'privilege-escalation': 'privilege escalation',
  discovery: 'discovery',
  collection: 'collection',
  exfiltration: 'exfiltration',
  impact: 'impact',
  tooling: 'tooling',
  obfuscation: 'obfuscation',
};

/** Highest severity among findings, or null when there are none. */
export function maxSeverity(list: CommandFinding[] | undefined): Severity | null {
  if (!list || list.length === 0) return null;
  let best = list[0].severity;
  for (const f of list) if (RANK[f.severity] > RANK[best]) best = f.severity;
  return best;
}

export function SeverityStats({ by }: { by: Record<Severity, number> }) {
  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
      {SEVERITIES.map((s) => (
        <Stat key={s} label={`${s === 'critical' ? 'Critical' : s[0].toUpperCase() + s.slice(1)} findings`} value={num(by[s])} tone={by[s] > 0 && (s === 'critical' || s === 'high') ? 'danger' : by[s] > 0 && s === 'medium' ? 'warn' : undefined} />
      ))}
    </div>
  );
}

/** What a finding is, why it matters and what usually explains it innocently. Always shown together. */
export function FindingsDetail({ findings }: { findings: CommandFinding[] }) {
  if (findings.length === 0) return <div className="text-[13px] text-muted">No rule matched. That does not mean the command is harmless: text matching cannot see through variables, aliases, scripts or obfuscation.</div>;
  return (
    <ul className="space-y-2">
      {findings.map((f, i) => (
        <li key={`${f.rule}-${i}`} className="rounded-lg border border-line p-2.5 text-[13px]">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={f.severity} />
            <span className="font-medium">{f.title}</span>
            <Badge>{CATEGORY_LABEL[f.category]}</Badge>
            <span className="mono text-xs text-muted">{f.rule}</span>
          </div>
          <div className="mono mt-1.5 rounded bg-bg2 px-2 py-1 text-xs break-all whitespace-pre-wrap">{f.match}</div>
          <div className="mt-1.5"><span className="text-muted">Why it matters: </span>{f.why}</div>
          <div className="mt-0.5"><span className="text-muted">Often innocent when: </span>{f.benign}</div>
        </li>
      ))}
    </ul>
  );
}

export function RulesPanel({ rules, itemLabel, onShow, intro }: { rules: RuleSummary[]; itemLabel: string; onShow: (rule: string) => void; intro?: ReactNode }) {
  return (
    <Panel title={`Rules that matched (${rules.length})`}>
      {intro && <p className="mb-3 text-xs text-muted">{intro}</p>}
      {rules.length === 0 ? (
        <div className="text-[13px] text-muted">No rule matched. "No findings" never means the content is safe: the rules are a fixed, published list of patterns (see the Rules tab), and obfuscation, scripts, aliases and unlisted tools are not covered.</div>
      ) : (
        <div className="overflow-auto">
          <table className="w-full min-w-[760px] text-[13px]">
            <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Severity</th><th className="pr-3">Rule</th><th className="pr-3 text-right">{itemLabel}</th><th /></tr></thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.rule} className="border-t border-line/50 align-top">
                  <td className="py-1.5 pr-3"><SeverityBadge severity={r.severity} /></td>
                  <td className="pr-3">
                    <div className="font-medium">{r.title} <span className="mono text-xs font-normal text-muted">{r.rule}</span></div>
                    <details className="text-xs text-muted">
                      <summary className="cursor-pointer">Why it matters and what usually explains it</summary>
                      <div className="mt-1"><span className="font-medium">Why: </span>{r.why}</div>
                      <div className="mt-0.5"><span className="font-medium">Often innocent when: </span>{r.benign}</div>
                    </details>
                  </td>
                  <td className="pr-3 text-right tabular-nums">{num(r.count)}</td>
                  <td><button className="btn btn-sm whitespace-nowrap" onClick={() => onShow(r.rule)}>Show</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

export interface CatalogueRule {
  id: string;
  category: Category;
  severity: Severity;
  title: string;
  why: string;
  benign: string;
}

/** The complete, fixed rule list: what the tool can and cannot notice is visible, not hidden in code. */
export function RuleCatalogue({ rules, title = 'Rule list' }: { rules: CatalogueRule[]; title?: string }) {
  const sorted = [...rules].sort((a, b) => RANK[b.severity] - RANK[a.severity] || a.category.localeCompare(b.category) || a.id.localeCompare(b.id));
  return (
    <Panel title={`${title} (${rules.length})`}>
      <p className="mb-3 text-xs text-muted">Every check this tool makes. Rules are text patterns written from public knowledge of common techniques; they are not a malware signature set, they miss anything obfuscated or not listed, and each one has a common innocent explanation.</p>
      <div className="overflow-auto">
        <table className="w-full min-w-[820px] text-[13px]">
          <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Severity</th><th className="pr-3">Rule</th><th className="pr-3">Category</th><th className="pr-3">Why it matters</th><th>Often innocent when</th></tr></thead>
          <tbody>
            {sorted.map((r) => (
              <tr key={r.id} className="border-t border-line/50 align-top">
                <td className="py-1.5 pr-3"><SeverityBadge severity={r.severity} /></td>
                <td className="pr-3"><div className="font-medium">{r.title}</div><div className="mono text-xs text-muted">{r.id}</div></td>
                <td className="pr-3 whitespace-nowrap">{CATEGORY_LABEL[r.category]}</td>
                <td className="pr-3">{r.why}</td>
                <td>{r.benign}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}

export const SEVERITY_FILTERS: { id: 'all' | Severity; label: string }[] = [
  { id: 'all', label: 'Any' },
  { id: 'info', label: 'Info and above' },
  { id: 'low', label: 'Low and above' },
  { id: 'medium', label: 'Medium and above' },
  { id: 'high', label: 'High and above' },
  { id: 'critical', label: 'Critical only' },
];
