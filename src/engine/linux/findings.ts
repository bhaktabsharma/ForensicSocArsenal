/** Shared bookkeeping for the history, cron and systemd analyzers. */
import { severityRank, type Category, type CommandFinding, type Severity } from './commandRules';

export interface RuleSummary {
  rule: string;
  title: string;
  severity: Severity;
  category: Category;
  why: string;
  benign: string;
  /** Items (history entries, cron jobs, unit directives) in which the rule matched. */
  count: number;
  /** The first matching items, by id. */
  items: number[];
}

/** Description of a rule that is specific to one analyzer (cron schedule oddities, systemd directives, ...). */
export interface ExtraRule {
  id: string;
  category: Category;
  severity: Severity;
  title: string;
  why: string;
  benign: string;
}

export const makeFinding = (r: ExtraRule, match: string): CommandFinding => ({ rule: r.id, category: r.category, severity: r.severity, title: r.title, why: r.why, benign: r.benign, match: match.trim().slice(0, 160) });

export class RuleTally {
  readonly bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  private readonly map = new Map<string, RuleSummary>();

  constructor(private readonly keep = 25) {}

  add(id: number, f: CommandFinding): void {
    this.bySeverity[f.severity]++;
    let r = this.map.get(f.rule);
    if (!r) {
      r = { rule: f.rule, title: f.title, severity: f.severity, category: f.category, why: f.why, benign: f.benign, count: 0, items: [] };
      this.map.set(f.rule, r);
    }
    r.count++;
    if (r.items.length < this.keep && r.items[r.items.length - 1] !== id) r.items.push(id);
  }

  /** Highest severity first, then most frequent. */
  list(): RuleSummary[] {
    return [...this.map.values()].sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || b.count - a.count || a.rule.localeCompare(b.rule));
  }
}

/** Findings above "info": what the summary counts as flagged. */
export const isFlag = (f: CommandFinding): boolean => f.severity !== 'info';

// ---------------------------------------------------------------------------
// Paths of the file a command runs (shared by the cron and systemd analyzers)

const INTERPRETERS = /^(?:(?:ba|z|da|k|a)?sh|python[0-9.]*|perl|ruby|php|node|lua|env)$/;
export const WRITABLE_PATH = /^(?:\/(?:tmp|var\/tmp|dev\/shm|run\/shm)\/|\/home\/|~\/|\$HOME\/|\$\{HOME\}\/|%h\/)/;
const HIDDEN_OK = new Set(['.local', '.config', '.cache', '.cargo', '.nvm', '.pyenv', '.rbenv', '.rustup', '.npm', '.bun', '.deno', '.volta', '.sdkman', '.asdf', '.virtualenvs', '.venv', '.git']);
const unquote = (s: string) => s.replace(/^["']+|["']+$/g, '');

/** The file a command line starts: the program itself, plus the script it was given when the program is an interpreter (`sh /x/y.sh`, `python3 /x/y.py`). */
export function execPaths(command: string, leading: { word: string }): string[] {
  const word = unquote(leading.word);
  if (!word) return [];
  const out = [word];
  const base = word.replace(/^.*\//, '');
  if (INTERPRETERS.test(base)) {
    const toks = command.trim().split(/\s+/);
    const at = toks.indexOf(leading.word);
    for (let k = at + 1; k >= 1 && k < toks.length; k++) {
      const t = toks[k];
      if (t === '-c' || t === '-e' || t === '-m') break; // inline code or module: no script path
      if (t.startsWith('-')) continue;
      out.push(unquote(t));
      break;
    }
  }
  return out;
}

/** A hidden directory or file name in the path (a component starting with a dot, apart from "." ".." and a short list of common tool directories). */
export function hiddenComponent(path: string): string | null {
  for (const c of path.split('/')) {
    if (c.length > 1 && c.startsWith('.') && c !== '..' && !HIDDEN_OK.has(c)) return c;
  }
  return null;
}
