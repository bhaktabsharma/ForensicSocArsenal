import { CATEGORY_BY_ID } from './categories';
import { TOOLS, isWorking } from './tools';
import type { ToolDef } from './types';

export interface SearchHit {
  tool: ToolDef;
  score: number;
}

const norm = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();

export function tokenize(query: string): string[] {
  return norm(query).split(' ').filter(Boolean);
}

function wordStarts(text: string, token: string): boolean {
  return text.split(' ').some((w) => w.startsWith(token));
}

function isSubsequence(token: string, text: string): boolean {
  let i = 0;
  for (const c of text) if (c === token[i] && ++i === token.length) return true;
  return false;
}

/** Score of one token against one tool; 0 means no match. */
function scoreToken(t: ToolDef, token: string): number {
  const name = norm(t.name);
  if (name === token) return 120;
  if (name.startsWith(token)) return 100;
  if (wordStarts(name, token)) return 80;
  if (name.includes(token)) return 60;
  if (t.aliases?.some((a) => norm(a).includes(token))) return 55;
  if (t.keywords.includes(token)) return 50;
  if (t.keywords.some((k) => k.startsWith(token))) return 40;
  if (norm(CATEGORY_BY_ID[t.category].name).includes(token) || t.alsoIn?.some((c) => norm(CATEGORY_BY_ID[c].name).includes(token))) return 25;
  if (norm(t.description).includes(token)) return 20;
  if (token.length >= 3 && isSubsequence(token, name.replace(/ /g, ''))) return 8;
  return 0;
}

/** Every query word must match something; results are ranked, working tools ahead of planned ones. */
export function searchTools(query: string, tools: ToolDef[] = TOOLS, limit = 50): SearchHit[] {
  const tokens = tokenize(query);
  if (tokens.length === 0) return [];
  const hits: SearchHit[] = [];
  for (const tool of tools) {
    let total = 0;
    let ok = true;
    for (const tok of tokens) {
      const s = scoreToken(tool, tok);
      if (s === 0) {
        ok = false;
        break;
      }
      total += s;
    }
    if (ok) hits.push({ tool, score: total + (isWorking(tool) ? 5 : 0) });
  }
  hits.sort((a, b) => b.score - a.score || a.tool.name.localeCompare(b.tool.name));
  return hits.slice(0, limit);
}

/** Splits `text` into [segment, isMatch] pairs for highlighting query tokens (case-insensitive substring). */
export function highlight(text: string, query: string): [string, boolean][] {
  const tokens = tokenize(query).filter((t) => t.length > 0);
  if (!tokens.length) return [[text, false]];
  const lower = text.toLowerCase();
  const mark = new Array<boolean>(text.length).fill(false);
  for (const tok of tokens) {
    let from = 0;
    for (;;) {
      const i = lower.indexOf(tok, from);
      if (i < 0) break;
      for (let k = i; k < i + tok.length; k++) mark[k] = true;
      from = i + tok.length;
    }
  }
  const out: [string, boolean][] = [];
  let cur = '';
  let curMark = mark[0] ?? false;
  for (let i = 0; i < text.length; i++) {
    if (mark[i] !== curMark) {
      out.push([cur, curMark]);
      cur = '';
      curMark = mark[i];
    }
    cur += text[i];
  }
  if (cur) out.push([cur, curMark]);
  return out;
}

/** Suggestions for the "no results" state: the categories whose names or tools best match any query word. */
export function suggestFor(query: string): string[] {
  const tokens = tokenize(query);
  const found = new Set<string>();
  for (const tok of tokens) {
    for (const t of TOOLS) if (t.name.toLowerCase().includes(tok.slice(0, 3)) && isWorking(t)) found.add(t.name);
    if (found.size >= 4) break;
  }
  return found.size ? [...found].slice(0, 4) : ['hash', 'strings', 'entropy', 'ioc'];
}
