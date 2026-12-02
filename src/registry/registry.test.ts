import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { CATEGORIES } from './categories';
import { buildMatrix, summarize } from './matrix';
import { highlight, searchTools, suggestFor } from './search';
import { TOOLS, TOOL_BY_ID, isWorking, toolsInCategory } from './tools';

describe('registry integrity', () => {
  it('has unique ids and valid categories', () => {
    const ids = TOOLS.map((t) => t.id);
    expect(new Set(ids).size).toBe(ids.length);
    const cats = new Set(CATEGORIES.map((c) => c.id));
    for (const t of TOOLS) {
      expect(cats.has(t.category), t.id).toBe(true);
      for (const c of t.alsoIn ?? []) expect(cats.has(c), `${t.id} alsoIn ${c}`).toBe(true);
    }
  });

  it('never presents a planned tool as working, and gives working tools what the UI needs', () => {
    for (const t of TOOLS) {
      if (t.status === 'planned' || t.status === 'unsupported') {
        expect(t.component, `${t.id} is planned but has a component`).toBeUndefined();
        expect(t.phase, `${t.id} needs a phase`).toBeGreaterThan(0);
      } else if (t.kind === 'tool') {
        expect(t.component, t.id).toBeTruthy();
        expect(t.docs, `${t.id} docs`).toBeTruthy();
        expect(t.formats, `${t.id} formats`).toBeTruthy();
        expect(Array.isArray(t.limitations), `${t.id} limitations`).toBe(true);
      } else {
        expect(t.route, t.id).toMatch(/^\//);
      }
      if (t.status === 'partial') expect(t.limitations?.length, `${t.id} partial needs limitations`).toBeGreaterThan(0);
    }
  });

  it('covers every tool named in the specification', () => {
    // Spot checks across all categories, including duplicates the spec lists twice.
    for (const id of ['md5-generator', 'yara-rule-scanner', 'mft-parser', 'process-list-parser', 'pcap-analyzer', 'pe-analyzer', 'evtx-event-log-analyzer',
      'bash-history-analyzer', 'dkim-signature-inspector', 'android-manifest-analyzer', 'jpeg-error-level-analysis', 'mitre-attack-mapper', 'virustotal', 'cidr-calculator']) {
      expect(TOOL_BY_ID[id], id).toBeDefined();
    }
    expect(summarize().total).toBeGreaterThanOrEqual(200);
  });

  it('lists a duplicated tool under both categories but counts it once', () => {
    expect(toolsInCategory('malware').map((t) => t.id)).toContain('entropy-analyzer');
    expect(toolsInCategory('file-hash').map((t) => t.id)).toContain('entropy-analyzer');
    expect(TOOLS.filter((t) => t.id === 'entropy-analyzer')).toHaveLength(1);
  });

  it('keeps the generated compatibility matrix in sync', () => {
    const path = new URL('../../docs/TOOL-MATRIX.md', import.meta.url);
    const fresh = buildMatrix();
    if (process.env.UPDATE_MATRIX) {
      mkdirSync(new URL('../../docs/', import.meta.url), { recursive: true });
      writeFileSync(path, fresh);
    }
    expect(existsSync(path), 'run `npm run docs:matrix`').toBe(true);
    expect(readFileSync(path, 'utf8')).toBe(fresh);
  });
});

describe('search', () => {
  it('ranks exact and prefix name matches first', () => {
    expect(searchTools('md5')[0].tool.id).toBe('md5-generator');
    expect(searchTools('entropy').slice(0, 3).map((h) => h.tool.id)).toContain('entropy-analyzer');
  });

  it('requires every word to match and finds by alias, keyword and description', () => {
    expect(searchTools('apk android')[0].tool.id).toBe('apk-static-analyzer');
    expect(searchTools('YARA').some((h) => h.tool.id === 'yara-rule-scanner')).toBe(true);
    expect(searchTools('rtlo').some((h) => h.tool.id === 'suspicious-extension-detector')).toBe(true);
    expect(searchTools('zzzzqqq')).toEqual([]);
    expect(searchTools('   ')).toEqual([]);
  });

  it('prefers working tools over planned ones with similar relevance', () => {
    const hits = searchTools('hash');
    expect(isWorking(hits[0].tool)).toBe(true);
  });

  it('supports subsequence matching for abbreviations', () => {
    expect(searchTools('mhg').some((h) => h.tool.id === 'multi-hash-generator')).toBe(true);
  });

  it('highlights matched text and offers suggestions when nothing matches', () => {
    expect(highlight('Hash Comparison', 'hash')).toEqual([['Hash', true], [' Comparison', false]]);
    expect(highlight('abc', '')).toEqual([['abc', false]]);
    expect(suggestFor('zzzz').length).toBeGreaterThan(0);
  });

  it('every working tool resolves to a UI component, and no component entry is orphaned', async () => {
    const { COMPONENTS } = await import('../tools/components');
    const used = new Set<string>();
    for (const t of TOOLS) {
      if (t.kind !== 'tool' || !isWorking(t)) continue;
      expect(COMPONENTS[t.component!], `${t.id} -> ${t.component}`).toBeDefined();
      used.add(t.component!);
    }
    expect([...Object.keys(COMPONENTS)].filter((k) => !used.has(k))).toEqual([]);
  });
});
