import { describe, expect, it } from 'vitest';
import { assessRegex, cleanFlags, MAX_REGEX_MATCHES, MAX_REGEX_TEXT_CHARS, REGEX_PRESETS, runRegex } from './regex';

const run = (pattern: string, text: string, flags = '', extra: object = {}) => runRegex({ pattern, flags, text, ...extra });

describe('runRegex', () => {
  it('finds every match with index, end and text', () => {
    const r = run('a+', 'baaac aa');
    expect(r.ok).toBe(true);
    expect(r.matches.map((m) => [m.index, m.end, m.text])).toEqual([[1, 4, 'aaa'], [6, 8, 'aa']]);
  });
  it('reports capture groups, non-participating groups and named groups', () => {
    const r = run('(?<k>\\w)=(\\d)?', 'a=1 b=');
    expect(r.matches[0]).toMatchObject({ groups: ['a', '1'], named: { k: 'a' } });
    expect(r.matches[1].groups).toEqual(['b', null]);
    expect(r.groupCount).toBe(2);
    expect(r.groupNames).toEqual(['k']);
  });
  it('honours i, m and s flags and ignores unknown or repeated ones', () => {
    expect(run('abc', 'ABC').matches).toHaveLength(0);
    expect(run('abc', 'ABC', 'i').matches).toHaveLength(1);
    expect(run('^x', 'x\nx', 'm').matches).toHaveLength(2);
    expect(run('a.b', 'a\nb', 's').matches).toHaveLength(1);
    expect(cleanFlags('gimmyxd')).toBe('im');
  });
  it('steps over empty matches instead of looping forever', () => {
    const r = run('x*', 'ab');
    expect(r.matches.map((m) => m.index)).toEqual([0, 1, 2]);
  });
  it('steps over a whole code point in unicode mode', () => {
    const r = run('x*', '😀', 'u');
    expect(r.matches.map((m) => m.index)).toEqual([0, 2]);
  });
  it('caps the number of matches and says so', () => {
    const r = run('a', 'a'.repeat(MAX_REGEX_MATCHES + 50));
    expect(r.matches).toHaveLength(MAX_REGEX_MATCHES);
    expect(r.truncated).toBe(true);
    expect(run('a', 'aaaa', '', { maxMatches: 2 }).truncated).toBe(true);
    expect(run('a', 'aa', '', { maxMatches: 2 }).truncated).toBe(false);
  });
  it('cuts oversized text and says so', () => {
    const r = run('zzz', 'a'.repeat(MAX_REGEX_TEXT_CHARS + 10));
    expect(r.textCut).toBe(true);
    expect(r.ok).toBe(true);
  });
  it('returns the engine error for a bad pattern and for an empty one', () => {
    expect(run('(', 'x')).toMatchObject({ ok: false });
    expect(run('(', 'x').error).toMatch(/./);
    expect(run('', 'x').error).toBe('Enter a pattern.');
    expect(run('a', 'a', 'uv').ok).toBe(false);
  });
  it('previews a replacement, with $-references', () => {
    expect(run('(\\d+)-(\\d+)', '1-2 3-4', '', { replacement: '$2:$1' }).replaced).toBe('2:1 4:3');
    expect(run('a', 'aaa', '', { replacement: '' }).replaced).toBe('');
    expect(run('a', 'aaa').replaced).toBeUndefined();
  });
  it('runs a small near-miss input of a nested quantifier (kept tiny on purpose)', () => {
    const r = run('(a+)+$', 'aaaaaaaaaaaaab');
    expect(r.ok).toBe(true);
    expect(r.matches).toHaveLength(0);
  });
  it('the presets compile and match their samples', () => {
    for (const p of REGEX_PRESETS) {
      const r = run(p.pattern, p.sample, p.flags);
      expect(r.ok, p.name).toBe(true);
      expect(r.matches.length, p.name).toBeGreaterThan(0);
    }
    expect(run(REGEX_PRESETS[0].pattern, REGEX_PRESETS[0].sample).matches.map((m) => m.text)).toEqual(['10.0.0.5', '203.0.113.9']);
  });
});

describe('assessRegex', () => {
  const lv = (p: string) => assessRegex(p).map((w) => w.level);
  it('flags repeated groups that already repeat', () => {
    expect(lv('(a+)+$')).toEqual(['high']);
    expect(lv('(a*)*')).toEqual(['high']);
    expect(lv('(?:\\w+\\s?)*')).toEqual(['high']);
    expect(lv('(x{2,})+')).toEqual(['high']);
    expect(lv('((a+)b)+')).toEqual(['high']);
  });
  it('does not flag a bounded repeat or a plain repeated group', () => {
    expect(lv('(a+){1,3}')).toEqual([]);
    expect(lv('(ab)+')).toEqual([]);
    expect(lv('(\\d{3}-)+')).toEqual([]);
    expect(lv('^[a-z]+@[a-z]+\\.com$')).toEqual([]);
  });
  it('ignores lookarounds and escaped or class parentheses and quantifier characters', () => {
    expect(lv('(?=a+)+')).toEqual([]);
    expect(lv('\\(a+\\)+')).toEqual([]);
    expect(lv('[(a+)]+')).toEqual([]);
  });
  it('flags overlapping alternatives inside a repeated group', () => {
    expect(lv('(a|a)*')).toEqual(['medium']);
    expect(lv('(a|ab)+')).toEqual(['medium']);
    expect(lv('(.|x)*')).toEqual(['medium']);
    expect(lv('(foo|bar)*')).toEqual([]);
  });
  it('flags back-to-back identical unbounded repeats and back-references', () => {
    expect(lv('.*.*x')).toEqual(['medium']);
    expect(lv('\\w+\\w+')).toEqual(['medium']);
    expect(lv('\\d+\\s+')).toEqual([]);
    expect(lv('(a)\\1')).toEqual(['medium']);
  });
  it('sorts high before medium and gives a position', () => {
    const w = assessRegex('.*.*(a+)+');
    expect(w.map((x) => x.level)).toEqual(['high', 'medium']);
    expect(w[0].at).toBe(4);
  });
  it('handles unbalanced and hostile patterns quickly', () => {
    const t = Date.now();
    assessRegex(')'.repeat(50000));
    assessRegex('('.repeat(50000));
    assessRegex('[' + 'a'.repeat(50000));
    assessRegex('(a|'.repeat(5000));
    expect(Date.now() - t).toBeLessThan(2000);
  });
});
