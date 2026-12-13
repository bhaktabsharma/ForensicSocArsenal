import { describe, expect, it } from 'vitest';
import { decodeEntities, descendants, findAll, kid, kids, parseXml, path, textAt, textOf } from './xml';

describe('decodeEntities', () => {
  it('decodes the five predefined entities and numeric references', () => {
    expect(decodeEntities('a &lt; b &amp;&amp; c &gt; d &quot;q&quot; &apos;s&apos;')).toBe(`a < b && c > d "q" 's'`);
    expect(decodeEntities('&#65;&#x42;&#x1F600;')).toBe('AB\u{1F600}');
  });
  it('leaves unknown entities literal and replaces invalid code points', () => {
    expect(decodeEntities('&nbsp; &custom;')).toBe('&nbsp; &custom;');
    expect(decodeEntities('&#0;')).toBe('�');
    expect(decodeEntities('&#xD800;')).toBe('�');
    expect(decodeEntities('&#x110000;')).toBe('�');
  });
  it('decodes only once (no double decoding)', () => {
    expect(decodeEntities('&amp;lt;')).toBe('&lt;');
  });
});

describe('parseXml', () => {
  it('parses nested elements, attributes and text; drops namespace prefixes and xmlns', () => {
    const { root, notes, nodes } = parseXml('<?xml version="1.0"?><Task xmlns="http://x" version="1.2"><ns:A k=\'v\'>hi</ns:A><B/></Task>');
    expect(notes).toEqual([]);
    expect(nodes).toBe(3);
    const task = kid(root, 'Task');
    expect(task?.attrs).toEqual({ version: '1.2' });
    expect(textOf(kid(task, 'A'))).toBe('hi');
    expect(kid(task, 'A')?.attrs.k).toBe('v');
    expect(kid(task, 'B')?.children).toEqual([]);
  });

  it('keeps several top-level elements under the document node', () => {
    const { root } = parseXml('<Event><A>1</A></Event>\n<Event><A>2</A></Event>');
    expect(kids(root, 'Event')).toHaveLength(2);
    expect(textAt(kids(root, 'Event')[1], 'A')).toBe('2');
  });

  it('treats a > inside a quoted attribute as data', () => {
    const { root } = parseXml('<Data Name="a>b">x</Data>');
    expect(kid(root, 'Data')?.attrs.Name).toBe('a>b');
  });

  it('reads CDATA literally and decodes entities elsewhere', () => {
    const { root } = parseXml('<S><![CDATA[if ($a -lt 1 && $b) { "x" }]]></S><T>a &amp; b</T>');
    expect(textOf(kid(root, 'S'))).toBe('if ($a -lt 1 && $b) { "x" }');
    expect(textOf(kid(root, 'T'))).toBe('a & b');
  });

  it('skips comments, processing instructions and a DOCTYPE without expanding entities', () => {
    const xml = '<!DOCTYPE lolz [<!ENTITY a "AAAA"><!ENTITY b "&a;&a;&a;">]><r><!-- <fake/> --><v>&b;</v></r>';
    const { root, nodes } = parseXml(xml);
    expect(nodes).toBe(2);
    expect(textAt(kid(root, 'r'), 'v')).toBe('&b;');
  });

  it('repairs malformed input and reports each repair', () => {
    const { root, notes } = parseXml('<a><b>text</c><d></a></z><e>');
    expect(textOf(path(root, 'a', 'b'))).toBe('text');
    expect(notes.join(' ')).toMatch(/did not match/);
    expect(notes.join(' ')).toMatch(/never closed/);
  });

  it('treats a lone < as text and never throws on garbage', () => {
    const { root } = parseXml('<a>1 < 2</a>');
    expect(textOf(kid(root, 'a'))).toBe('1 < 2');
    expect(() => parseXml('<<<>>>"""\'\'\'<a b=<c d="')).not.toThrow();
    expect(() => parseXml('')).not.toThrow();
  });

  it('enforces the node cap and says so', () => {
    const { nodes, notes } = parseXml('<r>' + '<i/>'.repeat(50) + '</r>', { maxNodes: 10 });
    expect(nodes).toBe(10);
    expect(notes.join(' ')).toMatch(/elements \(cap\)/);
  });

  it('enforces the depth cap and says so', () => {
    const { notes } = parseXml('<a>'.repeat(100), { maxDepth: 20 });
    expect(notes.join(' ')).toMatch(/depth 20/);
  });

  it('cuts oversized text and says so', () => {
    const { root, notes } = parseXml('<a>' + 'x'.repeat(5000) + '</a>', { maxTextChars: 1000 });
    expect(kid(root, 'a')?.text.length).toBe(1000);
    expect(notes.join(' ')).toMatch(/cut at 1,000/);
  });

  it('walks descendants in document order without recursion', () => {
    const { root } = parseXml('<a><b><c/></b><d/></a>');
    expect(descendants(root).map((d) => d.name)).toEqual(['a', 'b', 'c', 'd']);
    expect(findAll(root, 'c')).toHaveLength(1);
    expect(path(root, 'a', 'x', 'c')).toBeUndefined();
  });

  it('is linear on hostile input', () => {
    const cases = [
      '<a "'.repeat(60_000),
      '<a ">'.repeat(60_000),
      '<'.repeat(200_000),
      '<a '.repeat(80_000),
      '&#'.repeat(100_000),
      '<a>'.repeat(5000) + '</b>'.repeat(50_000),
      '<![CDATA['.repeat(30_000),
      '<!--'.repeat(50_000),
      '<a b="1" '.repeat(30_000),
    ];
    for (const c of cases) {
      const t = performance.now();
      parseXml(c);
      expect(performance.now() - t).toBeLessThan(1500);
    }
  });
});
