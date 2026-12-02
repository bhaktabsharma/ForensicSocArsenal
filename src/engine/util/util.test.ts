import { describe, expect, it } from 'vitest';
import {
  contextSnippet,
  decodeBytes,
  decodeUrlText,
  encodeText,
  encodeUrlText,
  findLoneSurrogate,
  formatHex,
  inputSizeError,
  MAX_INPUT_CHARS,
  offsetToLineCol,
  offsetsToLineCols,
  parseHexStrict,
  parseUrlText,
} from './textcodec';
import {
  enginePositionFromMessage,
  lossyNumberReason,
  processJson,
  reformatJson,
  scanJson,
} from './jsonformat';
import { escapeXmlAttr, escapeXmlText, extractXmlDeclaration, formatXmlTree, parseXmlErrorText, xmlSafetyError, type XmlNodeLike } from './xmlformat';

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

describe('textpos', () => {
  it('maps offsets to 1-based line/column, counting CRLF once', () => {
    expect(offsetToLineCol('ab\ncd', 0)).toEqual({ line: 1, column: 1 });
    expect(offsetToLineCol('ab\ncd', 4)).toEqual({ line: 2, column: 2 });
    expect(offsetToLineCol('a\r\nb', 3)).toEqual({ line: 2, column: 1 });
    expect(offsetToLineCol('abc', 999)).toEqual({ line: 1, column: 4 });
  });
  it('bulk mapping matches the single-offset helper', () => {
    const t = 'one\ntwo\r\nthree\n\nfive';
    const offs = [0, 2, 4, 9, 15, 16, t.length];
    expect(offsetsToLineCols(t, offs)).toEqual(offs.map((o) => offsetToLineCol(t, o)));
  });
  it('context snippet windows long lines and places the caret', () => {
    const s = contextSnippet('x'.repeat(200) + 'ERR' + 'y'.repeat(200), 200, 10);
    expect(s.text.startsWith('…')).toBe(true);
    expect(s.text.endsWith('…')).toBe(true);
    expect(s.text[s.caret]).toBe('E');
    const short = contextSnippet('ab\ncd', 4);
    expect(short.text).toBe('cd');
    expect(short.text[short.caret]).toBe('d');
  });
  it('finds lone surrogates only', () => {
    expect(findLoneSurrogate('a😀b')).toBe(-1);
    expect(findLoneSurrogate('a\uD800b')).toBe(1);
    expect(findLoneSurrogate('a\uDC00')).toBe(1);
  });
  it('refuses oversize input', () => {
    expect(inputSizeError(10)).toBeNull();
    expect(inputSizeError(MAX_INPUT_CHARS + 1)).toMatch(/too large/);
  });
});

describe('hex codec', () => {
  it.each([
    ['48 65 6c 6c 6f', '48656c6c6f'],
    ['48:65:6C:6c:6f', '48656c6c6f'],
    ['0x48 0x65', '4865'],
    ['\\x48\\x65', '4865'],
    ['48,65;66-67', '48656667'],
    ['4865\n6c6c', '48656c6c'],
    ['', ''],
  ])('parses %j', (input, expected) => {
    const r = parseHexStrict(input);
    expect(r.ok).toBe(true);
    if (r.ok) expect(hex(r.bytes)).toBe(expected);
  });
  it('rejects odd groups instead of re-aligning them', () => {
    const r = parseHexStrict('123 4');
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.offset).toBe(0);
    const r2 = parseHexStrict('48 6');
    expect(r2.ok).toBe(false);
    if (!r2.ok) expect(r2.offset).toBe(3);
  });
  it('rejects invalid characters with their position', () => {
    const r = parseHexStrict('48 zz');
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.offset).toBe(3);
      expect(r.error).toMatch(/Invalid hex character/);
    }
    expect(parseHexStrict('48 1x2').ok).toBe(false);
    expect(parseHexStrict('\\q').ok).toBe(false);
  });
  it('formats in every separator style and round-trips', () => {
    const b = Uint8Array.from([0, 15, 255]);
    expect(formatHex(b)).toBe('00 0f ff');
    expect(formatHex(b, { separator: 'none', uppercase: true })).toBe('000FFF');
    expect(formatHex(b, { separator: 'colon' })).toBe('00:0f:ff');
    expect(formatHex(b, { separator: '0x' })).toBe('0x00 0x0f 0xff');
    expect(formatHex(b, { separator: '\\x' })).toBe('\\x00\\x0f\\xff');
    for (const sep of ['space', 'none', 'colon', '0x', '\\x'] as const) {
      const r = parseHexStrict(formatHex(b, { separator: sep }));
      expect(r.ok && hex(r.bytes)).toBe('000fff');
    }
  });
});

describe('text <-> bytes', () => {
  it('UTF-8 round trip and invalid sequences are flagged, not hidden', () => {
    const e = encodeText('héllo €😀', 'utf-8');
    expect(e.ok).toBe(true);
    if (e.ok) {
      const d = decodeBytes(e.bytes, 'utf-8');
      expect(d.text).toBe('héllo €😀');
      expect(d.valid).toBe(true);
    }
    const bad = decodeBytes(Uint8Array.from([0x61, 0xff, 0x62]), 'utf-8');
    expect(bad.valid).toBe(false);
    expect(bad.text).toBe('a�b');
    expect(bad.notes.join(' ')).toMatch(/not valid UTF-8/);
  });
  it('keeps the BOM and says so', () => {
    const d = decodeBytes(Uint8Array.from([0xef, 0xbb, 0xbf, 0x41]), 'utf-8');
    expect(d.text).toBe('﻿A');
    expect(d.notes.join(' ')).toMatch(/byte order mark/);
  });
  it('ASCII rejects non-ASCII on encode and reports offsets on decode', () => {
    const e = encodeText('abc€', 'ascii');
    expect(e.ok).toBe(false);
    if (!e.ok) expect(e.error).toMatch(/position 4/);
    const d = decodeBytes(Uint8Array.from([0x41, 0xe9, 0x42, 0xff]), 'ascii');
    expect(d.valid).toBe(false);
    expect(d.nonAsciiCount).toBe(2);
    expect(d.nonAscii[0]).toEqual({ offset: 1, byte: 0xe9 });
  });
  it('UTF-16LE round trip, odd length and surrogates', () => {
    const e = encodeText('A😀', 'utf-16le');
    expect(e.ok && hex(e.bytes)).toBe('41003dd800de');
    if (e.ok) expect(decodeBytes(e.bytes, 'utf-16le').text).toBe('A😀');
    const odd = decodeBytes(Uint8Array.from([0x41, 0x00, 0x42]), 'utf-16le');
    expect(odd.valid).toBe(false);
    expect(odd.notes.join(' ')).toMatch(/Odd number of bytes/);
    const lone = encodeText('\uD800', 'utf-16le');
    expect(lone.ok && lone.notes.length).toBe(1);
  });
  it('notes an unpaired surrogate under UTF-8', () => {
    const r = encodeText('a\uD800', 'utf-8');
    expect(r.ok && hex(r.bytes)).toBe('61efbfbd');
    expect(r.ok && r.notes.length).toBe(1);
  });
});

describe('URL percent codec', () => {
  it('encodes component vs uri and reports lone surrogates', () => {
    const c = encodeUrlText('a b/c?d=é', 'component');
    expect(c).toEqual({ ok: true, value: 'a%20b%2Fc%3Fd%3D%C3%A9' });
    const u = encodeUrlText('http://x/a b?q=é', 'uri');
    expect(u).toEqual({ ok: true, value: 'http://x/a%20b?q=%C3%A9' });
    const bad = encodeUrlText('a\uD800', 'component');
    expect(bad.ok).toBe(false);
  });
  it('decodes UTF-8 escapes, + handling and counts escapes', () => {
    const r = decodeUrlText('a%20b+c%C3%A9', { plusAsSpace: false });
    expect(r.ok && r.text).toBe('a b+cé');
    expect(r.ok && r.escapes).toBe(3);
    const p = decodeUrlText('a+b', { plusAsSpace: true });
    expect(p.ok && p.text).toBe('a b');
  });
  it('rejects malformed escapes with an offset', () => {
    const r = decodeUrlText('ab%zz');
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.offset).toBe(2);
    expect(decodeUrlText('100%').ok).toBe(false);
  });
  it('tolerates and flags non-UTF-8 bytes (Latin-1 %E9)', () => {
    const r = decodeUrlText('caf%E9');
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.validUtf8).toBe(false);
      expect(r.bytes[r.bytes.length - 1]).toBe(0xe9);
    }
  });
  it('flags double encoding, NUL and CRLF', () => {
    const r = decodeUrlText('%2527');
    expect(r.ok && r.text).toBe('%27');
    expect(r.ok && r.notes.join(' ')).toMatch(/double-encoded/);
    const n = decodeUrlText('a%00b%0d%0ac');
    expect(n.ok && n.notes.join(' ')).toMatch(/NUL/);
    expect(n.ok && n.notes.join(' ')).toMatch(/CRLF/);
  });
});

describe('parseUrlText', () => {
  it('splits a URL and its parameters', () => {
    const r = parseUrlText('https://user:pw@Example.com:8443/a/b?x=1&y=%20z#frag');
    expect(r.ok).toBe(true);
    if (r.ok) {
      const v = r.value;
      expect(v).toMatchObject({ scheme: 'https', username: 'user', password: 'pw', hostname: 'example.com', port: '8443', pathname: '/a/b', hash: '#frag' });
      expect(v.params).toEqual([{ name: 'x', value: '1' }, { name: 'y', value: ' z' }]);
      expect(v.notes.join(' ')).toMatch(/credentials/);
      expect(v.notes.join(' ')).toMatch(/lower-cased/);
    }
  });
  it('explains non-standard IPv4 notation', () => {
    const r = parseUrlText('http://0x7f.1/');
    expect(r.ok && r.value.hostname).toBe('127.0.0.1');
    expect(r.ok && r.value.notes.join(' ')).toMatch(/non-standard IPv4/);
  });
  it('notes the @ trick', () => {
    const r = parseUrlText('http://paypal.com@evil.example/login');
    expect(r.ok && r.value.hostname).toBe('evil.example');
    expect(r.ok && r.value.notes.join(' ')).toMatch(/real host is "evil.example"/);
  });
  it('notes dropped default port, backslashes and dot segments', () => {
    const r = parseUrlText('http://example.com:80\\a/../b');
    expect(r.ok).toBe(true);
    if (r.ok) {
      const n = r.value.notes.join(' ');
      expect(n).toMatch(/default for http/);
      expect(n).toMatch(/Backslashes/);
    }
    const d = parseUrlText('http://example.com/a/../b');
    expect(d.ok && d.value.notes.join(' ')).toMatch(/Dot segments/);
  });
  it('requires a scheme unless a base is given', () => {
    const r = parseUrlText('/a/b?x=1');
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toMatch(/no scheme/);
    const rel = parseUrlText('/a/b?x=1', 'https://h.example/base/');
    expect(rel.ok && rel.value.href).toBe('https://h.example/a/b?x=1');
    expect(parseUrlText('/a', 'not a url').ok).toBe(false);
    expect(parseUrlText('   ').ok).toBe(false);
  });
});

describe('JSON scanner', () => {
  const err = (t: string) => {
    const r = scanJson(t);
    expect(r.ok).toBe(false);
    return r.ok ? null : r.error;
  };
  it('accepts every JSON.parse-valid document the same way', () => {
    for (const t of ['0', '-0', '1.5e+10', '"a\\u00e9"', 'true', 'null', '[]', '{}', '[1,[2,[3]],{"a":[{}]}]', ' \n\t{"a" : 1 , "b":[ ] }\r\n', '"\\ud800"']) {
      expect(scanJson(t).ok, t).toBe(true);
      expect(() => JSON.parse(t)).not.toThrow();
    }
  });
  it('rejects every JSON.parse-invalid document the same way', () => {
    for (const t of ['', ' ', '{', '[1,]', '{"a":1,}', "{'a':1}", '{a:1}', '[1 2]', '01', '1.', '.5', '+1', '-', '1e', 'NaN', 'undefined', 'tru', '"a', '"\\x"', '"\\u12"', '"a\nb"', '[1]]', '{"a" 1}', '[}', '{]', '1 2', '// c\n1', '﻿1']) {
      expect(scanJson(t).ok, JSON.stringify(t)).toBe(false);
      expect(() => JSON.parse(t), JSON.stringify(t)).toThrow();
    }
  });
  it('reports line, column and useful messages', () => {
    expect(err('{\n  "a": 1,\n}')).toMatchObject({ line: 3, column: 1, message: expect.stringMatching(/Trailing comma/) });
    expect(err('[1,]')?.message).toMatch(/Trailing comma/);
    expect(err("{'a':1}")?.message).toMatch(/single quote/);
    expect(err('{"a":1 "b":2}')?.message).toMatch(/comma may be missing/);
    expect(err('{"a":1')?.message).toMatch(/truncated/);
    expect(err('')?.message).toMatch(/empty/);
    expect(err('[1] x')?.message).toMatch(/after the end/);
    expect(err('{"a":tru}')?.message).toMatch(/Did you mean true/);
    expect(err('[01]')?.message).toMatch(/Leading zeros/);
    expect(err('"a\nb"')?.message).toMatch(/line break/);
    expect(err('[1}')?.message).toMatch(/Mismatched/);
  });
  it('handles hostile nesting without overflowing the stack', () => {
    const deep = '['.repeat(50_000);
    const r = scanJson(deep);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error.message).toMatch(/deeper than/);
    const ok = '['.repeat(5000) + ']'.repeat(5000);
    expect(scanJson(ok).ok).toBe(true);
  });
  it('warns about duplicate keys (per object) and lossy numbers', () => {
    const r = scanJson('{"a":1,"a":2,"o":{"a":1},"big":12345678901234567890,"ok":9007199254740991}');
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.warnings.map((w) => w.kind)).toEqual(['duplicate-key', 'unsafe-number']);
      expect(r.warnings[0]).toMatchObject({ line: 1, depth: 1 });
    }
    // escaped and literal spellings of one key are the same key
    const e = scanJson('{"a":1,"\\u0061":2}');
    expect(e.ok && e.warnings.length).toBe(1);
  });
  it('classifies lossy numbers', () => {
    expect(lossyNumberReason('9007199254740991')).toBeNull();
    expect(lossyNumberReason('-9007199254740992')).toMatch(/beyond/);
    expect(lossyNumberReason('1e999')).toMatch(/Infinity/);
    expect(lossyNumberReason('1e-999')).toMatch(/underflows/);
    expect(lossyNumberReason('0.1')).toBeNull();
    expect(lossyNumberReason('0.30000000000000004')).toBeNull();
    expect(lossyNumberReason('1.00000000000000000001')).toMatch(/significant digits/);
  });
  it('extracts positions from engine messages', () => {
    expect(enginePositionFromMessage('Unexpected token } in JSON at position 12')).toMatchObject({ offset: 12 });
    expect(enginePositionFromMessage('JSON.parse: bad at line 2 column 5 of the JSON data')).toMatchObject({ line: 2, column: 5 });
    expect(enginePositionFromMessage('nothing useful')).toBeNull();
  });
});

describe('JSON formatting', () => {
  it('pretty prints with 2/4/tab and minifies, preserving tokens exactly', () => {
    const src = '{"b":1,"a":[1,2,{"c":null}],"e":{},"f":[],"s":"x, y: {z}"}';
    expect(reformatJson(src, 2)).toBe('{\n  "b": 1,\n  "a": [\n    1,\n    2,\n    {\n      "c": null\n    }\n  ],\n  "e": {},\n  "f": [],\n  "s": "x, y: {z}"\n}');
    expect(reformatJson(src, 'tab').split('\n')[1]).toBe('\t"b": 1,');
    expect(reformatJson(src, 4).split('\n')[1]).toBe('    "b": 1,');
    expect(reformatJson(' { "b" : 1 , "a" : [ 1 , 2 ] } ', 'min')).toBe('{"b":1,"a":[1,2]}');
  });
  it('is semantically identical to the input, whatever the layout', () => {
    const src = '{"a":[1,2.50,{"k":"v\\"q\\\\"}],"z":-0.0e+1,"s":"\\u00e9","n":null,"t":true}';
    for (const ind of [2, 4, 'tab', 'min'] as const) {
      expect(JSON.parse(reformatJson(src, ind))).toEqual(JSON.parse(src));
    }
    expect(reformatJson(src, 'min')).toBe(src);
  });
  it('keeps big numbers, number spelling, key order and duplicate keys (JSON.stringify would not)', () => {
    const src = '{"2":1,"1":2,"id":12345678901234567890,"x":1.0,"d":1,"d":2}';
    const r = processJson(src, 'min');
    expect(r.ok && r.output).toBe(src);
    expect(r.ok && r.warningTotal).toBe(2);
    expect(JSON.stringify(JSON.parse(src))).not.toBe(src);
  });
  it('processJson returns a positioned error with a snippet and never throws', () => {
    const r = processJson('{\n "a": [1, 2,\n}', 2);
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.error.line).toBe(3);
      expect(r.error.snippet?.text).toBe('}');
      expect(r.error.engineMessage).toBeTruthy();
    }
    expect(() => processJson('\u0000', 2)).not.toThrow();
  });
});

// A minimal DOM-shaped tree builder so the XML formatter is testable without a browser.
type Spec = string | { t: 'c'; v: string } | { t: 'cm'; v: string } | { t: 'pi'; n: string; v: string } | { e: string; a?: Record<string, string>; k?: Spec[] };
const build = (s: Spec): XmlNodeLike => {
  if (typeof s === 'string') return { nodeType: 3, nodeName: '#text', nodeValue: s, childNodes: [] };
  if ('t' in s) {
    if (s.t === 'c') return { nodeType: 4, nodeName: '#cdata-section', nodeValue: s.v, childNodes: [] };
    if (s.t === 'cm') return { nodeType: 8, nodeName: '#comment', nodeValue: s.v, childNodes: [] };
    return { nodeType: 7, nodeName: s.n, nodeValue: s.v, childNodes: [] };
  }
  return { nodeType: 1, nodeName: s.e, nodeValue: null, childNodes: (s.k ?? []).map(build), attributes: Object.entries(s.a ?? {}).map(([name, value]) => ({ name, value })) };
};
const doc = (...k: Spec[]): XmlNodeLike => ({ nodeType: 9, nodeName: '#document', nodeValue: null, childNodes: k.map(build) });

describe('XML formatting', () => {
  it('indents structural elements and keeps text-only elements on one line', () => {
    const d = doc({ e: 'a', a: { id: '1' }, k: ['\n  ', { e: 'b', k: ['text'] }, '\n  ', { e: 'c' }, '\n'] });
    expect(formatXmlTree(d, { indent: '  ' })).toBe('<a id="1">\n  <b>text</b>\n  <c/>\n</a>');
    expect(formatXmlTree(d, { indent: null })).toBe('<a id="1"><b>text</b><c/></a>');
  });
  it('never alters mixed content or xml:space="preserve"', () => {
    const mixed = doc({ e: 'p', k: ['Hello ', { e: 'b', k: ['big'] }, ' world'] });
    expect(formatXmlTree(mixed, { indent: '  ' })).toBe('<p>Hello <b>big</b> world</p>');
    const pre = doc({ e: 'pre', a: { 'xml:space': 'preserve' }, k: ['\n  ', { e: 'x' }, '\n'] });
    expect(formatXmlTree(pre, { indent: '  ' })).toBe('<pre xml:space="preserve">\n  <x/>\n</pre>');
  });
  it('escapes text and attributes, and splits "]]>" inside CDATA', () => {
    expect(escapeXmlText('a<b>&c\r')).toBe('a&lt;b&gt;&amp;c&#13;');
    expect(escapeXmlAttr('"x"\n\t<&>')).toBe('&quot;x&quot;&#10;&#9;&lt;&amp;&gt;');
    const d = doc({ e: 'r', k: [{ t: 'c', v: 'a]]>b' }] });
    expect(formatXmlTree(d, { indent: '  ' })).toBe('<r><![CDATA[a]]]]><![CDATA[>b]]></r>');
    const t = doc({ e: 'r', a: { q: 'a"b<' }, k: ['1 < 2 & 3'] });
    expect(formatXmlTree(t, { indent: null })).toBe('<r q="a&quot;b&lt;">1 &lt; 2 &amp; 3</r>');
  });
  it('writes comments, processing instructions and the original declaration', () => {
    const d = doc({ t: 'cm', v: ' note ' }, { e: 'r', k: [{ t: 'pi', n: 'php', v: 'echo 1;' }, { e: 'x' }] });
    expect(formatXmlTree(d, { indent: '  ', declaration: '<?xml version="1.0"?>' })).toBe('<?xml version="1.0"?>\n<!-- note -->\n<r>\n  <?php echo 1;?>\n  <x/>\n</r>');
  });
  it('extracts the declaration and refuses entity declarations (billion laughs / XXE)', () => {
    expect(extractXmlDeclaration('  <?xml version="1.0" encoding="UTF-8"?><a/>')).toBe('<?xml version="1.0" encoding="UTF-8"?>');
    expect(extractXmlDeclaration('<a/>')).toBeNull();
    expect(xmlSafetyError('<!DOCTYPE x [<!ENTITY a "b">]><x/>')).toMatch(/NOT parsed/);
    expect(xmlSafetyError('<x/>')).toBeNull();
  });
  it('reads line/column from Chromium, Firefox and unknown parser errors', () => {
    expect(parseXmlErrorText('This page contains the following errors:error on line 3 at column 7: Opening and ending tag mismatch Below is a rendering of the page up to the first error.')).toEqual({ line: 3, column: 7, message: 'Opening and ending tag mismatch' });
    expect(parseXmlErrorText('XML Parsing Error: mismatched tag. Expected: </a>. Location: file:///x Line Number 4, Column 9:')).toMatchObject({ line: 4, column: 9 });
    expect(parseXmlErrorText('boom')).toEqual({ line: null, column: null, message: 'boom' });
  });
});
