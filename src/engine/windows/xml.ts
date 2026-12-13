/**
 * A small, tolerant XML reader for Windows artefacts (Task Scheduler XML, event XML exports).
 *
 * It is a text tokenizer, not a validating parser, and it is deliberately limited:
 *  - no DTD processing and no custom entities (a DOCTYPE is skipped, never expanded), so there is no entity-expansion
 *    ("billion laughs") or external-entity risk;
 *  - only the five predefined entities and numeric references are decoded;
 *  - namespace prefixes are dropped (`ns:Name` becomes `Name`);
 *  - a single left-to-right scan using indexOf: linear time, bounded by node, depth and text caps that are reported;
 *  - malformed input never throws: stray end tags are ignored, unclosed elements are closed at the end, and each
 *    repair is counted in `notes`.
 * Top-level elements become children of a synthetic `#document` node, so an export that is a plain concatenation
 * of `<Event>` fragments parses the same way as a single document.
 */

export interface XmlNode {
  name: string;
  attrs: Record<string, string>;
  children: XmlNode[];
  /** Direct text (including CDATA), concatenated; not trimmed. */
  text: string;
}

export interface XmlOptions {
  maxNodes?: number;
  maxDepth?: number;
  /** Per-element direct text cap. */
  maxTextChars?: number;
}

export interface XmlResult {
  root: XmlNode;
  nodes: number;
  /** Repairs and caps that were applied; empty for well-formed input. */
  notes: string[];
}

export const DEFAULT_MAX_NODES = 200_000;
export const DEFAULT_MAX_DEPTH = 64;
export const DEFAULT_MAX_TEXT = 2_000_000;

const ENTITY = /&(?:#x([0-9a-fA-F]{1,6})|#([0-9]{1,7})|(lt|gt|amp|quot|apos));/g;
const NAMED: Record<string, string> = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" };

export function decodeEntities(s: string): string {
  if (!s.includes('&')) return s;
  return s.replace(ENTITY, (m, hex: string | undefined, dec: string | undefined, named: string | undefined) => {
    if (named) return NAMED[named];
    const cp = hex ? parseInt(hex, 16) : parseInt(dec as string, 10);
    if (!Number.isFinite(cp) || cp === 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return '�';
    return String.fromCodePoint(cp);
  });
}

const isWs = (c: number) => c === 32 || c === 9 || c === 10 || c === 13;
const localName = (n: string) => {
  const i = n.indexOf(':');
  return i < 0 ? n : n.slice(i + 1);
};

/** Index of the `>` that ends a tag starting at `from`, skipping quoted attribute values. -1 when there is none. */
function tagEnd(s: string, from: number): number {
  let quote = 0;
  for (let i = from; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (quote) {
      if (c === quote) quote = 0;
    } else if (c === 34 || c === 39) quote = c;
    else if (c === 62) return i;
    else if (c === 60) return -1; // a new '<' before '>' : the tag is broken
  }
  return -1;
}

function parseAttrs(s: string, from: number, to: number): Record<string, string> {
  const attrs: Record<string, string> = {};
  let i = from;
  let count = 0;
  while (i < to && count < 64) {
    while (i < to && (isWs(s.charCodeAt(i)) || s.charCodeAt(i) === 47)) i++;
    if (i >= to) break;
    const ns = i;
    while (i < to) {
      const c = s.charCodeAt(i);
      if (c === 61 || isWs(c) || c === 47) break;
      i++;
    }
    const name = s.slice(ns, i);
    while (i < to && isWs(s.charCodeAt(i))) i++;
    let value = '';
    if (s.charCodeAt(i) === 61) {
      i++;
      while (i < to && isWs(s.charCodeAt(i))) i++;
      const q = s.charCodeAt(i);
      if (q === 34 || q === 39) {
        const close = s.indexOf(String.fromCharCode(q), i + 1);
        const end = close < 0 || close > to ? to : close;
        value = s.slice(i + 1, end);
        i = end + 1;
      } else {
        const vs = i;
        while (i < to && !isWs(s.charCodeAt(i))) i++;
        value = s.slice(vs, i);
      }
    }
    if (name && name !== 'xmlns' && !name.startsWith('xmlns:')) {
      attrs[localName(name)] = decodeEntities(value);
      count++;
    }
  }
  return attrs;
}

export function parseXml(src: string, opts: XmlOptions = {}): XmlResult {
  const maxNodes = opts.maxNodes ?? DEFAULT_MAX_NODES;
  const maxDepth = opts.maxDepth ?? DEFAULT_MAX_DEPTH;
  const maxText = opts.maxTextChars ?? DEFAULT_MAX_TEXT;
  const root: XmlNode = { name: '#document', attrs: {}, children: [], text: '' };
  const stack: XmlNode[] = [root];
  const notes: string[] = [];
  let nodes = 0;
  let strayEnd = 0;
  let brokenTags = 0;
  let textCut = 0;
  let stopped = false;

  const addText = (raw: string, decode: boolean) => {
    if (raw.length === 0) return;
    const top = stack[stack.length - 1];
    if (top === root && raw.trim() === '') return;
    if (top.text.length >= maxText) {
      textCut++;
      return;
    }
    let t = decode ? decodeEntities(raw) : raw;
    if (top.text.length + t.length > maxText) {
      t = t.slice(0, maxText - top.text.length);
      textCut++;
    }
    top.text += t;
  };

  let i = 0;
  const n = src.length;
  while (i < n && !stopped) {
    const lt = src.indexOf('<', i);
    if (lt < 0) {
      addText(src.slice(i), true);
      break;
    }
    if (lt > i) addText(src.slice(i, lt), true);
    if (src.startsWith('<!--', lt)) {
      const e = src.indexOf('-->', lt + 4);
      i = e < 0 ? n : e + 3;
      continue;
    }
    if (src.startsWith('<![CDATA[', lt)) {
      const e = src.indexOf(']]>', lt + 9);
      addText(src.slice(lt + 9, e < 0 ? n : e), false);
      i = e < 0 ? n : e + 3;
      continue;
    }
    if (src.startsWith('<?', lt)) {
      const e = src.indexOf('?>', lt + 2);
      i = e < 0 ? n : e + 2;
      continue;
    }
    if (src.startsWith('<!', lt)) {
      // DOCTYPE and other declarations: skip, tracking one level of [...] so an internal subset is not expanded or parsed.
      let j = lt + 2;
      let depth = 0;
      while (j < n) {
        const c = src.charCodeAt(j);
        if (c === 91) depth++;
        else if (c === 93 && depth > 0) depth--;
        else if (c === 62 && depth === 0) break;
        j++;
      }
      i = j + 1;
      continue;
    }
    if (src.charCodeAt(lt + 1) === 47) {
      // End tag
      const gt = src.indexOf('>', lt + 2);
      if (gt < 0) {
        i = n;
        break;
      }
      const name = localName(src.slice(lt + 2, gt).trim());
      let k = stack.length - 1;
      while (k > 0 && stack[k].name !== name) k--;
      if (k > 0) stack.length = k;
      else strayEnd++;
      i = gt + 1;
      continue;
    }
    // Start tag
    const first = src.charCodeAt(lt + 1);
    const nameStart = (first >= 65 && first <= 90) || (first >= 97 && first <= 122) || first === 95;
    if (!nameStart) {
      addText('<', false);
      i = lt + 1;
      continue;
    }
    const gt = tagEnd(src, lt + 1);
    if (gt < 0) {
      // Broken tag: keep the text, skip the '<'.
      brokenTags++;
      addText('<', false);
      i = lt + 1;
      continue;
    }
    let ne = lt + 1;
    while (ne < gt) {
      const c = src.charCodeAt(ne);
      if (isWs(c) || c === 47) break;
      ne++;
    }
    const selfClose = src.charCodeAt(gt - 1) === 47;
    const node: XmlNode = { name: localName(src.slice(lt + 1, ne)), attrs: parseAttrs(src, ne, selfClose ? gt - 1 : gt), children: [], text: '' };
    if (nodes >= maxNodes) {
      notes.push(`Stopped after ${maxNodes.toLocaleString()} elements (cap); the rest of the input was not read.`);
      stopped = true;
      break;
    }
    nodes++;
    stack[stack.length - 1].children.push(node);
    if (!selfClose) {
      if (stack.length > maxDepth) {
        notes.push(`Stopped at nesting depth ${maxDepth} (cap); the rest of the input was not read.`);
        stopped = true;
        break;
      }
      stack.push(node);
    }
    i = gt + 1;
  }

  if (stack.length > 1 && !stopped) notes.push(`${stack.length - 1} element(s) were never closed; they were closed at the end of the input.`);
  if (strayEnd) notes.push(`${strayEnd} closing tag(s) did not match an open element and were ignored.`);
  if (brokenTags) notes.push(`${brokenTags} malformed tag(s) were treated as text.`);
  if (textCut) notes.push(`Element text was cut at ${maxText.toLocaleString()} characters in ${textCut} place(s).`);
  return { root, nodes, notes };
}

// ---------------------------------------------------------------------------
// Navigation helpers

/** Direct child elements, optionally by name (case-sensitive). */
export const kids = (n: XmlNode | undefined, name?: string): XmlNode[] => (n ? (name ? n.children.filter((c) => c.name === name) : n.children) : []);

export const kid = (n: XmlNode | undefined, name: string): XmlNode | undefined => n?.children.find((c) => c.name === name);

/** Follow a path of child names ("Actions", "Exec", "Command"); undefined when any step is missing. */
export function path(n: XmlNode | undefined, ...names: string[]): XmlNode | undefined {
  let cur = n;
  for (const name of names) {
    cur = kid(cur, name);
    if (!cur) return undefined;
  }
  return cur;
}

/** Trimmed direct text of a node, or '' when missing. */
export const textOf = (n: XmlNode | undefined): string => (n ? n.text.trim() : '');

/** Trimmed text of the node at `names`, or ''. */
export const textAt = (n: XmlNode | undefined, ...names: string[]): string => textOf(path(n, ...names));

/** Every descendant (not the node itself) in document order. Iterative, so depth cannot overflow the stack. */
export function descendants(n: XmlNode): XmlNode[] {
  const out: XmlNode[] = [];
  const stack: XmlNode[] = [...n.children].reverse();
  while (stack.length) {
    const cur = stack.pop() as XmlNode;
    out.push(cur);
    for (let i = cur.children.length - 1; i >= 0; i--) stack.push(cur.children[i]);
  }
  return out;
}

export const findAll = (n: XmlNode | undefined, name: string): XmlNode[] => (n ? descendants(n).filter((d) => d.name === name) : []);
