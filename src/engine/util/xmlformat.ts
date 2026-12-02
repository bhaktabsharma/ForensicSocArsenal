/**
 * XML pretty-printer that works on any DOM-shaped tree (a browser Document, or a plain object tree in tests),
 * so it is unit-testable under Node. Parsing itself (DOMParser) stays in the component.
 */

export const NODE = { ELEMENT: 1, TEXT: 3, CDATA: 4, PI: 7, COMMENT: 8, DOCUMENT: 9, DOCTYPE: 10 } as const;

/** The subset of the DOM Node interface the formatter reads. Browser Nodes satisfy it structurally. */
export interface XmlNodeLike {
  nodeType: number;
  nodeName: string;
  nodeValue: string | null;
  childNodes: ArrayLike<XmlNodeLike>;
  attributes?: ArrayLike<{ name: string; value: string }> | null;
  /** DocumentType only. */
  name?: string;
  publicId?: string;
  systemId?: string;
}

export function escapeXmlText(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\r/g, '&#13;');
}

export function escapeXmlAttr(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/\t/g, '&#9;')
    .replace(/\n/g, '&#10;')
    .replace(/\r/g, '&#13;');
}

/** A CDATA section cannot contain "]]>", so it is split across two sections. */
function cdata(s: string): string {
  return `<![CDATA[${s.replace(/\]\]>/g, ']]]]><![CDATA[>')}]]>`;
}

function openTag(el: XmlNodeLike): string {
  let s = `<${el.nodeName}`;
  const attrs = el.attributes;
  if (attrs) for (let i = 0; i < attrs.length; i++) s += ` ${attrs[i].name}="${escapeXmlAttr(attrs[i].value)}"`;
  return s;
}

function doctype(d: XmlNodeLike): string {
  const name = d.name ?? d.nodeName;
  if (d.publicId) return `<!DOCTYPE ${name} PUBLIC "${d.publicId}"${d.systemId ? ` "${d.systemId}"` : ''}>`;
  if (d.systemId) return `<!DOCTYPE ${name} SYSTEM "${d.systemId}">`;
  return `<!DOCTYPE ${name}>`;
}

const kids = (n: XmlNodeLike): XmlNodeLike[] => Array.from(n.childNodes);
const isBlankText = (n: XmlNodeLike) => n.nodeType === NODE.TEXT && /^\s*$/.test(n.nodeValue ?? '');
const isPreserve = (el: XmlNodeLike) => {
  const a = el.attributes;
  if (!a) return false;
  for (let i = 0; i < a.length; i++) if (a[i].name === 'xml:space' && a[i].value === 'preserve') return true;
  return false;
};

/** Serialises a subtree exactly, adding no whitespace. */
function inline(n: XmlNodeLike): string {
  switch (n.nodeType) {
    case NODE.TEXT:
      return escapeXmlText(n.nodeValue ?? '');
    case NODE.CDATA:
      return cdata(n.nodeValue ?? '');
    case NODE.COMMENT:
      return `<!--${n.nodeValue ?? ''}-->`;
    case NODE.PI:
      return `<?${n.nodeName}${n.nodeValue ? ` ${n.nodeValue}` : ''}?>`;
    case NODE.ELEMENT: {
      const c = kids(n);
      if (c.length === 0) return `${openTag(n)}/>`;
      return `${openTag(n)}>${c.map(inline).join('')}</${n.nodeName}>`;
    }
    default:
      return '';
  }
}

export interface XmlFormatOptions {
  /** Indent unit, e.g. "  " or "\t". null produces compact output (no whitespace between elements). */
  indent: string | null;
  /** The original `<?xml ... ?>` declaration, which the DOM does not expose. */
  declaration?: string | null;
}

/**
 * Pretty-prints a Document (or any root node).
 * Whitespace between child elements is replaced by indentation. Elements with text mixed with child elements, and
 * elements marked xml:space="preserve", are written exactly as parsed so that no meaningful text is altered.
 */
export function formatXmlTree(root: XmlNodeLike, opts: XmlFormatOptions): string {
  const compact = opts.indent === null;
  const unit = opts.indent ?? '';
  const lines: string[] = [];
  if (opts.declaration) lines.push(opts.declaration);

  const emit = (depth: number, s: string): void => {
    lines.push(compact ? s : unit.repeat(depth) + s);
  };

  const walk = (n: XmlNodeLike, depth: number): void => {
    switch (n.nodeType) {
      case NODE.DOCTYPE:
        emit(depth, doctype(n));
        return;
      case NODE.COMMENT:
      case NODE.PI:
      case NODE.CDATA:
        emit(depth, inline(n));
        return;
      case NODE.TEXT:
        if (!isBlankText(n)) emit(depth, inline(n));
        return;
      case NODE.ELEMENT: {
        const c = kids(n);
        if (c.length === 0) return emit(depth, `${openTag(n)}/>`);
        const structural = c.some((k) => k.nodeType === NODE.ELEMENT || k.nodeType === NODE.COMMENT || k.nodeType === NODE.PI);
        const meaningfulText = c.some((k) => k.nodeType === NODE.CDATA || (k.nodeType === NODE.TEXT && !isBlankText(k)));
        if (isPreserve(n) || !structural || meaningfulText) return emit(depth, inline(n));
        emit(depth, `${openTag(n)}>`);
        for (const k of c) walk(k, depth + 1);
        emit(depth, `</${n.nodeName}>`);
        return;
      }
      default:
        for (const k of kids(n)) walk(k, depth);
    }
  };

  for (const k of kids(root)) walk(k, 0);
  return lines.join(compact ? '' : '\n');
}

/** The `<?xml ...?>` declaration at the very start of the text, if any. */
export function extractXmlDeclaration(text: string): string | null {
  const m = /^\s*(<\?xml\s[^?]*\?>)/.exec(text);
  return m ? m[1] : null;
}

/**
 * The browser's XML parser expands entities declared in an internal DTD subset, which allows exponential
 * "billion laughs" expansion inside the tab. Documents that declare entities are refused before parsing.
 */
export function xmlSafetyError(text: string): string | null {
  if (/<!ENTITY/i.test(text)) {
    return 'This document declares XML entities (<!ENTITY ...>). It was NOT parsed: the browser parser would expand them, which can freeze the tab (entity-expansion attack) and external entities are a classic XXE vector. Remove the DTD internal subset to format the rest.';
  }
  return null;
}

export function hasInternalDtdSubset(text: string): boolean {
  return /<!DOCTYPE[^>[]*\[/i.test(text);
}

export interface XmlErrorInfo {
  message: string;
  line: number | null;
  column: number | null;
}

/** Extracts message, line and column from the text of a browser's <parsererror> element (Chromium, WebKit, Firefox). */
export function parseXmlErrorText(raw: string): XmlErrorInfo {
  const text = raw.replace(/\s+/g, ' ').trim();
  const chromium = /error on line (\d+) at column (\d+):\s*(.*?)(?: Below is a rendering of the page up to the first error\.)?$/i.exec(text);
  if (chromium) return { line: Number(chromium[1]), column: Number(chromium[2]), message: chromium[3].trim() || 'XML syntax error' };
  const firefox = /XML Parsing Error:\s*(.*?)\s*Location:.*?Line Number (\d+), Column (\d+)/i.exec(text);
  if (firefox) return { line: Number(firefox[2]), column: Number(firefox[3]), message: firefox[1].trim() };
  const loose = /line (?:number )?(\d+)(?:,| at)? column (\d+)/i.exec(text);
  return { line: loose ? Number(loose[1]) : null, column: loose ? Number(loose[2]) : null, message: text.replace(/^This page contains the following errors:\s*/i, '').slice(0, 300) || 'The XML is not well-formed.' };
}
