/** Shared helpers for reporting positions inside pasted text. Pure functions, no DOM access. */

/** Pasted text above this many characters is refused so a tab can never freeze on a huge paste. */
export const MAX_INPUT_CHARS = 5 * 1024 * 1024;

export function inputSizeError(length: number, what = 'Input'): string | null {
  if (length <= MAX_INPUT_CHARS) return null;
  return `${what} is too large (${(length / 1048576).toFixed(1)} MB of text; the limit is 5 MB). Nothing was processed, to keep this tab responsive.`;
}

/** 1-based line and column of a 0-based UTF-16 offset. Only "\n" starts a new line ("\r\n" counts once). */
export function offsetToLineCol(text: string, offset: number): { line: number; column: number } {
  const o = Math.max(0, Math.min(offset, text.length));
  let line = 1;
  let lastNl = -1;
  for (let i = 0; i < o; i++) {
    if (text.charCodeAt(i) === 10) {
      line++;
      lastNl = i;
    }
  }
  return { line, column: o - lastNl };
}

/** Line/column for many ascending offsets in a single pass over the text. */
export function offsetsToLineCols(text: string, ascending: number[]): { line: number; column: number }[] {
  const out: { line: number; column: number }[] = [];
  let pos = 0;
  let line = 1;
  let lastNl = -1;
  for (const raw of ascending) {
    const o = Math.max(0, Math.min(raw, text.length));
    for (; pos < o; pos++) {
      if (text.charCodeAt(pos) === 10) {
        line++;
        lastNl = pos;
      }
    }
    out.push({ line, column: o - lastNl });
  }
  return out;
}

export interface Snippet {
  text: string;
  /** Index into `text` of the character the error points at. */
  caret: number;
}

/** The source line containing `offset`, windowed to about 2*radius characters, for showing a caret under the error. */
export function contextSnippet(text: string, offset: number, radius = 48): Snippet {
  const o = Math.max(0, Math.min(offset, text.length));
  const start = o === 0 ? 0 : text.lastIndexOf('\n', o - 1) + 1;
  let end = text.indexOf('\n', o);
  if (end === -1) end = text.length;
  const from = Math.max(start, o - radius);
  const to = Math.min(end, o + radius);
  const lead = from > start ? '…' : '';
  const tail = to < end ? '…' : '';
  const body = text.slice(from, to).replace(/\r/g, '').replace(/\t/g, ' ');
  return { text: `${lead}${body}${tail}`, caret: lead.length + (o - from) };
}

/** Index of the first unpaired UTF-16 surrogate, or -1. */
export function findLoneSurrogate(text: string): number {
  const m = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.exec(text);
  return m ? m.index : -1;
}

export function describeChar(c: string): string {
  const cp = c.codePointAt(0) ?? 0;
  const u = `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
  if (cp < 0x20 || cp === 0x7f) return u;
  if (cp === 0xfeff) return `${u} (byte order mark)`;
  if (cp === 0xa0) return `${u} (no-break space)`;
  return `${JSON.stringify(c)} (${u})`;
}
