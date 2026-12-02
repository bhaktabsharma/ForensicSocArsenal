/**
 * JSON validation, error location and formatting.
 *
 * Browsers disagree about JSON.parse error messages (V8 gives "position N" only in some versions, Firefox gives
 * "line L column C", Safari gives neither), so error positions come from our own strict RFC 8259 scanner. The native
 * parser stays the authority on validity. Formatting re-emits the original tokens, so number digits, key order and
 * duplicate keys are preserved exactly (JSON.stringify would round big numbers and reorder integer-like keys).
 */
import { contextSnippet, offsetsToLineCols, type Snippet } from './textpos';

export interface JsonIssue {
  message: string;
  /** 0-based UTF-16 offset. */
  offset: number;
  line: number;
  column: number;
}

export interface JsonWarning extends JsonIssue {
  kind: 'unsafe-number' | 'duplicate-key';
  /** Object nesting depth of a duplicate key (1 = top-level object). */
  depth?: number;
}

export type JsonScan =
  | { ok: true; warnings: JsonWarning[]; warningTotal: number }
  | { ok: false; error: JsonIssue };

const MAX_DEPTH = 10_000;
const MAX_WARNINGS = 200;
const SAFE_INT_DIGITS = '9007199254740991';

class ScanFailure {
  constructor(
    readonly offset: number,
    readonly message: string,
  ) {}
}

/** Why a number token cannot survive a trip through a JavaScript double, or null when it can. */
export function lossyNumberReason(token: string): string | null {
  if (/^-?\d+$/.test(token)) {
    const digits = token.replace(/^-/, '');
    const unsafe = digits.length > SAFE_INT_DIGITS.length || (digits.length === SAFE_INT_DIGITS.length && digits > SAFE_INT_DIGITS);
    return unsafe ? `Integer ${token} is beyond ±9007199254740991 (2^53−1); JavaScript reads it as ${String(Number(token))}.` : null;
  }
  const v = Number(token);
  if (!Number.isFinite(v)) return `${token} is outside the double-precision range: it becomes Infinity, and JSON.stringify writes null.`;
  const mantissa = token.replace(/^-/, '').split(/[eE]/)[0];
  const sig = mantissa.replace('.', '').replace(/^0+/, '').replace(/0+$/, '');
  if (v === 0 && sig.length > 0) return `${token} underflows to 0 as a double.`;
  if (sig.length > 17) return `${token} has ${sig.length} significant digits; doubles keep about 15 to 17, so it is rounded to ${String(v)}.`;
  return null;
}

function describeUnexpected(c: string, expecting: string): string {
  switch (c) {
    case "'":
      return `Unexpected single quote. JSON strings and property names must use double quotes (${expecting}).`;
    case '/':
      return `Unexpected "/". JSON does not allow comments (${expecting}).`;
    case '#':
      return `Unexpected "#". JSON does not allow comments (${expecting}).`;
    case '+':
      return `Numbers cannot start with "+" (${expecting}).`;
    case '.':
      return `Numbers need a digit before the decimal point (${expecting}).`;
    case '﻿':
      return 'Unexpected byte order mark (U+FEFF). Remove it from the start of the text.';
    case 'N':
    case 'I':
      return `Unexpected "${c}". NaN and Infinity are not valid JSON (${expecting}).`;
    case 'u':
      return `Unexpected "u". undefined is not valid JSON (${expecting}).`;
    default: {
      const cp = c.codePointAt(0) ?? 0;
      const shown = cp < 0x20 ? `control character U+${cp.toString(16).toUpperCase().padStart(4, '0')}` : JSON.stringify(c);
      return `Unexpected ${shown} (${expecting}).`;
    }
  }
}

/**
 * Strict RFC 8259 scanner. Iterative (no recursion), so hostile nesting cannot overflow the stack.
 * On success it also reports numbers that lose precision and duplicate object keys.
 */
export function scanJson(text: string): JsonScan {
  const n = text.length;
  const stack: { obj: boolean; keys: Set<string> | null }[] = [];
  type Expect = 'value' | 'arrayFirst' | 'objectFirst' | 'key' | 'colon' | 'after' | 'end';
  let expect = 'value' as Expect; // assigned inside closures, so widen to defeat control-flow narrowing
  let i = 0;
  const raw: { offset: number; kind: JsonWarning['kind']; message: string; depth?: number }[] = [];
  let warningTotal = 0;
  const warn = (offset: number, kind: JsonWarning['kind'], message: string, depth?: number) => {
    warningTotal++;
    if (raw.length < MAX_WARNINGS) raw.push({ offset, kind, message, depth });
  };
  const numberRe = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;

  const afterValue = () => {
    expect = stack.length === 0 ? 'end' : 'after';
  };
  const skipWs = () => {
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 32 || c === 9 || c === 10 || c === 13) i++;
      else break;
    }
  };
  /** Returns the index just past the closing quote. */
  const scanString = (start: number): number => {
    let j = start + 1;
    while (j < n) {
      const c = text.charCodeAt(j);
      if (c === 34) return j + 1;
      if (c === 92) {
        const e = text[j + 1];
        if (e === undefined) throw new ScanFailure(n, 'Unterminated string: the text ends right after a backslash.');
        if (e === 'u') {
          if (!/^[0-9a-fA-F]{4}$/.test(text.slice(j + 2, j + 6))) throw new ScanFailure(j, 'Invalid \\u escape: it needs exactly four hex digits.');
          j += 6;
        } else if ('"\\/bfnrt'.includes(e)) j += 2;
        else throw new ScanFailure(j, `Invalid escape "\\${e}" in a string. Valid escapes are \\" \\\\ \\/ \\b \\f \\n \\r \\t and \\uXXXX.`);
        continue;
      }
      if (c < 0x20) {
        throw new ScanFailure(j, c === 10 || c === 13 ? 'Unescaped line break inside a string. Write it as \\n.' : `Control character U+${c.toString(16).toUpperCase().padStart(4, '0')} must be escaped inside a string.`);
      }
      j++;
    }
    throw new ScanFailure(n, `Unterminated string: the closing double quote is missing (the string starts at offset ${start}).`);
  };

  try {
    for (;;) {
      skipWs();
      if (i >= n) {
        if (expect === 'end') break;
        const what: Record<Expect, string> = {
          value: 'a value',
          arrayFirst: 'a value or "]"',
          objectFirst: 'a property name or "}"',
          key: 'a property name',
          colon: '":"',
          after: stack[stack.length - 1]?.obj ? '"," or "}"' : '"," or "]"',
          end: '',
        };
        throw new ScanFailure(n, n === 0 ? 'The input is empty.' : `Unexpected end of input: expected ${what[expect]}. The text looks truncated.`);
      }
      const c = text[i];
      switch (expect) {
        case 'end':
          throw new ScanFailure(i, 'Unexpected content after the end of the JSON value. A JSON document holds exactly one value.');
        case 'value':
        case 'arrayFirst': {
          if (expect === 'arrayFirst' && c === ']') {
            stack.pop();
            i++;
            afterValue();
            break;
          }
          if (c === '{' || c === '[') {
            if (stack.length >= MAX_DEPTH) throw new ScanFailure(i, `Nesting is deeper than ${MAX_DEPTH.toLocaleString()} levels; the scanner stops here.`);
            stack.push({ obj: c === '{', keys: null });
            i++;
            expect = c === '{' ? 'objectFirst' : 'arrayFirst';
          } else if (c === '"') {
            i = scanString(i);
            afterValue();
          } else if (c === '-' || (c >= '0' && c <= '9')) {
            numberRe.lastIndex = i;
            const m = numberRe.exec(text);
            if (!m) throw new ScanFailure(i + 1, 'A digit is required after "-".');
            const end = i + m[0].length;
            const next = text[end];
            if (next === '.') throw new ScanFailure(end + 1, 'A digit is required after the decimal point.');
            if (next === 'e' || next === 'E') throw new ScanFailure(end + 1, 'Digits are required in the exponent.');
            if (/^-?0$/.test(m[0]) && next !== undefined && next >= '0' && next <= '9') throw new ScanFailure(end, 'Leading zeros are not allowed in JSON numbers.');
            const reason = lossyNumberReason(m[0]);
            if (reason) warn(i, 'unsafe-number', reason);
            i = end;
            afterValue();
          } else if (c === 't' || c === 'f' || c === 'n') {
            const lit = c === 't' ? 'true' : c === 'f' ? 'false' : 'null';
            if (!text.startsWith(lit, i)) throw new ScanFailure(i, `Invalid literal ${JSON.stringify(text.slice(i, i + lit.length))}. Did you mean ${lit}? The only literals are true, false and null.`);
            i += lit.length;
            afterValue();
          } else if (c === '}' && stack.length > 0 && !stack[stack.length - 1].obj) {
            throw new ScanFailure(i, 'Mismatched "}" inside an array: the array was opened with "[".');
          } else if (c === ']' && expect === 'value' && stack.length > 0 && !stack[stack.length - 1].obj && /,\s*$/.test(text.slice(Math.max(0, i - 64), i))) {
            throw new ScanFailure(i, 'Trailing comma: a value is required after "," before "]".');
          } else {
            throw new ScanFailure(i, describeUnexpected(c, 'expected a value'));
          }
          break;
        }
        case 'objectFirst':
        case 'key': {
          if (expect === 'objectFirst' && c === '}') {
            stack.pop();
            i++;
            afterValue();
            break;
          }
          if (c === '"') {
            const end = scanString(i);
            const top = stack[stack.length - 1];
            const keyText = text.slice(i + 1, end - 1);
            const key = keyText.includes('\\') ? (JSON.parse(text.slice(i, end)) as string) : keyText;
            if (!top.keys) top.keys = new Set();
            if (top.keys.has(key)) warn(i, 'duplicate-key', `Duplicate key ${JSON.stringify(key)}. JSON.parse keeps only the last value; other parsers may keep the first.`, stack.length);
            else top.keys.add(key);
            i = end;
            expect = 'colon';
          } else if (c === '}' && expect === 'key') {
            throw new ScanFailure(i, 'Trailing comma: a property name is required after "," before "}".');
          } else {
            throw new ScanFailure(i, describeUnexpected(c, 'property names must be double-quoted strings'));
          }
          break;
        }
        case 'colon':
          if (c !== ':') throw new ScanFailure(i, `Expected ":" after the property name, found ${JSON.stringify(c)}.`);
          i++;
          expect = 'value';
          break;
        case 'after': {
          const top = stack[stack.length - 1];
          if (c === ',') {
            i++;
            expect = top.obj ? 'key' : 'value';
          } else if (c === (top.obj ? '}' : ']')) {
            stack.pop();
            i++;
            afterValue();
          } else if (c === '}' || c === ']') {
            throw new ScanFailure(i, `Mismatched ${JSON.stringify(c)}: the ${top.obj ? 'object was opened with "{"' : 'array was opened with "["'}.`);
          } else {
            throw new ScanFailure(i, `Expected "," or "${top.obj ? '}' : ']'}" but found ${JSON.stringify(c)}. A comma may be missing.`);
          }
          break;
        }
      }
    }
  } catch (e) {
    if (e instanceof ScanFailure) {
      const [lc] = offsetsToLineCols(text, [e.offset]);
      return { ok: false, error: { message: e.message, offset: e.offset, ...lc } };
    }
    throw e;
  }

  raw.sort((a, b) => a.offset - b.offset);
  const lcs = offsetsToLineCols(text, raw.map((r) => r.offset));
  return { ok: true, warningTotal, warnings: raw.map((r, k) => ({ ...r, ...lcs[k] })) };
}

/** Best-effort position from a JSON.parse error message (V8: "position N", Firefox: "line L column C"). */
export function enginePositionFromMessage(message: string): { offset?: number; line?: number; column?: number } | null {
  const pos = /\bposition (\d+)/.exec(message);
  const lc = /\bline (\d+) column (\d+)/i.exec(message);
  if (!pos && !lc) return null;
  return { offset: pos ? Number(pos[1]) : undefined, line: lc ? Number(lc[1]) : undefined, column: lc ? Number(lc[2]) : undefined };
}

export type JsonIndent = 2 | 4 | 'tab' | 'min';

/** Re-emits already-validated JSON with the requested layout, copying every token verbatim. */
export function reformatJson(text: string, indent: JsonIndent): string {
  const pretty = indent !== 'min';
  const unit = indent === 'tab' ? '\t' : indent === 'min' ? '' : ' '.repeat(indent);
  const pads: string[] = ['\n'];
  const nl = (d: number) => (pads[d] ??= '\n' + unit.repeat(d));
  const n = text.length;
  const out: string[] = [];
  let depth = 0;
  let i = 0;
  const isWs = (c: number) => c === 32 || c === 9 || c === 10 || c === 13;
  while (i < n) {
    const code = text.charCodeAt(i);
    if (isWs(code)) {
      i++;
      continue;
    }
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (j < n && text.charCodeAt(j) !== 34) j += text.charCodeAt(j) === 92 ? 2 : 1;
      out.push(text.slice(i, j + 1));
      i = j + 1;
    } else if (c === '{' || c === '[') {
      let k = i + 1;
      while (k < n && isWs(text.charCodeAt(k))) k++;
      if (text[k] === (c === '{' ? '}' : ']')) {
        out.push(c === '{' ? '{}' : '[]');
        i = k + 1;
      } else {
        out.push(c);
        depth++;
        if (pretty) out.push(nl(depth));
        i++;
      }
    } else if (c === '}' || c === ']') {
      depth--;
      if (pretty) out.push(nl(depth));
      out.push(c);
      i++;
    } else if (c === ',') {
      out.push(',');
      if (pretty) out.push(nl(depth));
      i++;
    } else if (c === ':') {
      out.push(pretty ? ': ' : ':');
      i++;
    } else {
      let j = i;
      while (j < n) {
        const d = text.charCodeAt(j);
        if (isWs(d) || d === 44 || d === 58 || d === 93 || d === 125 || d === 91 || d === 123 || d === 34) break;
        j++;
      }
      out.push(text.slice(i, j));
      i = j;
    }
  }
  return out.join('');
}

export type JsonProcessResult =
  | { ok: true; output: string; warnings: JsonWarning[]; warningTotal: number; notes: string[] }
  | { ok: false; error: JsonIssue & { snippet: Snippet | null; engineMessage: string | null; positionKnown: boolean } };

/** Validate then format. Never throws. */
export function processJson(text: string, indent: JsonIndent): JsonProcessResult {
  let engineMessage: string | null = null;
  try {
    JSON.parse(text);
  } catch (e) {
    engineMessage = e instanceof Error ? e.message : String(e);
  }
  const scan = scanJson(text);

  if (engineMessage !== null) {
    if (!scan.ok) return { ok: false, error: { ...scan.error, snippet: contextSnippet(text, scan.error.offset), engineMessage, positionKnown: true } };
    // The browser parser rejected text that our scanner accepted: fall back to whatever position its message carries.
    const p = enginePositionFromMessage(engineMessage);
    const offset = p?.offset ?? 0;
    const [lc] = offsetsToLineCols(text, [offset]);
    return {
      ok: false,
      error: {
        message: `The browser's JSON parser rejected this text: ${engineMessage}`,
        offset,
        line: p?.line ?? lc.line,
        column: p?.column ?? lc.column,
        snippet: p ? contextSnippet(text, offset) : null,
        engineMessage,
        positionKnown: !!p,
      },
    };
  }

  const notes: string[] = [];
  if (!scan.ok) {
    // The browser accepted text that our scanner rejected: format through JSON.stringify and say so.
    const value: unknown = JSON.parse(text);
    notes.push('The built-in scanner flagged this text but the browser parser accepted it, so it was re-serialised with JSON.stringify. Number digits and key order may differ from the input.');
    return { ok: true, output: JSON.stringify(value, null, indent === 'min' ? undefined : indent === 'tab' ? '\t' : indent) ?? '', warnings: [], warningTotal: 0, notes };
  }
  return { ok: true, output: reformatJson(text, indent), warnings: scan.warnings, warningTotal: scan.warningTotal, notes };
}
