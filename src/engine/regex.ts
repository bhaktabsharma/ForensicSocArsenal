/**
 * Regular-expression testing with the browser's own (ECMAScript) engine.
 *
 * This module only runs the pattern. A pattern that backtracks catastrophically cannot be interrupted from inside
 * the same thread, so the UI must run `runRegex` in a Worker with a hard timeout (`runTask('regex', …, { timeoutMs, requireWorker })`).
 * `assessRegex` is a separate, static check that warns about the usual causes before anything runs. It is a heuristic:
 * no warning does not mean a pattern is safe, and the timeout is the real protection.
 */

export const MAX_REGEX_TEXT_CHARS = 2_000_000;
export const MAX_REGEX_MATCHES = 10_000;
export const MAX_REGEX_PATTERN_CHARS = 10_000;
export const MAX_REPLACED_CHARS = 200_000;

/** `g` is always on. `y` and `d` are left out: sticky matching changes the scan and group indices are not shown. */
export const ALLOWED_FLAGS = ['i', 'm', 's', 'u', 'v'] as const;
export type RegexFlag = (typeof ALLOWED_FLAGS)[number];

export interface RegexMatch {
  index: number;
  end: number;
  text: string;
  /** Capture groups 1..n; `null` when the group did not take part. */
  groups: (string | null)[];
  named: Record<string, string | null>;
}

export interface RegexRun {
  ok: boolean;
  error?: string;
  matches: RegexMatch[];
  /** More matches exist than were collected (cap reached). */
  truncated: boolean;
  /** Input was longer than the cap and was cut. */
  textCut: boolean;
  groupCount: number;
  groupNames: string[];
  elapsedMs: number;
  /** Result of `String.replace` with the replacement text, when one was supplied. */
  replaced?: string;
  replacedCut?: boolean;
}

export interface RegexInput {
  pattern: string;
  flags: string;
  text: string;
  replacement?: string;
  maxMatches?: number;
}

export function cleanFlags(flags: string): string {
  const seen = new Set<string>();
  for (const f of flags) if ((ALLOWED_FLAGS as readonly string[]).includes(f)) seen.add(f);
  return [...seen].join('');
}

const now = () => (typeof performance !== 'undefined' ? performance.now() : Date.now());

export function runRegex(input: RegexInput): RegexRun {
  const empty: RegexRun = { ok: false, matches: [], truncated: false, textCut: false, groupCount: 0, groupNames: [], elapsedMs: 0 };
  if (input.pattern.length > MAX_REGEX_PATTERN_CHARS) return { ...empty, error: `The pattern is longer than ${MAX_REGEX_PATTERN_CHARS.toLocaleString()} characters.` };
  if (input.pattern === '') return { ...empty, error: 'Enter a pattern.' };
  const flags = cleanFlags(input.flags);
  let re: RegExp;
  try {
    re = new RegExp(input.pattern, flags + 'g');
  } catch (e) {
    return { ...empty, error: e instanceof Error ? e.message : String(e) };
  }
  const textCut = input.text.length > MAX_REGEX_TEXT_CHARS;
  const text = textCut ? input.text.slice(0, MAX_REGEX_TEXT_CHARS) : input.text;
  const cap = Math.max(1, Math.min(input.maxMatches ?? MAX_REGEX_MATCHES, MAX_REGEX_MATCHES));
  const unicode = flags.includes('u') || flags.includes('v');
  const matches: RegexMatch[] = [];
  let truncated = false;
  let groupCount = 0;
  const names = new Set<string>();
  const t0 = now();
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    if (matches.length >= cap) {
      truncated = true;
      break;
    }
    groupCount = Math.max(groupCount, m.length - 1);
    const named: Record<string, string | null> = {};
    if (m.groups) for (const [k, v] of Object.entries(m.groups)) {
      names.add(k);
      named[k] = v ?? null;
    }
    matches.push({ index: m.index, end: m.index + m[0].length, text: m[0], groups: m.slice(1).map((g) => g ?? null), named });
    if (m[0] === '') {
      // An empty match does not move lastIndex; step over one character (a whole code point in unicode mode).
      const c = text.charCodeAt(re.lastIndex);
      re.lastIndex += unicode && c >= 0xd800 && c <= 0xdbff ? 2 : 1;
      if (re.lastIndex > text.length) break;
    }
  }
  let replaced: string | undefined;
  let replacedCut: boolean | undefined;
  if (input.replacement !== undefined) {
    const out = text.replace(new RegExp(input.pattern, flags + 'g'), input.replacement);
    replacedCut = out.length > MAX_REPLACED_CHARS;
    replaced = replacedCut ? out.slice(0, MAX_REPLACED_CHARS) : out;
  }
  return { ok: true, matches, truncated, textCut, groupCount, groupNames: [...names], elapsedMs: Math.round((now() - t0) * 10) / 10, replaced, replacedCut };
}

// ---------------------------------------------------------------------------
// Static warnings

export interface RegexWarning {
  level: 'high' | 'medium';
  message: string;
  /** Offset in the pattern the warning points at. */
  at: number;
}

interface Frame {
  start: number;
  look: boolean;
  unbounded: boolean;
  alts: number[];
}

/** Reads a quantifier starting at `i`; returns its length and whether it is unbounded (`*`, `+`, `{n,}`). */
function quantAt(p: string, i: number): { len: number; unbounded: boolean } | null {
  const c = p[i];
  let len = 0;
  let unbounded = false;
  if (c === '*' || c === '+') {
    len = 1;
    unbounded = true;
  } else if (c === '?') len = 1;
  else if (c === '{') {
    const m = /^\{(\d+)(?:(,)(\d*))?\}/.exec(p.slice(i, i + 24));
    if (!m) return null;
    len = m[0].length;
    unbounded = m[2] === ',' && m[3] === '';
  } else return null;
  if (p[i + len] === '?') len++;
  return { len, unbounded };
}

function firstToken(alt: string): string {
  if (alt === '') return '';
  if (alt[0] === '\\') return alt.slice(0, 2);
  if (alt[0] === '[') {
    const end = alt.indexOf(']', 1);
    return end < 0 ? alt : alt.slice(0, end + 1);
  }
  return alt[0];
}

export function assessRegex(pattern: string): RegexWarning[] {
  const out: RegexWarning[] = [];
  const add = (level: RegexWarning['level'], message: string, at: number) => {
    if (!out.some((w) => w.message === message && w.at === at)) out.push({ level, message, at });
  };
  if (pattern.length > MAX_REGEX_PATTERN_CHARS) return out;
  const stack: Frame[] = [{ start: 0, look: false, unbounded: false, alts: [] }];
  let i = 0;
  while (i < pattern.length) {
    const c = pattern[i];
    const top = stack[stack.length - 1];
    if (c === '\\') {
      i += 2;
      continue;
    }
    if (c === '[') {
      let j = i + 1;
      if (pattern[j] === '^') j++;
      if (pattern[j] === ']') j++;
      while (j < pattern.length && pattern[j] !== ']') j += pattern[j] === '\\' ? 2 : 1;
      i = j + 1;
      continue;
    }
    if (c === '(') {
      let look = false;
      let adv = 1;
      if (pattern[i + 1] === '?') {
        const rest = pattern.slice(i + 2, i + 4);
        if (rest.startsWith(':')) adv = 3;
        else if (rest.startsWith('=') || rest.startsWith('!')) {
          look = true;
          adv = 3;
        } else if (rest.startsWith('<=') || rest.startsWith('<!')) {
          look = true;
          adv = 4;
        } else if (rest.startsWith('<')) {
          const gt = pattern.indexOf('>', i);
          adv = gt < 0 ? 2 : gt - i + 1;
        } else adv = 2;
      }
      stack.push({ start: i, look, unbounded: false, alts: [i + adv] });
      i += adv;
      continue;
    }
    if (c === '|') {
      top.alts.push(i + 1);
      i++;
      continue;
    }
    if (c === ')') {
      if (stack.length === 1) {
        i++;
        continue;
      }
      const f = stack.pop() as Frame;
      const parent = stack[stack.length - 1];
      const q = quantAt(pattern, i + 1);
      const quantified = q?.unbounded === true;
      if (quantified && !f.look) {
        if (f.unbounded) add('high', 'A group that already repeats is itself repeated without a limit, like (a+)+. On a near-miss input the number of ways to match grows exponentially.', f.start);
        else if (f.alts.length > 1) {
          const bodyEnd = i;
          const alts = f.alts.map((s, k) => pattern.slice(s, k + 1 < f.alts.length ? (f.alts[k + 1] as number) - 1 : bodyEnd));
          const toks = alts.map(firstToken);
          const dup = toks.some((t, a) => toks.indexOf(t) !== a);
          if (dup || toks.includes('.')) add('medium', 'A repeated group has alternatives that can match the same text, like (a|a)* or (.|x)*. This can backtrack badly on a near-miss input.', f.start);
        }
      }
      parent.unbounded = parent.unbounded || f.unbounded || quantified;
      i += 1 + (q?.len ?? 0);
      continue;
    }
    const q = quantAt(pattern, i);
    if (q && c !== '?' && c !== '*' && c !== '+' && c !== '{') {
      i++;
      continue;
    }
    if ((c === '*' || c === '+' || c === '{' || c === '?') && q) {
      if (q.unbounded) top.unbounded = true;
      i += q.len;
      continue;
    }
    i++;
  }
  const adj = /(\.|\\[wWsSdD]|\[[^\]\\]*\])[*+]\??\1[*+]/.exec(pattern);
  if (adj) add('medium', `Two back-to-back unbounded repeats of the same thing (${adj[0]}) give a quadratic number of ways to split the text, which is slow on long near-miss input.`, adj.index);
  if (/\\[1-9]|\\k</.test(pattern)) add('medium', 'Back-references make matching harder to bound; test with long input.', pattern.search(/\\[1-9]|\\k</));
  return out.sort((a, b) => (a.level === b.level ? a.at - b.at : a.level === 'high' ? -1 : 1));
}

/** Starting points for common investigation patterns. They are plain ECMAScript patterns, not validators. */
export const REGEX_PRESETS: { name: string; pattern: string; flags: string; sample: string }[] = [
  { name: 'IPv4 address', pattern: String.raw`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`, flags: '', sample: 'src=10.0.0.5 dst=203.0.113.9 bad=999.1.1.1' },
  { name: 'SHA-256 hash', pattern: String.raw`\b[a-fA-F0-9]{64}\b`, flags: '', sample: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 ok' },
  { name: 'Email address', pattern: String.raw`\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b`, flags: 'i', sample: 'From: Alice <alice@example.com>, cc bob.smith+x@corp.example.org' },
  { name: 'Windows path', pattern: String.raw`[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]+\\)*[^\\/:*?"<>|\r\n]*`, flags: '', sample: 'Image=C:\\Users\\bob\\AppData\\Local\\Temp\\a.exe parent=C:\\Windows\\explorer.exe' },
  { name: 'Failed SSH login', pattern: String.raw`Failed password for (?:invalid user )?(?<user>\S+) from (?<ip>\S+) port (?<port>\d+)`, flags: '', sample: 'Dec  1 09:00:01 h sshd[1]: Failed password for invalid user admin from 203.0.113.7 port 51234 ssh2' },
  { name: 'Long base64 run', pattern: String.raw`[A-Za-z0-9+/]{40,}={0,2}`, flags: '', sample: 'powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA==' },
];
