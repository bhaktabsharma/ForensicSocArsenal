/**
 * HTML email / HTML attachment inspection WITHOUT rendering. A small tolerant tokenizer reads the markup as data:
 * nothing is inserted into a DOM, no resource is requested and no script can run. Findings are indicators, and
 * several (hidden preheader text, click-tracking links) are normal in legitimate bulk mail; messages say so.
 */
import { analyzeUrl, type UrlAnalysis } from './urls';
import { registrableDomain, type Severity } from './domain';

export interface HtmlFinding {
  severity: Severity;
  code: string;
  message: string;
}

export interface HtmlLink {
  href: string;
  /** Visible text (or image alt text) inside the anchor. */
  text: string;
  scheme: string;
  host: string;
  hidden: boolean;
  findings: HtmlFinding[];
  analysis?: UrlAnalysis;
}

export interface HtmlImage {
  src: string;
  alt: string;
  kind: 'remote' | 'cid' | 'data' | 'other';
  host: string;
  tinyOrHidden: boolean;
  personalised: boolean;
}

export interface HtmlForm {
  action: string;
  method: string;
  fields: { name: string; type: string }[];
  hasPassword: boolean;
}

export interface HtmlReport {
  links: HtmlLink[];
  images: HtmlImage[];
  forms: HtmlForm[];
  /** `body` is capped at 200,000 characters. */
  scripts: { src: string; length: number; snippet: string; body: string }[];
  frames: { tag: string; src: string }[];
  metaRefresh: { content: string; url: string }[];
  baseHref: string;
  hiddenText: { chars: number; sample: string };
  eventHandlers: string[];
  visibleTextLength: number;
  findings: HtmlFinding[];
  truncated: boolean;
}

// ---------------------------------------------------------------------------
// Entities

const NAMED: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', copy: '©', reg: '®', hellip: '…', ndash: '–', mdash: '—', lsquo: '‘', rsquo: '’', ldquo: '“', rdquo: '”', bull: '•', middot: '·', zwnj: '‌', zwj: '‍', shy: '­', colon: ':', sol: '/', period: '.', Tab: '\t', NewLine: '\n' };

export function decodeEntities(s: string): string {
  if (!s.includes('&')) return s;
  return s
    .replace(/&#(\d{1,7});?/g, (m, n: string) => safeCp(Number(n), m))
    .replace(/&#[xX]([0-9a-fA-F]{1,6});?/g, (m, h: string) => safeCp(parseInt(h, 16), m))
    .replace(/&([A-Za-z][A-Za-z0-9]{1,9});/g, (m, name: string) => NAMED[name] ?? m)
    .replace(/&(amp|lt|gt|quot)(?![A-Za-z0-9;])/g, (_m, name: string) => NAMED[name]);
}

function safeCp(n: number, fallback: string): string {
  if (n === 0 || n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff)) return fallback;
  return String.fromCodePoint(n);
}

// ---------------------------------------------------------------------------
// Tokenizer

type Token =
  | { t: 'open'; name: string; attrs: Record<string, string>; selfClose: boolean }
  | { t: 'close'; name: string }
  | { t: 'text'; text: string }
  | { t: 'comment'; text: string };

const RAW_TEXT = new Set(['script', 'style', 'textarea', 'title']);
const MAX_TOKENS = 400_000;
const MAX_STACK = 2000;

export function tokenize(html: string): { tokens: Token[]; truncated: boolean } {
  const tokens: Token[] = [];
  let i = 0;
  const n = html.length;
  const lower = html.toLowerCase();
  const push = (t: Token) => {
    tokens.push(t);
  };
  while (i < n) {
    if (tokens.length >= MAX_TOKENS) return { tokens, truncated: true };
    const lt = html.indexOf('<', i);
    if (lt < 0) {
      push({ t: 'text', text: html.slice(i) });
      break;
    }
    if (lt > i) push({ t: 'text', text: html.slice(i, lt) });
    i = lt;
    if (html.startsWith('<!--', i)) {
      const end = html.indexOf('-->', i + 4);
      push({ t: 'comment', text: html.slice(i + 4, end < 0 ? n : end) });
      i = end < 0 ? n : end + 3;
      continue;
    }
    const c1 = html[i + 1];
    if (c1 === '!' || c1 === '?') {
      const end = html.indexOf('>', i);
      i = end < 0 ? n : end + 1;
      continue;
    }
    if (c1 === '/') {
      const m = /^<\/([A-Za-z][^\s/>]*)/.exec(html.slice(i, i + 80));
      const end = html.indexOf('>', i);
      if (m) push({ t: 'close', name: m[1].toLowerCase() });
      i = end < 0 ? n : end + 1;
      continue;
    }
    if (!c1 || !/[A-Za-z]/.test(c1)) {
      push({ t: 'text', text: '<' });
      i++;
      continue;
    }
    // open tag
    let j = i + 1;
    while (j < n && !/[\s/>]/.test(html[j])) j++;
    const name = html.slice(i + 1, j).toLowerCase();
    const attrs: Record<string, string> = {};
    let selfClose = false;
    while (j < n) {
      while (j < n && /[\s/]/.test(html[j])) {
        if (html[j] === '/' && html[j + 1] === '>') selfClose = true;
        j++;
      }
      if (j >= n || html[j] === '>') break;
      let k = j;
      while (k < n && !/[\s=/>]/.test(html[k])) k++;
      const an = html.slice(j, k).toLowerCase();
      j = k;
      while (j < n && /\s/.test(html[j])) j++;
      let av = '';
      if (html[j] === '=') {
        j++;
        while (j < n && /\s/.test(html[j])) j++;
        if (html[j] === '"' || html[j] === "'") {
          const q = html[j];
          const end = html.indexOf(q, j + 1);
          av = html.slice(j + 1, end < 0 ? n : end);
          j = end < 0 ? n : end + 1;
        } else {
          k = j;
          while (k < n && !/[\s>]/.test(html[k])) k++;
          av = html.slice(j, k);
          j = k;
        }
      }
      if (an && !(an in attrs)) attrs[an] = decodeEntities(av);
      if (!an) j++;
    }
    i = j < n ? j + 1 : n;
    push({ t: 'open', name, attrs, selfClose });
    if (RAW_TEXT.has(name) && !selfClose) {
      const end = lower.indexOf('</' + name, i);
      const stop = end < 0 ? n : end;
      if (stop > i) push({ t: 'text', text: html.slice(i, stop) });
      i = stop;
    }
  }
  return { tokens, truncated: false };
}

// ---------------------------------------------------------------------------
// Inspection

const VOID = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);

function isHiddenStyle(style: string): boolean {
  const s = style.toLowerCase().replace(/\s+/g, '');
  return /display:none|visibility:hidden|font-size:0(?![.\d])|opacity:0(?![.\d])|mso-hide:all|(?:max-)?height:0(?:px)?[;"]?.*overflow:hidden|overflow:hidden.*(?:max-)?height:0(?:px)?(?![.\d])|width:0(?:px)?[;"]?.*overflow:hidden/.test(s + ';');
}

const px = (v: string | undefined): number | null => {
  if (v === undefined) return null;
  const m = /^\s*(\d+(?:\.\d+)?)\s*(?:px)?\s*$/.exec(v);
  return m ? Number(m[1]) : null;
};

function hostOf(url: string): string {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return '';
  }
}

const URL_IN_TEXT = /(?:https?:\/\/|www\.)[^\s<>"']+|\b(?:[a-z0-9-]+\.)+(?:com|net|org|info|io|co|us|uk|de|ru|cn|in|biz|xyz|top|online|site|shop|app|dev|edu|gov|[a-z]{2})\b(?:\/[^\s<>"']*)?/i;

export function inspectHtml(html: string, opts: { fromDomain?: string; maxAnalyzedLinks?: number } = {}): HtmlReport {
  const { tokens, truncated } = tokenize(html);
  const findings: HtmlFinding[] = [];
  const add = (severity: Severity, code: string, message: string) => findings.push({ severity, code, message });
  const links: HtmlLink[] = [];
  const images: HtmlImage[] = [];
  const forms: HtmlForm[] = [];
  const scripts: HtmlReport['scripts'] = [];
  const frames: HtmlReport['frames'] = [];
  const metaRefresh: HtmlReport['metaRefresh'] = [];
  const handlers = new Set<string>();
  let baseHref = '';
  let hiddenChars = 0;
  let hiddenSample = '';
  let visibleLen = 0;

  // Open-element stack with O(1) bookkeeping: scanning it per token would be quadratic on hostile input.
  const stack: { name: string; hidden: boolean }[] = [];
  const openCount = new Map<string, number>();
  let hiddenDepth = 0;
  let tooDeep = false;
  const pushEl = (name: string, hidden: boolean) => {
    if (stack.length >= MAX_STACK) {
      tooDeep = true;
      return;
    }
    stack.push({ name, hidden });
    openCount.set(name, (openCount.get(name) ?? 0) + 1);
    if (hidden) hiddenDepth++;
  };
  const popTo = (len: number) => {
    while (stack.length > len) {
      const e = stack.pop()!;
      openCount.set(e.name, (openCount.get(e.name) ?? 1) - 1);
      if (e.hidden) hiddenDepth--;
    }
  };
  let anchor: { href: string; text: string[]; hidden: boolean } | null = null;
  let form: HtmlForm | null = null;
  let scriptIdx = -1;
  let conditionalLinks = 0;

  for (const tk of tokens) {
    if (tk.t === 'comment') {
      if (/^\[if/i.test(tk.text.trim())) conditionalLinks += (tk.text.match(/href\s*=/gi) ?? []).length;
      continue;
    }
    if (tk.t === 'text') {
      const inRaw = stack.length > 0 && RAW_TEXT.has(stack[stack.length - 1].name);
      if (inRaw) {
        if (stack[stack.length - 1].name === 'script' && scriptIdx >= 0) {
          const sc = scripts[scriptIdx];
          sc.length += tk.text.length;
          if (!sc.snippet) sc.snippet = tk.text.trim().slice(0, 200);
          if (sc.body.length < 200_000) sc.body += tk.text.slice(0, 200_000 - sc.body.length);
        }
        continue;
      }
      const text = decodeEntities(tk.text).replace(/[​-‍⁠﻿­]/g, '');
      const trimmed = text.replace(/\s+/g, ' ').trim();
      if (!trimmed) continue;
      const hidden = hiddenDepth > 0;
      if (hidden) {
        hiddenChars += trimmed.length;
        if (hiddenSample.length < 200) hiddenSample += (hiddenSample ? ' ' : '') + trimmed.slice(0, 200 - hiddenSample.length);
      } else visibleLen += trimmed.length;
      if (anchor && !hidden) anchor.text.push(trimmed);
      continue;
    }
    if (tk.t === 'close') {
      if (tk.name === 'a' && anchor) {
        pushLink(anchor);
        anchor = null;
      }
      if (tk.name === 'form') form = null;
      if (tk.name === 'script') scriptIdx = -1;
      if ((openCount.get(tk.name) ?? 0) > 0) {
        for (let k = stack.length - 1; k >= 0; k--) {
          if (stack[k].name === tk.name) {
            popTo(k);
            break;
          }
        }
      }
      continue;
    }
    // open
    const { name, attrs } = tk;
    for (const a of Object.keys(attrs)) if (/^on[a-z]+$/.test(a)) handlers.add(`${a} on <${name}>`);
    const hidden = (attrs.style !== undefined && isHiddenStyle(attrs.style)) || attrs.hidden !== undefined;
    if (!VOID.has(name) && !tk.selfClose) pushEl(name, hidden);

    switch (name) {
      case 'a':
        if (attrs.href !== undefined) {
          if (anchor) pushLink(anchor);
          anchor = { href: attrs.href.trim(), text: [], hidden: hiddenDepth > 0 };
        }
        break;
      case 'img': {
        const src = (attrs.src ?? '').trim();
        const kind: HtmlImage['kind'] = /^https?:\/\//i.test(src) || src.startsWith('//') ? 'remote' : /^cid:/i.test(src) ? 'cid' : /^data:/i.test(src) ? 'data' : 'other';
        const w = px(attrs.width) ?? px(/width\s*:\s*([\d.]+)px/i.exec(attrs.style ?? '')?.[1]);
        const h = px(attrs.height) ?? px(/height\s*:\s*([\d.]+)px/i.exec(attrs.style ?? '')?.[1]);
        const tiny = (w !== null && w <= 2) || (h !== null && h <= 2) || (attrs.style !== undefined && isHiddenStyle(attrs.style)) || hiddenDepth > 0;
        const tail = src.replace(/^[a-z]+:\/\/[^/?#]*/i, '');
        const personalised = kind === 'remote' && (/@|%40/.test(tail) || /[A-Za-z0-9_-]{24,}/.test(tail));
        images.push({ src: kind === 'data' ? src.slice(0, 40) + '…' : src, alt: attrs.alt ?? '', kind, host: kind === 'remote' ? hostOf(src.startsWith('//') ? 'http:' + src : src) : '', tinyOrHidden: tiny, personalised });
        if (anchor && attrs.alt) anchor.text.push(attrs.alt.trim());
        break;
      }
      case 'form':
        form = { action: (attrs.action ?? '').trim(), method: (attrs.method ?? 'get').toLowerCase(), fields: [], hasPassword: false };
        forms.push(form);
        break;
      case 'input':
      case 'textarea':
      case 'select':
        if (form) {
          const type = name === 'input' ? (attrs.type ?? 'text').toLowerCase() : name;
          form.fields.push({ name: attrs.name ?? '', type });
          if (type === 'password') form.hasPassword = true;
        }
        break;
      case 'script':
        scripts.push({ src: (attrs.src ?? '').trim(), length: 0, snippet: '', body: '' });
        scriptIdx = scripts.length - 1;
        break;
      case 'iframe':
      case 'frame':
      case 'object':
      case 'embed':
      case 'applet':
        frames.push({ tag: name, src: (attrs.src ?? attrs.data ?? attrs.code ?? '').trim() });
        break;
      case 'meta':
        if ((attrs['http-equiv'] ?? '').toLowerCase() === 'refresh') {
          const c = attrs.content ?? '';
          metaRefresh.push({ content: c, url: /url\s*=\s*['"]?([^'";]+)/i.exec(c)?.[1]?.trim() ?? '' });
        }
        break;
      case 'base':
        if (attrs.href && !baseHref) baseHref = attrs.href.trim();
        break;
      case 'link':
        if (/stylesheet/i.test(attrs.rel ?? '') && /^(?:https?:)?\/\//i.test(attrs.href ?? '')) add('low', 'remote-css', `A remote stylesheet is loaded from ${hostOf((attrs.href ?? '').replace(/^\/\//, 'http://'))}; fetching it tells that server the message was opened.`);
        break;
      default:
    }
    if (attrs.formaction && /^\s*javascript:/i.test(attrs.formaction)) add('high', 'javascript-url', 'A formaction attribute uses a javascript: URL.');
  }
  if (anchor) pushLink(anchor);

  function pushLink(a: { href: string; text: string[]; hidden: boolean }) {
    const text = a.text.join(' ').replace(/\s+/g, ' ').trim();
    const sm = /^([a-z][a-z0-9+.-]*):/i.exec(a.href);
    const scheme = sm ? sm[1].toLowerCase() : '';
    const host = /^https?:/i.test(a.href) || a.href.startsWith('//') ? hostOf(a.href.startsWith('//') ? 'http:' + a.href : a.href) : '';
    const lf: HtmlFinding[] = [];
    const addL = (severity: Severity, code: string, message: string) => lf.push({ severity, code, message });
    if (['javascript', 'vbscript', 'data'].includes(scheme)) addL('high', 'script-url', `The link uses a ${scheme}: URL.`);
    if (host) {
      const shown = URL_IN_TEXT.exec(text)?.[0];
      if (shown) {
        const shownHost = hostOf(/^https?:\/\//i.test(shown) ? shown : 'http://' + shown.replace(/^\/\//, ''));
        if (shownHost && registrableDomain(shownHost) !== registrableDomain(host)) {
          const full = /^https?:\/\/|^www\./i.test(shown);
          addL(full ? 'high' : 'medium', 'text-mismatch', `The link text shows "${shown.slice(0, 80)}" but the link goes to ${host}. Phishing links do exactly this. Marketing mail with click tracking can also look like this, so check the destination.`);
        }
      }
    }
    links.push({ href: a.href, text, scheme, host, hidden: a.hidden, findings: lf });
  }

  // Link analysis (unique http(s) URLs, capped)
  const cap = opts.maxAnalyzedLinks ?? 300;
  const analysed = new Map<string, UrlAnalysis>();
  for (const l of links) {
    if (!/^https?:/i.test(l.href) && !l.href.startsWith('//')) continue;
    if (!analysed.has(l.href)) {
      if (analysed.size >= cap) continue;
      analysed.set(l.href, analyzeUrl(l.href));
    }
    l.analysis = analysed.get(l.href);
  }
  const uniqueHttp = new Set(links.filter((l) => /^https?:/i.test(l.href) || l.href.startsWith('//')).map((l) => l.href)).size;
  if (uniqueHttp > cap) add('info', 'link-cap', `${uniqueHttp} distinct links; only the first ${cap} were analysed in depth.`);

  // Page-level findings
  const mism = links.filter((l) => l.findings.some((f) => f.code === 'text-mismatch'));
  if (mism.length) add(mism.some((l) => l.findings.some((f) => f.severity === 'high')) ? 'high' : 'medium', 'text-mismatch', `${mism.length} link(s) show one destination as text but go to another.`);
  const scriptLinks = links.filter((l) => l.findings.some((f) => f.code === 'script-url'));
  if (scriptLinks.length) add('high', 'script-url', `${scriptLinks.length} link(s) use javascript:, vbscript: or data: URLs.`);
  const risky = links.filter((l) => l.analysis && (l.analysis.maxSeverity === 'high'));
  if (risky.length) add('high', 'risky-links', `${risky.length} link(s) have high-severity URL findings (IP address hosts, look-alike domains, userinfo tricks...). See each link.`);
  if (conditionalLinks) add('info', 'conditional-comments', `${conditionalLinks} link(s) sit inside Outlook conditional comments, which most mail scanners and non-Outlook clients do not see.`);
  if (hiddenChars > 0) add(hiddenChars >= 300 ? 'low' : 'info', 'hidden-text', `${hiddenChars} characters of text are hidden with CSS (display:none, zero font size, etc.). Newsletters use this for preview text; it is also used to pad messages with innocuous words to slip past text filters.`);
  const tiny = images.filter((x) => x.kind === 'remote' && x.tinyOrHidden);
  if (tiny.length) add('low', 'tracking-pixel', `${tiny.length} remote image(s) are 1-2 pixels or hidden: tracking pixels. Loading them tells ${[...new Set(tiny.map((x) => x.host))].slice(0, 3).join(', ')} that the message was opened, and from which IP address.`);
  const pers = images.filter((x) => x.personalised);
  if (pers.length) add('low', 'personalised-image', `${pers.length} remote image URL(s) contain an email address or a long unique token, so each recipient's open can be identified.`);
  for (const f of forms) {
    const ext = f.action && opts.fromDomain && hostOf(f.action) && registrableDomain(hostOf(f.action)) !== registrableDomain(opts.fromDomain);
    if (f.hasPassword) add('high', 'password-form', `A form with a password field${f.action ? ` posts to ${f.action}` : ''}. Credential-harvesting pages are often delivered as HTML forms.`);
    else add('medium', 'form', `The message contains a form${f.action ? ` that posts to ${f.action}` : ''}. Legitimate mail rarely embeds forms.`);
    if (ext) add('medium', 'form-external', `The form posts to ${hostOf(f.action)}, outside the sender's domain (${opts.fromDomain}).`);
  }
  if (scripts.length) add('medium', 'script', `${scripts.length} <script> element(s). Mail clients strip scripts, so one that survives suggests an HTML attachment or a hostile page rather than normal mail.`);
  for (const s of scripts) if (/^(?:https?:)?\/\//i.test(s.src)) add('medium', 'external-script', `A script is loaded from ${hostOf(s.src.replace(/^\/\//, 'http://'))}.`);
  for (const f of inspectScripts(scripts.map((x) => x.body))) findings.push(f);
  if (frames.length) add('medium', 'frame', `${frames.length} embedded frame/object element(s): ${[...new Set(frames.map((f) => f.tag))].join(', ')}.`);
  for (const m of metaRefresh) add('high', 'meta-refresh', `A meta refresh redirects the page${m.url ? ` to ${m.url}` : ''}.`);
  if (baseHref) add('medium', 'base-href', `<base href="${baseHref.slice(0, 120)}"> changes where every relative link goes.`);
  if (handlers.size) add('medium', 'event-handlers', `Inline event handler(s): ${[...handlers].slice(0, 6).join(', ')}.`);
  if (tooDeep) add('low', 'deep-nesting', `Elements are nested more than ${MAX_STACK} levels deep; deeper nesting was not tracked.`);
  if (truncated) add('low', 'truncated', 'The document was very large; tokenizing stopped early.');
  return { links, images, forms, scripts, frames, metaRefresh, baseHref, hiddenText: { chars: hiddenChars, sample: hiddenSample }, eventHandlers: [...handlers], visibleTextLength: visibleLen, findings, truncated };
}

/** Script-level indicators, for HTML attachments. Pure string heuristics on script text. */
export function inspectScripts(scripts: string[]): HtmlFinding[] {
  const out: HtmlFinding[] = [];
  const all = scripts.join('\n');
  if (/atob\s*\(/.test(all) && /(?:new\s+Blob|msSaveOrOpenBlob|createObjectURL)/.test(all)) out.push({ severity: 'high', code: 'html-smuggling', message: 'The script decodes Base64 and builds a Blob/downloadable file in the browser (HTML smuggling): the payload is assembled on the victim machine so network scanners never see it.' });
  if (/\b(?:eval|unescape|Function)\s*\(/.test(all) && all.length > 2000) out.push({ severity: 'medium', code: 'obfuscated-script', message: 'A long script calls eval/unescape/Function, typical of obfuscated code.' });
  if (/(?:window\.|document\.)?location(?:\.href|\.replace|\.assign)?\s*(?:=|\()/.test(all)) out.push({ severity: 'medium', code: 'script-redirect', message: 'The script navigates the page to another location.' });
  return out;
}
