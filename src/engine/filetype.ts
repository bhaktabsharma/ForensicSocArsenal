import { analyzeText, detectSignatures, extensionOf, SIGNATURES, type SignatureMatch, type TextAnalysis } from './signatures';

/** Text-based formats have no binary magic; they are validated with a text heuristic instead. */
export const TEXT_EXTENSIONS = new Set([
  'txt', 'log', 'csv', 'tsv', 'json', 'xml', 'html', 'htm', 'css', 'js', 'mjs', 'ts', 'md', 'ini', 'cfg', 'conf', 'yaml', 'yml',
  'toml', 'ps1', 'psm1', 'bat', 'cmd', 'vbs', 'vbe', 'wsf', 'sh', 'bash', 'py', 'pl', 'rb', 'php', 'java', 'c', 'h', 'cpp', 'cs',
  'go', 'rs', 'sql', 'eml', 'reg', 'inf', 'url', 'svg', 'rtf', 'tex', 'hta', 'jse', 'wsh', 'ics', 'vcf', 'asc', 'pem', 'crt', 'key',
]);

const EXT_MIME: Record<string, string> = {
  txt: 'text/plain', log: 'text/plain', csv: 'text/csv', tsv: 'text/tab-separated-values', json: 'application/json',
  xml: 'application/xml', html: 'text/html', htm: 'text/html', css: 'text/css', js: 'text/javascript', mjs: 'text/javascript',
  md: 'text/markdown', yaml: 'application/yaml', yml: 'application/yaml', ps1: 'text/x-powershell', bat: 'text/x-batch',
  cmd: 'text/x-batch', vbs: 'text/vbscript', sh: 'text/x-shellscript', py: 'text/x-python', php: 'text/x-php', sql: 'application/sql',
  eml: 'message/rfc822', reg: 'text/x-registry', url: 'application/x-mswinurl', svg: 'image/svg+xml', ini: 'text/plain',
  hta: 'application/hta', inf: 'text/plain', pem: 'application/x-pem-file', crt: 'application/x-x509-ca-cert',
};

export function mimeFromExtension(ext: string): string | null {
  const e = ext.toLowerCase();
  if (EXT_MIME[e]) return EXT_MIME[e];
  const sig = SIGNATURES.find((s) => s.extensions.includes(e));
  return sig ? sig.mime : null;
}

export interface MimeDetection {
  signature: SignatureMatch | null;
  text: TextAnalysis;
  contentMime: string | null;
  extension: string;
  extensionMime: string | null;
  declaredMime: string | null;
  agreement: 'match' | 'mismatch' | 'unknown';
  notes: string[];
}

export function detectMime(filename: string, header: Uint8Array, declaredMime?: string): MimeDetection {
  const extension = extensionOf(filename);
  const extensionMime = extension ? mimeFromExtension(extension) : null;
  const strong = detectSignatures(header).filter((m) => m.confidence !== 'low');
  const weak = detectSignatures(header).filter((m) => m.confidence === 'low');
  const signature = strong[0] ?? weak[0] ?? null;
  const text = analyzeText(header);
  let contentMime: string | null = signature ? signature.mime : null;
  const notes: string[] = [];
  if (!contentMime && text.isText) {
    contentMime = extensionMime && extensionMime.startsWith('text/') ? extensionMime : 'text/plain';
    notes.push(`Content looks like ${text.encoding} text; the specific text format (CSV, JSON, script...) cannot be proven from magic bytes.`);
  }
  if (signature?.confidence === 'low') notes.push('Only a low-confidence signature matched.');
  let agreement: MimeDetection['agreement'] = 'unknown';
  if (contentMime && extensionMime) {
    const family = (m: string) => m.split('/')[0] + '/' + m.split('/')[1].replace(/^x-/, '');
    const extMatchesSig = signature ? signature.extensions.includes(extension) : false;
    agreement = contentMime === extensionMime || family(contentMime) === family(extensionMime) || extMatchesSig || (text.isText && extensionMime.startsWith('text/')) ? 'match' : 'mismatch';
  }
  return { signature, text, contentMime, extension, extensionMime, declaredMime: declaredMime || null, agreement, notes };
}

export type Verdict = 'match' | 'mismatch' | 'unverifiable' | 'no-extension' | 'empty';
export type Severity = 'ok' | 'info' | 'warning' | 'critical';

export interface TypeValidation {
  verdict: Verdict;
  severity: Severity;
  extension: string;
  detected: SignatureMatch | null;
  text: TextAnalysis;
  message: string;
}

const EXECUTABLE_EXT = new Set(['exe', 'dll', 'sys', 'scr', 'com', 'ocx', 'cpl', 'drv', 'efi', 'elf', 'so', 'dylib', 'bin', 'o', 'ko', 'axf']);

/** Compares what the extension claims with what the first bytes prove. */
export function validateFileType(filename: string, header: Uint8Array): TypeValidation {
  const extension = extensionOf(filename);
  const text = analyzeText(header);
  if (header.length === 0) {
    return { verdict: 'empty', severity: 'info', extension, detected: null, text, message: 'File is empty (0 bytes); nothing to validate.' };
  }
  const all = detectSignatures(header);
  const strong = all.filter((m) => m.confidence !== 'low');
  const detected = strong[0] ?? all[0] ?? null;

  if (!extension) {
    return {
      verdict: 'no-extension', severity: 'info', extension, detected, text,
      message: detected ? `No extension. Content identifies as ${detected.name}.` : text.isText ? 'No extension. Content looks like text.' : 'No extension and no recognised signature.',
    };
  }

  const candidates = strong.length ? strong : all;
  if (candidates.length) {
    if (candidates.some((c) => c.extensions.includes(extension))) {
      return { verdict: 'match', severity: 'ok', extension, detected, text, message: `Extension .${extension} is consistent with ${detected!.name}.` };
    }
    const contentIsExec = detected!.category === 'executable' && detected!.id !== 'shebang' && detected!.id !== 'axml' && detected!.id !== 'dex';
    const extIsExec = EXECUTABLE_EXT.has(extension);
    if (contentIsExec && !extIsExec) {
      return { verdict: 'mismatch', severity: 'critical', extension, detected, text, message: `Content is ${detected!.name}, but the extension is .${extension}. Executable code disguised as a non-executable type.` };
    }
    if (extIsExec && !contentIsExec) {
      return { verdict: 'mismatch', severity: 'warning', extension, detected, text, message: `Extension .${extension} implies executable code, but the content is ${detected!.name}.` };
    }
    return { verdict: 'mismatch', severity: 'warning', extension, detected, text, message: `Extension .${extension} does not match the content (${detected!.name}).` };
  }

  if (text.isText) {
    if (TEXT_EXTENSIONS.has(extension)) {
      return { verdict: 'match', severity: 'ok', extension, detected: null, text, message: `Content is ${text.encoding} text, consistent with .${extension}. The exact text format is not proven by this check.` };
    }
    const expectsBinary = SIGNATURES.some((s) => s.extensions.includes(extension) && s.category !== 'document');
    if (expectsBinary) {
      return { verdict: 'mismatch', severity: 'warning', extension, detected: null, text, message: `.${extension} normally has a binary signature, but the content looks like text.` };
    }
    return { verdict: 'unverifiable', severity: 'info', extension, detected: null, text, message: `Content is text; no signature is defined for .${extension}.` };
  }

  const expectsSignature = SIGNATURES.some((s) => s.extensions.includes(extension) && s.confidence !== 'low');
  if (expectsSignature) {
    return { verdict: 'mismatch', severity: 'warning', extension, detected: null, text, message: `.${extension} normally has a recognisable signature, but none was found (corrupt, truncated, encrypted or a different format).` };
  }
  return { verdict: 'unverifiable', severity: 'info', extension, detected: null, text, message: `No known signature for .${extension}; binary content cannot be verified.` };
}

// ---------------------------------------------------------------------------
// Filename inspection

export type FindingSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface NameFinding {
  rule: string;
  severity: FindingSeverity;
  detail: string;
}

const SEVERITY_RANK: Record<FindingSeverity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

export function maxSeverity(findings: NameFinding[]): FindingSeverity | 'none' {
  let best: FindingSeverity | 'none' = 'none';
  for (const f of findings) if (best === 'none' || SEVERITY_RANK[f.severity] > SEVERITY_RANK[best]) best = f.severity;
  return best;
}

const EXECUTABLE_RISK: Record<string, string> = {
  exe: 'executable', scr: 'screensaver executable', com: 'DOS executable', pif: 'program information file (executable)',
  dll: 'dynamic library', sys: 'driver', cpl: 'control panel applet', msi: 'installer', msp: 'installer patch', jar: 'Java archive',
  application: 'ClickOnce application', gadget: 'Windows gadget', appx: 'app package', msix: 'app package', xll: 'Excel add-in',
};
const SCRIPT_RISK: Record<string, string> = {
  bat: 'batch script', cmd: 'batch script', ps1: 'PowerShell script', psm1: 'PowerShell module', vbs: 'VBScript', vbe: 'encoded VBScript',
  js: 'JScript/JavaScript', jse: 'encoded JScript', wsf: 'Windows Script File', wsh: 'Windows Script Host settings', hta: 'HTML application',
  reg: 'registry import', inf: 'setup information file', sct: 'script component', py: 'Python script', sh: 'shell script',
};
const SHORTCUT_RISK: Record<string, string> = { lnk: 'Windows shortcut', url: 'Internet shortcut', scf: 'Explorer command file', 'library-ms': 'library definition' };
const MACRO_DOCS = new Set(['docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'potm', 'xlam', 'ppam', 'sldm']);
const CONTAINERS = new Set(['iso', 'img', 'vhd', 'vhdx', 'dmg']);
const DOC_LIKE = new Set(['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'rtf', 'jpg', 'jpeg', 'png', 'gif', 'bmp', 'zip', 'rar', 'mp3', 'mp4', 'csv', 'html', 'htm']);
const RESERVED = new Set(['con', 'prn', 'aux', 'nul', 'com1', 'com2', 'com3', 'com4', 'com5', 'com6', 'com7', 'com8', 'com9', 'lpt1', 'lpt2', 'lpt3', 'lpt4', 'lpt5', 'lpt6', 'lpt7', 'lpt8', 'lpt9']);

function codePoint(ch: string): string {
  return 'U+' + ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0');
}

/** Inspects a file NAME only (never the content). Findings are heuristics, not verdicts. */
export function inspectFilename(name: string): NameFinding[] {
  const out: NameFinding[] = [];
  const add = (rule: string, severity: FindingSeverity, detail: string) => out.push({ rule, severity, detail });

  const bidi = [...name].filter((c) => /[‪-‮⁦-⁩]/.test(c));
  if (bidi.length) {
    add('bidi-override', 'critical', `Contains Unicode bidirectional control character(s) ${[...new Set(bidi.map(codePoint))].join(', ')}. These can visually reverse part of the name so a dangerous extension looks harmless (right-to-left override attack).`);
  }
  if (/[\u0000-\u001F\u007F]/.test(name)) add('control-chars', 'high', 'Contains control or NUL characters, which are never legitimate in file names.');
  if (/(^|[\\/])\.\.([\\/]|$)/.test(name)) add('path-traversal', 'high', 'Contains a path traversal sequence ("../" or "..\\").');
  if (/[^:]:[^\\/]/.test(name.replace(/^[A-Za-z]:/, ''))) add('stream-syntax', 'medium', 'Contains ":" in the name, which on NTFS denotes an alternate data stream (hidden content).');

  const base = name.split(/[\\/]/).pop() ?? name;
  if (/[ .]$/.test(base)) add('trailing-dot-space', 'high', 'Name ends with a dot or space. Windows silently strips these, so "file.exe." is run as "file.exe" while appearing different.');
  if (/ {5,}\.[A-Za-z0-9]{1,5}$/.test(base) || /\S {5,}\S/.test(base)) add('padding-spaces', 'high', 'Long run of spaces in the name, a common trick to push the real extension out of view.');

  const parts = base.replace(/^\./, '').split('.');
  const exts = parts.slice(1).map((e) => e.trim().toLowerCase()).filter(Boolean);
  const last = exts[exts.length - 1] ?? '';
  const prev = exts.length > 1 ? exts[exts.length - 2] : '';

  const execKind = EXECUTABLE_RISK[last] ?? SCRIPT_RISK[last] ?? SHORTCUT_RISK[last];
  if (execKind) {
    add('risky-extension', EXECUTABLE_RISK[last] || SHORTCUT_RISK[last] ? 'medium' : 'medium', `.${last} is a ${execKind} type that can run code when opened.`);
  }
  if (prev && execKind && DOC_LIKE.has(prev)) {
    add('double-extension', 'high', `Double extension ".${prev}.${last}": looks like a ${prev} document but is a ${execKind}.`);
  } else if (exts.length > 2 && execKind) {
    add('multiple-extensions', 'medium', `Multiple extensions (${exts.map((e) => '.' + e).join('')}) ending in an executable type.`);
  }
  if (MACRO_DOCS.has(last)) add('macro-document', 'medium', `.${last} is a macro-enabled Office format; macros are a common malware delivery path.`);
  if (CONTAINERS.has(last)) add('disk-image-container', 'low', `.${last} disk images are sometimes used to bypass Mark-of-the-Web protections on contained files.`);
  if (last === 'one') add('onenote', 'low', 'OneNote files can embed executable attachments and scripts.');
  if (last === 'chm') add('compiled-help', 'medium', '.chm compiled help files can execute script content.');

  const nonAscii = [...base].filter((c) => c.charCodeAt(0) > 0x7f && !/[‪-‮⁦-⁩]/.test(c));
  if (nonAscii.length) {
    const hasLatin = /[A-Za-z]/.test(base);
    const confusable = nonAscii.filter((c) => /[Ͱ-ϿЀ-ӿ԰-֏]/.test(c));
    if (hasLatin && confusable.length) {
      add('mixed-script', 'medium', `Mixes Latin letters with Greek/Cyrillic/Armenian characters (${[...new Set(confusable.map(codePoint))].join(', ')}), which can imitate Latin look-alikes (homoglyphs).`);
    } else {
      add('non-ascii', 'info', `Contains non-ASCII characters (${[...new Set(nonAscii.map(codePoint))].slice(0, 6).join(', ')}).`);
    }
  }
  if (RESERVED.has(parts[0].toLowerCase())) add('reserved-name', 'low', `"${parts[0]}" is a reserved Windows device name.`);
  if (base.length > 200) add('long-name', 'low', `Unusually long file name (${base.length} characters).`);
  if (base.startsWith('.') && base.length > 1) add('hidden-file', 'info', 'Name starts with a dot (hidden on Unix-like systems).');
  if (!exts.length) add('no-extension', 'info', 'File has no extension.');
  return out;
}
