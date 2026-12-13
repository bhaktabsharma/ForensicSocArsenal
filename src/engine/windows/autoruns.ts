/**
 * Analysis of exported Sysinternals Autoruns data (`autorunsc -a * -c` CSV, `-ct` tab-separated, or the Autoruns
 * "Save" CSV). Autoruns collects autostart entries from many locations; this reads its export, it does not collect.
 *
 * Signature columns are used only when the export has them (autorunsc -s, or the GUI with verification on). Without
 * them, signature rules stay silent and the tool says so; an unverified export never turns into "unsigned".
 * Nothing is executed, fetched or looked up: hashes are shown for you to check elsewhere.
 */
import { parseCsv } from '../../lib/csv';
import { severityRank } from '../linux/commandRules';
import { type ExtraRule, makeFinding } from '../linux/findings';
import { analyzeImagePath, analyzeWinCommand, mergeFindings, type CommandFinding, type DecodedBlock, type Severity } from './winCommand';

export type SignatureStatus = 'verified' | 'not-verified' | 'unknown';

export interface AutorunEntry {
  id: number;
  file: string;
  /** 1-based row number in the data (header excluded). */
  row: number;
  time: string;
  location: string;
  entry: string;
  /** null when the export does not say. */
  enabled: boolean | null;
  category: string;
  profile: string;
  description: string;
  signer: string;
  signature: SignatureStatus;
  company: string;
  imagePath: string;
  /** The Image Path column said "File not found: …"; this is the path after that prefix. */
  missingFile: boolean;
  version: string;
  launch: string;
  md5: string;
  sha1: string;
  sha256: string;
}

export interface AutorunsParse {
  entries: AutorunEntry[];
  notes: string[];
  /** At least one row carried a "(Verified)" or "(Not verified)" signer. */
  signatureData: boolean;
  hashData: boolean;
}

const norm = (s: string) => s.trim().toLowerCase();

function splitTsv(text: string): string[][] {
  const rows: string[][] = [];
  for (const line of text.replace(/^\uFEFF/, '').split(/\r?\n/)) {
    if (line === '') continue;
    rows.push(line.split('\t'));
  }
  return rows;
}

const COL: Record<string, string[]> = {
  time: ['time'],
  location: ['entry location'],
  entry: ['entry'],
  enabled: ['enabled'],
  category: ['category'],
  profile: ['profile'],
  description: ['description'],
  signer: ['signer'],
  company: ['company'],
  imagePath: ['image path'],
  version: ['version'],
  launch: ['launch string'],
  md5: ['md5'],
  sha1: ['sha-1', 'sha1'],
  sha256: ['sha-256', 'sha256'],
};

export function parseAutoruns(text: string, file: string, startId = 1): AutorunsParse {
  const head = text.slice(0, 4000);
  const tabs = (head.match(/\t/g) ?? []).length;
  const commas = (head.match(/,/g) ?? []).length;
  const rows = tabs > commas ? splitTsv(text) : parseCsv(text);
  const notes: string[] = [];
  let hi = rows.findIndex((r) => {
    const n = r.map(norm);
    return n.includes('entry location') && n.includes('entry');
  });
  if (hi < 0) {
    notes.push('No Autoruns header row (with "Entry Location" and "Entry") was found. This reader accepts autorunsc -c / -ct output and the Autoruns "Save" CSV; the column names must be in English.');
    return { entries: [], notes, signatureData: false, hashData: false };
  }
  const header = rows[hi].map(norm);
  const idx: Record<string, number> = {};
  for (const [k, names] of Object.entries(COL)) {
    const i = header.findIndex((h) => names.includes(h));
    if (i >= 0) idx[k] = i;
  }
  hi = hi + 1;
  const entries: AutorunEntry[] = [];
  let signatureData = false;
  let hashData = false;
  for (let r = hi; r < rows.length; r++) {
    const row = rows[r];
    const g = (k: string) => (idx[k] === undefined ? '' : (row[idx[k]] ?? '').trim());
    if (norm(row.join('')) === '') continue;
    // a repeated header row (concatenated exports)
    if (norm(g('entry')) === 'entry' && norm(g('location')) === 'entry location') continue;
    const signer = g('signer');
    const signature: SignatureStatus = /^\(verified\)/i.test(signer) ? 'verified' : /^\(not verified\)/i.test(signer) ? 'not-verified' : 'unknown';
    if (signature !== 'unknown') signatureData = true;
    let imagePath = g('imagePath');
    let missingFile = false;
    const m = /^file not found:\s*(.*)$/i.exec(imagePath);
    if (m) {
      missingFile = true;
      imagePath = m[1];
    }
    const en = g('enabled').toLowerCase();
    const enabled = /^(?:enabled|yes|true|1)$/.test(en) ? true : /^(?:disabled|no|false|0)$/.test(en) ? false : null;
    const e: AutorunEntry = {
      id: startId + entries.length,
      file,
      row: r - hi + 1,
      time: g('time'),
      location: g('location'),
      entry: g('entry'),
      enabled,
      category: g('category'),
      profile: g('profile'),
      description: g('description'),
      signer,
      signature,
      company: g('company'),
      imagePath,
      missingFile,
      version: g('version'),
      launch: g('launch'),
      md5: g('md5').toLowerCase(),
      sha1: g('sha1').toLowerCase(),
      sha256: g('sha256').toLowerCase(),
    };
    if (e.md5 || e.sha1 || e.sha256) hashData = true;
    entries.push(e);
  }
  if (entries.length === 0) notes.push('The header was found but there are no data rows.');
  if (!signatureData && entries.length > 0) notes.push('This export has no signature results (no "(Verified)" or "(Not verified)" values in the Signer column), so signature rules are off. Re-run autorunsc with -s (verify signatures) to enable them.');
  if (!hashData && entries.length > 0) notes.push('This export has no hash columns; re-run autorunsc with -h to get MD5, SHA-1 and SHA-256 to look up.');
  return { entries, notes, signatureData, hashData };
}

// ---------------------------------------------------------------------------
// Rules

export const AUTORUN_RULES: ExtraRule[] = [
  { id: 'ar.ms-claim-unverified', category: 'defense-evasion', severity: 'high', title: 'Presents itself as Microsoft but is not Microsoft-signed', why: 'The company or description says Microsoft, yet the signature is missing, failed to verify, or belongs to someone else. Naming a program after a Microsoft component is a common way to blend in.', benign: 'Old or third-party tools that carry Microsoft text in their description, and files whose signature chain could not be checked offline.' },
  { id: 'ar.not-verified', category: 'defense-evasion', severity: 'medium', title: 'Signature missing or did not verify', why: 'Autoruns could not confirm a valid signature for this file. Most legitimate software on a managed machine is signed, so unsigned autostarts stand out.', benign: 'In-house tools, older drivers and utilities, and machines that could not reach revocation servers.' },
  { id: 'ar.uncommon-location', category: 'persistence', severity: 'medium', title: 'Autostart in an uncommon, high-privilege location and not Microsoft-signed', why: 'Image hijacks, AppInit DLLs, Winlogon, LSA, print-monitor, network-provider, Winsock, boot-execute, KnownDLLs and WMI entries load into powerful processes very early, and few non-Microsoft programs need them.', benign: 'Security products, VPN clients, printer software and some management agents register providers and monitors this way.' },
  { id: 'ar.missing-file', category: 'persistence', severity: 'low', title: 'Autostart points at a file that is not there', why: 'An entry that still starts something that was deleted can be a leftover of an uninstalled program, or evidence that a payload was removed after it was installed.', benign: 'Uninstalled software and files created only at run time.' },
  { id: 'ar.disabled', category: 'persistence', severity: 'info', title: 'Entry is disabled', why: 'A disabled entry does not start now but can be switched back on; leftovers of an intruder look the same.', benign: 'A switched-off feature or removed product.' },
];
const R = new Map(AUTORUN_RULES.map((r) => [r.id, r]));
const rf = (id: string, match: string): CommandFinding => makeFinding(R.get(id) as ExtraRule, match);

export const UNCOMMON_CATEGORIES = new Set(['image hijacks', 'appinit', 'winlogon', 'lsa providers', 'print monitors', 'network providers', 'boot execute', 'knowndlls', 'winsock providers', 'wmi']);

const signerIsMicrosoft = (e: AutorunEntry) => e.signature === 'verified' && /microsoft/i.test(e.signer);
const claimsMicrosoft = (e: AutorunEntry) => /microsoft/i.test(e.company) || /^microsoft\b/i.test(e.description);

export interface AutorunAnalysis {
  entry: AutorunEntry;
  findings: CommandFinding[];
  decoded: DecodedBlock[];
  undecoded: number;
  severity: Severity;
}

export function analyzeAutorun(e: AutorunEntry, signatureData: boolean): AutorunAnalysis {
  const own: CommandFinding[] = [];
  if (signatureData) {
    if (claimsMicrosoft(e) && !signerIsMicrosoft(e) && !e.missingFile) own.push(rf('ar.ms-claim-unverified', `${e.company || e.description} / ${e.signer || 'no signer'}`));
    if (e.signature !== 'verified' && !e.missingFile && (e.imagePath || e.launch)) own.push(rf('ar.not-verified', e.signer || 'no signature information'));
    if (UNCOMMON_CATEGORIES.has(e.category.toLowerCase()) && !signerIsMicrosoft(e) && !e.missingFile) own.push(rf('ar.uncommon-location', `${e.category}: ${e.entry}`));
  }
  if (e.missingFile) own.push(rf('ar.missing-file', e.imagePath));
  if (e.enabled === false) own.push(rf('ar.disabled', e.entry));
  const text = (e.launch || e.imagePath).trim();
  const cmd = text ? analyzeWinCommand(text) : { findings: [], decoded: [], undecoded: 0 };
  const img = e.imagePath ? analyzeImagePath(e.imagePath) : [];
  const findings = mergeFindings(own, cmd.findings, img);
  const severity = findings.reduce<Severity>((m, f) => (severityRank(f.severity) > severityRank(m) ? f.severity : m), 'info');
  return { entry: e, findings, decoded: cmd.decoded, undecoded: cmd.undecoded, severity };
}

export const isFlagged = (a: AutorunAnalysis): boolean => a.findings.some((f) => f.severity !== 'info');

// ---------------------------------------------------------------------------
// Baseline comparison

export interface AutorunChange {
  kind: 'added' | 'removed' | 'changed';
  key: string;
  changes: string[];
  current?: AutorunEntry;
  baseline?: AutorunEntry;
}

const keyOf = (e: AutorunEntry) => `${norm(e.location)}|${norm(e.entry)}|${norm(e.imagePath)}`;

export function diffAutoruns(baseline: AutorunEntry[], current: AutorunEntry[]): AutorunChange[] {
  const b = new Map<string, AutorunEntry>();
  for (const e of baseline) if (!b.has(keyOf(e))) b.set(keyOf(e), e);
  const c = new Map<string, AutorunEntry>();
  for (const e of current) if (!c.has(keyOf(e))) c.set(keyOf(e), e);
  const out: AutorunChange[] = [];
  for (const [k, e] of c) {
    const o = b.get(k);
    if (!o) {
      out.push({ kind: 'added', key: k, changes: [], current: e });
      continue;
    }
    const ch: string[] = [];
    if (norm(o.launch) !== norm(e.launch) && o.launch && e.launch) ch.push(`Launch string: ${o.launch} → ${e.launch}`);
    if (o.sha256 && e.sha256 && o.sha256 !== e.sha256) ch.push(`SHA-256: ${o.sha256} → ${e.sha256}`);
    else if (!o.sha256 && o.md5 && e.md5 && o.md5 !== e.md5) ch.push(`MD5: ${o.md5} → ${e.md5}`);
    if (o.signature !== 'unknown' && e.signature !== 'unknown' && (o.signature !== e.signature || norm(o.signer) !== norm(e.signer))) ch.push(`Signer: ${o.signer || 'none'} → ${e.signer || 'none'}`);
    if (o.enabled !== null && e.enabled !== null && o.enabled !== e.enabled) ch.push(`Enabled: ${o.enabled} → ${e.enabled}`);
    if (ch.length) out.push({ kind: 'changed', key: k, changes: ch, current: e, baseline: o });
  }
  for (const [k, e] of b) if (!c.has(k)) out.push({ kind: 'removed', key: k, changes: [], baseline: e });
  const order = { added: 0, changed: 1, removed: 2 } as const;
  return out.sort((x, y) => order[x.kind] - order[y.kind] || x.key.localeCompare(y.key));
}
