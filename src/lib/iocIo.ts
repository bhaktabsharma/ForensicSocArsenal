import type { NewIoc } from '../db/repo';
import type { Verdict } from '../db/schema';
import { extractIocs, IOC_TYPES, refang, type IocConfidence, type IocType } from '../engine/ioc';
import { parseCsv } from './csv';

const VERDICTS: Verdict[] = ['unknown', 'benign', 'suspicious', 'malicious'];
const CONFIDENCES: IocConfidence[] = ['high', 'medium', 'low'];

const TYPE_ALIASES: Record<string, IocType> = {
  ip: 'ipv4', ipv4: 'ipv4', 'ip-dst': 'ipv4', 'ip-src': 'ipv4', ipv6: 'ipv6', domain: 'domain', hostname: 'domain', fqdn: 'domain', url: 'url', uri: 'url',
  md5: 'md5', sha1: 'sha1', 'sha-1': 'sha1', sha256: 'sha256', 'sha-256': 'sha256', email: 'email', 'email-addr': 'email', 'email-src': 'email',
  filepath: 'filepath', path: 'filepath', filename: 'filepath', file: 'filepath', registry: 'registry', 'regkey': 'registry', mutex: 'mutex',
};

export function normalizeType(raw: string): IocType | null {
  const k = raw.trim().toLowerCase();
  return TYPE_ALIASES[k] ?? (IOC_TYPES.includes(k as IocType) ? (k as IocType) : null);
}

/**
 * Checks that a value really is of the claimed type. Returns an error message, or null when acceptable.
 * Defanged input (hxxp, [.]) is accepted and refanged by the caller.
 */
export function validateIoc(type: IocType, value: string): string | null {
  const v = refang(value.trim());
  if (!v) return 'Value is empty.';
  if (type === 'filepath' || type === 'registry' || type === 'mutex') return v.length < 3 ? 'Value is too short.' : null;
  const found = extractIocs(v, { types: [type], includeLowConfidence: true });
  const hit = found.find((m) => m.value.toLowerCase() === v.toLowerCase() || m.key === v.toLowerCase());
  return hit ? null : `Not a valid ${type}.`;
}

export interface ImportPreview {
  items: NewIoc[];
  invalid: { line: string; reason: string }[];
  format: 'json' | 'csv' | 'text';
}

function build(type: IocType | null, value: string, extra: Partial<NewIoc>, invalid: ImportPreview['invalid'], line: string): NewIoc | null {
  if (!type) {
    invalid.push({ line, reason: 'Unknown IOC type.' });
    return null;
  }
  const err = validateIoc(type, value);
  if (err) {
    invalid.push({ line, reason: err });
    return null;
  }
  return { type, value: refang(value.trim()), ...extra };
}

function fromRecord(r: Record<string, unknown>, invalid: ImportPreview['invalid'], line: string): NewIoc | null {
  const get = (...keys: string[]) => {
    for (const k of keys) for (const rk of Object.keys(r)) if (rk.toLowerCase() === k && r[rk] !== undefined && r[rk] !== null) return String(r[rk]);
    return '';
  };
  const value = get('value', 'indicator', 'ioc');
  const typeRaw = get('type', 'ioc_type', 'indicator_type');
  const tags = get('tags', 'tag').split(/[;,|]/).map((t) => t.trim()).filter(Boolean);
  const verdict = get('verdict').toLowerCase() as Verdict;
  const conf = get('confidence').toLowerCase() as IocConfidence;
  const extra: Partial<NewIoc> = { tags, source: get('source'), notes: get('notes', 'comment', 'description'), reputationNote: get('reputation', 'reputation_note') };
  if (VERDICTS.includes(verdict)) extra.verdict = verdict;
  if (CONFIDENCES.includes(conf)) extra.confidence = conf;
  // No explicit type: infer from the value itself.
  if (!typeRaw) {
    const m = extractIocs(refang(value), { includeLowConfidence: true }).find((x) => x.value.toLowerCase() === refang(value).trim().toLowerCase());
    return build(m?.type ?? null, value, extra, invalid, line);
  }
  return build(normalizeType(typeRaw), value, extra, invalid, line);
}

/** Accepts JSON (array of objects/strings), CSV with a header row, or free text (indicators are extracted). */
export function parseIocImport(text: string): ImportPreview {
  const invalid: ImportPreview['invalid'] = [];
  const items: NewIoc[] = [];
  const t = text.trim();
  if (!t) return { items, invalid, format: 'text' };

  if (t.startsWith('[') || t.startsWith('{')) {
    try {
      const data = JSON.parse(t) as unknown;
      const arr = Array.isArray(data) ? data : Array.isArray((data as { iocs?: unknown }).iocs) ? (data as { iocs: unknown[] }).iocs : [data];
      for (const el of arr) {
        const line = typeof el === 'string' ? el : JSON.stringify(el).slice(0, 120);
        const rec = typeof el === 'string' ? { value: el } : (el as Record<string, unknown>);
        const ioc = rec && typeof rec === 'object' ? fromRecord(rec, invalid, line) : (invalid.push({ line, reason: 'Not an object or string.' }), null);
        if (ioc) items.push(ioc);
      }
      return { items, invalid, format: 'json' };
    } catch (e) {
      invalid.push({ line: t.slice(0, 80), reason: `Invalid JSON: ${(e as Error).message}` });
      return { items, invalid, format: 'json' };
    }
  }

  const firstLine = t.split(/\r?\n/, 1)[0].toLowerCase();
  if (firstLine.includes(',') && /(^|,)\s*"?(value|indicator|ioc)"?\s*(,|$)/.test(firstLine)) {
    const rows = parseCsv(t);
    const header = rows[0].map((h) => h.trim());
    for (const row of rows.slice(1)) {
      const rec: Record<string, unknown> = {};
      header.forEach((h, i) => (rec[h] = row[i] ?? ''));
      const ioc = fromRecord(rec, invalid, row.join(',').slice(0, 120));
      if (ioc) items.push(ioc);
    }
    return { items, invalid, format: 'csv' };
  }

  for (const m of extractIocs(t, { refang: true, includeLowConfidence: false })) items.push({ type: m.type, value: m.value, confidence: m.confidence });
  if (!items.length) invalid.push({ line: t.slice(0, 80), reason: 'No indicators found in the text.' });
  return { items, invalid, format: 'text' };
}
